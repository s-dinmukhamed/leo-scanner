"""Concrete interactsh-backed OAST client (subprocess against ``interactsh-client``).

This is the live collector the standalone OOB engines (reset-poisoning, blind
SSRF) poll for confirmation — the piece the module docstring in :mod:`.client`
said was "added with the standalone OOB engines". Structure mirrors the scanner
adapters: a long-running subprocess whose JSON output is read in the background,
and *every* failure path degrades to "no client" (``build_oast_client`` returns
``None``) rather than raising — exactly as a missing scanner binary SKIPs. A scan
without a live collector just runs without OOB confirmation, never aborts.

The pure parsing helpers (:func:`_token_of`, :func:`_extract_payload_domain`,
:func:`_interaction_from_json`) carry the correlation logic and are unit-tested;
the subprocess lifecycle around them is thin and defensive.

SECURITY: only ever talks to the self-hosted server in :class:`OastConfig`.
``build_oast_client`` refuses a public collector (OastConfig validation) and a
disabled/unconfigured OAST, so target names/interactions never leak to a third
party. See :mod:`.models`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
from typing import Optional

from .client import OastClient
from .models import Interaction, OastConfig, _host_of

logger = logging.getLogger(__name__)

#: interactsh CLI looked up on PATH (github.com/projectdiscovery/interactsh).
INTERACTSH_BINARY = "interactsh-client"


# --- pure correlation helpers (unit-tested) --------------------------------


def _token_of(full_host: str, base_domain: str) -> str:
    """Extract our injected token from a callback host.

    Payloads are ``{token}.{base_domain}``; a callback to that host (possibly with
    extra labels prepended by the target) yields the token as the last label
    before the base domain. Returns ``""`` when nothing correlatable is present.
    """
    fh = (full_host or "").strip().rstrip(".").lower()
    bd = (base_domain or "").strip().rstrip(".").lower()
    if not fh:
        return ""
    if bd and fh.endswith("." + bd):
        prefix = fh[: -(len(bd) + 1)]
    elif fh == bd:
        return ""
    else:
        prefix = fh
    return prefix.rsplit(".", 1)[-1] if prefix else ""


def _extract_payload_domain(line: str, server_hostname: str) -> Optional[str]:
    """Find the interactsh-generated payload domain in a startup output line.

    interactsh-client registers a domain that is a subdomain of the self-hosted
    server host (e.g. ``c8x9...oast.corp.internal`` for server ``oast.corp.internal``).
    Returns the first such host in ``line``, or ``None``.
    """
    sh = (server_hostname or "").strip(".").lower()
    if not sh:
        return None
    for tok in re.findall(r"[A-Za-z0-9._-]+", line or ""):
        h = tok.strip(".").lower()
        if h != sh and h.endswith("." + sh) and h.count(".") > sh.count("."):
            return h
    return None


def _interaction_from_json(obj: object, base_domain: str) -> Optional[tuple[str, Interaction]]:
    """Parse one interactsh ``-json`` record into ``(token, Interaction)``.

    Tolerant of field naming: the full callback host is read from ``full-id``,
    falling back to ``unique-id``. Returns ``None`` when no host/token is present.
    """
    if not isinstance(obj, dict):
        return None
    full = str(obj.get("full-id") or obj.get("unique-id") or "").strip()
    if not full:
        return None
    token = _token_of(full, base_domain)
    if not token:
        return None
    interaction = Interaction(
        correlation_id=token,
        protocol=str(obj.get("protocol") or "dns").strip().lower(),
        timestamp=str(obj.get("timestamp") or ""),
        remote_address=str(obj.get("remote-address") or obj.get("remote_address") or ""),
    )
    return token, interaction


# --- the live client -------------------------------------------------------


class InteractshClient(OastClient):
    """OAST collector backed by a live ``interactsh-client`` subprocess.

    Call :meth:`start` before use (``build_oast_client`` does this); it returns
    ``False`` — leaving the client unusable — whenever the binary is missing or no
    payload domain is registered, so callers fall back to no-OOB cleanly.
    """

    def __init__(
        self,
        config: OastConfig,
        *,
        binary: str = INTERACTSH_BINARY,
        start_timeout: float = 15.0,
    ) -> None:
        self._config = config
        self._binary = binary
        self._start_timeout = start_timeout
        self.server_host = ""  # set on start()
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._reader: Optional[asyncio.Task] = None
        self._hits: dict[str, list[Interaction]] = {}
        self._started = False

    @property
    def ready(self) -> bool:
        return self._started and bool(self.server_host)

    async def start(self) -> bool:
        """Spawn interactsh-client, capture the payload domain, begin reading.

        Returns ``True`` on success; on any failure it cleans up and returns
        ``False`` (the caller then uses no OAST client — like a missing binary).
        """
        if shutil.which(self._binary) is None:
            logger.info("oast: '%s' not on PATH — OOB confirmation disabled", self._binary)
            return False
        server_hostname = _host_of(self._config.server_url)
        cmd = [self._binary, "-json", "-server", self._config.server_url]
        if self._config.token:
            cmd += ["-token", self._config.token]
        try:
            self._proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
            )
        except Exception:
            logger.exception("oast: failed to start interactsh-client")
            return False

        domain = await self._capture_domain(server_hostname)
        if not domain:
            logger.warning("oast: interactsh-client produced no payload domain — disabling")
            await self.close()
            return False
        self.server_host = domain
        self._reader = asyncio.create_task(self._read_loop())
        self._started = True
        logger.info("oast: interactsh live, payload domain=%s", domain)
        return True

    async def _capture_domain(self, server_hostname: str) -> Optional[str]:
        """Read early output until the registered payload domain appears (bounded)."""
        proc = self._proc
        if proc is None or proc.stdout is None:
            return None

        async def _scan() -> Optional[str]:
            while True:
                raw = await proc.stdout.readline()
                if not raw:
                    return None
                dom = _extract_payload_domain(raw.decode(errors="replace"), server_hostname)
                if dom:
                    return dom

        try:
            return await asyncio.wait_for(_scan(), timeout=self._start_timeout)
        except Exception:  # timeout / read error — treat as "no domain"
            return None

    async def _read_loop(self) -> None:
        """Background: bucket each JSON interaction by its correlation token."""
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            while True:
                raw = await proc.stdout.readline()
                if not raw:
                    break
                line = raw.decode(errors="replace").strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                parsed = _interaction_from_json(obj, self.server_host)
                if parsed is not None:
                    token, interaction = parsed
                    self._hits.setdefault(token, []).append(interaction)
        except asyncio.CancelledError:
            raise
        except Exception:  # a reader crash must not take the scan down
            logger.exception("oast: interactsh reader loop crashed")

    async def poll(self, token: str) -> list[Interaction]:
        return list(self._hits.get(token, []))

    async def close(self) -> None:
        """Stop the reader and terminate the subprocess (idempotent, never raises)."""
        if self._reader is not None:
            self._reader.cancel()
            try:
                await self._reader
            except (asyncio.CancelledError, Exception):
                logger.debug("suppressed exception", exc_info=True)
            self._reader = None
        proc, self._proc = self._proc, None
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
        self._started = False


async def build_oast_client(settings: object) -> Optional[OastClient]:
    """Construct and start a live interactsh client from ``settings``, or ``None``.

    Returns ``None`` (OOB confirmation simply off) whenever OAST is disabled,
    misconfigured, points at a public collector, the binary is absent, or startup
    fails — never raises, so a scan proceeds without OOB rather than aborting.
    """
    try:
        cfg = settings.oast_config()  # validates non-public collector
    except Exception:
        logger.exception("oast: invalid OAST config — OOB disabled")
        return None
    if not getattr(cfg, "enabled", False):
        if getattr(cfg, "server_url", "") and getattr(cfg, "token", ""):
            logger.info("oast: auto-enabling — server_url and token are set")
            cfg = cfg.model_copy(update={"enabled": True})
        else:
            return None
    try:
        cfg.require_ready()
    except Exception as exc:
        logger.warning("oast: not ready (%s) — OOB disabled", exc)
        return None
    client = InteractshClient(cfg)
    try:
        ok = await client.start()
    except Exception:
        logger.exception("oast: interactsh client failed to start — OOB disabled")
        return None
    if not ok:
        return None
    # Liveness is NOT startup. A collector can launch and register a domain yet be unable to
    # round-trip a real callback (egress-filtered scanner, non-authoritative DNS, firewalled
    # port). Prove one round-trip so a DEAD collector reads as unavailable — otherwise
    # `coverage.oast.available` (= `oast_client is not None`) lies and every blind SSRF/XXE/
    # RCE/stored-XSS is silently cleared on every target.
    try:
        live = await client.self_test()
    except Exception:
        logger.exception("oast: collector self-test raised — treating as dead, OOB disabled")
        live = False
    if not live:
        logger.warning(
            "oast: collector configured and started but the self-test callback did NOT "
            "round-trip — it is dead/unreachable from the scanner. OOB disabled; blind "
            "SSRF/XXE/RCE/stored-XSS are flagged UNTESTED, not clean."
        )
        await client.close()
        return None
    return client
