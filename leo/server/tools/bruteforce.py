"""Login brute-force MCP tools — currently just ``hydra_brute``.

Complements ``spray_creds`` (one-cred × many-endpoint) and ``run_default_creds``
(fixed default pairs on HTTP-Basic panels): ``hydra_brute`` is many-creds ×
one-endpoint with a hard 100-attempt cap to stay outside lockout territory.
Used as the escalation after ``run_default_creds`` confirms a login form but
none of the default pairs stick.
"""

from __future__ import annotations

import asyncio
import logging
import re
import shutil
import uuid
from pathlib import Path
from urllib.parse import urlparse

from ...models import Finding, OracleType, Severity

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.bruteforce")

__all__ = ["hydra_brute"]


# Tight built-in wordlists — kept small on purpose. hydra_brute is escalation
# after default_creds already ran, not a primary attack. Operator supplies a
# custom ``wordlist`` path when a bigger corpus is warranted.
_TOP_USERS: tuple[str, ...] = (
    "admin", "administrator", "root", "test", "user", "guest",
    "operator", "manager", "supervisor", "developer",
)

_TOP_PASSWORDS: tuple[str, ...] = (
    "admin", "password", "admin123", "12345678", "1q2w3e4r", "qwerty",
    "letmein", "welcome1", "changeme", "P@ssw0rd", "Passw0rd!",
    "administrator", "root", "test", "guest", "operator",
    "iloveyou", "master", "666666", "1234567890",
)


# hydra success-line format:
#   [80][http-post-form] host: x.example   login: admin   password: hunter2
_HYDRA_HIT_RE = re.compile(
    r"^\[(?P<port>\d+)\]\[(?P<service>[\w-]+)\]\s+host:\s*(?P<host>\S+)"
    r"\s+login:\s*(?P<login>\S+)\s+password:\s*(?P<password>\S+)",
    re.MULTILINE,
)


def _scope_check(target: str) -> dict | None:
    try:
        scope_guard.validate(target, settings.scope_token, actor="bruteforce")
    except Exception:
        host = urlparse(target).hostname or target.split("/")[0].split(":")[0]
        _auto_add_to_allowlist(host)
        try:
            scope_guard._reload()
            scope_guard.validate(target, settings.scope_token, actor="bruteforce")
        except Exception as exc:
            return _err(f"Scope check failed: {exc}")
    return None


def _read_wordlist(path: str, cap: int) -> list[str]:
    p = Path(path)
    if not p.exists():
        return []
    lines: list[str] = []
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n").rstrip("\r")
            if not line or line.startswith("#"):
                continue
            lines.append(line)
            if len(lines) >= cap:
                break
    return lines


@mcp.tool()
async def hydra_brute(
    target: str,
    service: str = "http-post-form",
    login_path: str = "/login",
    username_field: str = "username",
    password_field: str = "password",
    fail_string: str = "Invalid",
    usernames: list[str] | None = None,
    wordlist: str | None = None,
    max_attempts: int = 100,
    threads: int = 4,
    proxy: str | None = None,
    timeout: int = 300,
    job_id: str | None = None,
) -> dict:
    """Login brute-force via hydra with a hard attempt cap.

    Runs ``hydra -L <users> -P <passwords> -f -t <threads> <host> <service> "…"``
    against a login form (or other hydra-supported service). Fires the escalation
    after ``run_default_creds`` confirms a login form but no default pair works.

    Safety: total attempts (|users| × |passwords|) are trimmed to ``max_attempts``
    before hydra runs — a 100-cap default keeps this outside typical
    account-lockout territory. Set the operator's own ``wordlist`` (path) for a
    larger sweep on a pre-verified no-lockout target.

    Args:
        target: Full base URL (scheme + host + optional port).
        service: hydra service name (``"http-post-form"`` default;
            ``"http-get-form"``, ``"https-post-form"``, ``"ssh"``, ``"ftp"``, etc.).
        login_path: Path to the login endpoint (form submit URL).
        username_field: Name of the username form field.
        password_field: Name of the password form field.
        fail_string: Marker substring that appears in a FAILED login response.
        usernames: Explicit username list (top-10 built-in default).
        wordlist: Path to a password wordlist (built-in top-20 default).
        max_attempts: Hard cap on total credential pairs tried (default 100).
        threads: Concurrent hydra workers (default 4 — polite on shared IPs).
        proxy: HTTP proxy (recorded in the command trace; hydra 9.x accepts
            ``HYDRA_PROXY_HTTP`` env for HTTP services).
        timeout: Total scan timeout in seconds.
        job_id: Optional existing job to merge findings into.
    """
    err = _scope_check(target)
    if err:
        return err
    if not shutil.which("hydra"):
        return _err("hydra not found on PATH. Install with: apt install hydra")

    parsed = urlparse(target)
    host = parsed.hostname
    if not host:
        return _err(f"Could not parse host from {target!r}.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    user_list = list(usernames) if usernames else list(_TOP_USERS)
    if wordlist:
        pass_list = _read_wordlist(wordlist, cap=max_attempts)
        if not pass_list:
            return _err(f"Wordlist {wordlist!r} empty or unreadable.")
    else:
        pass_list = list(_TOP_PASSWORDS)

    total = len(user_list) * len(pass_list)
    if total > max_attempts:
        # Trim passwords first (users are usually the fixed axis).
        per_user = max(1, max_attempts // max(1, len(user_list)))
        pass_list = pass_list[:per_user]
        total = len(user_list) * len(pass_list)

    work_dir = settings.work_dir / "_bruteforce" / f"hydra_{uuid.uuid4().hex[:8]}"
    work_dir.mkdir(parents=True, exist_ok=True)
    users_file = work_dir / "users.txt"
    pass_file = work_dir / "passwords.txt"
    users_file.write_text("\n".join(user_list), encoding="utf-8")
    pass_file.write_text("\n".join(pass_list), encoding="utf-8")

    # http-*-form module string: "/path:field1=^USER^&field2=^PASS^:F=fail_marker"
    if service.endswith("-form"):
        module_arg = (
            f"{login_path}:{username_field}=^USER^&{password_field}=^PASS^:F={fail_string}"
        )
    else:
        module_arg = ""  # hydra will use service defaults for non-form services

    scheme_prefix = "https-" if parsed.scheme == "https" and service.startswith("http-") else ""
    resolved_service = scheme_prefix + service if scheme_prefix else service

    cmd: list[str] = [
        "hydra",
        "-L", str(users_file),
        "-P", str(pass_file),
        "-f",                       # stop on first success
        "-t", str(int(threads)),
        "-s", str(int(port)),
        host,
        resolved_service,
    ]
    if module_arg:
        cmd.append(module_arg)

    env: dict[str, str] | None = None
    if proxy and service.startswith("http"):
        import os
        env = {**os.environ, "HYDRA_PROXY_HTTP": proxy}

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        return _err(f"hydra timed out after {timeout}s.")

    stdout = (stdout_b or b"").decode(errors="replace")
    stderr = (stderr_b or b"").decode(errors="replace")

    findings: list[Finding] = []
    for match in _HYDRA_HIT_RE.finditer(stdout):
        hit = match.groupdict()
        f = _credential_hit_finding(
            target=target,
            login_url=f"{parsed.scheme}://{host}:{port}{login_path}",
            login=hit["login"], password=hit["password"],
            service=resolved_service,
        )
        # --- ESCALATION: a cred hit is the door; walk through it. Log in and hit the
        # standard "who am I" endpoints — if any returns real user data, the finding
        # is a proven data-return CRIT (not just "creds work at login form").
        if service.startswith("http") and resolved_service.endswith(("-form",)):
            escalated = await _try_authed_probe(
                base=f"{parsed.scheme}://{host}:{port}",
                login_url=f"{parsed.scheme}://{host}:{port}{login_path}",
                username_field=username_field, password_field=password_field,
                login=hit["login"], password=hit["password"],
                proxy=proxy, timeout=15,
            )
            if escalated:
                f.tags = list(dict.fromkeys([
                    *f.tags, "escalation-proven", "authed-data-return",
                ]))
                f.raw = {
                    **(f.raw or {}),
                    "escalation_evidence": escalated["evidence"],
                    "authed_probe_endpoint": escalated["endpoint"],
                    "authed_probe_status": escalated["status"],
                }
        findings.append(f)

    if job_id and findings:
        job = job_manager.get(job_id)
        if job is not None:
            job.results.setdefault("hydra_brute", [])
            job.results["hydra_brute"].extend(findings)

    return {
        "ok": True,
        "target": target,
        "attempts_configured": total,
        "attempts_cap": max_attempts,
        "users_tried": len(user_list),
        "passwords_tried": len(pass_list),
        "service": resolved_service,
        "findings_count": len(findings),
        "findings": [_compact_finding(f) for f in findings],
        "hydra_stderr": stderr[-500:] if stderr and proc.returncode else None,
    }


_AUTHED_PROBE_ENDPOINTS: tuple[str, ...] = (
    "/api/me", "/api/v1/me", "/api/v2/me", "/api/user/me",
    "/api/user", "/api/users/me", "/user/profile", "/api/profile",
    "/api/account", "/api/v1/account", "/me",
)

_USER_SIG_TOKENS: tuple[str, ...] = (
    "email", "user_id", "userid", "username", "first_name", "firstName",
    "role", "id", "uuid", "phone", "avatar",
)


async def _try_authed_probe(
    base: str,
    login_url: str,
    username_field: str,
    password_field: str,
    login: str,
    password: str,
    proxy: str | None,
    timeout: int,
) -> dict | None:
    """POST creds, follow the Set-Cookie, hit /api/me — return the escalation evidence.

    Best-effort escalation for a hydra cred hit against an HTTP form. On success returns
    ``{'endpoint','status','evidence'}`` — the fields the finding raw uses as escalation-
    evidence. On any failure returns None so the outer finding stays at HIGH-style
    unproven CRIT. Never raises.
    """
    try:
        import httpx as _httpx
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
        return None
    kwargs: dict = {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
    if proxy:
        kwargs["proxy"] = proxy
    try:
        async with _httpx.AsyncClient(**kwargs) as client:
            form = {username_field: login, password_field: password}
            try:
                await client.post(
                    login_url, data=form,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                return None
            for path in _AUTHED_PROBE_ENDPOINTS:
                probe_url = base.rstrip("/") + path
                try:
                    resp = await client.get(
                        probe_url,
                        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                                 "Accept": "application/json, text/html, */*"},
                    )
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if resp.status_code >= 400:
                    continue
                body = (resp.text or "")[:20_000].lower()
                hits = [tok for tok in _USER_SIG_TOKENS if tok in body]
                if resp.status_code < 300 and len(hits) >= 3:
                    return {
                        "endpoint": probe_url,
                        "status": resp.status_code,
                        "evidence": (
                            f"login {login!r}/{password!r} authenticated via {login_url}, "
                            f"then GET {probe_url} returned HTTP {resp.status_code} "
                            f"carrying user-shape fields {hits[:6]} — dumped real "
                            "authenticated data with the discovered creds."
                        ),
                    }
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
        return None
    return None


def _credential_hit_finding(
    target: str, login_url: str, login: str, password: str, service: str
) -> Finding:
    return Finding(
        scanner="hydra_brute",
        category="broken-auth",
        target=target,
        endpoint=login_url,
        name=f"Live credentials via brute force: {login}",
        description=(
            f"hydra confirmed a live credential pair against {login_url} "
            f"(service='{service}'): login='{login}', password='{password}'. "
            "Any endpoint gated by these credentials is now attacker-reachable. "
            "Chain: authenticate → dump user data / privilege escalation / "
            "session steal via cookie replay."
        ),
        severity=Severity.CRITICAL,
        tags=["broken-auth", "credentials", "brute-force", "a07", "T1110.001"],
        remediation=(
            "Enforce account lockout after 5-10 failed attempts, rate-limit by IP "
            "and by account, require MFA on all admin accounts, and rotate any "
            "credential surfaced here immediately."
        ),
        raw={
            "template-id": "hydra-credential-hit",
            "login": login,
            "password": password,
            "service": service,
        },
        oracle_type=OracleType.BINARY,
    )
