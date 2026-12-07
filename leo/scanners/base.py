"""Abstract scanner adapter.

Every concrete scanner implements three things:

* :attr:`name` / :attr:`category` / :attr:`binary` — identity & how to find it
* :meth:`build_command` — how to invoke the CLI for a target
* :meth:`parse_output` — how to turn raw stdout/file output into :class:`Finding`s

The shared :meth:`run` handles subprocess execution, timeouts and every error
path (missing binary, non-zero exit, broken output) so adapters stay tiny.
"""

from __future__ import annotations

import asyncio
import atexit
import logging
import os
import shutil
import signal
import subprocess
import time
import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar

from ..models import Finding, ScannerResult, ScannerStatus

logger = logging.getLogger(__name__)

# Header names whose values must never appear in a stored command line.
_SENSITIVE_HEADERS = ("authorization", "cookie", "x-api-key", "x-auth-token")

# --- scanner process-group lifecycle ---------------------------------------
#
# Every scanner is spawned in its **own session** (``start_new_session=True``),
# so its process-group id equals its pid and we can kill the scanner *plus any
# children it forks* (nuclei → headless chrome, sqlmap → python workers …) as a
# single unit. Two leaks are closed:
#
#   1. **Timeout** kills the whole group, not just the direct child.
#   2. **Server death** (window closed / MCP restart) used to orphan long scans:
#      ``asyncio.wait_for`` dies with the event loop, the ``except`` never runs,
#      and nuclei keeps burning CPU for an hour reparented to init (PPID 1).
#      ``_LIVE_PGIDS`` + an atexit/SIGTERM reaper now take children down with us.
_LIVE_PGIDS: set[int] = set()
_SHUTDOWN_HOOKED = False

#: Scanner binaries the startup reaper recognises as ours when hunting orphans.
_SCANNER_BINARIES = (
    "nuclei", "katana", "ffuf", "sqlmap", "dalfox",
    "subfinder", "httpx", "naabu", "schemathesis",
)

#: Writable directories leo controls, used to redirect TMPDIR/HOME for scanner
#: subprocesses when the systemd hardening (ProtectHome=read-only,
#: ProtectSystem=strict) leaves the default $TMPDIR/$HOME read-only — naabu/httpx/
#: nuclei scratch files and katana's headless-chromium (go-rod) profile all write
#: there by default. Provisioned by deploy/install.sh and covered by
#: ReadWritePaths=/var/lib/leo in the systemd unit. Absent on a plain dev/test
#: machine, so every user below is a no-op there.
SCANNER_TMPDIR = Path("/var/lib/leo/tmp")
SCANNER_HOME = Path("/var/lib/leo/home")


def _build_env() -> dict[str, str]:
    """Copy the process environment, redirecting TMPDIR/HOME when leo's own
    writable dirs are provisioned (see ``SCANNER_TMPDIR``/``SCANNER_HOME``).
    """
    env = dict(os.environ)
    if SCANNER_TMPDIR.is_dir():
        env["TMPDIR"] = str(SCANNER_TMPDIR)
    if SCANNER_HOME.is_dir():
        env["HOME"] = str(SCANNER_HOME)
    return env


def _kill_group(pgid: int) -> None:
    """SIGKILL a scanner process group; tolerate an already-dead group."""
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        logger.debug("suppressed exception", exc_info=True)
    _LIVE_PGIDS.discard(pgid)


async def _terminate_group(pgid: int, grace: float = 5.0) -> None:
    """Stop a scanner group gracefully: SIGTERM, let it flush partial output for
    ``grace`` seconds, then SIGKILL whatever is left.

    On a timeout the tool is often mid-write (katana's JSONL, httpx's file). A bare
    SIGKILL loses that; SIGTERM lets ProjectDiscovery tools close their output file
    first, so a tarpitted crawl still yields the endpoints it did reach.
    """
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        _LIVE_PGIDS.discard(pgid)
        return
    try:
        await asyncio.sleep(grace)
    finally:
        _kill_group(pgid)


def _install_shutdown_reaper() -> None:
    """Once per process: kill every tracked scanner group on exit/SIGTERM/SIGINT.

    Best-effort — ``signal.signal`` only works on the main thread, so failures
    (worker thread, restricted env) fall back to the ``atexit`` hook alone.
    """
    global _SHUTDOWN_HOOKED
    if _SHUTDOWN_HOOKED:
        return
    _SHUTDOWN_HOOKED = True

    def _reap_all() -> None:
        for pgid in list(_LIVE_PGIDS):
            _kill_group(pgid)

    atexit.register(_reap_all)
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            prev = signal.getsignal(sig)

            def _handler(signum, frame, _prev=prev):
                _reap_all()
                if callable(_prev):
                    _prev(signum, frame)

            signal.signal(sig, _handler)
        except (ValueError, OSError):  # not main thread, etc.
            pass


def reap_orphaned_scanners(work_dir: Path | str) -> list[int]:
    """Kill scanner processes orphaned by a previous server (PPID 1) that still
    reference *this* repo's run dir. Returns the pids killed.

    Safe across windows: a sibling server's *live* scan has PPID == that server,
    never 1, so an in-flight scan from another Claude window is never touched.
    Run dir is matched by its basename (e.g. ``.vulnscan_runs``) because scanner
    command lines store the relative run path.
    """
    marker = os.path.basename(str(work_dir).rstrip("/")) or ".vulnscan_runs"
    killed: list[int] = []
    try:
        out = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,command="],
            stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return killed
    me = os.getpid()
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        pid_s, ppid_s, cmd = parts
        if ppid_s != "1":
            continue  # only orphans reparented to init/launchd
        if marker not in cmd or not any(b in cmd for b in _SCANNER_BINARIES):
            continue
        try:
            pid = int(pid_s)
        except ValueError:
            logger.debug("suppressed exception", exc_info=True)
            continue
        if pid == me:
            continue
        try:
            os.kill(pid, signal.SIGKILL)
            killed.append(pid)
        except (ProcessLookupError, PermissionError, OSError):
            logger.debug("suppressed exception", exc_info=True)
    if killed:
        logger.info("Reaped %d orphaned scanner process(es): %s", len(killed), killed)
    return killed


def extract_auth(options: dict) -> tuple[dict[str, str], dict[str, str]]:
    """Pull ``auth_headers`` / ``auth_cookies`` out of scanner ``options``.

    Returns ``(headers, cookies)`` as plain dicts (empty when no auth was passed),
    so each adapter can format them for its own CLI.
    """
    headers = dict(options.get("auth_headers") or {})
    cookies = dict(options.get("auth_cookies") or {})
    return headers, cookies


def redact_command(command: list[str]) -> list[str]:
    """Return a copy of ``command`` with auth secrets masked.

    Masks the value of any ``-H "<sensitive>: ..."`` header and the cookie string
    passed to a cookie flag (ffuf's ``-b``, Dalfox's ``--cookie``/``--cookies``), so
    tokens/cookies never leak via ``get_scan_results``.
    """
    redacted: list[str] = []
    mask_next_cookie = False
    for arg in command:
        if mask_next_cookie:
            redacted.append("***")
            mask_next_cookie = False
            continue
        if arg in ("-b", "--cookie", "--cookies"):
            redacted.append(arg)
            mask_next_cookie = True
            continue
        lowered = arg.lower()
        if ":" in arg and any(lowered.startswith(f"{h}:") for h in _SENSITIVE_HEADERS):
            name = arg.split(":", 1)[0]
            redacted.append(f"{name}: ***")
            continue
        redacted.append(arg)
    return redacted


class BaseScanner(ABC):
    """Common interface and execution harness for all scanner adapters."""

    #: Stable short name used in MCP tool arguments (e.g. ``"nuclei"``).
    name: ClassVar[str] = ""
    #: Logical category, e.g. ``"dast"``, ``"fuzzing"``, ``"sca"``.
    category: ClassVar[str] = ""
    #: Executable looked up on ``PATH``.
    binary: ClassVar[str] = ""
    #: One-line hint shown when the binary is missing.
    install_hint: ClassVar[str] = ""
    #: Default per-scan timeout in seconds (overridable per call).
    default_timeout: ClassVar[int] = 900
    #: Set to ``False`` for stub adapters that only declare the interface.
    implemented: ClassVar[bool] = True
    #: ``True`` for scanners that send attack payloads (active testing). These are
    #: excluded from the prod-safe passive profile and only run when ``active`` is set.
    active_only: ClassVar[bool] = False
    #: ``True`` if this adapter can run in the automatic "run everything" set
    #: (``full_scan``/``quick_scan``/``scan``) with only options the orchestrator can
    #: derive on its own. Set ``False`` for adapters that REQUIRE caller-supplied
    #: input the blanket set can't synthesize (e.g. schemathesis needs a schema URL as
    #: its target). Non-blanket adapters run only via their dedicated stage/tool, so
    #: they are SKIPPED from the auto set instead of always-FAILing with a bad invocation.
    blanket_runnable: ClassVar[bool] = True

    # -- identity ----------------------------------------------------------

    def is_installed(self) -> bool:
        """Return ``True`` if the scanner binary is available on ``PATH``."""
        return shutil.which(self.binary) is not None

    def blanket_options(self) -> dict:
        """Static options to launch this scanner with in the automatic set.

        The orchestrator merges this into ``scanner_options`` so an adapter that
        needs a derivable default (e.g. naabu's curated port list) actually runs
        instead of erroring on a missing required option. Returns ``{}`` by default;
        override for adapters with a sensible static default. Options that depend on
        runtime discovery (a WAF verdict, a crawled schema) are wired at their own
        stage, not here.
        """
        return {}

    # -- adapter contract --------------------------------------------------

    @abstractmethod
    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Return the argv list that runs the scanner against ``target``.

        ``output_path`` is a unique file the adapter may ask the tool to write
        machine-readable results to; :meth:`run` reads it back afterwards.
        """

    @abstractmethod
    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse raw machine-readable output into normalized findings.

        ``raw`` is the content of ``output_path`` (falling back to stdout when the
        tool streams results). Implementations must tolerate empty/partial input.
        """

    # -- execution ---------------------------------------------------------

    async def run(
        self,
        target: str,
        work_dir: Path,
        timeout: int | None = None,
        **options,
    ) -> ScannerResult:
        """Execute the scanner and return a normalized :class:`ScannerResult`.

        Never raises for operational failures: missing binary, timeout, non-zero
        exit and parse errors are all captured in the returned result.
        """
        started = time.monotonic()
        timeout = timeout or self.default_timeout

        if not self.implemented:
            return self._result(
                ScannerStatus.SKIPPED,
                error="Adapter is a stub (not implemented yet).",
                duration=time.monotonic() - started,
            )

        if not self.is_installed():
            return self._result(
                ScannerStatus.SKIPPED,
                error=f"'{self.binary}' not found on PATH. {self.install_hint}",
                duration=time.monotonic() - started,
            )

        work_dir.mkdir(parents=True, exist_ok=True)
        output_path = work_dir / f"{self.name}_{uuid.uuid4().hex}.out"

        try:
            command = self.build_command(target, output_path, **options)
        except NotImplementedError as exc:
            return self._result(
                ScannerStatus.SKIPPED,
                error=f"Adapter not implemented: {exc}",
                duration=time.monotonic() - started,
            )
        except Exception as exc:  # defensive: bad options, etc.
            return self._result(
                ScannerStatus.FAILED,
                error=f"Failed to build command: {exc}",
                duration=time.monotonic() - started,
            )

        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                # stdin belongs to the MCP transport. A scanner accepting piped
                # targets must never compete with the server for JSON-RPC input.
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,  # own process group → killable as a unit
                env=_build_env(),
            )
        except FileNotFoundError:
            return self._result(
                ScannerStatus.SKIPPED,
                error=f"'{self.binary}' not found on PATH. {self.install_hint}",
                command=command,
                duration=time.monotonic() - started,
            )
        except Exception as exc:
            return self._result(
                ScannerStatus.FAILED,
                error=f"Failed to start process: {exc}",
                command=command,
                duration=time.monotonic() - started,
            )

        # start_new_session=True makes the child a session leader: its pgid == pid.
        # Track it so a dying server (or a timeout) takes the whole group down.
        _install_shutdown_reaper()
        pgid = proc.pid
        _LIVE_PGIDS.add(pgid)
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout)
        except asyncio.CancelledError:
            # A server-level interactive timeout cancels the adapter coroutine.  Kill
            # the scanner group here as well; otherwise the MCP call returns while the
            # actual nuclei/katana/sqlmap process keeps running in the background.
            await _terminate_group(pgid, grace=1.0)
            await proc.wait()
            raise
        except asyncio.TimeoutError:
            # Graceful stop first so a mid-write tool flushes partial output, then
            # parse whatever it managed to persist instead of returning empty-handed.
            await _terminate_group(pgid)
            await proc.wait()
            partial: list[Finding] = []
            if output_path.exists():
                try:
                    partial = self.parse_output(output_path.read_text(errors="replace"), target)
                except Exception:
                    partial = []
            return self._result(
                ScannerStatus.TIMEOUT,
                findings=partial,
                error=(
                    f"Scanner exceeded timeout of {timeout}s and was killed"
                    + (f" (recovered {len(partial)} partial finding(s))." if partial else ".")
                ),
                command=command,
                duration=time.monotonic() - started,
            )
        finally:
            _LIVE_PGIDS.discard(pgid)

        stdout = stdout_b.decode(errors="replace")
        stderr = stderr_b.decode(errors="replace")

        raw = ""
        if output_path.exists():
            raw = output_path.read_text(errors="replace")
        if not raw.strip():
            raw = stdout

        try:
            findings = self.parse_output(raw, target)
        except Exception as exc:
            return self._result(
                ScannerStatus.FAILED,
                error=f"Failed to parse output: {exc}",
                command=command,
                duration=time.monotonic() - started,
            )

        # A non-zero exit with no parsed findings is reported as failure so the
        # operator notices; a non-zero exit that still produced findings is fine
        # (many scanners exit non-zero precisely because they found something).
        # Some tools (notably naabu) use a non-zero exit for their own internal
        # deadline. Preserve that distinction: a timeout is an untested/partial
        # surface, not a generic process crash.
        if proc.returncode not in (0, None) and not findings:
            tail = stderr.strip().splitlines()[-3:]
            error_text = " ".join(tail) or "no output"
            status = (
                ScannerStatus.TIMEOUT
                if any(marker in error_text.lower() for marker in ("timeout", "timed out", "deadline"))
                else ScannerStatus.FAILED
            )
            return self._result(
                status,
                error=f"Exit code {proc.returncode}: {error_text}",
                command=command,
                duration=time.monotonic() - started,
            )

        return self._result(
            ScannerStatus.DONE,
            findings=findings,
            command=command,
            duration=time.monotonic() - started,
        )

    # -- helpers -----------------------------------------------------------

    def _result(
        self,
        status: ScannerStatus,
        *,
        findings: list[Finding] | None = None,
        error: str | None = None,
        command: list[str] | None = None,
        duration: float = 0.0,
    ) -> ScannerResult:
        """Build a :class:`ScannerResult` carrying this scanner's identity."""
        return ScannerResult(
            scanner=self.name,
            category=self.category,
            status=status,
            findings=findings or [],
            error=error,
            command=redact_command(command or []),
            duration_s=round(duration, 3),
        )
