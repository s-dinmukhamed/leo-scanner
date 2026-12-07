"""ULTRA scan harness — the highest-assurance tier (ULTRA_PLAN phase 0 skeleton).

``run_ultra_scan`` wraps :func:`leo.deepscan.run_deep_scan` — it does **not**
fork the deep path — in a *multi-pass* loop:

* Each **wave** re-runs the full deep detector chain over the job's discovered
  surface. When a wave surfaces new hosts/endpoints (subdomains, origin IPs, JS
  routes, provisioned sessions) the next wave sees the larger surface.
* The loop stops when a wave adds **no new surface** (loop-until-dry) or the
  ``ultra_budget`` wall-clock ceiling is hit — whichever comes first — bounded by
  ``ultra_max_passes``.

On top of the looped pass it attaches a **completeness critic**: it inspects the
job's own stage ledger and reports which stages did NOT effectively run on this
target (no role, host banned, skipped on budget, errored) — turning "nothing
found" into "not tested, because X".

Design:
* Same dependency-injected surface as ``run_deep_scan`` (job + managers + agents
  + settings), so it is unit-testable without the MCP singletons.
* ``deep_scan_fn`` is injectable (defaults to ``run_deep_scan``) so tests can
  drive the loop with a fake that simulates surface growth.
* Pillar 0 (reachability gating) and pillars 1/3 (heavy fleet, adversarial
  quorum verify) land in later ULTRA_PLAN phases; this module is the skeleton
  they slot into.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional
from urllib.parse import urlparse

from .deepscan import run_deep_scan
from .surface import combined_endpoint_map
from .wafdetect import detect_waf

logger = logging.getLogger(__name__)

#: Signature of the deep-pass callable the harness loops over (injectable in tests).
DeepScanFn = Callable[..., Awaitable[dict]]


# --- surface fingerprint (loop-until-dry signal) ---------------------------


def _hosts_from_endpoint_map(emap) -> set[str]:
    """Distinct hostnames referenced by an endpoint map (base + example URLs)."""
    hosts: set[str] = set()
    if emap is None:
        return hosts
    base = urlparse(getattr(emap, "base_url", "") or "").hostname
    if base:
        hosts.add(base)
    for e in getattr(emap, "endpoints", []) or []:
        for ex in getattr(e, "examples", []) or []:
            h = urlparse(ex).hostname
            if h:
                hosts.add(h)
    return hosts


def _surface_fingerprint(job_manager, job) -> tuple[int, int]:
    """Coarse ``(endpoint_count, host_count)`` signal for loop-until-dry.

    A wave that grows either dimension re-opened the attack surface, so another
    wave is worthwhile. Heuristic, cheap, side-effect free; never raises.
    """
    try:
        emap = combined_endpoint_map(job_manager, job.job_id, job)
    except Exception:  # defensive: the fingerprint must never abort the scan
        logger.exception("ultra: surface fingerprint failed for %s", getattr(job, "job_id", "?"))
        emap = None
    endpoints = len(emap.endpoints) if emap is not None else 0
    return (endpoints, len(_hosts_from_endpoint_map(emap)))


def _grew(prev: tuple[int, int], cur: tuple[int, int]) -> bool:
    """True if the surface grew on either axis (endpoints or hosts)."""
    return cur[0] > prev[0] or cur[1] > prev[1]


# --- Pillar 0: reachability gate (WAF bypass / unfiltered vantage) ----------
#
# Against a WAF-fronted apex the loud fleet is worse than useless: it gets the
# source IP banned and blinds the engagement. Ultra therefore resolves an
# *unfiltered vantage* — an origin IP reachable around the edge, a no-WAF mirror,
# or an authenticated session — and only lets loud/active scanners run when one
# exists. The verdict IMPROVES between waves: the deep pass's origin-exposure and
# host-fanout stages discover the origin/mirror, so a wave that started fronted
# can go loud on the next. See docs/ULTRA_PLAN.md pillar 0.


@dataclass
class Reachability:
    """Per-apex verdict deciding whether (and where) the loud fleet may fire."""

    apex: str
    waf_present: bool
    waf_vendor: Optional[str]
    origin_ips: list[str] = field(default_factory=list)
    mirrors: list[str] = field(default_factory=list)
    has_session: bool = False
    #: "direct" | "origin_ip" | "mirror" | "session" | "blocked"
    vantage: str = "direct"
    #: may a loud/active scanner fire? True unless WAF'd with no unfiltered target.
    loud_ok: bool = True
    #: no vantage AT ALL (WAF, no origin, no mirror, no session) — reach_blocked.
    blocked: bool = False
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "apex": self.apex,
            "waf_present": self.waf_present,
            "waf_vendor": self.waf_vendor,
            "origin_ips": self.origin_ips,
            "mirrors": self.mirrors,
            "has_session": self.has_session,
            "vantage": self.vantage,
            "loud_ok": self.loud_ok,
            "blocked": self.blocked,
            "reason": self.reason,
        }


def _origins_from_job(job) -> list[str]:
    """Validated origin IPs the deep pass reached around the edge (Host-spoof match)."""
    out: set[str] = set()
    try:
        for f in job.all_findings():
            if getattr(f, "scanner", "") == "origin_exposure":
                ip = (getattr(f, "raw", None) or {}).get("origin_ip")
                if ip:
                    out.add(str(ip))
    except Exception:  # defensive: never abort on a malformed finding
        logger.exception("ultra: origin harvest failed")
    return sorted(out)


def _mirrors_from_job(job) -> list[str]:
    """No-WAF mirror hosts the deep pass found serving the app unprotected."""
    out: set[str] = set()
    try:
        for f in job.all_findings():
            host = (getattr(f, "raw", None) or {}).get("mirror_host")
            if host:
                out.add(str(host))
    except Exception:  # defensive
        logger.exception("ultra: mirror harvest failed")
    return sorted(out)


async def resolve_reachability(
    job,
    settings=None,
    *,
    has_session: bool = False,
    waf_detect_fn: Optional[Callable[[str], Awaitable[object]]] = None,
) -> Reachability:
    """Resolve the best unfiltered vantage for ``job``'s apex (Pillar 0 gate).

    Reads the WAF verdict (live probe, injectable) plus the origin/mirror the deep
    pass has already discovered on the job — so it is network-light and its verdict
    strengthens across waves. ``waf_detect_fn`` defaults to :func:`detect_waf`;
    tests inject a fake. Never raises.
    """
    apex = (urlparse(getattr(job, "target", "") or "").hostname or "").strip().lower()
    probe = waf_detect_fn or detect_waf
    try:
        fp = await probe(getattr(job, "target", ""))
        waf_present = bool(getattr(fp, "present", False))
        vendor = getattr(fp, "vendor", None)
    except Exception:  # a probe failure must never gate the scan shut
        logger.exception("ultra: WAF probe failed for %s", apex)
        waf_present, vendor = False, None

    origin_ips = _origins_from_job(job)
    mirrors = _mirrors_from_job(job)

    if not waf_present:
        vantage, loud_ok, blocked = "direct", True, False
        reason = "no WAF on apex — direct scanning"
    elif origin_ips:
        vantage, loud_ok, blocked = "origin_ip", True, False
        reason = f"WAF ({vendor or 'present'}) bypassed via origin IP {origin_ips[0]}"
    elif mirrors:
        vantage, loud_ok, blocked = "mirror", True, False
        reason = f"WAF ({vendor or 'present'}) bypassed via no-WAF mirror {mirrors[0]}"
    elif has_session:
        vantage, loud_ok, blocked = "session", False, False
        reason = (
            f"WAF ({vendor or 'present'}) present; authed session available — "
            "passive/authed detectors only, loud fleet suppressed on the fronted apex"
        )
    else:
        vantage, loud_ok, blocked = "blocked", False, True
        reason = (
            f"WAF ({vendor or 'present'}) present; no origin IP, no-WAF mirror or "
            "session — loud fleet suppressed (import a session or supply an origin)"
        )

    return Reachability(
        apex=apex, waf_present=waf_present, waf_vendor=vendor,
        origin_ips=origin_ips, mirrors=mirrors, has_session=has_session,
        vantage=vantage, loud_ok=loud_ok, blocked=blocked, reason=reason,
    )


def _has_live_role(role_manager, roles: Optional[list[str]]) -> bool:
    """Best-effort: does an authenticated session exist to reach behind login?"""
    try:
        if roles:
            return any(role_manager.has_role(r) for r in roles) if role_manager else True
        return bool(role_manager.list_roles()) if role_manager else False
    except Exception:
        return bool(roles)


# --- completeness critic ---------------------------------------------------


def _stage_effective(st: object) -> bool:
    """Did a deep-scan stage actually fire on this target?

    A stage is *not* effective when its ledger entry signals a skip/failure:
    ``ok is False``, an ``error`` key, or a scanner status of skipped/failed/
    timeout. Everything else counts as having run.
    """
    if not isinstance(st, dict):
        return True
    if st.get("ok") is False or st.get("ran") is False:
        return False
    if st.get("error"):
        return False
    if str(st.get("status", "")).lower() in {"skipped", "failed", "timeout"}:
        return False
    return True


def _stage_reason(st: object) -> str:
    """Best-effort one-line reason a stage did not effectively run."""
    if isinstance(st, dict):
        if st.get("error"):
            return str(st["error"])[:200]
        status = str(st.get("status", "")).lower()
        if status in {"skipped", "failed", "timeout"}:
            return status
        if st.get("ok") is False or st.get("ran") is False:
            return st.get("note") or "did not run"
    return "did not run"


def _covered_in_scope_count() -> Optional[int]:
    """Number of in-scope VRT leaves marked ``covered`` (context; None on error)."""
    try:
        from .coverage_map.loader import load_coverage, load_vrt, resolve

        resolved, _ = resolve(load_vrt(), load_coverage())
        return sum(1 for r in resolved if r.entry.status == "covered")
    except Exception:  # defensive: the critic must never abort the scan
        logger.exception("ultra: coverage context load failed")
        return None


def completeness_critic(stages: dict, reachability: "Reachability | None" = None) -> dict:
    """Report which stages did NOT effectively run on this job.

    Heuristic and truthful: it reads the job's own stage ledger (not a guess),
    so ``stages_not_run`` are covered capabilities that were skipped/failed on
    THIS target. ``covered_classes_in_scope`` is coverage-map context. When a
    reachability verdict is supplied, ``reach_blocked`` records a fronted apex
    with no unfiltered vantage — the first-class "we could not safely reach the
    app" result, so an empty finding set is never mistaken for a clean target.
    """
    stages = stages or {}
    ran: list[str] = []
    not_run: list[dict] = []
    for name, st in stages.items():
        if _stage_effective(st):
            ran.append(name)
        else:
            not_run.append({"stage": name, "reason": _stage_reason(st)})
    reach_blocked: list[str] = []
    if reachability is not None and reachability.blocked:
        reach_blocked.append(f"{reachability.apex}: {reachability.reason}")
    return {
        "stages_ran": sorted(ran),
        "stages_not_run": not_run,
        "reach_blocked": reach_blocked,
        "covered_classes_in_scope": _covered_in_scope_count(),
        "note": (
            "heuristic — 'stages_not_run' are covered capabilities that did not "
            "effectively fire on THIS target (no role, host banned, skipped on "
            "budget, or errored); 'reach_blocked' means the apex is WAF-fronted "
            "with no unfiltered vantage, so the loud fleet was suppressed."
        ),
    }


# --- Pillar 1: heavy fleet (aimed at the unfiltered vantage) ---------------
#
# The heavy external scanners are registered blanket_runnable=False so they never
# fire in the default profiles; ultra runs them here, ONLY against the vantage
# Pillar 0 resolved (origin IP / no-WAF mirror / unfronted apex) and never at a
# fronted apex. Gated behind settings.enable_heavy_fleet. See ULTRA_PLAN phase 2.

# URL/host-targeted heavy scanners the fleet aims at the resolved vantage.
# (retire.js scans a JS directory and s3scanner takes bucket names, so they are
# registered but invoked deliberately, not from this URL-aimed auto set.)
FLEET_SCANNERS = ("nmap", "testssl", "wpscan", "nikto", "wapiti", "zap-full")


def _fleet_target(reach: "Reachability", job) -> Optional[str]:
    """The unfiltered vantage the fleet should aim at, or None to suppress it.

    Prefers a validated origin IP, then a no-WAF mirror, then an unfronted apex.
    Returns None when the apex is WAF-fronted with no vantage — loud tools must
    never hit it (they only burn the source IP).
    """
    scheme = urlparse(getattr(job, "target", "") or "").scheme or "https"
    if reach.origin_ips:
        return f"{scheme}://{reach.origin_ips[0]}"
    if reach.mirrors:
        return f"{scheme}://{reach.mirrors[0]}"
    if not reach.waf_present:
        return getattr(job, "target", "") or None
    return None


async def _run_fleet(job, settings, reach: "Reachability", active: bool) -> dict:
    """Run the installed heavy fleet against the resolved vantage; store on the job.

    No-op (skipped) unless ``settings.enable_heavy_fleet`` and a vantage exists.
    Each scanner's findings are appended to the job so verify/correlate/report pick
    them up. Never raises — a fleet hiccup must not fail the ultra run.
    """
    if not getattr(settings, "enable_heavy_fleet", False):
        return {"ok": True, "skipped": "enable_heavy_fleet is off", "ran": []}
    target = _fleet_target(reach, job)
    if target is None:
        return {"ok": True, "skipped": "no unfiltered vantage — fleet suppressed",
                "ran": [], "reach_blocked": True}

    from pathlib import Path

    from .scanners.registry import get_scanner

    work_dir = Path(getattr(settings, "work_dir", ".")) / getattr(job, "job_id", "ultra")
    timeout = int(getattr(settings, "scan_timeout", 900) or 900)
    ran: list[str] = []
    total = 0
    for name in FLEET_SCANNERS:
        try:
            scanner = get_scanner(name)
        except KeyError:
            logger.debug("suppressed exception", exc_info=True)
            continue
        if not scanner.is_installed():
            continue
        opts: dict = {}
        if name == "nmap":
            opts["active"] = active
        elif name == "wpscan":
            tok = getattr(settings, "wpscan_token", "") or ""
            if tok:
                opts["api_token"] = tok
        try:
            result = await scanner.run(target, work_dir, timeout, **opts)
        except Exception:  # defensive: one fleet scanner must not sink the run
            logger.exception("ultra: fleet scanner %s failed", name)
            continue
        try:
            job.results.append(result)
        except Exception:
            logger.exception("ultra: could not store fleet result for %s", name)
        ran.append(name)
        total += len(getattr(result, "findings", []) or [])
    return {"ok": True, "target": target, "ran": ran, "findings": total}


# --- Pillar 2: gap-closure detectors (new vuln classes) --------------------
#
# In-process detectors for VRT classes that were `gap`. Like the fleet they run
# only against an unfiltered vantage (never a fronted apex) and only on active
# runs — they send unusual/crafted requests. See leo/gapdetect.py.

GAP_DETECTORS = ("cache_poison", "request_smuggling")


async def _run_gap_detectors(job, settings, reach: "Reachability", active: bool) -> dict:
    """Run the in-process gap detectors against the vantage; store on the job."""
    if not getattr(settings, "enable_gap_detectors", True):
        return {"ok": True, "skipped": "gap detectors disabled", "ran": []}
    if not active:
        return {"ok": True, "skipped": "passive run — gap detectors need active", "ran": []}
    target = _fleet_target(reach, job)
    if target is None:
        return {"ok": True, "skipped": "no unfiltered vantage — gap detectors suppressed",
                "ran": [], "reach_blocked": True}

    from .gapdetect import detect_cache_poisoning, detect_request_smuggling
    from .models import ScannerResult, ScannerStatus

    probes = {"cache_poison": detect_cache_poisoning,
              "request_smuggling": detect_request_smuggling}
    ran: list[str] = []
    total = 0
    for name, fn in probes.items():
        try:
            findings = await fn(target)
        except Exception:  # defensive: one detector must not sink the run
            logger.exception("ultra: gap detector %s failed", name)
            continue
        ran.append(name)
        if findings:
            try:
                job.results.append(ScannerResult(
                    scanner=name, category="misconfiguration",
                    status=ScannerStatus.DONE, findings=findings,
                ))
                total += len(findings)
            except Exception:
                logger.exception("ultra: could not store gap findings for %s", name)
    return {"ok": True, "target": target, "ran": ran, "findings": total}


# --- Pillar 3: adversarial verification (quorum + dual vantage) ------------
#
# Precision layer: re-probe each high/critical finding `adversarial_quorum` times
# (origin vantage authoritative) and stamp a keep/refute verdict. Non-destructive
# and opt-in (quorum<=1 → skipped, today's single check). See leo/adversarial.py.


async def _run_adversarial(job, settings, reach: "Reachability", *, probe_fn=None) -> dict:
    """Adversarially re-verify the job's high/critical findings (stamp, don't drop)."""
    quorum = int(getattr(settings, "adversarial_quorum", 1) or 1)
    if quorum <= 1:
        return {"ok": True, "skipped": "adversarial_quorum<=1", "checked": 0}

    from .adversarial import _HIGH, adversarial_verify, make_reprobe

    try:
        findings = [f for f in job.all_findings() if f.severity in _HIGH]
    except Exception:
        return {"ok": True, "skipped": "no findings", "checked": 0}
    if not findings:
        return {"ok": True, "checked": 0, "refuted": 0}

    vantages = ["origin"] if reach.origin_ips else ["direct"]
    probe = probe_fn or make_reprobe()
    result = await adversarial_verify(findings, probe, quorum=quorum, vantages=vantages)
    return {"ok": True, "checked": result["checked"],
            "refuted": len(result["refuted"]), "vantages": vantages, "quorum": quorum}


# --- the harness -----------------------------------------------------------


async def run_ultra_scan(
    *,
    job: "object",
    job_manager: "object",
    role_manager: "object",
    access_control_agent: "object",
    bola_agent: "object",
    settings: "object",
    roles: Optional[list[str]] = None,
    active: bool = True,
    auto_provision: bool = False,
    oast_client: Optional[object] = None,
    surface_scan: bool = True,
    host_fanout: bool = True,
    on_progress: Optional[Callable[[dict], None]] = None,
    deep_scan_fn: Optional[DeepScanFn] = None,
    waf_detect_fn: Optional[Callable[[str], Awaitable[object]]] = None,
) -> dict:
    """Run the multi-pass ULTRA harness over a surface-ready ``job``.

    Loops :func:`run_deep_scan` up to ``settings.ultra_max_passes`` waves within
    ``settings.ultra_budget`` seconds. A further wave runs while the surface keeps
    growing OR the reachability verdict improves (a prior wave discovered the
    origin/mirror, so the fronted apex can now go loud).

    Pillar 0 gate: before each wave the harness resolves reachability
    (:func:`resolve_reachability`); if the apex is WAF-fronted with no unfiltered
    vantage, that wave's loud/active scanners are suppressed (``active`` forced
    off) so the source IP is never burned — the origin-discovery and authed
    detectors still run, and once an origin/mirror is found the next wave goes
    loud. Returns the last wave's summary enriched with an ``ultra`` block
    (pass accounting + reachability) and a ``completeness`` critic (reach_blocked).

    Args mirror :func:`run_deep_scan`; ``deep_scan_fn`` / ``waf_detect_fn`` are
    injectable for tests.
    """
    deep = deep_scan_fn or run_deep_scan
    max_passes = max(1, int(getattr(settings, "ultra_max_passes", 2) or 1))
    budget = int(getattr(settings, "ultra_budget", 0) or 0)
    deadline = time.monotonic() + budget if budget else None
    has_session = _has_live_role(role_manager, roles)

    waves: list[dict] = []
    # Baseline surface BEFORE any wave, so we run a 2nd wave only if the 1st
    # actually expanded the surface (not merely produced findings).
    prev_fp = _surface_fingerprint(job_manager, job)
    reach = await resolve_reachability(
        job, settings, has_session=has_session, waf_detect_fn=waf_detect_fn
    )
    stopped = "max_passes"
    downgraded_active = False

    for _pass in range(max_passes):
        if deadline is not None and time.monotonic() >= deadline:
            stopped = "budget"
            break
        # Pillar 0 gate: never fire loud/active payloads at a fronted apex with no
        # unfiltered vantage — it only burns the source IP. Origin-discovery + authed
        # detectors are not active-gated, so they still run and may unblock the next wave.
        eff_active = active and reach.loud_ok
        if active and not reach.loud_ok:
            downgraded_active = True
        summary = await deep(
            job=job,
            job_manager=job_manager,
            role_manager=role_manager,
            access_control_agent=access_control_agent,
            bola_agent=bola_agent,
            settings=settings,
            roles=roles,
            active=eff_active,
            auto_provision=auto_provision,
            oast_client=oast_client,
            surface_scan=surface_scan,
            host_fanout=host_fanout,
            on_progress=on_progress,
        )
        waves.append(summary)
        fp = _surface_fingerprint(job_manager, job)
        new_reach = await resolve_reachability(
            job, settings, has_session=has_session, waf_detect_fn=waf_detect_fn
        )
        grew = _grew(prev_fp, fp)
        # A wave that discovered an origin/mirror flips loud_ok False→True — worth
        # another (now-loud) wave even if the surface itself didn't expand.
        reach_improved = (not reach.loud_ok) and new_reach.loud_ok
        prev_fp = fp
        reach = new_reach
        if not grew and not reach_improved:
            stopped = "converged"
            break

    # Pillar 1: heavy fleet, aimed at the resolved vantage (never a fronted apex).
    fleet = await _run_fleet(job, settings, reach, active)
    # Pillar 2: gap-closure detectors (cache poisoning, smuggling) at the vantage.
    gaps = await _run_gap_detectors(job, settings, reach, active)
    # Pillar 3: adversarial re-verification of high/critical findings (stamp-only).
    adversarial = await _run_adversarial(job, settings, reach)

    final: dict = dict(waves[-1]) if waves else {"ok": True, "ran": False, "stages": {}}
    final["ultra"] = {
        "passes": len(waves),
        "max_passes": max_passes,
        "stopped": stopped,
        "budget_s": budget,
        "final_surface": {"endpoints": prev_fp[0], "hosts": prev_fp[1]},
        "wave_severity": [w.get("by_severity") for w in waves],
        "reachability": reach.to_dict(),
        "downgraded_active": downgraded_active,
        "fleet": fleet,
        "gap_detectors": gaps,
        "adversarial": adversarial,
    }
    final["completeness"] = completeness_critic(final.get("stages") or {}, reachability=reach)
    logger.info(
        "ultra: %d pass(es) [%s], vantage=%s loud_ok=%s, surface=%s, %s crit / %s high",
        len(waves), stopped, reach.vantage, reach.loud_ok, prev_fp,
        final.get("critical"), final.get("high"),
    )
    return final
