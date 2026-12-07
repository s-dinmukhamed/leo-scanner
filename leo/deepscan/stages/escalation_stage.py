"""Deep-scan stage family: escalation.

The post-confirm escalation stage — the orchestrator's hook into the class-driven
:mod:`escalation` engine. It runs AFTER the authz stages have emitted (and the verifier /
inline oracles have CONFIRMED) their BOLA-read findings, and BEFORE the pass ends, so a
single confirmed cross-user object read is automatically driven to its worst proven
outcome: a **mass-PII dump** across the resource's whole id-space — each extra victim
proven by the same canary oracle that confirmed the seed, never by a bare 2xx.

This generalizes the one hard-coded self-escalate in ``orchestrator.py`` (mass-assign
privilege-flip → re-run access_control) into the reusable engine. PR1 wires only the
``bola_read`` ladder; the seed-detection + id-space discovery here are the leo-coupled
glue, kept out of the pure engine so the loop stays unit-testable.

Guardrails (mirrored from the engine, enforced again here at the leo boundary):
* **Scope fence** — every read is fenced to the job's own hosts (``_all_hosts_from_job``).
* **Non-destructive** — GET only; the bola-read ladder never yields a write.
* **Budget** — respects the orchestrator ``_deadline`` (passed straight to the engine).
"""
from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlparse, urlunparse

from ...discovery.normalizer import normalize_segment
from ...escalation import ChainResult, EscalationEngine, ProbeResp, Seed
from ...escalation.ladders import _ADMIN_API_PROBES, _OPEN_DATASTORE_PROBES
from ...models import Evidence, Finding, FindingStatus, OracleType, Severity
from ...subdomain_recon import _all_hosts_from_job

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...auth import RoleManager
    from ...models import ScanJob

logger = logging.getLogger("leo.deepscan.stages.escalation")

__all__ = ["_stage_escalation", "_bola_read_seeds", "_exposed_panel_seeds",
           "_open_datastore_seeds", "_reg_enroll_seeds", "_escalate_reg_enroll"]

#: Recursion depth cap for chain-emitted follow-on seeds. reg_enroll emits
#: ``answer_key_leak`` seeds, which may in turn emit further seeds; this bounds how
#: deep the chain can recurse so a runaway ladder cannot exhaust the deadline.
_CHAIN_EMIT_DEPTH_CAP = 3
#: Cap on chained follow-on seeds drained per parent escalation, per chain level.
_CHAIN_EMIT_FANOUT_CAP = 8

#: Product-name aliases (as they appear in exposure findings) → ``_ADMIN_API_PROBES`` key.
_PANEL_PRODUCT_ALIASES = {
    "grafana": "grafana", "prometheus": "prometheus", "actuator": "actuator",
    "spring boot": "actuator", "springboot": "actuator", "jenkins": "jenkins",
    "elasticsearch": "elasticsearch", "kibana": "kibana",
}

#: Product-name aliases → ``_OPEN_DATASTORE_PROBES`` key (exposed HTTP datastores whose
#: STORED RECORDS the read-only engine can dump in one shot).
_DATASTORE_PRODUCT_ALIASES = {
    "elasticsearch": "elasticsearch", "elastic": "elasticsearch",
    "opensearch": "opensearch",
    "couchdb": "couchdb", "couch": "couchdb",
}

#: Cap on how many confirmed seeds we escalate in one pass (each fires bounded reads).
_MAX_SEEDS = 5
#: Numeric-neighbour window when the confirmed id is an integer.
_NUMERIC_WINDOW = 40
#: Cap on ids harvested from a collection endpoint (bounded id-space discovery).
_DISCOVER_CAP = 100
#: BOLA-read tags that mark a Finding as a cross-user *read* seed (not a write/BFLA).
_BOLA_TAGS = frozenset({"idor", "bola", "a01"})


class _RoleHttpExecutor:
    """`escalation.EscalationExecutor` bound to leo's role manager + the job scope.

    Reads are issued as the attacker principal through ``role_manager.request_as`` (reusing
    that principal's live session), fenced to the scan's own hosts, and the oracle looks for
    every OTHER principal's registered canary — the 2nd-identity markers.
    """

    def __init__(
        self,
        role_manager: "RoleManager",
        attacker: Optional[str],
        scope_hosts: set[str],
        timeout: float = 15.0,
    ) -> None:
        self._roles = role_manager
        self._attacker = attacker
        self._scope_hosts = scope_hosts
        self._timeout = timeout
        # Freeze the victim marker set once: every canary that is NOT the attacker's own.
        canary_map = role_manager.canaries()
        self._victims = [
            m for owner, markers in canary_map.items() if owner != attacker
            for m in markers if m
        ]
        # The attacker's OWN canaries (its signup email/username) — the PII-fallback oracle
        # subtracts these so the attacker's own profile echo is never mistaken for a leak.
        self._own = [m for m in canary_map.get(attacker, []) if m]

    def scope_ok(self, url: str) -> bool:
        host = urlparse(url).hostname
        return bool(host) and host in self._scope_hosts

    def victim_markers(self) -> list[str]:
        return list(self._victims)

    def attacker_baseline(self) -> list[str]:
        return list(self._own)

    def now(self) -> float:
        return time.monotonic()

    async def read(self, url: str) -> Optional[ProbeResp]:
        if not self.scope_ok(url):
            return None
        try:
            resp = await self._roles.request_as(
                self._attacker, "GET", url, timeout=self._timeout
            )
        except Exception as exc:  # network/auth — a failed read is just not-a-link
            logger.debug("escalation read failed for %s: %s", url, exc)
            return None
        return ProbeResp(status=resp.status_code, body=resp.text or "", url=url)

    async def write(self, url: str, method: str, body, headers: dict) -> Optional[ProbeResp]:
        """Fire a POST/PATCH/DELETE for ladders that opted into writes (``allow_write=True``).

        Used ONLY by write-capable ladders (reg_enroll, mass-assign, audit-forgery). The
        read-only bola_read / auth_bypass / panel / datastore ladders never hit this path.
        We deliberately send from the SAME role-manager pipeline so scope/proxy/deadline
        behaviour is identical to reads — but with the body + headers the write needs
        (e.g. ``Authorization: Bearer <freshly-minted-JWT>`` on the enroll rung).
        """
        if not self.scope_ok(url):
            return None
        # A write ladder's mint rung is intentionally UNAUTHED (the whole point is that
        # anyone can mint) — pass ``None`` so no session/canary header of the attacker
        # is added to it; a subsequent chained rung supplies its own Authorization header.
        principal = None
        kw: dict = {"timeout": self._timeout}
        if headers:
            kw["headers"] = dict(headers)
        # JSON vs form: distinguish by the Content-Type the ladder supplied.
        ctype = ""
        if headers:
            for k, v in headers.items():
                if k.lower() == "content-type":
                    ctype = str(v).lower()
                    break
        if isinstance(body, (dict, list)):
            if ctype.startswith("application/x-www-form-urlencoded"):
                kw["data"] = body
            else:
                kw["json"] = body
        elif body is not None:
            kw["content"] = body if isinstance(body, (bytes, bytearray)) else str(body)
        try:
            resp = await self._roles.request_as(principal, method.upper(), url, **kw)
        except Exception as exc:  # network/auth — a failed write is just not-a-link
            logger.debug("escalation write failed for %s: %s", url, exc)
            return None
        return ProbeResp(status=resp.status_code, body=resp.text or "", url=url)


def _seed_id_and_param(url: str) -> tuple[str, str]:
    """Extract the confirmed object's id and a human-readable id name from its URL.

    Prefers the RIGHTMOST id-shaped segment (numeric / UUID / hash, per the crawler's
    ``normalize_segment``) so a nested shape like ``/orgs/<id>/members`` picks ``<id>``
    and not the trailing sub-resource word (``members``) — the terminal-only rule made
    every nested-resource BOLA un-escalatable. Falls back to the last segment (slug ids)
    when no segment is id-shaped, preserving the old ``/books/v1/<title>`` behaviour.
    """
    parsed = urlparse(url)
    segs = [s for s in parsed.path.split("/") if s]
    if not segs:
        return "", "id"
    for i in range(len(segs) - 1, -1, -1):
        if normalize_segment(segs[i]) != segs[i]:  # numeric/UUID/hash → an id
            return segs[i], (segs[i - 1] if i >= 1 else "id")
    return segs[-1], (segs[-2] if len(segs) >= 2 else "id")


def _collection_url(url: str) -> Optional[str]:
    """The parent collection of an object URL (strip the last path segment)."""
    parsed = urlparse(url)
    segs = [s for s in parsed.path.split("/") if s]
    if len(segs) < 1:
        return None
    parent = "/" + "/".join(segs[:-1])
    return urlunparse((parsed.scheme, parsed.netloc, parent, "", "", ""))


def _scalar_ids(obj, out: list[str], cap: int) -> None:
    """Collect plausible id-like scalar tokens from a decoded JSON collection, bounded."""
    if len(out) >= cap:
        return
    if isinstance(obj, dict):
        for v in obj.values():
            _scalar_ids(v, out, cap)
    elif isinstance(obj, list):
        for v in obj:
            _scalar_ids(v, out, cap)
    elif isinstance(obj, (str, int)):
        tok = str(obj).strip()
        if 1 <= len(tok) <= 128 and tok not in out:
            out.append(tok)


async def _discover_candidate_ids(
    executor: _RoleHttpExecutor,
    seed_url: str,
    current_id: str,
    endpoint_map,
) -> list[str]:
    """Build the id-space to sweep: collection enumeration + numeric neighbours + examples.

    The canary oracle gates every id, so a noisy id-space only wastes (bounded) probes — it
    can never manufacture a rung. Order puts genuinely-discovered ids first.
    """
    ids: list[str] = []

    # 1) Enumerate the parent collection as the attacker (the genuine auto-discovery path,
    #    e.g. VAmPI GET /books/v1 lists every book title).
    coll = _collection_url(seed_url)
    if coll and executor.scope_ok(coll):
        resp = await executor.read(coll)
        if resp is not None and resp.is_2xx and resp.body:
            try:
                import json as _json
                _scalar_ids(_json.loads(resp.body), ids, _DISCOVER_CAP)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

    # 2) Numeric neighbours when the confirmed id is an integer (/api/orders/123 → 84..163).
    if current_id.isdigit():
        n = int(current_id)
        for d in range(1, _NUMERIC_WINDOW + 1):
            for cand in (n + d, n - d):
                if cand >= 0:
                    ids.append(str(cand))

    # 3) Any concrete ids the surface crawl already recorded for the same path shape, at
    #    the SAME segment position as the confirmed id — so a nested seed
    #    (/orgs/<id>/members) harvests sibling ORG ids, not only terminal-id shapes. For a
    #    terminal id this reduces to the old "same parent path, differing last segment".
    try:
        parsed = urlparse(seed_url)
        seed_segs = [s for s in parsed.path.split("/") if s]
        id_idx = next(
            (i for i in range(len(seed_segs) - 1, -1, -1) if seed_segs[i] == current_id),
            None,
        )
        if id_idx is not None:
            for ep in getattr(endpoint_map, "endpoints", []) or []:
                for ex in getattr(ep, "examples", []) or []:
                    ex_segs = [s for s in urlparse(ex).path.split("/") if s]
                    if len(ex_segs) != len(seed_segs):
                        continue
                    if all(ex_segs[j] == seed_segs[j]
                           for j in range(len(seed_segs)) if j != id_idx):
                        ids.append(ex_segs[id_idx])
    except Exception:
        logger.debug("suppressed exception", exc_info=True)

    # Dedup preserving order; drop the already-owned id.
    seen: set[str] = {current_id}
    out: list[str] = []
    for i in ids:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out[: _DISCOVER_CAP + 2 * _NUMERIC_WINDOW]


def _bola_read_seeds(deep_findings: list) -> list[dict]:
    """Pull oracle-CONFIRMED cross-user *read* seeds out of the mixed findings list.

    Two confirmed shapes, mirroring what the authz stages emit:
    * a :class:`Finding` tagged idor/bola/a01, status CONFIRMED, in access-control — but NOT
      a write/BFLA finding (those escalate via a different, PR2 ladder);
    * an :class:`AccessControlFinding` with ``canary_confirmed`` (a decisive victim-canary
      match) — its ``accessing_principal`` is the ready-made attacker.
    """
    seeds: list[dict] = []
    for f in deep_findings:
        # Shape A: a deep-scan Finding.
        if isinstance(f, Finding):
            if (
                f.finding_status == FindingStatus.CONFIRMED
                and f.category == "access-control"
                and any(t in f.tags for t in _BOLA_TAGS)
                and not any(t in f.tags for t in ("write-bola", "bfla"))
                and (f.endpoint or f.target)
            ):
                seeds.append({
                    "name": f.name,
                    "url": f.endpoint or f.target,
                    "method": (f.raw.get("method") if isinstance(f.raw, dict) else None) or "GET",
                    "attacker": None,
                })
            continue
        # Shape B: an AccessControlFinding (duck-typed — avoids importing the model here).
        _t = getattr(f, "type", None)
        _tval = getattr(_t, "value", str(_t) if _t is not None else "").lower()
        if (
            getattr(f, "canary_confirmed", False)
            and _tval in ("idor", "horizontal")
            and getattr(f, "url_tested", "")
        ):
            seeds.append({
                "name": getattr(f, "description", "") or "canary-confirmed cross-user read",
                "url": f.url_tested,
                "method": getattr(f, "method", "GET") or "GET",
                "attacker": getattr(f, "accessing_principal", None) or None,
            })
    return seeds


async def _stage_escalation(
    role_manager: "RoleManager",
    job: "ScanJob",
    endpoint_map,
    deep_findings: list,
    settings,
    deadline: Optional[float] = None,
) -> tuple[list[Finding], dict]:
    """Auto-escalate every confirmed BOLA-read to a proven mass-PII dump.

    Returns the chained findings (one CONFIRMED CRITICAL per proven mass-dump) + a meta
    dict recording each seed's outcome. Never raises — a failure is recorded, not fatal.
    """
    seeds = _bola_read_seeds(deep_findings)
    panel_seeds = _exposed_panel_seeds(deep_findings)
    datastore_seeds = _open_datastore_seeds(deep_findings)
    _has_authbypass = _auth_bypass_capability(deep_findings) is not None
    if not seeds and not panel_seeds and not datastore_seeds and not _has_authbypass:
        return [], {"ok": True, "skipped": "no confirmed seed to escalate", "findings": 0}

    scope_hosts = {h for h in (
        {urlparse(job.target).hostname} | set(_all_hosts_from_job(job))
    ) if h}
    massdump_k = int(getattr(settings, "escalation_massdump_k", 3) or 3)
    engine = EscalationEngine(massdump_k=massdump_k)

    findings: list[Finding] = []
    chains_meta: list[dict] = []
    roles = role_manager.list_roles()

    seen_urls: set[str] = set()
    for s in seeds[:_MAX_SEEDS]:
        if deadline is not None and time.monotonic() >= deadline:
            break
        url = s["url"]
        if url in seen_urls:
            continue
        seen_urls.add(url)

        # Attacker: the finding's accessing principal, else any registered role, else
        # anonymous (None). anonymous is a VALID attacker — request_as(None, …) sends an
        # unauthenticated request by design, and victim_markers() then keeps every canary
        # (anonymous owns none). The empty-canary guard below skips when there is nothing to
        # prove a victim with, so a role-less run never wastes probes.
        attacker = s["attacker"]
        if attacker is not None and not role_manager.has_role(attacker):
            attacker = None
        if attacker is None:
            attacker = next(iter(roles), None)

        executor = _RoleHttpExecutor(role_manager, attacker, scope_hosts)
        if not executor.victim_markers():
            chains_meta.append({"seed": s["name"], "skipped": "no 2nd-identity canary to prove victims"})
            continue

        current_id, id_param = _seed_id_and_param(url)
        if not current_id:
            chains_meta.append({"seed": s["name"], "skipped": "no id in seed URL"})
            continue
        candidate_ids = await _discover_candidate_ids(executor, url, current_id, endpoint_map)

        seed = Seed(
            klass="bola_read",
            name=s["name"],
            endpoint=url,
            current_id=current_id,
            id_param=id_param,
            method="GET",
            attacker=attacker or "",
            candidate_ids=candidate_ids,
        )
        chain = await engine.escalate(seed, executor, deadline=deadline)
        chains_meta.append({
            "seed": s["name"], "attacker": attacker or "anonymous",
            "candidate_ids": len(candidate_ids), **chain.to_dict(),
        })
        if chain.is_massdump:
            findings.append(_chain_finding(job, seed, chain, attacker))

    # Exposed-panel → unauth-admin-data ladder (content-proof oracle, anonymous reads).
    panel_findings, panel_meta = await _escalate_panels(
        role_manager, job, scope_hosts, deep_findings, deadline,
    )
    # Exposed-datastore → unauth data-dump ladder (content-proof oracle, anonymous reads).
    datastore_findings, datastore_meta = await _escalate_datastores(
        role_manager, job, scope_hosts, deep_findings, deadline,
    )
    # Auth-bypass → replay a forged/unverified token across the id-taking data surface
    # (victim-canary oracle, seated-attacker reads). Fires only on a confirmed capability.
    authbypass_findings, authbypass_meta = await _escalate_auth_bypass(
        role_manager, job, scope_hosts, deep_findings, endpoint_map, deadline,
    )
    # reg_enroll → unverified-reg mint into domain-gated course → chain-emit answer_key_leak
    # (write-capable ladder; the first ladder that opts into POST). Fires only on a confirmed
    # unverified-registration capability + gated courses discovered in the endpoint map.
    reg_enroll_findings, reg_enroll_meta = await _escalate_reg_enroll(
        role_manager, job, scope_hosts, deep_findings, endpoint_map, deadline,
    )
    findings.extend(panel_findings)
    findings.extend(datastore_findings)
    findings.extend(authbypass_findings)
    findings.extend(reg_enroll_findings)

    return findings, {
        "ok": True,
        "seeds_considered": len(seeds),
        "chains": chains_meta,
        "mass_dumps_proven": (
            len(findings) - len(panel_findings) - len(datastore_findings)
            - len(authbypass_findings) - len(reg_enroll_findings)
        ),
        "panels_considered": len(panel_seeds),
        "panels_proven": len(panel_findings),
        "panel_chains": panel_meta,
        "datastores_considered": len(datastore_seeds),
        "datastores_proven": len(datastore_findings),
        "datastore_chains": datastore_meta,
        "auth_bypass_proven": len(authbypass_findings),
        "auth_bypass_chains": authbypass_meta,
        "reg_enroll_proven": len(reg_enroll_findings),
        "reg_enroll_chains": reg_enroll_meta,
        "findings": len(findings),
    }


def _exposed_panel_seeds(deep_findings: list) -> list[dict]:
    """Pull exposed-panel findings whose fingerprinted product has an admin-API ladder.

    A panel banner (Grafana/Prometheus/Actuator/Jenkins/Elasticsearch/Kibana) is a
    reach-only finding — the ``exposed_admin_api`` ladder drives it to the proof: reading
    the unauthenticated admin/data APIs behind it. One seed per origin.
    """
    seeds: list[dict] = []
    seen_origin: set[str] = set()
    for f in deep_findings:
        if not isinstance(f, Finding):
            continue
        url = f.endpoint or f.target
        if not url:
            continue
        cat = (f.category or "").lower()
        tags = [str(t).lower() for t in (f.tags or [])]
        is_exposure = (
            "expos" in cat or "misconfig" in cat or "infra" in cat or "service" in cat
            or any(("expos" in t or "panel" in t or "misconfig" in t) for t in tags)
        )
        if not is_exposure:
            continue
        raw = f.raw if isinstance(f.raw, dict) else {}
        blob = " ".join([
            f.name or "", " ".join(tags),
            str(raw.get("template-id", "")), str(raw.get("product", "")),
        ]).lower()
        product = next(
            (prod for alias, prod in _PANEL_PRODUCT_ALIASES.items()
             if alias in blob and prod in _ADMIN_API_PROBES),
            None,
        )
        if not product:
            continue
        p = urlparse(url)
        origin = f"{p.scheme}://{p.netloc}"
        if not p.scheme or not p.netloc or origin in seen_origin:
            continue
        seen_origin.add(origin)
        seeds.append({"name": f.name or f"{product} panel exposed", "url": url, "product": product})
    return seeds


def _open_datastore_seeds(deep_findings: list) -> list[dict]:
    """Pull exposed-datastore findings whose fingerprinted product has a DATA-dump ladder.

    An exposed Elasticsearch/OpenSearch/CouchDB banner is a reach-only finding — the
    ``open_datastore`` ladder drives it to the proof: reading real stored records out of it
    unauthenticated. One seed per origin. Mirrors :func:`_exposed_panel_seeds` but matches
    datastore products against ``_OPEN_DATASTORE_PROBES`` instead of the admin-panel table.
    """
    seeds: list[dict] = []
    seen_origin: set[str] = set()
    for f in deep_findings:
        if not isinstance(f, Finding):
            continue
        url = f.endpoint or f.target
        if not url:
            continue
        cat = (f.category or "").lower()
        tags = [str(t).lower() for t in (f.tags or [])]
        is_exposure = (
            "expos" in cat or "misconfig" in cat or "infra" in cat or "service" in cat
            or "datastore" in cat or "data-exposure" in cat
            or any(("expos" in t or "datastore" in t or "misconfig" in t
                    or "unauth" in t) for t in tags)
        )
        if not is_exposure:
            continue
        raw = f.raw if isinstance(f.raw, dict) else {}
        blob = " ".join([
            f.name or "", " ".join(tags),
            str(raw.get("template-id", "")), str(raw.get("product", "")),
            str(raw.get("service", "")),
        ]).lower()
        product = next(
            (prod for alias, prod in _DATASTORE_PRODUCT_ALIASES.items()
             if alias in blob and prod in _OPEN_DATASTORE_PROBES),
            None,
        )
        if not product:
            continue
        p = urlparse(url)
        origin = f"{p.scheme}://{p.netloc}"
        if not p.scheme or not p.netloc or origin in seen_origin:
            continue
        seen_origin.add(origin)
        seeds.append({"name": f.name or f"{product} exposed", "url": url, "product": product})
    return seeds


async def _escalate_panels(
    role_manager: "RoleManager", job, scope_hosts: set[str],
    deep_findings: list, deadline: Optional[float],
) -> tuple[list[Finding], list[dict]]:
    """Drive each exposed panel to its worst proven outcome: unauth admin data read behind it.

    Reads are UNAUTHENTICATED (``attacker=None``) — the whole point is that the panel needs
    no credentials — and proof is the ladder's strict per-product content oracle, never a
    bare 2xx. One proven rung (``massdump_k=1``) = the panel is exploitable → CONFIRMED CRIT.
    """
    seeds = _exposed_panel_seeds(deep_findings)
    if not seeds:
        return [], []
    engine = EscalationEngine(massdump_k=1)
    executor = _RoleHttpExecutor(role_manager, None, scope_hosts)  # anonymous reads
    findings: list[Finding] = []
    meta: list[dict] = []
    for s in seeds[:_MAX_SEEDS]:
        if deadline is not None and time.monotonic() >= deadline:
            break
        if urlparse(s["url"]).hostname not in scope_hosts:
            meta.append({"seed": s["name"], "skipped": "out of scope"})
            continue
        seed = Seed(
            klass="exposed_admin_api", name=s["name"], endpoint=s["url"],
            current_id="", product=s["product"],
        )
        chain = await engine.escalate(seed, executor, deadline=deadline)
        meta.append({"seed": s["name"], "product": s["product"], **chain.to_dict()})
        if chain.reached_worst_outcome:
            findings.append(_panel_chain_finding(job, seed, chain))
    return findings, meta


def _panel_chain_finding(job, seed: Seed, chain: ChainResult) -> Finding:
    """CONFIRMED CRITICAL: unauthenticated admin data/control proven behind an exposed panel."""
    origin = f"{urlparse(seed.endpoint).scheme}://{urlparse(seed.endpoint).netloc}"
    rung_lines = "\n".join(
        f"  {i + 1}. GET {r.url} → {r.status}" for i, r in enumerate(chain.rungs)
    )
    return Finding(
        scanner="escalation_engine",
        category="exposure",
        target=job.target,
        host=urlparse(seed.endpoint).hostname or "",
        endpoint=seed.endpoint,
        name=f"Exposed {seed.product} panel auto-escalated to unauthenticated admin data read",
        description=(
            f"An exposed {seed.product} panel banner was automatically escalated past reach: "
            f"its unauthenticated admin/data API(s) returned privileged content (matched by "
            f"strict product-specific markers, not a bare 2xx), proving the panel is directly "
            f"exploitable with no credentials. Worst outcome reached: {chain.worst_outcome}.\n\n"
            f"Panel: {origin}\n"
            f"Proven unauth admin reads ({len(chain.rungs)} rung(s), {chain.probes_fired} probes):\n"
            f"{rung_lines}"
        ),
        severity=Severity.CRITICAL,
        cvss=9.1,
        tags=["exposure", "misconfig", "exposed-panel", "escalation", seed.product,
              "poc-confirmed"],
        remediation=(
            f"Put the {seed.product} panel behind authentication / network ACLs; it currently "
            "serves privileged admin data to anonymous callers. Rotate any secrets it exposed."
        ),
        raw={
            "seed": seed.name, "product": seed.product, "panel": origin,
            "chain": chain.to_dict(),
        },
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=chain.rungs[0].status if chain.rungs else None,
            content_markers=[r.url for r in chain.rungs],
        ),
        escalation_paths=[chain.worst_outcome],
    )


async def _escalate_datastores(
    role_manager: "RoleManager", job, scope_hosts: set[str],
    deep_findings: list, deadline: Optional[float],
) -> tuple[list[Finding], list[dict]]:
    """Drive each exposed HTTP datastore to its worst proven outcome: an unauth DATA dump.

    Reads are UNAUTHENTICATED (``attacker=None``) — an open datastore needs no creds — and
    proof is the ladder's strict content oracle (search envelope + a real document field),
    never a bare 2xx. One proven rung (``massdump_k=1``) = the store leaks records → CRIT.
    Mirrors :func:`_escalate_panels`; separate finding class so the report reads "data dump",
    not "admin console".
    """
    seeds = _open_datastore_seeds(deep_findings)
    if not seeds:
        return [], []
    engine = EscalationEngine(massdump_k=1)
    executor = _RoleHttpExecutor(role_manager, None, scope_hosts)  # anonymous reads
    findings: list[Finding] = []
    meta: list[dict] = []
    for s in seeds[:_MAX_SEEDS]:
        if deadline is not None and time.monotonic() >= deadline:
            break
        if urlparse(s["url"]).hostname not in scope_hosts:
            meta.append({"seed": s["name"], "skipped": "out of scope"})
            continue
        seed = Seed(
            klass="open_datastore", name=s["name"], endpoint=s["url"],
            current_id="", product=s["product"],
        )
        chain = await engine.escalate(seed, executor, deadline=deadline)
        meta.append({"seed": s["name"], "product": s["product"], **chain.to_dict()})
        if chain.reached_worst_outcome:
            findings.append(_datastore_chain_finding(job, seed, chain))
    return findings, meta


def _datastore_chain_finding(job, seed: Seed, chain: ChainResult) -> Finding:
    """CONFIRMED CRITICAL: unauthenticated stored-record dump proven from an exposed datastore."""
    origin = f"{urlparse(seed.endpoint).scheme}://{urlparse(seed.endpoint).netloc}"
    rung_lines = "\n".join(
        f"  {i + 1}. GET {r.url} → {r.status}" for i, r in enumerate(chain.rungs)
    )
    return Finding(
        scanner="escalation_engine",
        category="exposure",
        target=job.target,
        host=urlparse(seed.endpoint).hostname or "",
        endpoint=seed.endpoint,
        name=f"Exposed {seed.product} datastore auto-escalated to unauthenticated data dump",
        description=(
            f"An exposed {seed.product} datastore was automatically escalated past reach: an "
            f"unauthenticated query returned real stored records (matched by a strict "
            f"search-envelope + per-document marker, not a bare 2xx), proving cross-tenant "
            f"data is directly readable with no credentials. Worst outcome reached: "
            f"{chain.worst_outcome}.\n\n"
            f"Datastore: {origin}\n"
            f"Proven unauth data reads ({len(chain.rungs)} rung(s), {chain.probes_fired} probes):\n"
            f"{rung_lines}"
        ),
        severity=Severity.CRITICAL,
        cvss=9.3,
        tags=["exposure", "datastore", "unauthenticated", "data-exposure", "escalation",
              seed.product, "a01", "poc-confirmed"],
        remediation=(
            f"Require authentication / network ACLs on the {seed.product} datastore; it currently "
            "serves stored records to anonymous callers. Rotate anything the dumped data exposed "
            "and audit access logs for prior unauthenticated reads."
        ),
        raw={
            "seed": seed.name, "product": seed.product, "datastore": origin,
            "chain": chain.to_dict(),
        },
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=chain.rungs[0].status if chain.rungs else None,
            content_markers=[r.url for r in chain.rungs],
        ),
        escalation_paths=[chain.worst_outcome],
    )


def _chain_finding(job, seed: Seed, chain: ChainResult, attacker: Optional[str]) -> Finding:
    """Emit the max-impact deliverable: a CONFIRMED CRITICAL chained mass-dump finding."""
    path = urlparse(seed.endpoint).path or seed.endpoint
    masked = [m for r in chain.rungs for m in r.victim_markers]
    rung_lines = "\n".join(
        f"  {i + 1}. {r.method} {urlparse(r.url).path} → {r.status}  "
        f"[victim canary: {', '.join(r.victim_markers)}]"
        for i, r in enumerate(chain.rungs)
    )
    return Finding(
        scanner="escalation_engine",
        category="access-control",
        target=job.target,
        host=urlparse(seed.endpoint).hostname or "",
        endpoint=seed.endpoint,
        name=f"BOLA read auto-escalated to mass-PII dump — {chain.victim_count} victims on {path}",
        description=(
            f"A confirmed single-object BOLA read was automatically escalated across the "
            f"resource's id-space. As '{attacker or 'anonymous'}', {chain.victim_count} "
            f"DISTINCT other principals' private objects were read, each proven by that "
            f"victim's unique canary appearing in the attacker's response (not a bare 2xx). "
            f"Worst outcome reached: {chain.worst_outcome}.\n\n"
            f"Seed: {seed.name}\n"
            f"Proven cross-user reads ({len(chain.rungs)} rungs, {chain.probes_fired} probes):\n"
            f"{rung_lines}"
        ),
        severity=Severity.CRITICAL,
        cvss=9.1,
        tags=["bola", "idor", "a01", "broken-access-control", "escalation",
              "mass-pii", "poc-confirmed"],
        remediation=(
            "Enforce an object-level ownership check on every id-taking read, not just "
            "authentication. The single-object leak is already a break; the id-space sweep "
            "proves it dumps every principal's data."
        ),
        raw={
            "seed": seed.name,
            "seed_endpoint": seed.endpoint,
            "attacker": attacker or "anonymous",
            "chain": chain.to_dict(),
        },
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=chain.rungs[0].status if chain.rungs else None,
            content_markers=masked,
            differential={
                "victims_proven": chain.victim_count,
                "rungs": len(chain.rungs),
                "probes_fired": chain.probes_fired,
                "stopped": chain.stopped,
            },
        ),
        escalation_paths=[chain.worst_outcome],
    )


# --- auth_bypass ladder (forged/unverified token → replay across the data surface) ------

#: Confirmed findings whose existence means the attacker holds a token they should NOT —
#: a forged JWT, an unverified/free registration, a captured OAuth token. Any of these makes
#: the "replay this token across every id-taking endpoint" sweep a proven auth-bypass path.
_AUTHBYPASS_TAGS = frozenset({
    "alg-confusion", "jwt-forge", "unrestricted-registration",
    "unverified-registration", "oauth-redirect", "auth-bypass", "captcha-bypass",
})
_AUTHBYPASS_SCANNERS = frozenset({
    "jwt_algo_confusion", "register_privesc", "privileged_register",
    "oauth_audit", "captcha_gate_bypass", "email_verify_bypass",
})


def _auth_bypass_capability(deep_findings: list) -> Optional[str]:
    """Return a short label when a confirmed forged/unverified-token capability exists.

    ``None`` = no such finding. A provisioned free account on its own is NOT treated as a
    capability here (the bola_read ladder already sweeps it per-endpoint); this ladder fires
    on an explicit auth-bypass finding — a forged/unverified/captured token — and replays it
    across the WHOLE id-taking surface, catching cross-user reads no single seed covered.
    """
    for f in deep_findings:
        if not isinstance(f, Finding):
            continue
        if getattr(f, "finding_status", None) != FindingStatus.CONFIRMED:
            continue
        if (getattr(f, "scanner", "") in _AUTHBYPASS_SCANNERS
                or any(t in _AUTHBYPASS_TAGS for t in (getattr(f, "tags", None) or []))):
            return getattr(f, "name", "") or "forged/unverified token"
    return None


def _replay_targets_from_map(endpoint_map, scope_hosts: set[str], cap: int = 40) -> list[str]:
    """Concrete GET data-endpoint URLs that take an object id — the token-replay surface.

    Uses the crawl's own concrete example URLs (so the id is real, not a ``{id}`` template)
    and keeps only those with an id-shaped segment (numeric/UUID/hash) on an in-scope host.
    """
    targets: list[str] = []
    seen: set[str] = set()
    for ep in getattr(endpoint_map, "endpoints", []) or []:
        if str(getattr(ep, "method", "GET")).upper() != "GET":
            continue
        for ex in (getattr(ep, "examples", []) or []):
            if ex in seen:
                continue
            p = urlparse(ex)
            if p.hostname not in scope_hosts:
                continue
            segs = [s for s in p.path.split("/") if s]
            if any(normalize_segment(s) != s for s in segs):  # has an id-shaped segment
                seen.add(ex)
                targets.append(ex)
                if len(targets) >= cap:
                    return targets
    return targets


async def _escalate_auth_bypass(
    role_manager: "RoleManager", job, scope_hosts: set[str],
    deep_findings: list, endpoint_map, deadline: Optional[float],
) -> tuple[list[Finding], list[dict]]:
    """Replay a confirmed forged/unverified token across the id-taking data surface.

    Fires only when (a) a confirmed auth-bypass capability exists, (b) a principal is seated
    to carry it, (c) a 2nd identity's canary exists to prove a cross-user read, and (d) the
    crawl found id-taking data endpoints. ``massdump_k=1``: ONE proven cross-identity read
    through the illegitimate token = the token grants access to another user's data → CRIT.
    Proof is the default victim-canary oracle — a bare 2xx / SPA shell is never a rung.
    """
    label = _auth_bypass_capability(deep_findings)
    if not label:
        return [], []
    targets = _replay_targets_from_map(endpoint_map, scope_hosts)
    if not targets:
        return [], [{"seed": label, "skipped": "no id-taking data endpoints to replay across"}]
    roles = role_manager.list_roles()
    attacker = next((r for r in roles if str(r).startswith("prov_")), None) or next(iter(roles), None)
    if attacker is None:
        return [], [{"seed": label, "skipped": "no seated principal to carry the token"}]
    executor = _RoleHttpExecutor(role_manager, attacker, scope_hosts)
    if not executor.victim_markers():
        return [], [{"seed": label, "skipped": "no 2nd-identity canary to prove a cross-user read"}]
    seed = Seed(
        klass="auth_bypass", name=f"auth-bypass replay: {label}", endpoint=job.target,
        current_id="", attacker=attacker, replay_targets=targets,
    )
    engine = EscalationEngine(massdump_k=1)
    chain = await engine.escalate(seed, executor, deadline=deadline)
    meta = [{
        "seed": seed.name, "attacker": attacker, "targets": len(targets), **chain.to_dict(),
    }]
    findings: list[Finding] = []
    if chain.reached_worst_outcome:
        findings.append(_auth_bypass_chain_finding(job, seed, chain, attacker, label))
    return findings, meta


# --- reg_enroll ladder (unverified reg → domain-gated enrollment chain) ----------

#: Confirmed-finding scanners/tags that identify an "unverified registration" capability
#: worth escalating into a domain-gated enrollment. Kept narrow to avoid re-escalating
#: every auth-bypass finding (that's already covered by ``_escalate_auth_bypass``).
_REG_ENROLL_SCANNERS = frozenset({
    "email_verify_bypass", "register_privesc", "unverified_registration",
    "privileged_register",
})
_REG_ENROLL_TAGS = frozenset({
    "unverified-registration", "unrestricted-registration", "email-verify-bypass",
})


def _reg_enroll_seeds(deep_findings: list, endpoint_map) -> list[dict]:
    """Pull unverified-reg findings + their register endpoint; caller adds gated_courses.

    A seed exists ONLY when: (a) a confirmed unverified-reg finding exists, AND (b) the
    endpoint map / finding raw carries a concrete ``/register`` URL to POST against.
    Otherwise we can't mint an account and the ladder has nothing to do.
    """
    register_url = ""
    label = ""
    for f in deep_findings:
        if not isinstance(f, Finding):
            continue
        if getattr(f, "finding_status", None) != FindingStatus.CONFIRMED:
            continue
        scanner = getattr(f, "scanner", "")
        tags = [str(t).lower() for t in (getattr(f, "tags", None) or [])]
        if scanner not in _REG_ENROLL_SCANNERS and not any(t in _REG_ENROLL_TAGS for t in tags):
            continue
        raw = f.raw if isinstance(f.raw, dict) else {}
        url = str(raw.get("register_url") or raw.get("signup_url") or f.endpoint or "").strip()
        if url:
            register_url = url
            label = f.name or "unverified registration"
            break
    if not register_url:
        return []
    # Discover gated courses from the endpoint map: any GET endpoint that returned a body
    # containing ``allowedEmailDomains`` / ``enrollmentType`` alongside a course id. Best
    # effort — the ladder still fires with an operator-supplied list via job settings if
    # this returns [].
    gated = _discover_gated_courses(endpoint_map)
    if not gated:
        return []
    return [{
        "name": f"reg_enroll chain: {label}",
        "register_url": register_url,
        "gated_courses": gated,
    }]


def _discover_gated_courses(endpoint_map) -> list[dict]:
    """Extract (course_id, allowed_domain, enroll_url, question_url) tuples from the crawl.

    Reads any recorded response body on the endpoint map; a body with
    ``allowedEmailDomains: [...]`` alongside an id and an ``enroll`` link is a gated
    course. Kept narrow — a fuzzy match here would spawn write moves against arbitrary
    endpoints, which is exactly what allow_write must not do without a real signal.
    """
    import json as _json
    import re as _re
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for ep in getattr(endpoint_map, "endpoints", []) or []:
        # We look at the endpoint's recorded response(s) if the crawler kept them; many
        # crawlers store {"responses":[{"body":...}]} on the endpoint. Duck-type it.
        bodies: list[str] = []
        _DOMAIN_GATE_KEYS = ("allowedEmailDomains", "allowed_domains", "allowedDomains",
                              "enrollmentType", "restrictByDomain", "domain_restriction",
                              "domainRestriction", "email_domains", "emailDomains")
        for attr in ("responses", "captured_responses", "samples"):
            sam = getattr(ep, attr, None) or []
            for s in sam:
                b = getattr(s, "body", None) or (s.get("body") if isinstance(s, dict) else None)
                if isinstance(b, str) and any(k in b for k in _DOMAIN_GATE_KEYS):
                    bodies.append(b)
        raw = getattr(ep, "raw", None)
        if isinstance(raw, dict):
            b = raw.get("response_body") or raw.get("body")
            if isinstance(b, str) and any(k in b for k in _DOMAIN_GATE_KEYS):
                bodies.append(b)
        for body in bodies:
            try:
                data = _json.loads(body)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            for course in _iter_course_dicts(data):
                cid = str(course.get("id") or course.get("course_id") or "").strip()
                if not cid:
                    continue
                domains = (course.get("allowedEmailDomains")
                           or course.get("allowed_domains")
                           or course.get("allowedDomains")
                           or course.get("email_domains")
                           or course.get("emailDomains")
                           or [])
                # enrollmentType:"domain" or restrictByDomain:true also gate by domain
                enroll_type = str(course.get("enrollmentType") or "").lower()
                restrict_flag = course.get("restrictByDomain") or course.get("domainRestriction")
                if not domains and (enroll_type == "domain" or restrict_flag):
                    domains = course.get("domains") or []
                if not isinstance(domains, list):
                    continue
                enroll_url = str(course.get("enroll_url") or course.get("enrollUrl") or "").strip()
                if not enroll_url:
                    # Guess from the endpoint host + a standard shape.
                    for ex in (getattr(ep, "examples", []) or []):
                        p = urlparse(ex)
                        if p.scheme and p.netloc:
                            enroll_url = f"{p.scheme}://{p.netloc}/api/v1/courses/{cid}/enroll"
                            break
                if not enroll_url:
                    continue
                for dom in domains:
                    dom = str(dom or "").strip().lstrip("@").lower()
                    if not dom or not _re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", dom):
                        continue
                    key = (cid, dom)
                    if key in seen:
                        continue
                    seen.add(key)
                    question_url = ""
                    p = urlparse(enroll_url)
                    if p.scheme and p.netloc:
                        question_url = f"{p.scheme}://{p.netloc}/api/v1/courses/{cid}/exam/questions"
                    out.append({
                        "course_id": cid, "domain": dom,
                        "enroll_url": enroll_url, "question_url": question_url,
                    })
                    if len(out) >= 20:
                        return out
    return out


def _iter_course_dicts(data):
    """Yield every dict shape that looks like a course record (has an id + a course-y key)."""
    if isinstance(data, dict):
        if any(k in data for k in ("id", "course_id", "courseId")):
            yield data
        for v in data.values():
            yield from _iter_course_dicts(v)
    elif isinstance(data, list):
        for item in data:
            yield from _iter_course_dicts(item)


async def _escalate_reg_enroll(
    role_manager: "RoleManager", job, scope_hosts: set[str],
    deep_findings: list, endpoint_map, deadline: Optional[float],
) -> tuple[list[Finding], list[dict]]:
    """Drive every unverified-reg seed to a proven domain-gated enrollment + chain-emit.

    Mint an account per (course, allowed_domain), POST /enroll, and — on success —
    chain-emit an ``answer_key_leak`` seed targeting the course's question endpoint.
    The engine's ``ChainResult.emitted_seeds`` collects them; the drain loop below
    (bounded by ``_CHAIN_EMIT_DEPTH_CAP``) runs them as fresh escalations so 1 confirmed
    unverified-reg becomes N chained CRITs — the OMEGA capability-chaining pattern.
    """
    seeds = _reg_enroll_seeds(deep_findings, endpoint_map)
    if not seeds:
        return [], []
    executor = _RoleHttpExecutor(role_manager, None, scope_hosts)  # anon; mint uses no session
    engine = EscalationEngine(massdump_k=1)  # 1 successful enroll = the worst outcome proven
    findings: list[Finding] = []
    meta: list[dict] = []
    for s in seeds[:_MAX_SEEDS]:
        if deadline is not None and time.monotonic() >= deadline:
            break
        register_url = s["register_url"]
        if urlparse(register_url).hostname not in scope_hosts:
            meta.append({"seed": s["name"], "skipped": "register_url out of scope"})
            continue
        base_url = f"{urlparse(register_url).scheme}://{urlparse(register_url).netloc}"
        seed = Seed(
            klass="reg_enroll", name=s["name"], endpoint=register_url,
            current_id="", attacker="",
            context={
                "register_url": register_url,
                "register_fmt": "json",
                "email_field": "email",
                "password_field": "password",
                "gated_courses": s["gated_courses"],
                "base_url": base_url,
            },
        )
        chain = await engine.escalate(seed, executor, deadline=deadline)
        meta.append({
            "seed": seed.name, "gated_courses": len(s["gated_courses"]),
            **chain.to_dict(),
        })
        if chain.reached_worst_outcome:
            findings.append(_reg_enroll_chain_finding(job, seed, chain))
        # Drain chain-emitted seeds (answer_key_leak) — bounded recursion.
        drained_findings, drained_meta = await _drain_emitted_seeds(
            role_manager, job, scope_hosts, executor, engine, chain, deadline, depth=1,
        )
        findings.extend(drained_findings)
        meta.extend(drained_meta)
    return findings, meta


async def _drain_emitted_seeds(
    role_manager: "RoleManager", job, scope_hosts: set[str],
    parent_executor: "_RoleHttpExecutor", engine: EscalationEngine,
    parent_chain: ChainResult, deadline: Optional[float], depth: int,
) -> tuple[list[Finding], list[dict]]:
    """Run every follow-on seed a chain emitted (bounded by ``_CHAIN_EMIT_DEPTH_CAP``).

    Each emitted seed runs through the same engine with a fresh executor bound to the
    same scope. This is the primitive that turns 1 confirmed capability into N chained
    CRITs — a proven reg_enroll rung's follow_on emits an ``answer_key_leak`` seed with
    the freshly-minted JWT, so the answer-key detector fires on the exact course the
    attacker just enrolled into. No blind traversal — the chain is explicit and typed.
    """
    findings: list[Finding] = []
    meta: list[dict] = []
    if not parent_chain.emitted_seeds:
        return findings, meta
    if depth > _CHAIN_EMIT_DEPTH_CAP:
        meta.append({"skipped": f"chain-emit depth cap reached ({_CHAIN_EMIT_DEPTH_CAP})",
                     "pending_seeds": len(parent_chain.emitted_seeds)})
        return findings, meta
    for child in parent_chain.emitted_seeds[:_CHAIN_EMIT_FANOUT_CAP]:
        if deadline is not None and time.monotonic() >= deadline:
            break
        child_finding, child_meta = await _run_child_seed(
            role_manager, job, scope_hosts, engine, child, deadline,
        )
        meta.append({"chain_emit_depth": depth, "child_class": child.klass, **child_meta})
        if child_finding is not None:
            findings.append(child_finding)
    return findings, meta


async def _run_child_seed(
    role_manager: "RoleManager", job, scope_hosts: set[str],
    engine: EscalationEngine, child: Seed, deadline: Optional[float],
) -> tuple[Optional[Finding], dict]:
    """Run one chain-emitted seed. Currently supports ``answer_key_leak`` (detector-only).

    ``answer_key_leak`` runs as a single-rung GET against the seed's question_url with
    the JWT stashed in the seed context, and its oracle looks for the answer-key regex
    (rank-2 build plan item ships the detector alongside this ladder). The finding is
    emitted directly here — no ladder dispatch — because it's a targeted single-shot
    probe rather than a sweep. As more child classes are added, this dispatcher grows.
    """
    if child.klass == "answer_key_leak":
        return await _run_answer_key_leak(role_manager, job, scope_hosts, child, deadline)
    return None, {"skipped": f"no runner for chain-emitted class {child.klass!r}"}


_ANSWER_KEY_RE = __import__("re").compile(
    r'"(correct_?answer|correctAnswers|answer_?key|solution|expected_?answer|is_?correct)"\s*:',
    __import__("re").I,
)
_ANSWER_KEY_MIN_HITS = 3


async def _run_answer_key_leak(
    role_manager: "RoleManager", job, scope_hosts: set[str],
    child: Seed, deadline: Optional[float],
) -> tuple[Optional[Finding], dict]:
    """Single-shot: GET the enrolled course's questions surface with the minted JWT."""
    ctx = child.context or {}
    question_url = str(ctx.get("question_url") or child.endpoint or "").strip()
    jwt = str(ctx.get("jwt") or "").strip()
    if not question_url or not jwt:
        return None, {"skipped": "missing question_url or jwt on child seed"}
    if urlparse(question_url).hostname not in scope_hosts:
        return None, {"skipped": "question_url out of scope"}
    # Fire as anonymous with the freshly-minted JWT as an explicit header.
    try:
        resp = await role_manager.request_as(
            None, "GET", question_url,
            headers={"Authorization": f"Bearer {jwt}"},
            timeout=15.0,
        )
    except Exception as exc:  # noqa: BLE001
        return None, {"skipped": f"request failed: {exc}"}
    body = resp.text or ""
    hits = _ANSWER_KEY_RE.findall(body)
    if len(hits) < _ANSWER_KEY_MIN_HITS:
        return None, {"question_url": question_url, "status": resp.status_code,
                      "answer_key_hits": len(hits), "confirmed": False}
    return _answer_key_finding(job, child, resp.status_code, body, len(hits)), {
        "question_url": question_url, "status": resp.status_code,
        "answer_key_hits": len(hits), "confirmed": True,
    }


def _answer_key_finding(job, seed: Seed, status: int, body: str, hit_count: int) -> Finding:
    """CONFIRMED CRITICAL: an enrolled attacker read the exam-answer key from the API."""
    ctx = seed.context or {}
    course_id = str(ctx.get("course_id") or seed.current_id or "")
    question_url = str(ctx.get("question_url") or seed.endpoint or "")
    return Finding(
        scanner="escalation_engine",
        category="access-control",
        target=job.target,
        host=urlparse(question_url).hostname or "",
        endpoint=question_url,
        name=f"Exam answer-key leak on course {course_id} (chained from unverified-reg → enroll)",
        description=(
            f"The chain-emit pathway completed: an unverified-reg mint into a domain-gated "
            f"course was auto-followed by a GET of the enrolled course's question surface, and "
            f"the response contained {hit_count} answer-authority fields (correctAnswer / "
            f"correctAnswers / answer_key / …). An attacker who mints an account under a gated "
            f"email domain (e.g. gov / enterprise) can therefore read the exam answer key BEFORE "
            f"submitting the test — invalidating any certification the platform issues.\n\n"
            f"Course: {course_id}\n"
            f"Questions endpoint: {question_url}\n"
            f"Answer-authority hits in response body: {hit_count}"
        ),
        severity=Severity.CRITICAL,
        cvss=8.1,
        tags=["access-control", "answer-key-leak", "escalation", "chain-emit",
              "poc-confirmed", "a01"],
        remediation=(
            "Strip correctAnswer / correctAnswers / answer_key fields from the questions API "
            "response — grade tests server-side by comparing the submitted answer against a "
            "server-only reference. Also enforce enrollment ownership (the domain-mint chain "
            "that got the attacker here is the parent issue: verify email ownership before "
            "issuing a session)."
        ),
        raw={"seed": seed.name, "chain_emit_parent": "reg_enroll",
             "course_id": course_id, "question_url": question_url,
             "answer_key_hits": hit_count, "status": status,
             "body_sample": body[:2000]},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=status,
            content_markers=[question_url],
        ),
        escalation_paths=["gov-cert-fraud chain: unverified-reg → domain-gated enroll → answer-key leak"],
    )


def _reg_enroll_chain_finding(job, seed: Seed, chain: ChainResult) -> Finding:
    """CONFIRMED CRITICAL: unverified-reg mint enrolled into a domain-gated course."""
    ctx = seed.context or {}
    gated = ctx.get("gated_courses") or []
    rung_lines = "\n".join(
        f"  {i + 1}. {r.method} {urlparse(r.url).path} → {r.status}"
        for i, r in enumerate(chain.rungs)
    )
    return Finding(
        scanner="escalation_engine",
        category="access-control",
        target=job.target,
        host=urlparse(seed.endpoint).hostname or "",
        endpoint=seed.endpoint,
        name="Unverified-reg mint enrolled into a domain-gated course (reg_enroll chain)",
        description=(
            f"An unverified-registration capability was auto-chained into a domain-gated "
            f"enrollment: the ladder minted a fresh account with a matching email domain (no "
            f"proof of ownership), then POSTed /enroll on a course restricted by "
            f"``allowedEmailDomains`` and the enrollment succeeded. Anyone can now access "
            f"content the platform meant to restrict to a real domain-owner (gov / enterprise / "
            f"premium).\n\n"
            f"Register URL: {seed.endpoint}\n"
            f"Gated courses attempted: {len(gated)}\n"
            f"Proven rungs ({len(chain.rungs)}, {chain.probes_fired} probes):\n"
            f"{rung_lines}"
        ),
        severity=Severity.CRITICAL,
        cvss=9.1,
        tags=["access-control", "unverified-registration", "domain-bypass", "escalation",
              "reg-enroll", "poc-confirmed", "a01", "a07"],
        remediation=(
            "Verify email OWNERSHIP (send + require a click on a confirmation link, or use "
            "SSO/SAML/OIDC against the corporate IdP) before issuing a session — and re-check "
            "email ownership at enrollment on domain-gated courses. A JWT whose claim is not "
            "backed by a live-verified email must not satisfy ``enrollmentType:domain``."
        ),
        raw={"seed": seed.name, "chain": chain.to_dict()},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=chain.rungs[-1].status if chain.rungs else None,
            content_markers=[r.url for r in chain.rungs],
        ),
        escalation_paths=[chain.worst_outcome],
    )


def _auth_bypass_chain_finding(
    job, seed: Seed, chain: ChainResult, attacker: Optional[str], label: str,
) -> Finding:
    """CONFIRMED CRITICAL: a forged/unverified token read another user's private data."""
    rung_lines = "\n".join(
        f"  {i + 1}. GET {urlparse(r.url).path} → {r.status}  "
        f"[victim canary: {', '.join(r.victim_markers)}]"
        for i, r in enumerate(chain.rungs)
    )
    return Finding(
        scanner="escalation_engine",
        category="access-control",
        target=job.target,
        host=urlparse(job.target).hostname or "",
        endpoint=chain.rungs[0].url if chain.rungs else job.target,
        name=f"Auth-bypass token replayed to a cross-user data read ({label})",
        description=(
            f"A confirmed auth-bypass capability ({label}) was escalated past reach: the "
            f"illegitimate token, seated as '{attacker}', was replayed across the target's "
            f"id-taking data endpoints and read ANOTHER user's private object — proven by that "
            f"victim's unique canary appearing in the response (not a bare 2xx). A token the "
            f"holder should not possess grants access to other users' data.\n\n"
            f"Proven cross-user reads ({len(chain.rungs)} rung(s), {chain.probes_fired} probes):\n"
            f"{rung_lines}"
        ),
        severity=Severity.CRITICAL,
        cvss=9.1,
        tags=["auth-bypass", "broken-authentication", "a07", "a01", "access-control",
              "escalation", "poc-confirmed"],
        remediation=(
            "Reject the illegitimate token at the auth layer (verify signature/issuer, require "
            "email/OTP verification, validate OAuth redirect_uri) AND enforce object-level "
            "ownership on every id-taking read — the token bypass and the missing authz are "
            "two independent breaks."
        ),
        raw={"seed": seed.name, "attacker": attacker, "capability": label,
             "chain": chain.to_dict()},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=chain.rungs[0].status if chain.rungs else None,
            content_markers=[m for r in chain.rungs for m in r.victim_markers],
        ),
        escalation_paths=[chain.worst_outcome],
    )
