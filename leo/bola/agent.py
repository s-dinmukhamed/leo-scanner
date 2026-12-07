"""BOLA agent: probe each endpoint as one authenticated role and apply the oracle."""

from __future__ import annotations

import json
import logging
import time
from urllib.parse import urlparse

import httpx

from ..access_control import heuristics
from ..auth import RoleManager
from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from ..readback import classify_readback, confirm_cross_identity
from .models import BolaConfig, BolaReport
from .oracle import (
    OwnershipResult,
    analyze_ownership,
    extract_identity,
    id_echo_check,
    records_of,
)

logger = logging.getLogger("leo.bola")

_WRITE_METHODS = ("PUT", "PATCH", "DELETE")
_WRITE_SENTINEL = json.dumps({"__vulnscan__": "bola_write_escalation"}).encode()


class BolaAgent:
    """Detects endpoints that return data not owned by the authenticated caller."""

    def __init__(self, roles: RoleManager, config: BolaConfig | None = None) -> None:
        self._roles = roles
        self._config = config or BolaConfig()
        self._requests = 0
        self._deadline = 0.0

    async def run(
        self,
        job_id: str,
        role: str,
        endpoints: list[str],
        base_url: str,
        extra_identity: list[str] | None = None,
        timeout: int | None = None,
        extra_owner_fields: set[str] | None = None,
    ) -> BolaReport:
        """Probe ``endpoints`` (GET) as ``role`` and flag ownership violations.

        ``extra_owner_fields`` — caller-supplied per-target owner-field names, threaded
        into the ownership oracle so BOLA detection adapts to this app's naming.
        """
        started = time.monotonic()
        budget = self._config.total_timeout if timeout is None else min(self._config.total_timeout, timeout)
        self._deadline = started + budget
        self._requests = 0
        base_host = urlparse(base_url).hostname

        session = await self._roles.get_session(role)
        identity = extract_identity(session.token, extra_identity)

        findings: list[Finding] = []
        tested = 0
        for url in endpoints[: self._config.max_endpoints]:
            if self._exhausted():
                break
            if urlparse(url).hostname != base_host:
                continue
            probe = await self._get(role, url)
            if probe is None:
                continue
            tested += 1
            finding = self._inspect(url, probe, identity, extra_owner_fields)
            if finding is not None:
                findings.append(finding)

        return BolaReport(
            job_id=job_id, target=base_url, role=role,
            identity_fields=sorted({_mask(v) for v in identity}),
            findings=findings,
            stats={
                "endpoints_tested": tested, "requests": self._requests,
                "identity_known": bool(identity),
                "duration_s": round(time.monotonic() - started, 3),
            },
        )

    # -- internals ---------------------------------------------------------

    def _inspect(
        self, url: str, body_text: str, identity: set[str],
        extra_owner_fields: set[str] | None = None,
    ) -> Finding | None:
        try:
            body = json.loads(body_text)
        except (ValueError, json.JSONDecodeError):
            logger.debug("suppressed exception", exc_info=True)
            return None
        records, total = records_of(body)
        if not records:
            return None
        res = analyze_ownership(
            records, total, identity, self._config.max_records_inspect,
            extra_owner_fields=extra_owner_fields,
        )

        # No identity to compare against -> can only flag the "global ledger" signal.
        if not identity:
            if total is not None and total >= self._config.big_total_threshold:
                return self._finding(url, res, Severity.HIGH, 0.6,
                                     "returns a very large collection; ownership unverifiable without identity")
            return None

        if not res.leaks:
            # Dark class: the ownership oracle couldn't score this object because it
            # carries no recognizable owner field (skipped as no_owner_field). Recover it
            # with the AuthProbe id-echo predicate — an item endpoint that echoes back the
            # exact FOREIGN id we requested is addressable cross-user with no ownership check.
            return self._id_echo_finding(url, body, identity, res)

        severity, confidence = self._score(res)
        return self._finding(url, res, severity, confidence)

    def _id_echo_finding(
        self, url: str, body: object, identity: set[str], res: OwnershipResult,
    ) -> Finding | None:
        """Complementary oracle for the owner-field-less dark class: id-echo leak predicate."""
        if res.no_owner_field <= 0:
            return None
        id_vals = heuristics.path_id_values(url)
        if not id_vals:
            return None  # not an item endpoint with a dynamic id in the path
        requested_id = id_vals[-1]
        echo = id_echo_check(requested_id, identity, body)
        if not (echo.echoed and echo.is_foreign):
            return None
        note = (
            f"id-echo oracle: this item endpoint returned an object whose own id "
            f"({echo.response_id}) equals the FOREIGN id requested in the path, with no "
            f"owner field present — the object is directly addressable cross-user (AuthProbe "
            f"leak predicate). The ownership oracle alone could not score it (dark class)."
        )
        severity = Severity.CRITICAL if res.sensitive_fields else Severity.HIGH
        finding = self._finding(url, res, severity, 0.85, note)
        finding.tags = list(dict.fromkeys([*finding.tags, "id-echo"]))
        finding.raw["id_echo"] = {"requested_id": requested_id, "response_id": echo.response_id}
        return finding

    def _score(self, res: OwnershipResult) -> tuple[Severity, float]:
        huge = res.total_elements is not None and res.total_elements >= self._config.big_total_threshold
        sensitive = bool(res.sensitive_fields)
        if huge or (sensitive and res.others >= 2):
            return Severity.CRITICAL, 0.9
        if sensitive or res.others >= 3:
            return Severity.HIGH, 0.8
        return Severity.MEDIUM, 0.6

    def _finding(self, url: str, res: OwnershipResult, severity: Severity, confidence: float, note: str = "") -> Finding:
        total_str = f" totalElements={res.total_elements}" if res.total_elements is not None else ""
        desc = (
            f"This endpoint returned {res.others} record(s) on the first page that belong to OTHER "
            f"users (owner field(s): {sorted(res.owner_fields) or 'n/a'}; sample {res.other_samples}), "
            f"while only {res.mine} belonged to the caller.{total_str} "
            f"A user can read data they don't own (broken object/function-level authorization). "
            + (note or "")
        ).strip()
        return Finding(
            scanner="bola", category="access-control", target=url,
            host=urlparse(url).hostname or "", endpoint=url,
            name="Broken authorization: endpoint returns other users' data",
            description=desc, severity=severity,
            cvss=severity.baseline_cvss,
            tags=["bola", "idor", "broken-access-control", "a01"]
                 + (sorted(res.sensitive_fields) if res.sensitive_fields else []),
            remediation=(
                "Scope the query to the authenticated principal (WHERE owner = current_user) "
                "or restrict the endpoint to an authorized role; add an object-ownership check."
            ),
            raw={"template-id": f"bola-{urlparse(url).path}",
                 "others": res.others, "mine": res.mine, "total_elements": res.total_elements,
                 "owner_fields": sorted(res.owner_fields), "sensitive": sorted(res.sensitive_fields)},
            oracle_type=OracleType.DIFFERENTIAL,
        )

    async def _get(self, role: str, url: str) -> str | None:
        if self._exhausted():
            return None
        self._requests += 1
        try:
            resp = await self._roles.request_as(
                role, "GET", url, timeout=self._config.request_timeout, follow_redirects=False
            )
        except httpx.HTTPError as exc:
            logger.debug("bola GET %s failed: %s", url, exc)
            return None
        ctype = resp.headers.get("content-type", "")
        if not (200 <= resp.status_code < 300) or "json" not in ctype.lower():
            return None
        return resp.text[: self._config.max_body_bytes]

    def _exhausted(self) -> bool:
        return self._requests >= self._config.max_requests or time.monotonic() >= self._deadline

    async def escalate_to_write(
        self,
        role: str,
        bola_findings: list[Finding],
    ) -> list[Finding]:
        """Auto-chain: for each confirmed BOLA-read finding, try PUT/PATCH/DELETE.

        A read-BOLA proves the server doesn't scope queries to the caller; if the
        same endpoint also accepts authenticated writes on other users' IDs, the
        severity jumps from data-leak to full data-manipulation (CRITICAL).

        CONFIRMED CRITICAL requires an INDEPENDENT identity to observe the effect
        (:func:`readback.confirm_cross_identity`); a bare 2xx is acknowledgement, not
        execution. With only one identity configured the finding caps at HIGH/potential
        (``single-identity-degraded``) — import a 2nd role session to prove it.
        """
        write_findings: list[Finding] = []
        if not bola_findings:
            return write_findings

        try:
            session = await self._roles.get_session(role)
        except Exception as exc:
            logger.debug("escalate_to_write: could not get session for %s: %s", role, exc)
            return write_findings

        headers = dict(session.headers or {})
        headers.setdefault("Content-Type", "application/json")
        headers.setdefault("Accept", "application/json")
        if session.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in session.cookies.items())

        async with httpx.AsyncClient(
            follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
        ) as client:
            for finding in bola_findings[:20]:
                url = finding.endpoint or finding.target
                if not url or not url.startswith("http"):
                    continue
                for method in _WRITE_METHODS:
                    if self._exhausted():
                        break
                    self._requests += 1
                    try:
                        if method == "DELETE":
                            resp = await client.request(method, url, headers=headers, timeout=10.0)
                        else:
                            resp = await client.request(
                                method, url, content=_WRITE_SENTINEL,
                                headers=headers, timeout=10.0,
                            )
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        continue

                    # Anything that isn't a 2xx did not persist a write:
                    #   401/403/404/405 → protected / no such write route.
                    #   422 Unprocessable → the request REACHED validation and was
                    #     REJECTED (the sentinel body failed schema validation); the
                    #     write did NOT happen. Treating 422 as an accepted cross-user
                    #     write is a false CONFIRMED CRITICAL — the bug this replaces.
                    if not (200 <= resp.status_code < 300):
                        continue

                    # A bare 2xx is acknowledgement, not execution: the server may
                    # accept-and-ignore an unknown field (mass-assignment protection) and
                    # 200 anyway, queue-ack, or echo without persisting. The decisive proof
                    # is observing the effect from an INDEPENDENT identity (the object's
                    # owner / a peer role), not the attacker's own session — a same-identity
                    # read-back proves persistence but not cross-user visibility.
                    same_id = await self._same_identity_readback(client, url, method, headers)
                    xres = await confirm_cross_identity(self._roles, url, method, attacker=role)
                    if xres.confirmed:
                        observer = xres.observer or "an independent identity"
                        write_findings.append(Finding(
                            scanner="bola_write_escalation",
                            category="access-control",
                            target=url,
                            host=urlparse(url).hostname or "",
                            endpoint=url,
                            name=f"BOLA write escalation: {method} on other user's object (cross-identity confirmed)",
                            description=(
                                f"Authenticated {method} to {url} returned HTTP "
                                f"{resp.status_code} AND an independent identity ({observer}) "
                                f"observed the effect on read-back — the mutation persisted on an "
                                f"object belonging to ANOTHER user and is visible cross-user: "
                                f"full horizontal data manipulation. Chained from a BOLA-read "
                                f"finding on the same endpoint."
                            ),
                            severity=Severity.CRITICAL,
                            cvss=9.1,
                            tags=["bola", "bfla", "write-escalation", "horizontal-privesc", "a01"],
                            remediation=(
                                "Verify resource ownership before every write: "
                                "WHERE id = ? AND owner_id = current_user_id. "
                                "Do not rely on GET-only access control."
                            ),
                            raw={"method": method, "url": url, "status": resp.status_code,
                                 "chained_from": "bola_read", "readback": "cross-identity-confirmed",
                                 "observer": xres.observer, "same_identity_readback": same_id},
                            oracle_type=OracleType.DIFFERENTIAL,
                            finding_status=FindingStatus.CONFIRMED,
                            evidence=Evidence(
                                content_markers=[f"status={resp.status_code}", f"method={method}",
                                                 f"observer={observer}", "cross_user_write_persisted"]
                            ),
                        ))
                        logger.info(
                            "BOLA write escalation CONFIRMED (cross-identity as %s): %s %s -> %s",
                            xres.observer, method, url, resp.status_code,
                        )
                    else:
                        # No cross-identity proof → real but unproven. HIGH/potential, not
                        # CONFIRMED CRIT. Distinguish WHY so the operator knows the next step:
                        #   degraded  → only one identity exists; import a 2nd role session.
                        #   otherwise → the independent read did not reflect the write
                        #               (accept-and-ignore / unreflected / queue-ack).
                        degraded = xres.degraded
                        reason_tag = "single-identity-degraded" if degraded else "cross-identity-unconfirmed"
                        if degraded:
                            why = (
                                "no second identity is configured to cross-confirm the effect"
                                + (" (a same-identity read-back DID show persistence)" if same_id
                                   else "") + " — import a 2nd role session for a CONFIRMED critical"
                            )
                        else:
                            why = (
                                f"an independent read-back as {xres.observer} did NOT reflect the "
                                "write (the server may accept-and-ignore the field, queue it, or "
                                "not reflect it on read)"
                            )
                        write_findings.append(Finding(
                            scanner="bola_write_escalation",
                            category="access-control",
                            target=url,
                            host=urlparse(url).hostname or "",
                            endpoint=url,
                            name=f"BOLA write endpoint accepts authenticated {method} on other user's object (unverified)",
                            description=(
                                f"Authenticated {method} to {url} returned HTTP "
                                f"{resp.status_code} on another user's object, but {why}. "
                                f"Verify before treating as data manipulation."
                            ),
                            severity=Severity.HIGH,
                            cvss=7.1,
                            tags=["bola", "write-escalation", "horizontal-privesc", "unverified",
                                  reason_tag, "a01"],
                            remediation=(
                                "Verify resource ownership before every write: "
                                "WHERE id = ? AND owner_id = current_user_id."
                            ),
                            raw={"method": method, "url": url, "status": resp.status_code,
                                 "chained_from": "bola_read",
                                 "readback": "degraded" if degraded else "unconfirmed",
                                 "observer": xres.observer, "same_identity_readback": same_id},
                            oracle_type=OracleType.BINARY,
                            finding_status=FindingStatus.POTENTIAL,
                            evidence=Evidence(
                                content_markers=[f"status={resp.status_code}", f"method={method}",
                                                 "cross_user_write_accepted_unverified", reason_tag]
                            ),
                        ))
                        logger.info(
                            "BOLA write accepted but UNVERIFIED (%s): %s %s -> %s",
                            reason_tag, method, url, resp.status_code,
                        )

        return write_findings

    async def _same_identity_readback(
        self, client: httpx.AsyncClient, url: str, method: str, headers: dict,
    ) -> bool:
        """Cheap first-pass: did the write persist for the ATTACKER's own session?

        Proves persistence (the sentinel/DELETE took) but NOT cross-user visibility — the
        object could be attacker-session-scoped. Cross-identity confirmation
        (:func:`readback.confirm_cross_identity`) is what earns CONFIRMED CRITICAL; this
        signal only enriches the "unverified" case (persisted-but-single-identity).

        DELETE → the object is now gone for the attacker (404/410). PUT/PATCH → the
        sentinel marker is reflected in the read-back. Shares the classifier with every
        other detector via :func:`readback.classify_readback`.
        """
        try:
            rb = await client.get(url, headers=headers, timeout=10.0)
        except Exception:
            return False
        return classify_readback(method, rb.status_code, rb.text or "")


def _mask(value: str) -> str:
    from .oracle import _mask as m
    return m(value)
