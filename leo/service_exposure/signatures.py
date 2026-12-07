"""Per-service probes and classifiers.

Each :class:`ServiceSig` knows how to send ONE benign, read-only probe and how to
classify the response. The classifier is the FP-killer: it must tell

* EXPOSED   — the service answered with data and required no auth (a finding), from
* PROTECTED — the service demanded auth (``NOAUTH``/``Unauthorized``/401) → safe, and
* HONEYPOT  — an unrealistic banner/INFO → ``potential`` with a honeypot note.

Indicators are limited to versions and counts; classifiers never parse out key
names, document contents, or any data values.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from ..models import Severity
from .models import ProbeOutcome, RawResponse, ServiceVerdict

Classifier = Callable[[RawResponse], ProbeOutcome]

_EXPOSED = ServiceVerdict.EXPOSED
_PROTECTED = ServiceVerdict.PROTECTED
_HONEYPOT = ServiceVerdict.HONEYPOT
_UNREACH = ServiceVerdict.UNREACHABLE
_UNKNOWN = ServiceVerdict.UNKNOWN

# Phrases that prove a service is enforcing authentication (→ NOT a finding).
_AUTH_REQUIRED = (
    "noauth", "authentication required", "authentication is enabled",
    "wrongpass", "unauthorized", "requires authentication", "not authorized",
    "auth required", "access denied", "password is required",
    "command not allowed when used with restricted user",
)


def _has_auth_phrase(text: str) -> bool:
    low = text.lower()
    return any(p in low for p in _AUTH_REQUIRED)


@dataclass(frozen=True)
class ServiceSig:
    id: str
    name: str
    scheme: str                  # 'tcp' | 'http' | 'https'
    default_ports: tuple[int, ...]
    severity: Severity
    category: str                # datastore | management | container | orchestrator
    probe: bytes | str           # tcp: bytes to send ; http: path to GET
    classify: Classifier
    description: str
    remediation: str
    alt_scheme: str | None = None  # http/https sigs: retry this scheme if the first is dead
                                   # (e.g. Vault defaults to TLS but dev-mode serves plain http)
    #: Optional second, read-only GET fired ONLY after the first probe already came back
    #: EXPOSED — never sent on PROTECTED/UNKNOWN (no extra noise for a dead lead).
    #: Upgrades a version-banner-only EXPOSED into a proven one (real data, e.g. an
    #: actual container/pod list) instead of trusting the single probe. Still strictly
    #: read-only — no write/exec/create probe is ever sent by a default sig.
    enrich_path: str | None = None
    #: Parses the enrichment response. Returns an updated ProbeOutcome (indicator merged,
    #: confirmed=True) to promote the finding, or None to leave it unconfirmed (e.g. the
    #: enrichment call itself hit an auth wall the first probe didn't).
    enrich: "Callable[[RawResponse, ProbeOutcome], ProbeOutcome | None] | None" = None


# ---------------------------------------------------------------------------
# Classifiers
# ---------------------------------------------------------------------------

_REDIS_VER = re.compile(r"redis_version:([0-9][0-9.]*)")


def classify_redis(resp: RawResponse) -> ProbeOutcome:
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    text = resp.text
    if _has_auth_phrase(text):
        return ProbeOutcome(_PROTECTED, note="Redis requires authentication.")
    m = _REDIS_VER.search(text)
    if not m:
        return ProbeOutcome(_UNKNOWN)
    # Honeypot heuristic: a real INFO carries many standard fields; a faked one
    # often has just the version line.
    realistic = sum(k in text for k in ("uptime_in_seconds", "run_id", "tcp_port", "used_memory"))
    if realistic < 2:
        return ProbeOutcome(_HONEYPOT, {"version": m.group(1)},
                            "INFO lacks standard fields; possible honeypot.")
    dbs = len(re.findall(r"^db\d+:keys=", text, re.M))
    return ProbeOutcome(_EXPOSED, {"version": m.group(1), "keyspace_dbs": dbs},
                        "Unauthenticated Redis: full read/write access to all keys.")


_MEMCACHED_VER = re.compile(r"STAT version ([0-9][0-9.]*)")


def classify_memcached(resp: RawResponse) -> ProbeOutcome:
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    text = resp.text
    if _has_auth_phrase(text) or "ERROR" in text and "STAT" not in text:
        return ProbeOutcome(_PROTECTED, note="Memcached requires SASL auth.")
    m = _MEMCACHED_VER.search(text)
    if m:
        return ProbeOutcome(_EXPOSED, {"version": m.group(1)},
                            "Unauthenticated Memcached: cache is readable/writable.")
    return ProbeOutcome(_UNKNOWN)


def classify_mongodb(resp: RawResponse) -> ProbeOutcome:
    """Classify a MongoDB ``listDatabases`` reply (bytes, wire protocol)."""
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    blob = resp.data.decode("latin-1", errors="replace")
    if _has_auth_phrase(blob) or "code\x00\x00\x00\r" in blob:  # code 13 = Unauthorized
        return ProbeOutcome(_PROTECTED, note="MongoDB requires authentication.")
    if "databases" in blob and "totalSize" in blob:
        n = blob.count("\x02name\x00")  # count db-name fields, never their values
        return ProbeOutcome(_EXPOSED, {"db_count": n},
                            "Unauthenticated MongoDB: all databases are listable/readable.")
    if "ismaster" in blob or "isWritablePrimary" in blob:
        # Pre-auth handshake worked but listDatabases didn't return data → likely protected.
        return ProbeOutcome(_PROTECTED, note="MongoDB reachable; data access denied.")
    return ProbeOutcome(_UNKNOWN)


def _http_json_exposed(resp: RawResponse, markers: tuple[str, ...]) -> bool:
    return resp.status == 200 and all(m in resp.text for m in markers)


_ES_VER = re.compile(r'"number"\s*:\s*"([0-9][0-9.]*)"')


def classify_elasticsearch(resp: RawResponse) -> ProbeOutcome:
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="Elasticsearch security is enabled.")
    if _http_json_exposed(resp, ('"cluster_name"', '"number"')):
        m = _ES_VER.search(resp.text)
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?"},
                            "Unauthenticated Elasticsearch: indices are readable.")
    return ProbeOutcome(_UNKNOWN)


def classify_couchdb(resp: RawResponse) -> ProbeOutcome:
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="CouchDB requires authentication.")
    if _http_json_exposed(resp, ('"couchdb":"Welcome"',)):
        m = re.search(r'"version":"([0-9][0-9.]*)"', resp.text)
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?"},
                            "Unauthenticated CouchDB: databases are accessible.")
    return ProbeOutcome(_UNKNOWN)


def classify_docker(resp: RawResponse) -> ProbeOutcome:
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="Docker API requires auth/mTLS.")
    if _http_json_exposed(resp, ('"ApiVersion"',)) or '"Version"' in resp.text and "Docker" in resp.text:
        m = re.search(r'"ApiVersion":"([0-9][0-9.]*)"', resp.text)
        return ProbeOutcome(_EXPOSED, {"api_version": m.group(1) if m else "?"},
                            "Unauthenticated Docker API: equivalent to root RCE on the host.")
    return ProbeOutcome(_UNKNOWN)


def enrich_docker(resp: RawResponse, prior: ProbeOutcome) -> ProbeOutcome | None:
    """Follow-up on an EXPOSED /version: does /containers/json answer without auth too?

    A /version banner alone can be a stray reverse-proxy leak; a real container listing
    (even an empty array — the point is the API accepted the call and returned valid
    control-plane JSON instead of 401/403) is what actually proves unauthenticated host
    control. Read-only — lists container IDs, never execs/creates/removes anything.
    """
    if not resp.ok or resp.status != 200:
        return None  # enrichment call hit auth/error — leave the original EXPOSED unproven
    text = resp.text.strip()
    if not text.startswith("["):
        return None
    count = text.count('"Id"')
    return ProbeOutcome(
        _EXPOSED, {**prior.indicator, "container_count": count},
        "Confirmed via a second read-only call: /containers/json returned a real "
        "container list with no auth — this is live, unauthenticated root-equivalent "
        "control of the host, not just a version banner.",
        confirmed=True,
    )


def classify_etcd(resp: RawResponse) -> ProbeOutcome:
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="etcd requires authentication.")
    if _http_json_exposed(resp, ('"etcdserver"',)):
        m = re.search(r'"etcdserver":"([0-9][0-9.]*)"', resp.text)
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?"},
                            "Unauthenticated etcd: cluster secrets/keys are readable.")
    return ProbeOutcome(_UNKNOWN)


def classify_kubernetes(resp: RawResponse) -> ProbeOutcome:
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    # /api is forbidden to anonymous on a hardened cluster (401/403) — the safe case.
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="Kubernetes API denies anonymous access.")
    if _http_json_exposed(resp, ('"serverAddressByClientCIDRs"',)) or \
            (resp.status == 200 and '"versions"' in resp.text and "APIVersions" in resp.text):
        return ProbeOutcome(_EXPOSED, {"anonymous": True},
                            "Kubernetes API allows anonymous access to cluster resources.")
    return ProbeOutcome(_UNKNOWN)


def classify_sql_banner(resp: RawResponse) -> ProbeOutcome:
    """MySQL/Postgres: a reachable port that still enforces auth is NOT a finding.

    The greeting/handshake only proves reachability; the database still requires a
    login. Default-credential testing is an *active* probe (staging only) and is not
    performed here, so a bare banner is classified PROTECTED to keep FP at zero.
    """
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    blob = resp.data.decode("latin-1", errors="replace")
    if any(s in blob for s in ("mysql_native_password", "caching_sha2_password")) or \
            "PostgreSQL" in blob or blob[:1] == "\n":
        return ProbeOutcome(_PROTECTED,
                            note="DB reachable but authentication enforced; default-cred test needs staging.")
    return ProbeOutcome(_UNKNOWN)


_RABBITMQ_VER = re.compile(r'"rabbitmq_version"\s*:\s*"([0-9][0-9.]*)"')


def classify_rabbitmq(resp: RawResponse) -> ProbeOutcome:
    """RabbitMQ management API (``/api/overview``). An anonymous 200 is a misconfig.

    The default install requires ``guest:guest`` (localhost-only), so a 200 with cluster
    data to an unauthenticated request means the auth backend was opened up. A 401/403 is
    the safe, default case (NOT a finding).
    """
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="RabbitMQ management requires authentication.")
    if resp.status == 200 and '"rabbitmq_version"' in resp.text:
        m = _RABBITMQ_VER.search(resp.text)
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?"},
                            "Unauthenticated RabbitMQ management API: queues/users/vhosts are readable.")
    return ProbeOutcome(_UNKNOWN)


_ZK_VER = re.compile(r"[Zz]ookeeper version:\s*([0-9][0-9.]*)")


def classify_zookeeper(resp: RawResponse) -> ProbeOutcome:
    """ZooKeeper four-letter word ``srvr``. A reply proves an unauthenticated 4lw plane.

    ZooKeeper's 4lw admin commands have no authentication concept: if the port answers
    ``srvr`` the ensemble is network-reachable and the command whitelist permits admin
    queries (``stat``/``cons``/``mntr`` leak client IPs, sessions, config). An empty reply
    (4lw disabled / not whitelisted) is not a finding.
    """
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    m = _ZK_VER.search(resp.text)
    if not m:
        return ProbeOutcome(_UNKNOWN)
    # Honeypot heuristic: a real srvr reply carries operational fields, not just a version.
    realistic = sum(k in resp.text for k in ("Mode:", "Node count:", "Latency", "Received:"))
    if realistic < 1:
        return ProbeOutcome(_HONEYPOT, {"version": m.group(1)},
                            "srvr reply lacks standard fields; possible honeypot.")
    return ProbeOutcome(_EXPOSED, {"version": m.group(1)},
                        "Unauthenticated ZooKeeper: 4lw admin commands (stat/cons/mntr) are open.")


def classify_kafka(resp: RawResponse) -> ProbeOutcome:
    """Kafka Metadata(v1) reply. Metadata is served pre-auth only on a PLAINTEXT listener.

    A SASL listener rejects a Metadata request before the handshake, so a well-formed
    reply — our correlation id ``TIBX`` echoed back plus a sane broker count — proves the
    listener enforces no authentication. Anything else is UNKNOWN (never a false finding).
    """
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    data = resp.data
    if len(data) < 12 or data[4:8] != b"TIBX":   # size(4) + correlation id we sent
        return ProbeOutcome(_UNKNOWN)
    brokers = int.from_bytes(data[8:12], "big")  # Metadata v1 body opens with the brokers[]
    if 1 <= brokers <= 65535:
        return ProbeOutcome(_EXPOSED, {"brokers": brokers},
                            "Unauthenticated Kafka: cluster metadata readable (PLAINTEXT, no SASL).")
    return ProbeOutcome(_UNKNOWN)


def classify_kubelet(resp: RawResponse) -> ProbeOutcome:
    """kubelet API (``/pods``). Anonymous 200 PodList → cluster-wide node RCE surface.

    Unlike Docker's bare /version banner, a real ``PodList`` body IS the independent
    proof already (a structured object the kubelet can only build from live cluster
    state) — no second call needed to confirm real, unauthenticated access.
    """
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="kubelet denies anonymous access.")
    if _http_json_exposed(resp, ('"kind"', '"PodList"')):
        pod_count = resp.text.count('"kind":"Pod"') or resp.text.count('"kind": "Pod"')
        return ProbeOutcome(
            _EXPOSED, {"anonymous": True, "pod_count": pod_count},
            "Anonymous kubelet API: pod listing plus /run and /exec (node RCE).",
            confirmed=True,
        )
    return ProbeOutcome(_UNKNOWN)


# --- monitoring / mgmt / coordination planes on native ports ---------------
# The HTTP exposure engine catches these on the apex web port; here we catch them on
# their OWN ports (9090/3000/5601/8500/8200/8123) — where the "internal-only, forgot to
# firewall" plane actually listens. HTTP GET + JSON/version oracle, auth-status gated.

_VERSION_STR = re.compile(r'"version"\s*:\s*"([0-9][0-9.]*)"')


def classify_prometheus(resp: RawResponse) -> ProbeOutcome:
    """Prometheus ``/api/v1/status/buildinfo`` — no auth by default; a success reply is open."""
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="Prometheus is behind a reverse-proxy auth.")
    if resp.status == 200 and "success" in resp.text and '"version"' in resp.text and '"revision"' in resp.text:
        m = _VERSION_STR.search(resp.text)
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?"},
                            "Unauthenticated Prometheus: metrics, targets and scrape-config "
                            "(internal hostnames) are readable.")
    return ProbeOutcome(_UNKNOWN)


def classify_grafana(resp: RawResponse) -> ProbeOutcome:
    """Grafana ``/api/health`` — proves Grafana is reachable and discloses its version."""
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="Grafana requires authentication.")
    if resp.status == 200 and '"database"' in resp.text and '"version"' in resp.text:
        m = _VERSION_STR.search(resp.text)
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?"},
                            "Grafana is reachable: login UI exposed and version disclosed "
                            "(default-cred / known-CVE target).")
    return ProbeOutcome(_UNKNOWN)


def classify_kibana(resp: RawResponse) -> ProbeOutcome:
    """Kibana ``/api/status`` — unauth returns full status; security-enabled returns 401."""
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="Kibana security is enabled.")
    if resp.status == 200 and '"number"' in resp.text and \
            ('"statuses"' in resp.text or '"metrics"' in resp.text or '"status"' in resp.text):
        m = _ES_VER.search(resp.text)
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?"},
                            "Unauthenticated Kibana: the dev console gives full read over "
                            "the Elasticsearch cluster.")
    return ProbeOutcome(_UNKNOWN)


_CONSUL_VER = re.compile(r'"Version"\s*:\s*"([0-9][0-9.]*)"')


def classify_consul(resp: RawResponse) -> ProbeOutcome:
    """Consul ``/v1/agent/self`` — ACL-disabled returns config+members; ACLs on → 403."""
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403):
        return ProbeOutcome(_PROTECTED, note="Consul ACLs are enabled.")
    if resp.status == 200 and '"Config"' in resp.text and '"Member"' in resp.text:
        m = _CONSUL_VER.search(resp.text)
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?"},
                            "Unauthenticated Consul HTTP API: service catalog and KV store "
                            "(frequently holding secrets) are readable/writable.")
    return ProbeOutcome(_UNKNOWN)


def classify_vault(resp: RawResponse) -> ProbeOutcome:
    """Vault ``/v1/sys/health`` is token-less by design, so we only record the control
    plane as *reachable* (LOW) — reading secrets still requires a token."""
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    text = resp.text
    if '"initialized"' in text and '"sealed"' in text:
        m = _VERSION_STR.search(text)
        sealed = '"sealed":true' in text.replace(" ", "")
        state = "sealed" if sealed else "unsealed"
        return ProbeOutcome(_EXPOSED, {"version": m.group(1) if m else "?", "sealed": sealed},
                            f"Vault control plane reachable from the network ({state}); "
                            "secret access still requires a valid token.")
    return ProbeOutcome(_UNKNOWN)


_CH_VER = re.compile(r"^\d+\.\d+[0-9.]*$")


def classify_clickhouse(resp: RawResponse) -> ProbeOutcome:
    """ClickHouse HTTP ``SELECT version()`` — the default user with no password answers."""
    if not resp.ok:
        return ProbeOutcome(_UNREACH)
    if resp.status in (401, 403) or "authentication failed" in resp.text.lower():
        return ProbeOutcome(_PROTECTED, note="ClickHouse requires authentication.")
    body = resp.text.strip()
    if resp.status == 200 and _CH_VER.match(body):
        return ProbeOutcome(_EXPOSED, {"version": body[:32]},
                            "Unauthenticated ClickHouse over HTTP: arbitrary SQL read across "
                            "all databases as the default user.")
    return ProbeOutcome(_UNKNOWN)


# ---------------------------------------------------------------------------
# Probe payloads
# ---------------------------------------------------------------------------

# RESP-encoded ``INFO`` — an open server returns the bulk; a protected one -NOAUTH.
_REDIS_INFO = b"*1\r\n$4\r\nINFO\r\n"
_MEMCACHED_STATS = b"stats\r\n"
# OP_MSG ``listDatabases`` (admin). Canned bytes; the classifier keys on the reply.
_MONGO_LISTDB = bytes.fromhex(
    "3a000000000000000000000000dd0700000000000000"
    "26000000026c697374446174616261736573000200000031000324646200050000000000"
)
_SQL_NOOP = b"\x00"  # we only read the server's greeting; we send nothing meaningful
_ZK_SRVR = b"srvr\n"  # ZooKeeper four-letter word — read-only admin query, no writes
# Kafka Metadata(v1) request: correlation id 'NETW', client 'probe', all topics (read-only).
# Bytes = size(0x13) | api_key(3) | api_ver(1) | corr('NETW') | client('probe') | topics(null).
_KAFKA_METADATA = bytes.fromhex("00000013000300014e455457000570726f6265ffffffff")


SERVICE_SIGNATURES: list[ServiceSig] = [
    ServiceSig("redis", "Redis", "tcp", (6379, 6380), Severity.CRITICAL, "datastore",
               _REDIS_INFO, classify_redis,
               "An unauthenticated Redis instance is reachable.",
               "Enable 'requirepass'/ACLs, bind to localhost, and firewall ports 6379/6380."),
    ServiceSig("memcached", "Memcached", "tcp", (11211,), Severity.HIGH, "datastore",
               _MEMCACHED_STATS, classify_memcached,
               "An unauthenticated Memcached instance is reachable.",
               "Enable SASL, bind to localhost, and firewall port 11211."),
    ServiceSig("mongodb", "MongoDB", "tcp", (27017, 27018), Severity.CRITICAL, "datastore",
               _MONGO_LISTDB, classify_mongodb,
               "An unauthenticated MongoDB instance is reachable.",
               "Enable authorization (--auth), create users, and firewall port 27017."),
    ServiceSig("elasticsearch", "Elasticsearch", "http", (9200, 9201), Severity.CRITICAL, "datastore",
               "/", classify_elasticsearch,
               "An unauthenticated Elasticsearch cluster is reachable.",
               "Enable the security features / authentication and restrict network access."),
    ServiceSig("couchdb", "CouchDB", "http", (5984,), Severity.CRITICAL, "datastore",
               "/", classify_couchdb,
               "An unauthenticated CouchDB instance is reachable.",
               "Configure an admin (disable admin-party) and restrict access."),
    ServiceSig("etcd", "etcd", "http", (2379,), Severity.CRITICAL, "orchestrator",
               "/version", classify_etcd,
               "An unauthenticated etcd endpoint is reachable.",
               "Enable client cert auth/RBAC and restrict access to the control plane."),
    ServiceSig("docker", "Docker Engine API", "http", (2375,), Severity.CRITICAL, "container",
               "/version", classify_docker,
               "The Docker Engine API is exposed without TLS/auth (host RCE).",
               "Never expose 2375; use the local socket or mTLS on 2376; firewall it.",
               enrich_path="/containers/json?all=1", enrich=enrich_docker),
    ServiceSig("kubernetes", "Kubernetes API", "https", (6443,), Severity.CRITICAL, "orchestrator",
               "/api", classify_kubernetes,
               "The Kubernetes API server allows anonymous access.",
               "Disable anonymous-auth, enforce RBAC, and restrict the API server network."),
    ServiceSig("mysql", "MySQL", "tcp", (3306, 3307), Severity.MEDIUM, "datastore",
               _SQL_NOOP, classify_sql_banner,
               "A MySQL server port is reachable.",
               "Restrict the port to trusted hosts; ensure strong credentials."),
    ServiceSig("postgresql", "PostgreSQL", "tcp", (5432, 5433), Severity.MEDIUM, "datastore",
               _SQL_NOOP, classify_sql_banner,
               "A PostgreSQL server port is reachable.",
               "Restrict the port to trusted hosts; ensure strong credentials."),
    ServiceSig("rabbitmq", "RabbitMQ Management", "http", (15672,), Severity.HIGH, "messaging",
               "/api/overview", classify_rabbitmq,
               "The RabbitMQ management API is reachable without authentication.",
               "Require auth on the management plugin; never expose port 15672 publicly."),
    ServiceSig("kafka", "Kafka", "tcp", (9092,), Severity.HIGH, "messaging",
               _KAFKA_METADATA, classify_kafka,
               "A Kafka broker accepts unauthenticated (PLAINTEXT) connections.",
               "Enable SASL/TLS on the broker listener and firewall port 9092."),
    ServiceSig("zookeeper", "ZooKeeper", "tcp", (2181,), Severity.HIGH, "orchestrator",
               _ZK_SRVR, classify_zookeeper,
               "An unauthenticated ZooKeeper 4lw admin interface is reachable.",
               "Restrict 4lw.commands.whitelist, enable auth/ACLs, and firewall port 2181."),
    ServiceSig("kubelet", "kubelet API", "https", (10250,), Severity.CRITICAL, "orchestrator",
               "/pods", classify_kubelet,
               "The kubelet API allows anonymous access (pod listing + exec = node RCE).",
               "Set --anonymous-auth=false and --authorization-mode=Webhook; firewall port 10250."),
    ServiceSig("prometheus", "Prometheus", "http", (9090,), Severity.MEDIUM, "management",
               "/api/v1/status/buildinfo", classify_prometheus,
               "A Prometheus server is reachable without authentication.",
               "Put Prometheus behind auth/a reverse proxy; restrict port 9090 to the internal network."),
    ServiceSig("grafana", "Grafana", "http", (3000,), Severity.MEDIUM, "management",
               "/api/health", classify_grafana,
               "A Grafana instance is reachable (login UI + version disclosed).",
               "Restrict port 3000 to the internal network; disable anonymous access; keep it patched."),
    ServiceSig("kibana", "Kibana", "http", (5601,), Severity.HIGH, "management",
               "/api/status", classify_kibana,
               "An unauthenticated Kibana is reachable (full Elasticsearch read via the console).",
               "Enable Elastic security/authentication and restrict port 5601 to the internal network."),
    ServiceSig("consul", "Consul", "http", (8500,), Severity.HIGH, "orchestrator",
               "/v1/agent/self", classify_consul,
               "An unauthenticated Consul HTTP API is reachable (service catalog + KV secrets).",
               "Enable ACLs (default-deny) and TLS; firewall port 8500 to the service mesh only."),
    ServiceSig("vault", "HashiCorp Vault", "https", (8200,), Severity.LOW, "management",
               "/v1/sys/health", classify_vault,
               "A Vault control plane is reachable from the network.",
               "Restrict port 8200 to trusted networks; ensure Vault is not running in dev mode.",
               alt_scheme="http"),  # dev-mode Vault serves plain http on 8200
    ServiceSig("clickhouse", "ClickHouse", "http", (8123,), Severity.HIGH, "datastore",
               "/?query=SELECT%20version()", classify_clickhouse,
               "An unauthenticated ClickHouse HTTP interface is reachable.",
               "Set a password on the default user; restrict ports 8123/9000 to trusted hosts."),
]

#: ``port -> signatures`` index (a port may map to one signature here).
SIG_BY_PORT: dict[int, ServiceSig] = {
    p: sig for sig in SERVICE_SIGNATURES for p in sig.default_ports
}
