"""Models and config for the service/infra exposure engine.

Same philosophy as the HTTP ``exposure`` engine — content-verified, catch-all
immune — but for non-HTTP network services (Redis, MongoDB, Elasticsearch, ...).

SECURITY: this is port/service reconnaissance and is scope-sensitive. It runs ONLY
against the project's allowlisted hosts/ports, only when ``network_scan.enabled`` is
set (default OFF), and is rate-limited. Read-only probes confirm *access* and record
an *indicator* (version, number of dbs/indexes/keys) — they never read documents or
values, and never extract PII. Any command that could write or lead to RCE
(Redis ``CONFIG SET``/``SLAVEOF``, Docker exec, k8s pod create) is gated behind
``active`` + ``staging`` and is not implemented as a default probe.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field

from ..models import Finding

#: Default ports probed when a project doesn't pin its own list. Datastores +
#: management/orchestration planes that are catastrophic when unauthenticated.
DEFAULT_PORTS: tuple[int, ...] = (
    6379,   # redis
    6380,   # redis (common non-standard/TLS alt — a reference target crit lived here)
    27017,  # mongodb
    27018,  # mongodb (shard/alt)
    9200,   # elasticsearch
    9201,   # elasticsearch (alt)
    11211,  # memcached
    5984,   # couchdb
    5432,   # postgresql
    5433,   # postgresql (alt)
    3306,   # mysql
    3307,   # mysql (alt)
    2375,   # docker api (plain http)
    6443,   # kubernetes api
    10250,  # kubelet
    2379,   # etcd
    9092,   # kafka
    15672,  # rabbitmq management
    2181,   # zookeeper
    8123,   # clickhouse (http)
    9090,   # prometheus
    3000,   # grafana
    5601,   # kibana
    8500,   # consul
    8200,   # hashicorp vault
)

#: OWNER-MODE extended sweep (used when settings.aggressive_ports is set): every
#: datastore / cache / queue / admin-plane / dev-server port on its standard AND
#: common non-standard alternates. Wider net for "forgot to firewall it" criticals
#: on an owner-attested box where a full sweep is authorized. ~110 curated ports —
#: far more than DEFAULT_PORTS but still a targeted list (not a 65k brute) so it
#: stays fast.
EXTENDED_PORTS: tuple[int, ...] = tuple(sorted(set(DEFAULT_PORTS) | {
    # relational DBs + alts
    1433, 1434,          # mssql
    1521, 1522,          # oracle
    5432, 5433, 5434, 6432,  # postgres + pgbouncer
    3306, 3307, 33060,   # mysql + x-protocol
    26257,               # cockroachdb
    # nosql / cache / search
    6379, 6380, 6381, 7000, 7001, 16379,  # redis + cluster
    27017, 27018, 27019, 28017,           # mongodb + status
    9200, 9201, 9300,    # elasticsearch (http + transport)
    7700,                # meilisearch
    8108,                # typesense
    11211, 11214,        # memcached
    5984, 6984,          # couchdb
    8086, 8088,          # influxdb
    9042, 7199,          # cassandra + jmx
    7474, 7687,          # neo4j (http + bolt)
    19530,               # milvus (vector db)
    # message queues / streaming
    9092, 9093, 9094,    # kafka
    5672, 5671, 15672, 15671, 25672,  # rabbitmq
    2181, 2888, 3888,    # zookeeper
    4222, 8222,          # nats
    6650,                # pulsar
    # container / orchestration / infra
    2375, 2376,          # docker
    6443, 8443, 10250, 10255, 10256,  # k8s api + kubelet
    2379, 2380,          # etcd
    8001, 8002,          # k8s dashboard / kubectl proxy
    # admin planes / dev servers / dashboards
    9090, 9091,          # prometheus + pushgateway
    3000, 3001,          # grafana / node dev
    5601,                # kibana
    8500, 8501, 8600,    # consul
    8200, 8201,          # vault
    8080, 8081, 8082, 8083, 8088, 8090,  # tomcat/jenkins/adminer/proxies
    8000, 8008, 8009,    # dev http
    5000, 5555,          # flask dev / celery flower
    9000, 9001,          # php-fpm / minio / sonarqube
    9443,                # alt https admin
    4444,                # selenium / metasploit
    50070, 50075,        # hadoop hdfs
    16010, 16030,        # hbase
    9870,                # hadoop namenode ui
    8161,                # activemq admin
    61616,               # activemq
    5044,                # logstash beats
    24224,               # fluentd
    9100,                # node_exporter
    3100,                # loki
    9411,                # zipkin
}))


class ServiceVerdict(str, Enum):
    """Classification of a probed service."""

    EXPOSED = "exposed"          # answered with data, no auth → finding
    PROTECTED = "protected"      # auth-required (NOAUTH/401/…) → NOT a finding
    HONEYPOT = "honeypot"        # unrealistic banner/INFO → potential, flag honeypot
    UNREACHABLE = "unreachable"  # no connection / no response
    UNKNOWN = "unknown"          # reachable but not classifiable


@dataclass
class RawResponse:
    """A single probe's raw response (bytes only; values are never parsed out)."""

    ok: bool = True                  # connection + read succeeded
    data: bytes = b""                # tcp bytes or http body bytes
    status: int | None = None        # http status (None for raw tcp)

    @property
    def text(self) -> str:
        return self.data.decode("utf-8", errors="replace")


@dataclass
class ProbeOutcome:
    """A classifier's verdict plus a non-sensitive indicator (counts/version only)."""

    verdict: ServiceVerdict
    indicator: dict = field(default_factory=dict)  # {version, db_count, ...} — NO values
    note: str = ""
    #: True when a SECOND, independent read-only call proved real control-plane access
    #: (e.g. Docker /containers/json returning a real container list, not just a
    #: /version banner) rather than trusting the single probe response alone. Drives
    #: FindingStatus.CONFIRMED vs POTENTIAL — the same "observe from an independent
    #: point before believing a write/access claim" discipline used elsewhere, applied
    #: read-only here since exposure probes never write.
    confirmed: bool = False


class NetworkScanConfig(BaseModel):
    """Scope + safety bounds for a network exposure scan."""

    enabled: bool = False
    hosts: list[str] = Field(default_factory=list, description="Hosts/IPs to probe (allowlisted).")
    cidrs: list[str] = Field(default_factory=list, description="CIDRs (expanded by the recon layer).")
    ports: list[int] = Field(default_factory=lambda: list(DEFAULT_PORTS))
    rate_limit: float = Field(default=5.0, gt=0, description="Probes per second (mandatory cap).")
    connect_timeout: float = Field(default=5.0, gt=0)
    max_probes: int = Field(default=500, ge=1)
    active: bool = Field(default=False, description="Allow write/RCE-class probes (staging only).")
    staging: bool = False

    @property
    def active_enabled(self) -> bool:
        """Destructive/active probes are allowed only on staging, explicitly."""
        return self.active and self.staging is True


class OpenService(BaseModel):
    """An open service discovered by the recon layer."""

    host: str
    port: int
    service_type: str = "unknown"
    banner: str = Field(default="", description="Truncated, masked banner (no data values).")


class ServiceExposureResult(BaseModel):
    """Output of a service exposure scan."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
