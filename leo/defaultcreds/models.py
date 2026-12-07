"""Models and config for the default-credential probe.

Many exposed admin/infra panels sit behind HTTP **Basic auth** (Tomcat manager,
internal nginx-protected dashboards, RabbitMQ/Solr/Nexus management APIs, ...).
A Basic-auth endpoint gives a clean, deterministic oracle: it answers ``401`` for
a missing/wrong credential and ``200`` for a valid one. So trying a small set of
well-known default pairs and watching for ``401 → 200`` confirms "default
credentials accepted → admin access" with zero false positives — provided we
first prove the endpoint really validates (a random wrong pair must stay ``401``).

This is **active** testing (it sends login attempts) and is gated accordingly.
"""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from ..models import Finding

#: Curated high-value default Basic-auth pairs. Small on purpose: each adds a
#: request per candidate endpoint, and these cover the panels that actually ship
#: with defaults (Tomcat → tomcat:tomcat is the classic deploy-WAR → RCE gateway).
DEFAULT_CRED_PAIRS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("admin", "changeit"),
    ("admin", ""),
    ("tomcat", "tomcat"),
    ("tomcat", "s3cret"),
    ("tomcat", "admin"),
    ("manager", "manager"),
    ("root", "root"),
    ("guest", "guest"),
    ("user", "user"),
    ("administrator", "administrator"),
    ("kibana", "kibana"),
    ("elastic", "changeme"),
    # H1 bounty-sourced + common infra defaults
    ("fwadmin", "xceladmin"),       # Oracle WebCenter Sites ($18K bounty)
    ("ContentServer", "password"),  # Oracle WCS alt
    ("admin", "changeme"),          # common CMS
    ("postgres", "postgres"),       # PostgreSQL
    ("elastic", "elastic"),         # Elasticsearch 8+
    ("grafana", "grafana"),         # Grafana
    ("prometheus", ""),             # Prometheus (no password)
    ("admin", "p@ssw0rd"),          # common weak
    ("admin", "admin1234"),         # common weak
    ("deploy", "deploy"),           # CI/CD
    ("jenkins", "jenkins"),         # Jenkins
    ("mongo", "mongo"),             # MongoDB
    ("redis", ""),                  # Redis (no password)
    ("rabbitmq", "rabbitmq"),       # RabbitMQ
    ("consul", "consul"),           # HashiCorp Consul
)

#: Paths that commonly sit behind Basic auth on a panel/infra host. Root ``/`` is
#: the strongest generic signal; ``/manager/html`` is the Tomcat RCE gateway.
DEFAULT_PROBE_PATHS: tuple[str, ...] = (
    "/",
    "/manager/html",
    "/host-manager/html",
    "/admin/",
    "/administrator/",
    "/server-status",
    "/solr/",
    "/nexus/",
    "/actuator",
    "/api/",
    "/private/",
    "/internal/",
    # Oracle WCS + infra panels
    "/cs/Satellite",
    "/cs/ContentServer",
    "/cs/CatalogManager",
    "/console/",
    "/minio/login",
    "/rabbitmq/",
    "/consul/",
    "/vault/",
    "/eureka/",
    "/jolokia/",
    "/hawtio/",
)


class CredPair(BaseModel):
    """A single username/password candidate."""

    username: str
    password: str

    @property
    def masked(self) -> str:
        """``user:***`` — never store or surface the raw password."""
        return f"{self.username}:***"


class DefaultCredsConfig(BaseModel):
    """Bounds for the default-credential probe (active)."""

    paths: list[str] = Field(default_factory=lambda: list(DEFAULT_PROBE_PATHS))
    pairs: list[CredPair] = Field(
        default_factory=lambda: [CredPair(username=u, password=p) for u, p in DEFAULT_CRED_PAIRS]
    )
    request_timeout: float = Field(default=8.0, gt=0)
    #: Max distinct (host, path) endpoints to test across the whole run.
    max_targets: int = Field(default=40, ge=1)
    #: Max hosts to fan out to.
    max_hosts: int = Field(default=10, ge=1)
    concurrency: int = Field(default=6, ge=1)


class DefaultCredsResult(BaseModel):
    """Output of a default-credential probe."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
    skipped_reason: str | None = None
