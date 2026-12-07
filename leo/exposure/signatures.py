"""Signature catalogue for the critical-exposure engine.

Each :class:`ExposureSignature` names one disclosure class, the path(s) that
expose it, and — where a decisive body match exists — a compiled ``content``
regex that confirms the resource is the real thing rather than a soft-404 or a
catch-all SPA page. Signatures with ``content is None`` are confirmed by
reachability alone (a 2xx that differs from the 404 baseline).

``verification/rules.py::ExposureRule`` re-fetches a candidate and, when a
``content`` oracle exists, re-runs ``content.search`` to promote the finding to
``confirmed`` — so the regex here is both the detector and the verification
oracle. Keep patterns narrow: a loose regex produces false confirmations.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional, Pattern

from ..models import Severity


@dataclass(frozen=True)
class ExposureSignature:
    """One exposure class: where to look and how to confirm it."""

    id: str
    name: str
    paths: tuple[str, ...]
    severity: Severity
    #: Compiled regex that must match the response body to confirm. ``None`` means
    #: the signature is confirmed by reachability (a distinct 2xx) alone.
    content: Optional[Pattern[str]] = None
    description: str = ""
    remediation: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)


def _rx(pattern: str) -> Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


SIGNATURES: list[ExposureSignature] = [
    ExposureSignature(
        id="git-head",
        name="Exposed .git repository",
        paths=("/.git/HEAD", "/.git/config"),
        severity=Severity.HIGH,
        content=_rx(r"^(ref:\s+refs/|\[core\])"),
        description="A readable .git directory lets an attacker reconstruct the full "
        "source tree and its history, often including secrets committed in the past.",
        remediation="Block /.git/ at the web server or stop deploying the VCS directory.",
        tags=("exposure", "vcs", "source-disclosure"),
    ),
    ExposureSignature(
        id="env-file",
        name="Exposed .env file",
        paths=("/.env", "/.env.local", "/.env.production", "/.env.backup"),
        severity=Severity.CRITICAL,
        content=_rx(r"(?:^|\n)\s*(?:APP_KEY|SECRET|API[_-]?KEY|PASSWORD|TOKEN|"
                    r"AWS_(?:ACCESS|SECRET)|DB_(?:PASSWORD|USERNAME)|DATABASE_URL)\s*="),
        description="A served .env file discloses application secrets: DB credentials, "
        "signing keys and third-party API tokens.",
        remediation="Serve the app from a directory that does not contain .env; deny dotfiles.",
        tags=("exposure", "secrets", "config-disclosure"),
    ),
    ExposureSignature(
        id="actuator-env",
        name="Spring Boot Actuator env/heapdump exposed",
        paths=("/actuator/env", "/actuator", "/actuator/heapdump", "/env", "/heapdump"),
        severity=Severity.HIGH,
        content=_rx(r'"(?:activeProfiles|propertySources|_links)"\s*:'),
        description="An unauthenticated Actuator surface leaks environment, config and, "
        "via /heapdump, in-memory secrets and session material.",
        remediation="Restrict management endpoints to an internal port behind auth.",
        tags=("exposure", "actuator", "spring"),
    ),
    ExposureSignature(
        id="phpinfo",
        name="phpinfo() exposed",
        paths=("/phpinfo.php", "/info.php", "/php_info.php", "/i.php"),
        severity=Severity.MEDIUM,
        content=_rx(r"<title>phpinfo\(\)|PHP Version\s*</td>"),
        description="phpinfo() discloses the full PHP configuration, loaded modules, "
        "absolute paths and environment variables — a strong recon aid.",
        remediation="Remove phpinfo pages from production.",
        tags=("exposure", "info-leak", "php"),
    ),
    ExposureSignature(
        id="apache-server-status",
        name="Apache mod_status exposed",
        paths=("/server-status", "/server-info"),
        severity=Severity.MEDIUM,
        content=_rx(r"Apache Server Status|Server uptime:"),
        description="mod_status exposes live request URLs, client IPs and vhosts.",
        remediation="Limit /server-status to localhost.",
        tags=("exposure", "info-leak", "apache"),
    ),
    ExposureSignature(
        id="aws-credentials",
        name="Exposed AWS credentials file",
        paths=("/.aws/credentials", "/.aws/config"),
        severity=Severity.CRITICAL,
        content=_rx(r"aws_secret_access_key|aws_access_key_id|\[default\]"),
        description="A served AWS credentials file grants direct cloud-account access.",
        remediation="Never ship ~/.aws into the web root; rotate any exposed keys.",
        tags=("exposure", "secrets", "cloud"),
    ),
    ExposureSignature(
        id="wp-config-backup",
        name="WordPress wp-config backup exposed",
        paths=("/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save",
               "/wp-config.php.old", "/.wp-config.php.swp"),
        severity=Severity.CRITICAL,
        content=_rx(r"DB_PASSWORD|DB_NAME|AUTH_KEY"),
        description="A readable wp-config backup discloses the database credentials "
        "and WordPress auth salts.",
        remediation="Remove editor/backup copies of wp-config from the web root.",
        tags=("exposure", "secrets", "wordpress"),
    ),
    ExposureSignature(
        id="swagger-openapi",
        name="Swagger / OpenAPI specification exposed",
        paths=("/swagger.json", "/openapi.json", "/v2/api-docs", "/api-docs",
               "/swagger/v1/swagger.json"),
        severity=Severity.LOW,
        content=_rx(r'"(?:swagger|openapi)"\s*:\s*"'),
        description="A public API spec maps the entire attack surface, including "
        "undocumented and internal routes.",
        remediation="Gate the spec behind auth or disable it in production.",
        tags=("exposure", "api-docs", "recon"),
    ),
    ExposureSignature(
        id="prometheus-metrics",
        name="Prometheus metrics exposed",
        paths=("/metrics", "/actuator/prometheus"),
        severity=Severity.LOW,
        content=_rx(r"^#\s+(?:HELP|TYPE)\s+\w"),
        description="Unauthenticated metrics leak internal hostnames, route names and "
        "traffic volumes useful for recon.",
        remediation="Scrape metrics over an internal network only.",
        tags=("exposure", "metrics", "info-leak"),
    ),
    ExposureSignature(
        id="ds-store",
        name="Exposed .DS_Store directory index",
        paths=("/.DS_Store",),
        severity=Severity.LOW,
        content=_rx(r"Bud1"),
        description="A served .DS_Store enumerates filenames in the directory, aiding "
        "discovery of otherwise-hidden files.",
        remediation="Deny .DS_Store at the web server.",
        tags=("exposure", "info-leak", "directory"),
    ),
    ExposureSignature(
        id="svn-entries",
        name="Exposed .svn metadata",
        paths=("/.svn/entries", "/.svn/wc.db"),
        severity=Severity.HIGH,
        content=None,
        description="A readable .svn directory can disclose source and history.",
        remediation="Block /.svn/ and stop deploying VCS metadata.",
        tags=("exposure", "vcs", "source-disclosure"),
    ),
    ExposureSignature(
        id="htpasswd",
        name="Exposed .htpasswd",
        paths=("/.htpasswd",),
        severity=Severity.HIGH,
        content=_rx(r"^[^:\s]+:\$(?:apr1|2[aby]|1|6)\$"),
        description="A served .htpasswd discloses usernames and crackable password hashes.",
        remediation="Deny .ht* files at the web server.",
        tags=("exposure", "secrets", "credentials"),
    ),
    ExposureSignature(
        id="db-dump",
        name="Database dump / archive exposed",
        paths=("/dump.sql", "/backup.sql", "/database.sql", "/db.sql",
               "/backup.zip", "/backup.tar.gz", "/www.zip"),
        severity=Severity.CRITICAL,
        content=None,
        description="A downloadable database dump or site archive discloses the full "
        "dataset and often embedded credentials.",
        remediation="Remove dumps/archives from the web root; store backups off-host.",
        tags=("exposure", "backup", "data-disclosure"),
    ),
]
