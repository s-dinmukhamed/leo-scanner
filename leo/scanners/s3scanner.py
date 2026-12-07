"""s3scanner adapter — S3 bucket enumeration and permission checking.

S3Scanner: https://github.com/sa7mon/S3Scanner

Enumerates S3 (and GCP/DigitalOcean Spaces) buckets for existence and permission
misconfigurations: public read (data exfil), public write (supply-chain /
defacement), public ACL access (escalation). A bucket with ``full-control`` or
``write`` is a CRIT (data write / supply-chain); public ``read`` is HIGH (data
exfil); exists-but-private is INFO (confirms infra shape).

Requires caller-supplied input (bucket names), so ``blanket_runnable`` is ``False``.
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class S3ScannerScanner(BaseScanner):
    """Enumerate S3 bucket permissions via S3Scanner."""

    name = "s3scanner"
    category = "recon"
    binary = "s3scanner"
    install_hint = (
        "Install with: go install github.com/sa7mon/S3Scanner@latest."
    )
    default_timeout = 300
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Scan buckets from a file or a single bucket name.

        Options:
          * ``input_file``: path to a file of bucket names (one per line)
          * ``bucket``: single bucket name (used when ``input_file`` is absent)
          * ``provider``: cloud provider — aws, gcp, digitalocean (default aws)
        """
        provider = str(options.get("provider", "aws"))
        cmd = [self.binary, "scan"]
        input_file = options.get("input_file")
        bucket = options.get("bucket")
        if input_file:
            cmd += ["--bucket-file", str(input_file)]
        elif bucket:
            cmd += ["--bucket", str(bucket)]
        else:
            raise ValueError(
                "s3scanner requires either 'input_file' (file of bucket names) "
                "or 'bucket' (single bucket name)"
            )
        cmd += ["--provider", provider, "--json"]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse S3Scanner JSON output — one finding per bucket.

        Severity mapping:
          * full-control or write → CRITICAL
          * public read → HIGH
          * exists but private → INFO
        """
        findings: list[Finding] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
            if not isinstance(record, dict):
                continue
            bucket_name = record.get("name") or record.get("bucket") or ""
            if not bucket_name:
                continue
            exists = record.get("exists", False)
            if not exists:
                continue

            # Permission fields vary by S3Scanner version — normalise
            perms: list[str] = []
            for perm_key in ("read", "write", "read-acp", "write-acp", "full-control"):
                # some versions use nested "permissions" dict, some use flat keys
                perm_dict = record.get("permissions", record)
                if isinstance(perm_dict, dict) and perm_dict.get(perm_key):
                    perms.append(perm_key)
            # Also check a flat "public" field
            public_val = record.get("public")
            if isinstance(public_val, str) and public_val:
                perms.append(public_val)

            # Determine severity
            has_write = any(p in perms for p in ("write", "full-control", "write-acp"))
            has_read = "read" in perms or "read-acp" in perms
            if has_write:
                severity = Severity.CRITICAL
                impact = "PUBLIC WRITE — attacker can upload/overwrite objects (supply-chain, defacement, data injection)"
            elif has_read:
                severity = Severity.HIGH
                impact = "PUBLIC READ — attacker can list and download all bucket contents (data exfiltration)"
            else:
                severity = Severity.INFO
                impact = "Bucket exists but no public permissions detected"

            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=bucket_name, endpoint=f"s3://{bucket_name}",
                name=f"S3 bucket: {bucket_name} ({severity.value})",
                description=(
                    f"S3Scanner found bucket '{bucket_name}' — "
                    f"permissions: {', '.join(perms) or 'private'}. {impact}."
                ),
                severity=severity,
                tags=["recon", "s3", "bucket", "cloud"] + (["public-write"] if has_write else [])
                    + (["public-read"] if has_read else []),
                remediation=(
                    "Restrict bucket ACLs to private. Remove public read/write/full-control. "
                    "Enable S3 Block Public Access at the account level."
                ),
                raw={
                    "template-id": "s3scanner-bucket",
                    "bucket": bucket_name,
                    "permissions": perms,
                    "exists": exists,
                    **record,
                },
                oracle_type=OracleType.CONTRACT,
            ))
        return findings
