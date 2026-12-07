"""clairvoyance adapter -- GraphQL schema recovery when introspection is disabled.

Recovers fields, types, queries and mutations via wordlist-based probing against
a GraphQL endpoint that has introspection turned off.  The recovered schema feeds
the GraphQL BOLA / BFLA hunt stages with concrete type and field names that
``get_js_recon`` alone may miss.

Homepage: https://github.com/nikitastupin/clairvoyance
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class ClairvoyanceScanner(BaseScanner):
    """GraphQL schema recovery via wordlist probing."""

    name = "clairvoyance"
    category = "recon"
    binary = "clairvoyance"
    install_hint = "Install with: pip install clairvoyance"
    default_timeout = 600
    # Needs an explicit GraphQL endpoint URL -- the blanket set cannot derive one.
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Probe a GraphQL endpoint to recover its schema.

        Options:
          * ``wordlist``: path to a custom field-name wordlist
          * ``threads``: concurrent workers (default 8)
        """
        cmd = [
            self.binary,
            "-o", str(output_path),
        ]
        if options.get("wordlist"):
            cmd += ["-w", str(options["wordlist"])]
        threads = options.get("threads")
        if threads:
            cmd += ["-c", str(threads)]
        cmd.append(target)
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse the recovered JSON schema file.

        Emits one INFO finding summarising the recovered types, fields, queries
        and mutations, with the full schema stashed in ``raw["schema"]``.
        """
        if not raw.strip():
            return []
        try:
            schema = json.loads(raw)
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        if not isinstance(schema, dict):
            return []

        # Count schema elements for the summary.
        data = schema.get("data") or schema
        schema_obj = data.get("__schema") or data
        types = schema_obj.get("types") or []
        if not isinstance(types, list):
            types = []

        n_types = len(types)
        n_fields = sum(
            len(t.get("fields") or []) for t in types if isinstance(t, dict)
        )
        queries: list[str] = []
        mutations: list[str] = []
        for t in types:
            if not isinstance(t, dict):
                continue
            tname = t.get("name") or ""
            fields = t.get("fields") or []
            if not isinstance(fields, list):
                continue
            if tname in ("Query", "RootQuery"):
                queries = [f.get("name", "") for f in fields if isinstance(f, dict)]
            elif tname in ("Mutation", "RootMutation"):
                mutations = [f.get("name", "") for f in fields if isinstance(f, dict)]

        summary_parts = [f"{n_types} types", f"{n_fields} fields"]
        if queries:
            summary_parts.append(f"{len(queries)} queries")
        if mutations:
            summary_parts.append(f"{len(mutations)} mutations")
        summary = ", ".join(summary_parts)

        return [Finding(
            scanner=self.name, category=self.category,
            target=target, endpoint=target,
            name=f"GraphQL schema recovered ({summary})",
            description=(
                f"clairvoyance recovered a GraphQL schema from {target} with "
                f"introspection disabled: {summary}."
                + (f" Queries: {', '.join(queries[:15])}." if queries else "")
                + (f" Mutations: {', '.join(mutations[:15])}." if mutations else "")
            ),
            severity=Severity.INFO,
            tags=["recon", "graphql", "schema-recovery"],
            remediation=(
                "Review the exposed schema for sensitive queries and mutations; "
                "feed recovered field names into the GraphQL BOLA / BFLA hunt."
            ),
            raw={
                "template-id": "clairvoyance-schema",
                "n_types": n_types,
                "n_fields": n_fields,
                "queries": queries,
                "mutations": mutations,
                "schema": schema,
            },
            oracle_type=OracleType.CONTRACT,
        )]
