"""JS-bundle recon: recover a SPA's real API surface and leaked secrets.

A path-fuzzer (ffuf) is blind against a SPA — every route returns the same shell.
The real endpoints live in the JavaScript bundle. This engine fetches the bundles
and statically extracts the routes the app actually calls plus any secrets shipped
to the client, turning them into findings that flow through verification and
correlation like any other.
"""

from .analyzer import JsReconAnalyzer
from .models import (
    ApiMethod, GraphQLOperation, JsArtifact, JsReconConfig, JsReconResult, JsSourceMapReference,
    JsSourceMapSource, SecretHit, SelfDocEndpoint,
)

#: Pseudo-scanner name used to request JS recon in ``start_scan``.
JSRECON_SCANNER = "jsrecon"

__all__ = [
    "JsReconAnalyzer",
    "ApiMethod",
    "GraphQLOperation",
    "JsArtifact",
    "JsReconConfig",
    "JsReconResult",
    "JsSourceMapReference",
    "JsSourceMapSource",
    "SecretHit",
    "SelfDocEndpoint",
    "JSRECON_SCANNER",
]
