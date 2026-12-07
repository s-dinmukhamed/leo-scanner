"""SSRF → cloud-metadata engine."""

from .engine import SsrfMetadataScanner, url_param_candidates
from .models import SsrfConfig, SsrfMetadataResult

SSRF_METADATA_SCANNER = "ssrf_metadata"

__all__ = [
    "SsrfMetadataScanner",
    "url_param_candidates",
    "SsrfConfig",
    "SsrfMetadataResult",
    "SSRF_METADATA_SCANNER",
]
