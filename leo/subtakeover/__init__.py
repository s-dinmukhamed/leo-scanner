"""Subdomain-takeover detection — unauthenticated, WAF-immune critical finder."""

from __future__ import annotations

from .engine import SubdomainTakeoverScanner
from .fingerprints import FINGERPRINTS, match_fingerprint
from .models import Fingerprint, TakeoverConfig, TakeoverResult, TakeoverVerdict
from .resolver import DnsResolver, LiveDnsResolver, MockDnsResolver

__all__ = [
    "SubdomainTakeoverScanner",
    "FINGERPRINTS",
    "match_fingerprint",
    "Fingerprint",
    "TakeoverConfig",
    "TakeoverResult",
    "TakeoverVerdict",
    "DnsResolver",
    "LiveDnsResolver",
    "MockDnsResolver",
]
