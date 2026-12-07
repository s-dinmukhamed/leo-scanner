"""CORS misconfiguration detection — unauthenticated, deterministic."""

from __future__ import annotations

from .engine import CorsScanner
from .models import CorsConfig, CorsResult, CorsVerdict

__all__ = ["CorsScanner", "CorsConfig", "CorsResult", "CorsVerdict"]
