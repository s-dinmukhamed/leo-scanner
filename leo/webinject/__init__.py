"""SSTI / LFI injection detection with deterministic oracles (ACTIVE)."""

from __future__ import annotations

from .engine import WebInjectScanner
from .models import WebInjectConfig, WebInjectResult

__all__ = ["WebInjectScanner", "WebInjectConfig", "WebInjectResult"]
