"""Scanner adapters: one normalized interface (:class:`BaseScanner`) per engine."""

from .base import BaseScanner, reap_orphaned_scanners
from .registry import (
    all_scanners,
    blanket_scanner_options,
    blanket_scanners,
    get_scanner,
    scanner_names,
)

__all__ = [
    "BaseScanner",
    "all_scanners",
    "blanket_scanner_options",
    "blanket_scanners",
    "get_scanner",
    "reap_orphaned_scanners",
    "scanner_names",
]
