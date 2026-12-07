"""leo: a pentest orchestration engine for authorized vulnerability scanning.

This package is an *orchestration* layer over existing, legal, publicly available
scanners (Nuclei, ffuf, and pluggable adapters for ZAP / Trivy). It contains no
exploit or attack logic — it only launches third-party tools against targets that
have passed the scope guard, and normalizes / correlates their output.
"""

from pathlib import Path

__version__ = "0.1.0"

# Root of the installed package, used to locate bundled data (wordlists, etc.).
PACKAGE_ROOT = Path(__file__).resolve().parent
DATA_DIR = PACKAGE_ROOT / "data"

__all__ = ["__version__", "PACKAGE_ROOT", "DATA_DIR"]
