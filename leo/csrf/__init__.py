"""Application-wide CSRF posture engine (cookie-auth without SameSite / token)."""

from .engine import CsrfScanner
from .models import CsrfConfig, CsrfResult

CSRF_SCANNER = "csrf"

__all__ = ["CsrfScanner", "CsrfConfig", "CsrfResult", "CSRF_SCANNER"]
