"""Mass-assignment on update endpoints (privilege escalation via PATCH/PUT)."""

from .engine import MassAssignScanner
from .models import MassAssignConfig, MassAssignResult

MASSASSIGN_SCANNER = "massassign"

__all__ = ["MassAssignScanner", "MassAssignConfig", "MassAssignResult", "MASSASSIGN_SCANNER"]
