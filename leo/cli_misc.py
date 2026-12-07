"""Cli Misc command group for the Leo CLI."""

from pathlib import Path
import yaml
from .cli import (
    _sessions_path,
)
def cmd_projects(args) -> dict:
    from .projects import ProjectRegistry

    registry = ProjectRegistry.from_yaml(Path("projects.yaml"))
    return {
        "ok": True,
        "projects": [
            {
                "name": p.name, "target": p.target,
                "hosts": p.allowlist_hosts(),
                "scanners": p.effective_scanners(),
                "gate_severity": p.gate_severity,
            }
            for p in registry.projects.values()
        ],
    }


def cmd_scanners(args) -> dict:
    from .discovery import DISCOVERY_SCANNER
    from .exposure import EXPOSURE_SCANNER
    from .jsrecon import JSRECON_SCANNER
    from .scanners import all_scanners

    scanners = [
        {
            "name": s.name, "category": s.category,
            "installed": s.is_installed(), "implemented": s.implemented,
            "binary": s.binary,
        }
        for s in all_scanners()
    ]
    scanners += [
        {"name": DISCOVERY_SCANNER, "category": "discovery", "installed": True, "implemented": True},
        {"name": JSRECON_SCANNER,   "category": "recon",     "installed": True, "implemented": True},
        {"name": EXPOSURE_SCANNER,  "category": "exposure",  "installed": True, "implemented": True},
    ]
    return {"ok": True, "scanners": scanners}


def cmd_sessions(args) -> dict:
    from .config import get_settings
    settings = get_settings()
    path = _sessions_path(settings.work_dir)
    if not path.exists():
        return {"ok": True, "sessions": {}}
    data = yaml.safe_load(path.read_text()) or {}
    sessions = data.get("sessions", {}) or {}
    safe = {
        role: {
            "privilege": s.get("privilege", 1),
            "canary_registered": bool(s.get("canary")),
            "has_cookie": bool(s.get("cookie")),
            "has_authorization": bool(s.get("authorization")),
            "imported_at": s.get("imported_at"),
        }
        for role, s in sessions.items()
    }
    return {"ok": True, "sessions": safe}

