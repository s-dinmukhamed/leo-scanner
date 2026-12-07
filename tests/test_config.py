"""Unit tests for leo.config.Settings — CSV parsers and the exposure config builder.

Only builders whose target module exists are exercised here (exposure_config);
builders that import one of the modules missing from the repo are intentionally
left out — see docs/MISSING_MODULES.md.
"""
from __future__ import annotations

from leo.config import Settings


def test_scope_token_set_parses_csv_and_drops_empties():
    s = Settings(scope_tokens="a, b ,, c ")
    assert s.scope_token_set == {"a", "b", "c"}


def test_scope_token_set_empty_when_unset():
    assert Settings(scope_tokens="").scope_token_set == set()


def test_env_targets_parses_csv():
    s = Settings(allowed_targets_env="x.com, y.com ,")
    assert s.env_targets == ["x.com", "y.com"]


def test_exposure_config_maps_settings_fields():
    s = Settings(
        exposure_max_requests=50,
        exposure_request_timeout=3.0,
        exposure_total_timeout=20,
    )
    cfg = s.exposure_config()
    assert cfg.max_requests == 50
    assert cfg.request_timeout == 3.0
    assert cfg.total_timeout == 20
