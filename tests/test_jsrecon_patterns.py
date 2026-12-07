"""Unit tests for leo.jsrecon.patterns — secret regexes and static route extraction."""
from __future__ import annotations

from leo.jsrecon.patterns import (
    SECRET_PATTERNS,
    extract_base_url,
    extract_method_routes,
    extract_routes,
    script_srcs,
)
from leo.models import Severity

_P = {p.name: p for p in SECRET_PATTERNS}


def test_secret_pattern_names_unique():
    names = [p.name for p in SECRET_PATTERNS]
    assert len(names) == len(set(names))


def test_high_signal_secret_matches_and_severity():
    assert _P["AWS Access Key ID"].regex.search("AKIA" + "ABCDEFGHIJKLMNOP")
    assert _P["AWS Access Key ID"].severity is Severity.HIGH
    assert _P["Stripe Secret Key"].regex.search("sk_live_" + "a" * 24)
    assert _P["Stripe Secret Key"].severity is Severity.CRITICAL
    assert _P["Anthropic API Key"].regex.search("sk-ant-" + "a" * 25)
    assert _P["Anthropic API Key"].severity is Severity.CRITICAL
    assert _P["Private Key Block"].regex.search("-----BEGIN RSA PRIVATE KEY-----")


def test_public_by_design_flagged_not_alarmed():
    assert _P["Stripe Publishable Key"].public_by_design
    assert _P["Google API Key"].public_by_design
    assert not _P["Stripe Secret Key"].public_by_design


def test_legacy_openai_key_does_not_swallow_prefixed_keys():
    # sk-ant-... has dashes; the dash-free legacy sk-<48> pattern must not match it.
    assert not _P["OpenAI API Key"].regex.fullmatch("sk-ant-" + "a" * 25)


def test_no_secret_matches_benign_code():
    blob = "const greeting = 'hello world'; let n = 42;"
    assert not any(p.regex.search(blob) for p in SECRET_PATTERNS)


# --- route extraction ------------------------------------------------------


def test_extract_routes_keeps_api_paths_drops_assets():
    js = """fetch('/api/users'); const a='/app/main.js'; go('/v2/orders'); img('/logo.png');"""
    routes = extract_routes(js)
    assert "/api/users" in routes
    assert "/v2/orders" in routes
    assert "/app/main.js" not in routes   # asset suffix dropped
    assert "/logo.png" not in routes


def test_extract_base_url_accepts_api_rejects_code_host():
    assert extract_base_url('const c = { baseURL: "https://api.example.com/v2" }') == \
        "https://api.example.com/v2"
    assert extract_base_url('baseURL: "https://github.com/acme/repo"') is None
    assert extract_base_url("no base url here") is None


def test_script_srcs():
    html = '<script src="/a.js"></script><x><script  src=\'https://cdn/b.js\'></script>'
    assert script_srcs(html) == ["/a.js", "https://cdn/b.js"]


def test_extract_method_routes_attributes_http_verbs():
    js = 'axios.put("/v2/profile", d); api.get("/v2/profile");'
    out = extract_method_routes(js)
    assert out["/v2/profile"] == {"PUT", "GET"}


def test_extract_method_routes_templatizes_params():
    js = "client.delete(`${base}/users/${id}`)"
    out = extract_method_routes(js)
    assert out == {"/users/{id}": {"DELETE"}}
