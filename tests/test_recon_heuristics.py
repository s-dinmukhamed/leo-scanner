"""Unit tests for pure recon heuristics: host scoring (fan-out guardrail) and
CAPTCHA-widget detection.
"""
from __future__ import annotations

from leo.hostscore import rank_hosts, score_host
from leo.wafdetect import detect_captcha_widget, random_realistic_ua


# --- hostscore -------------------------------------------------------------


def test_score_host_bare_ip_bumped():
    assert score_host("10.20.30.40") >= 6


def test_score_host_boring_cdn_is_zero():
    assert score_host("cdn1-assets.example.com") == 0
    assert score_host("static.example.com") == 0


def test_score_host_nonprod_and_highvalue():
    assert score_host("staging.example.com") >= 6     # non-prod label
    assert score_host("grafana.example.com") >= 5      # high-value keyword


def test_score_host_sibling_bump_over_apex():
    apex = "example.com"
    assert score_host("example.com", apex=apex) == 0           # apex itself: no bump
    assert score_host("blog.example.com", apex=apex) == 1      # plain sibling: +1 only


def test_score_host_is_deterministic():
    assert score_host("api.example.com") == score_host("api.example.com")


def test_rank_hosts_sorts_desc_drops_zero_and_limits():
    hosts = ["example.com", "static.example.com", "grafana.example.com",
             "api.example.com", "grafana.example.com"]  # dup grafana
    ranked = rank_hosts(hosts, apex="example.com")
    assert "static.example.com" not in ranked          # boring dropped
    assert "example.com" not in ranked                 # apex scores 0, dropped
    assert ranked[0] == "grafana.example.com"          # highest score first
    assert ranked.count("grafana.example.com") == 1    # deduped
    assert rank_hosts(hosts, apex="example.com", limit=1) == ["grafana.example.com"]


# --- captcha widget detection ---------------------------------------------


def test_detect_captcha_widget_providers():
    assert detect_captcha_widget("<div class='cf-turnstile' data-sitekey='x'></div>") == "turnstile"
    assert detect_captcha_widget("<div class='g-recaptcha'></div>") == "recaptcha"
    assert detect_captcha_widget('<script src="js.hcaptcha.com/1/api.js"></script>') == "hcaptcha"


def test_detect_captcha_widget_negatives():
    assert detect_captcha_widget("") == ""
    assert detect_captcha_widget("<html><body>hi</body></html>") == ""
    # data-sitekey alone is ambiguous and must not confirm a provider
    assert detect_captcha_widget("<div data-sitekey='x'></div>") == ""


def test_random_realistic_ua():
    ua = random_realistic_ua()
    assert isinstance(ua, str) and ua
    assert "Mozilla" in ua
