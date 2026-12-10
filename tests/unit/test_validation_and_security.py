"""Unit tests for CSV validation, URL normalisation, SSRF security policy, and redaction."""

from __future__ import annotations

from pathlib import Path

import pytest

from consentwatch.browser.cookies import classify_cookie_party, diff_cookie_snapshots
from consentwatch.models import CookieParty, CookieRecord, InconclusiveReason, ScenarioType
from consentwatch.security.logging_utils import scrub_secrets
from consentwatch.security.network_policy import NetworkSecurityPolicy
from consentwatch.security.redaction import (
    csv_safe_cell,
    pseudonymise_website_id,
    redact_cookie_value,
    safe_filename,
    safe_resolve_under,
    sanitise_url,
)
from consentwatch.validation.csv_loader import (
    extract_registrable_domain,
    load_websites_from_csv,
    load_websites_from_csv_text,
    normalise_url,
)

pytestmark = pytest.mark.unit


def test_url_normalisation_and_schemes() -> None:
    url, host = normalise_url("Example.CO.UK")
    assert url == "https://example.co.uk/"
    assert host == "example.co.uk"

    url2, _ = normalise_url("https://Shop.Example.co.uk:443/products?a=1#frag")
    assert url2 == "https://shop.example.co.uk/products?a=1"

    url3, _ = normalise_url("http://example.org:80/about")
    assert url3 == "http://example.org/about"

    for bad in (
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com",
        "https://user:pass@example.com",
    ):
        with pytest.raises(ValueError):
            normalise_url(bad)


def test_network_security_policy_blocks_private_and_local_targets() -> None:
    policy = NetworkSecurityPolicy(allow_private_targets=False, resolve_dns=False)
    blocked_urls = [
        "http://localhost/admin",
        "http://127.0.0.1:8000/",
        "http://[::1]/",
        "http://10.0.0.5/",
        "http://172.16.0.1/",
        "http://192.168.1.10/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
        "http://intranet.local/",
        "http://router/",
        "file:///C:/Windows/win.ini",
    ]
    for url in blocked_urls:
        res = policy.validate_url_static(url)
        assert not res.allowed, f"Expected {url} to be blocked"

    ok = policy.validate_url_static("https://www.bbc.co.uk/")
    assert ok.allowed


def test_csv_loader_utf8_bom_duplicates_and_invalid_rows(tmp_path: Path) -> None:
    csv_path = tmp_path / "sites.csv"
    content = (
        "\ufeffwebsite_id,url,notes\n"
        "uk_one,example.co.uk,First valid site\n"
        ",https://example.co.uk/,Duplicate normalised URL\n"
        "bad_local,http://127.0.0.1:8080,SSRF local target\n"
        "bad_scheme,javascript:alert(1),Unsupported scheme\n"
        "uk_two,https://www.example.org/test,Second valid site\n"
    )
    csv_path.write_text(content, encoding="utf-8")

    policy = NetworkSecurityPolicy(allow_private_targets=False, resolve_dns=False)
    res = load_websites_from_csv(csv_path, policy)

    assert res.total_rows == 5
    assert [w.website_id for w in res.valid_websites] == ["uk_one", "uk_two"]
    assert res.valid_websites[0].normalised_url == "https://example.co.uk/"
    assert res.valid_websites[0].registrable_domain == "example.co.uk"
    assert len(res.duplicate_rows) == 1
    assert len(res.invalid_rows) == 2
    reasons = {r.reason for r in res.invalid_rows}
    assert InconclusiveReason.NETWORK_POLICY_BLOCKED in reasons
    assert InconclusiveReason.INVALID_URL in reasons


def test_csv_loader_preserves_order_and_generates_stable_ids() -> None:
    policy = NetworkSecurityPolicy(allow_private_targets=False, resolve_dns=False)
    csv_text = "url\nalpha.co.uk\nbeta.co.uk\n"
    r1 = load_websites_from_csv_text(csv_text, "mem", policy)
    r2 = load_websites_from_csv_text(csv_text, "mem", policy)
    assert [w.website_id for w in r1.valid_websites] == [w.website_id for w in r2.valid_websites]
    assert r1.valid_websites[0].registrable_domain == "alpha.co.uk"
    assert r1.valid_websites[1].registrable_domain == "beta.co.uk"


def test_public_suffix_cookie_party_classification() -> None:
    assert extract_registrable_domain("shop.retailer.co.uk") == "retailer.co.uk"
    assert classify_cookie_party(".retailer.co.uk", "retailer.co.uk") == CookieParty.FIRST_PARTY
    assert classify_cookie_party("cdn.retailer.co.uk", "retailer.co.uk") == CookieParty.FIRST_PARTY
    assert classify_cookie_party(".other.co.uk", "retailer.co.uk") == CookieParty.THIRD_PARTY
    assert classify_cookie_party(".doubleclick.net", "retailer.co.uk") == CookieParty.THIRD_PARTY


def test_cookie_redaction_and_diff() -> None:
    redacted, raw_len, prefix = redact_cookie_value("super_secret_session_jwt_12345", enabled=True)
    assert "super_secret" not in redacted
    assert redacted.startswith("[REDACTED:len=30,sha256=")
    assert raw_len == 30
    assert prefix is not None and len(prefix) == 10

    c1 = CookieRecord(
        run_id="r1",
        website_id="w1",
        scenario=ScenarioType.REJECT,
        snapshot_label="pre",
        name="a",
        value_redacted="[REDACTED]",
        value_length=5,
        value_sha256_prefix="aaa",
        domain="example.co.uk",
        path="/",
        is_session=True,
        secure=True,
        http_only=True,
    )
    c2 = c1.model_copy(update={"name": "b", "value_sha256_prefix": "bbb"})
    c1_changed = c1.model_copy(update={"value_sha256_prefix": "zzz", "snapshot_label": "final"})
    c3 = c1.model_copy(update={"name": "c", "snapshot_label": "final"})

    diff = diff_cookie_snapshots([c1, c2], [c1_changed, c3])
    assert diff.added == ["c@example.co.uk/"]
    assert diff.removed == ["b@example.co.uk/"]
    assert diff.changed == ["a@example.co.uk/"]


def test_url_sanitisation_preserves_consent_params_and_redacts_secrets() -> None:
    raw = (
        "https://region1.google-analytics.com/g/collect?"
        "v=2&tid=G-ABC123&en=page_view&gcs=G100&gcd=13p3p3p2p5"
        "&email=alice@example.com&token=secret123&gclid=EAIaIQobChMI&custom_pii=john"
    )
    clean = sanitise_url(raw)
    assert "tid=G-ABC123" in clean
    assert "en=page_view" in clean
    assert "gcs=G100" in clean
    assert "gcd=13p3p3p2p5" in clean
    assert "alice@example.com" not in clean
    assert "secret123" not in clean
    assert "EAIaIQobChMI" not in clean
    assert "john" not in clean


def test_csv_formula_injection_protection_and_path_traversal(tmp_path: Path) -> None:
    assert csv_safe_cell("=CMD|' /C calc'!A0").startswith("'=")
    assert csv_safe_cell("+1+1").startswith("'+")
    assert csv_safe_cell("@SUM(A1:A2)").startswith("'@")
    assert csv_safe_cell('-HYPERLINK("http://evil")').startswith("'-")
    assert csv_safe_cell("-42") == "-42"
    assert csv_safe_cell("normal text") == "normal text"

    assert safe_filename("../../etc/passwd") == "etc_passwd"
    with pytest.raises(ValueError):
        safe_resolve_under(tmp_path, "../escape.txt")
    resolved = safe_resolve_under(tmp_path, "sub/file.csv")
    assert tmp_path.resolve() in resolved.parents


def test_pseudonymisation_and_log_secret_scrubbing() -> None:
    p1 = pseudonymise_website_id("site_1", "https://example.co.uk/", "salt-secret")
    p2 = pseudonymise_website_id("site_1", "https://example.co.uk/", "salt-secret")
    p3 = pseudonymise_website_id("site_1", "https://example.co.uk/", "different-salt")
    assert p1 == p2
    assert p1 != p3
    assert p1.startswith("ANON_")

    scrubbed = scrub_secrets(
        "Connecting via http://proxyuser:TopSecretPass99@uk.proxy.local:8080",
        extra_secrets=("TopSecretPass99",),
    )
    assert "TopSecretPass99" not in scrubbed
    assert "proxyuser" not in scrubbed
