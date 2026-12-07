"""Preparing Falcon indicator IDs for ZIA (indicators.prepare_indicators).

The accept/reject expectations mirror ZIA's observed responses (scripts/FINDINGS.md,
probes of 2026-12-07): what ZIA accepts must pass, what ZIA refuses must not be sent.
"""
import pytest

import indicators.indicators as ind


def prepared(indicator):
    out, rejected = ind.filter([], {}, indicator)
    return out[0] if out else None, rejected


@pytest.mark.parametrize("indicator, expected", [
    ("url_http://evil.example.com/a/b", "evil.example.com/a/b"),
    ("url_https://evil.example.com/index.html?uid=96", "evil.example.com/index.html?uid=96"),
    ("url_evil.example.com", "evil.example.com"),
    ("url_http://evil.example.com/a?x=1&y=2&z=3", "evil.example.com/a?x=1&y=2&z=3"),
    # ZIA accepts these (probed); they must not be filtered out
    ("url_http://evil.example.com/?onclick=1", "evil.example.com/?onclick=1"),
    ("url_http://evil.example.com/?onmouseover=1", "evil.example.com/?onmouseover=1"),
    ("url_http://evil.example.com/?once=1", "evil.example.com/?once=1"),
    ("url_http://evil.example.com/?mod&act;id=3", "evil.example.com/?mod&act;id=3"),
    ("url_http://evil.example.com/?a=1&b=2;c=3", "evil.example.com/?a=1&b=2;c=3"),
    ("url_http://evil.example.com/?a=1&region=2", "evil.example.com/?a=1&region=2"),  # not ®ion
    ("url_http://evil.example.com/%3Cb%3E", "evil.example.com/%3Cb%3E"),
    # outside RFC 1918: the old "172." / "192." / "10." prefix test dropped these
    ("url_http://172.5.1.1/x", "172.5.1.1/x"),
    ("url_http://192.1.2.10/x", "192.1.2.10/x"),
    ("url_http://10.example.com/x", "10.example.com/x"),
])
def test_accepted(indicator, expected):
    assert prepared(indicator) == (expected, {})


@pytest.mark.parametrize("indicator, expected", [
    ("url_http://evil.example.com/a?b=1&amp;c=2", "evil.example.com/a?b=1&c=2"),
    ("url_http://evil.example.com/a&#x2F;b", "evil.example.com/a/b"),
    ("url_http://evil.example.com/a&#47;b", "evil.example.com/a/b"),
    ("url_http://evil.example.com/a&#47b", "evil.example.com/a/b"),
])
def test_html_character_references_are_decoded_not_dropped(indicator, expected):
    assert prepared(indicator) == (expected, {})


@pytest.mark.parametrize("indicator, reason", [
    ("url_http://evil.example.com/a&lt;b&gt;", "HTML content"),         # decodes to <b>
    ("url_http://evil.example.com/<b>", "HTML content"),
    ("url_http://evil.example.com/?onerror=1", "firewall"),
    ("url_http://evil.example.com/?onload=cb", "firewall"),
    ("url_http://evil.example.com/?onfocus=1", "firewall"),
    ("url_http://evil.example.com/%3Cscript%3E", "firewall"),
    ("url_http://evil.example.com/a\\b", "backslash"),
    ("url_http://evil.example.com/" + "a" * 1100, "longer than 1024"),
])
def test_what_zia_refuses_is_not_sent(indicator, reason):
    out, rejected = prepared(indicator)
    assert out is None
    assert any(reason in r for r in rejected), rejected


@pytest.mark.parametrize("indicator", [
    "url_http://10.1.2.3/x", "url_http://172.16.9.9/x", "url_http://192.168.1.1/x",
    "url_http://10.0.0.5?x=1", "url_http://192.168.0.9/x#frag",
])
def test_rfc_1918_rejected(indicator):
    out, rejected = prepared(indicator)
    assert out is None and "private (RFC 1918) address" in rejected


def test_non_ascii_is_rejected_not_mangled():
    out, rejected = prepared("url_http://exämple.com/x")
    assert out is None
    assert rejected == {"non-ASCII characters": ["exämple.com/x"]}


def test_double_encoded_reference_is_still_refused():
    out, rejected = prepared("url_http://evil.example.com/a?b=1&amp;amp;c=2")
    assert out is None and any("HTML content" in r for r in rejected)


def test_a_decoded_reference_that_is_not_ascii_is_rejected():
    out, rejected = prepared("url_http://evil.example.com/a?x=1&copy;2")
    assert out is None and "non-ASCII characters" in rejected


def test_rejected_log_keeps_every_reason(rejected_log):
    ind.prepare_indicators(["url_http://10.0.0.1/x", "url_http://evil.example.com/<b>", "url_http://exämple.com/"])
    text = rejected_log()
    assert "private (RFC 1918) address" in text
    assert "HTML content" in text
    assert "non-ASCII characters" in text
    assert text.count("\n") == 3
