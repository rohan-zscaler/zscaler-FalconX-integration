"""Turning Falcon indicator IDs into the entries pushed to ZIA (indicators.canonical_url).

Accept/reject expectations mirror ZIA's observed responses (scripts/FINDINGS.md):
what ZIA accepts must pass; what ZIA refuses must never be sent.
"""
import pytest

import indicators.indicators as ind


@pytest.mark.parametrize("indicator, expected", [
    # domains: host/path?query, no scheme, credentials, port or fragment, lower case
    ("url_http://evil.example.com/a/b", "evil.example.com/a/b"),
    ("url_https://Evil.Example.com/Index.HTML?uid=96", "evil.example.com/index.html?uid=96"),
    ("url_https://forms.office.com/Pages/ResponsePage.aspx?id=AbC", "forms.office.com/pages/responsepage.aspx?id=abc"),
    ("url_http://desis3x.com/?p=123", "desis3x.com/?p=123"),           # query kept: not the whole host
    ("url_http://www.wc-vps.top:59818/cx", "www.wc-vps.top/cx"),          # port no longer drops the path
    ("url_evil.example.com/redirect?u=http://x.example.com/y", "evil.example.com/redirect?u=http://x.example.com/y"),
    ("url_http://evil.ru\\@www.microsoft.com/", "evil.ru/@www.microsoft.com/"),   # browsers read \\ as /
    ("url_http://a.example.com/x/../y/./z", "a.example.com/y/z"),
    ("url_http://ab--cd.example.com/x", "ab--cd.example.com/x"),           # loose ASCII check, as before
    ("url_http://-foo.example.com/x", "-foo.example.com/x"),
    ("url_https://ukshma.org/luci/venchi/#87634598Fami", "ukshma.org/luci/venchi/"),
    ("url_https://puertomar.net/", "puertomar.net"),
    ("url_http://puertomar.net", "puertomar.net"),
    ("url_evil.example.com", "evil.example.com"),
    ("url_wss://aws.armorcast.top/", "aws.armorcast.top"),
    ("url_tcp://qyxmz7n5go.localto.net:7995", "qyxmz7n5go.localto.net"),
    ("url_http://user:pw@ui.example.com/x", "ui.example.com/x"),
    ("url_http://tdot.example.com./x", "tdot.example.com/x"),
    ("url_https://story-on.com/category/%EC%83%9D", "story-on.com/category/%ec%83%9d"),
    ("url_http://exämple.com/x", "xn--exmple-cua.com/x"),                 # IDN -> punycode, not mangled
    ("url_http://example.com/ä", "example.com/%c3%a4"),
    # domain indicators (type = domain): the bare host, with the same rules as a URL's host
    ("domain_evil.example.com", "evil.example.com"),
    ("domain_EVIL.Example.COM", "evil.example.com"),
    ("domain_evil.example.com.", "evil.example.com"),
    ("domain_evil.example.com:8443", "evil.example.com"),
    ("domain_user@evil.example.com", "evil.example.com"),
    ("domain_exämple.com", "xn--exmple-cua.com"),
    ("domain_xn--exmple-cua.com", "xn--exmple-cua.com"),
    ("domain_199.187.25.100", "199.187.25.100"),
    ("domain_evil.example.com/a", "evil.example.com/a"),               # a path, if Falcon ever sends one
    ("domain_evil.example.com?x=1", "evil.example.com/?x=1"),
    # IP literals: the bare IP, which blocks the whole server
    ("url_http://199.187.25.100:52660/?a=a64&h=199.187.25.100&t=ws_&p=52660", "199.187.25.100"),
    ("url_mtls://209.25.143.16:24947", "209.25.143.16"),
    ("url_http://172.5.1.1/x", "172.5.1.1"),                              # outside RFC 1918
    # HTML character references are decoded (issue #44)
    ("url_http://evil.example.com/a&#x2F;b", "evil.example.com/a/b"),
    ("url_http://evil.example.com/a&#47b/c", "evil.example.com/a/b/c"),
    # forms ZIA accepts must not be filtered out
    ("url_http://evil.example.com/on/onclick=1", "evil.example.com/on/onclick=1"),
    ("url_http://evil.example.com/a;b=1", "evil.example.com/a;b=1"),
    ("url_http://evil.example.com/?a=1&b=2%3bc", "evil.example.com/?a=1&b=2%3bc"),   # %3b after no name
    ("url_http://evil.example.com/?a=1&act%3bb", "evil.example.com/?a=1&act%3bb"),   # not an HTML entity
    ("url_http://evil.example.com/?a=1&lt%3db", "evil.example.com/?a=1&lt%3db"),     # only %3b reads as ";"
    # percent-encoded the way a browser sends them (ZIA accepts %3Cb%3E)
    ("url_http://evil.example.com/a&lt;b&gt;", "evil.example.com/a%3cb%3e"),
    ("url_http://evil.example.com/<b> x", "evil.example.com/%3cb%3e%20x"),
    ("url_http://evil.example.com/a\\b", "evil.example.com/a/b"),   # browsers read \\ as /
    # what a browser requests: these are the same request as the plain form
    ("url_http:evil.example.com/x", "evil.example.com/x"),
    ("url_http:///evil.example.com/x", "evil.example.com/x"),
    ("url_http:\\\\evil.example.com/x", "evil.example.com/x"),
    ("url_http://evil.example.com/pa\tth\n", "evil.example.com/path"),   # tab and newline removed
    ("url_http://evil.example.com\n/x", "evil.example.com/x"),
    ("url_http://evil.example.com?id=1", "evil.example.com/?id=1"),      # host?q is host/?q
    ("url_http://evil.example.com/a/%2e%2e/b", "evil.example.com/b"),
    ("url_http://evil.example.com/a/x/%2E/../b", "evil.example.com/a/b"),
    ("url_http://evil.example.com/a\\b?u=c\\d", "evil.example.com/a/b?u=c%5cd"),   # \\ in a query is kept
    ("url_http://evil.example.com/?a='x'", "evil.example.com/?a=%27x%27"),
    ("url_http://evil.example.com/?a=%27x%27", "evil.example.com/?a=%27x%27"),
    # non-ASCII hosts go through IDNA, then the same checks as any host
    ("url_http://\uff11.\uff12.\uff13.\uff14/x", "1.2.3.4"),                # fullwidth digits
    ("url_http://evil.com\uff0e/x", "evil.com/x"),                          # fullwidth trailing dot
])
def test_canonical_form(indicator, expected):
    assert ind.canonical_url(indicator) == (expected, None)


@pytest.mark.parametrize("entry", [
    "evil.example.com/a/b", "evil.example.com/index.html?uid=96", "desis3x.com/?p=123",
    "evil.example.com/redirect?u=http://x.example.com/y", "story-on.com/category/%ec%83%9d",
    "xn--exmple-cua.com/x", "199.187.25.100", "evil.example.com/a%3cb%3e", "evil.example.com/?a=%27x%27",
    "evil.example.com/a/b?u=c%5cd", "evil.example.com/on/onclick=1", "puertomar.net",
])
def test_canonical_entries_are_stable(entry):
    # The category is compared with the feed as exact strings: an entry that
    # canonicalized differently next time would be removed and re-added every run.
    for indicator in (f"url_{entry}", f"url_http://{entry}", f"url_https://{entry}"):
        assert ind.canonical_url(indicator) == (entry, None), indicator


@pytest.mark.parametrize("indicator, reason", [
    ("url_http://10.1.2.3/x", "not a public IP"),
    ("url_http://172.16.9.9/x", "not a public IP"),
    ("url_http://192.168.0.9/x", "not a public IP"),
    ("url_http://127.0.0.1:8080/x", "not a public IP"),
    ("url_http://100.64.1.1/x", "not a public IP"),
    ("url_http://224.0.0.1/x", "not a public IP"),
    ("url_http://[2001:db8::1]/x", "IPv6"),
    ("url_http://bad-/x", "invalid hostname"),
    ("url_http://010.1.1.10/x", "ambiguous numeric host"),
    ("url_http://1.2.3.04/x", "ambiguous numeric host"),
    ("url_http://x.example.com/&#xD800;", "unparseable"),
    ("url_http://a..b/x", "invalid hostname"),
    ("url_http://localhost/x", "invalid hostname"),
    ("url_http://evil.exa_mple.com/x", "invalid hostname"),            # the whole host is checked
    ("url_file:///C:/x", "file indicator"),
    ("domain_10.1.2.3", "not a public IP"),
    ("domain_my_host.example.com", "invalid hostname"),                # "_" is outside the host check
    ("domain_localhost", "invalid hostname"),
    ("domain_evil.123", "ambiguous numeric host"),
    ("domain_", "no host"),
    ("url_http://evil.example.com/a&amp;amp;b", "HTML content"),       # still a reference after one decode
    # ...also with its ";" percent-encoded, which ZIA reads as ";" (refused live, 2026-12-09)
    ("url_https://evil.example.com/x/?utm_source=n&amp;amp%3bamp%3butm_medium=email", "HTML content"),
    ("url_https://evil.example.com/x/?a=1&amp%3Bb=2", "HTML content"),
    ("url_http://evil.example.com/?a=1&lt%3bb", "HTML content"),
    ("url_http://evil.example.com/onerror=1/x", "firewall"),
    ("url_http://evil.example.com/%3Cscript%3E", "firewall"),
    ("url_http://evil.example.com/" + "a" * 1100, "longer than 1024"),
    # a scheme without "//" names no web host (mailto:x@gmail.com is not gmail.com)
    ("url_mailto:phish@gmail.com", "not a web URL"),
    ("url_mailto:billing@outlook.com?subject=invoice", "not a web URL"),
    ("url_sip:user@evil-voip.example.com", "not a web URL"),
    # non-ASCII forms of private IPs and bare TLDs get the same checks as ASCII ones
    ("url_http://\uff11\uff10.\uff10.\uff10.\uff11/x", "not a public IP"),
    ("url_http://10.0.0.1\u00ad/x", "not a public IP"),                     # soft hyphen
    ("url_http://\uff43\uff4f\uff4d/", "invalid hostname"),
    ("url_http://\u00e4/x", "invalid hostname"),                             # one label
    ("url_http://10.0.0.1&NewLine;/x", "not a public IP"),
    # other IPv4 forms a browser accepts are not pushed as hostnames
    ("url_http://0xa.1.2.3/x", "ambiguous numeric host"),
    ("url_http://0x08.0x08.0x08.0x08/x", "ambiguous numeric host"),
    ("url_http://1.0x2.3.4/", "ambiguous numeric host"),
    ("url_http://evil.123/x", "ambiguous numeric host"),
    # firewall triggers also when percent-encoded
    ("url_http://evil.example.com/%3c%73cript", "firewall"),
    ("url_http://evil.example.com/?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", "firewall"),
    ("url_http://evil.example.com/?x=javascript%3aalert(1)", "firewall"),
])
def test_not_pushed(indicator, reason):
    entry, why = ind.canonical_url(indicator)
    assert entry is None and reason in why, why


def test_variants_of_one_threat_collapse_to_one_entry_in_feed_order(rejected_log):
    ids = [
        "url_http://evil.example.com/a",
        "url_http://210.16.67.181:8080/?a=l64&h=210.16.67.181",
        "url_https://EVIL.example.com/a#frag",
        "url_http://210.16.67.181:8443/?a=a64",
        "url_http://10.0.0.1/x",
        "url_http://other.example.com/",
    ]
    prepared, n_rejected = ind.prepare_indicators(ids)
    assert prepared == ["evil.example.com/a", "210.16.67.181", "other.example.com"]
    assert n_rejected == 1
    assert "not pushed: not a public IP address" in rejected_log()


def test_a_url_and_a_domain_indicator_for_one_host_become_one_entry(rejected_log):
    # Both types give the same entry, so a feed with both pushes the host once.
    ids = ["url_http://evil.example.com/", "domain_evil.example.com", "domain_EVIL.example.com.",
           "domain_my_host.example.com"]
    prepared, n_rejected = ind.prepare_indicators(ids)
    assert prepared == ["evil.example.com"] and n_rejected == 1
    assert "not pushed: invalid hostname" in rejected_log()


def test_a_percent_encoded_semicolon_counts_in_either_case():
    # Entries reach the check lower-cased; the check doesn't rely on that.
    assert ind.zia_rejection("evil.example.com/?a=1&amp%3Bb=2") == "HTML content"
    assert ind.zia_rejection("evil.example.com/?a=1&amp%3bb=2") == "HTML content"
    assert ind.zia_rejection("evil.example.com/?a=1&b=2%3B") is None
