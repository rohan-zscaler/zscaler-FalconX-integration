"""
indicators.py
Includes methods for pulling and formatting Falcon Indicators
"""
import configparser
import html.entities
import ipaddress

import idna
import requests
import logging
import re
import os
from auth.auth import cs_auth, http_settings
from util.util import log_http_error, wait_before_retry
from util.util import write_rejected
from util.util import ConfigError, whole_number

import datetime
import urllib.parse
config = configparser.ConfigParser(interpolation=None)
config.read('config.ini')
cs_config = config['CROWDSTRIKE']
cs_base_url = str(cs_config['base_url'])
# The Falcon indicator types to pull ([CROWDSTRIKE] type): url, domain, or both.
INDICATOR_TYPES = ("url", "domain")


def indicator_types(raw):
    """[CROWDSTRIKE] type as a tuple of indicator types, in INDICATOR_TYPES order.

    raw - the setting's value: one type, or several separated by commas (url,domain);
          missing or blank means url
    raises: ConfigError naming the setting, for a type the bridge can't push
    """
    names = {t.strip().lower() for t in str(raw or "").split(",") if t.strip()} or {"url"}
    unknown = sorted(names - set(INDICATOR_TYPES))
    if unknown:
        raise ConfigError("config.ini [CROWDSTRIKE] type must be url, domain or url,domain")
    return tuple(t for t in INDICATOR_TYPES if t in names)


def type_filter(types):
    """The FQL for the types: type:'url' for one type, type:['url','domain'] for several.

    One query returns both types newest first, and Next-Page keeps the list (tested live).
    """
    if len(types) == 1:
        return f"type:'{types[0]}'"
    return "type:[" + ",".join(f"'{t}'" for t in types) + "]"


cs_indicator_types = indicator_types(cs_config.get('type'))
limit = min(whole_number(cs_config, 'limit', 'CROWDSTRIKE'), 275000)
dir = os.path.dirname(os.path.realpath(__file__))

# Indicators are pushed in one canonical form, so that the same threat is never
# stored twice and the diff against the category is exact:
# - an IP-literal indicator becomes the bare IP, meant to block that server on
#   every port and path (ip/path variants of a C2 server were separate entries);
# - a URL indicator becomes host/path?query, without scheme, credentials, port
#   or fragment. The query is kept: without it, one indicator on a shared service
#   (forms.office.com/...?id=X) would block the whole service;
# - a domain indicator (type = domain) becomes its bare host, which doesn't cover
#   its subdomains;
# - everything lower case, as ZIA's URL format guidelines require.
# How ZIA matches these against traffic (case in paths, queries, a bare IP across
# ports) can't be checked through its API and has not been verified.
# IPs that are not publicly routable (RFC 1918, loopback, link-local, carrier-grade
# NAT, documentation and reserved ranges, multicast) are dropped.
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
# Browsers ignore any number of "/" and "\" after these schemes (http:host,
# http:///host and http:\\host all request host).
SPECIAL_SCHEME_RE = re.compile(r"^(?:https?|wss?|ftp):[/\\]*", re.IGNORECASE)
# A scheme without "//" (mailto:, sip:, data:) names no web host: in
# mailto:x@gmail.com the "host" would be gmail.com. host:port is not a scheme.
OTHER_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*:(?![0-9]*(?:[/?#\\]|$))", re.IGNORECASE)
# Removed anywhere in the URL, as browsers do (WHATWG URL standard).
TAB_OR_NEWLINE_RE = re.compile(r"[\t\n\r]")
C0_AND_SPACE = "".join(map(chr, range(0x21)))
# ASCII hostnames are checked as loosely as before (labels of letters, digits and
# hyphens, at least one dot, not ending in "-"). Non-ASCII ones are converted
# with IDNA first and then checked the same way.
ASCII_HOST_RE = re.compile(r"(?=.{1,253}\Z)[a-z0-9-]+(\.[a-z0-9-]+)+")
# A host whose last label is a number is an IPv4 address to a browser (WHATWG):
# 0x7f.1, 010.1.1.10 and 1.2.3.04 all are. Only plain dotted quads are pushed.
NUMERIC_LABEL_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")
# Characters left as they are in a path or query; anything else (non-ASCII,
# spaces, "<", and some that browsers leave alone, such as "[" and "|") is
# percent-encoded. "'" is encoded in a query, as browsers do.
PATH_SAFE = "/%:@!$&'()*+,;=-._~"
QUERY_SAFE = PATH_SAFE.replace("'", "") + "?"
# The rules below match what ZIA's urlCategories API was observed to refuse in
# live probes (December 2026). A URL that ZIA refuses fails the whole PUT it
# travels in, and some refusals don't say which URL caused them.
#
# Character references that ZIA answers with 400 "URLs must not contain HTML
# content": numeric ones with or without the ";" (&#47; and &#47b were both
# refused) and named HTML entities with the ";" (&amp; &lt; &copy;). A ";"-ended
# name that isn't an HTML entity (&act;) was accepted, and so were plain "&"
# separators. These references are decoded (issue #44) rather than the URL
# dropped. html.unescape() is not used because it also decodes legacy names
# without a ";", which would turn ?a=1&region=2 into ?a=1(R)ion=2.
CHAR_REF_RE = re.compile(r"&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[A-Za-z][A-Za-z0-9]*;)")
# ZIA reads a percent-encoded ";" as ";" before that check: &amp%3b was refused as
# HTML content (11 Falcon URLs escaped over and over, ?a=1&amp%3bamp%3bb=2, in the
# scale test on 2026-12-09).
ENCODED_SEMICOLON_RE = re.compile(r"%3b", re.IGNORECASE)
# ZIA rejects custom URLs longer than this.
ZIA_MAX_URL_LENGTH = 1024
# Content that a firewall in front of the ZIA API answered with 406 "Request
# Rejected" in probes: <script, %3Cscript, javascript:, onerror=, onload=,
# onfocus=. (onclick=, onmouseover=, onsubmit= and onabort= were accepted.)
# These URLs are never sent, so retries can't keep tripping the firewall.
WAF_TRIGGER_RE = re.compile(r"<script|%3cscript|javascript:|\bon(error|load|focus)\s*=", re.IGNORECASE)


def refresh_token():
    """Refreshes Falcon API Auth Token
    returns: Falcon API Auth token
    """
    return cs_auth()



def request(headers, api_url, deleted):
    """Helper function for get_indicators that makes the HTTP request
    headers - HTTP response headers from Falcon API
    api_url - Falcon API URL
    deleted - boolean for deleted or new indicators
    returns: Falcon API HTTP response
    """
    logging.info(f"[Falcon API] Getting {'deleted' if deleted else 'new'} Indicators")
    response = requests.get(url=api_url, headers=headers, timeout=http_settings.timeout)
    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Falcon API] Error getting Indicators: {err}")
        log_http_error(response)
        raise
    return response

def get_indicators(falcon, deleted):
    """Pulls the high-confidence indicator IDs from Falcon (see get_all_indicators)
    falcon - authenticated Falcon API client
    deleted - boolean for deleted or new indicators (unused: new indicators are pulled)
    returns: (indicator IDs, whether the pull completed)
    """
    return get_all_indicators(falcon)

def _decode_char_ref(match):
    ref = match.group(1)
    if ref.startswith("#"):
        digits = ref[1:].rstrip(";")
        try:
            code = int(digits[1:], 16) if digits[:1] in ("x", "X") else int(digits)
            return chr(code)
        except (ValueError, OverflowError):
            return match.group(0)
    return html.entities.html5.get(ref, match.group(0))


def decode_char_refs(url):
    """Decode the HTML character references that ZIA refuses (see CHAR_REF_RE)."""
    return CHAR_REF_RE.sub(_decode_char_ref, url)


def has_char_ref(url):
    """True if the URL still contains a real HTML character reference (e.g. double-encoded),
    also with its ";" percent-encoded (&amp%3b), as ZIA reads it."""
    return any(_decode_char_ref(m) != m.group(0)
               for text in (url, ENCODED_SEMICOLON_RE.sub(";", url)) for m in CHAR_REF_RE.finditer(text))


def zia_rejection(url):
    """The reason ZIA would refuse this URL in a custom category, or None.

    Args:
        url: A canonical URL (see canonical_url).

    Returns:
        A short reason, or None if ZIA is expected to accept the URL. Patterns not
        covered here are still caught when the PUT is made (zscaler.put_chunks).
    """
    if len(url) > ZIA_MAX_URL_LENGTH:
        return f"longer than {ZIA_MAX_URL_LENGTH} characters"
    if '<' in url or '>' in url or has_char_ref(url):
        return "HTML content"
    if WAF_TRIGGER_RE.search(url) or WAF_TRIGGER_RE.search(urllib.parse.unquote(url)):
        # also when percent-encoded (%3c%73cript, javascript%3a): a firewall that
        # refused %3Cscript may well decode before matching
        return "refused by the ZIA API firewall (script-like content)"
    if '\\' in url:
        return "backslash"
    return None


def _ip_rejection(ip):
    """Why an IP literal should not be pushed, or None."""
    if ip.version != 4:
        return "IPv6 address (ZIA custom URLs take IPv4 only)"
    if not ip.is_global or ip.is_multicast:
        return "not a public IP address (private, loopback, reserved or multicast)"
    return None


def _dot_segment(segment):
    """"." or ".." if the path segment is one, including percent-encoded (%2e), else None."""
    s = segment.lower().replace("%2e", ".")
    return s if s in (".", "..") else None


def _remove_dot_segments(path):
    """Resolve "." and ".." segments the way a browser does (RFC 3986, section 5.2.4)."""
    if "." not in path and "%2e" not in path.lower():
        return path
    out = []
    segments = path.split("/")[1:]
    for segment in segments:
        dot = _dot_segment(segment)
        if dot == "..":
            if out:
                out.pop()
        elif dot is None:
            out.append(segment)
    trailing = bool(segments) and _dot_segment(segments[-1]) is not None
    return "/" + "/".join(out) + ("/" if trailing and out else "")


def canonical_url(indicator):
    """Turn one Falcon indicator ID into the entry pushed to ZIA.

    Args:
        indicator: A Falcon indicator ID such as "url_http://evil.example.com:8080/a?b=1".

    Returns:
        (canonical entry, None), or (None, reason) when the indicator is not pushed.
    """
    try:
        return _canonical_url(indicator)
    except (UnicodeError, ValueError) as err:
        # e.g. a lone surrogate from &#xD800; that cannot be encoded
        return None, f"unparseable ({type(err).__name__})"


def _canonical_url(indicator):
    if re.match(r"^url_file:", indicator):
        return None, "file indicator"
    value = indicator.split("_", 1)[1] if "_" in indicator else indicator
    # &amp; and similar are decoded first: ZIA refuses them, and the decoded URL is
    # the one the indicator means (issue #44).
    value = decode_char_refs(value)
    value = TAB_OR_NEWLINE_RE.sub("", value).strip().strip(C0_AND_SPACE)
    if SPECIAL_SCHEME_RE.match(value):
        value = SPECIAL_SCHEME_RE.sub("", value, count=1)
    elif SCHEME_RE.match(value):
        value = SCHEME_RE.sub("", value, count=1)
    elif OTHER_SCHEME_RE.match(value):
        return None, "not a web URL"
    # Browsers treat "\\" as "/" before the query in http(s) URLs (WHATWG URL
    # standard), so "evil.ru\\@www.microsoft.com/" requests evil.ru, not
    # www.microsoft.com. In the query it is just a character (encoded as %5c).
    cut = re.search(r"[?#]", value)
    head, tail = (value[:cut.start()], value[cut.start():]) if cut else (value, "")
    value = head.replace("\\", "/") + tail
    match = re.match(r"^([^/?#]*)([^?#]*)(?:\?([^#]*))?", value)
    authority, path, query = match.group(1), match.group(2), match.group(3) or ""
    host = authority.rsplit("@", 1)[-1]  # drop user:password@
    if host.startswith("["):
        return None, "IPv6 address (ZIA custom URLs take IPv4 only)"
    host = host.split(":", 1)[0].rstrip(".")
    if not host.isascii():
        # Fullwidth digits and dots, soft hyphens and the like become ASCII here, so
        # every check below sees the host a browser would connect to.
        try:
            host = idna.encode(host, uts46=True).decode("ascii").rstrip(".")
        except idna.IDNAError:
            return None, "invalid hostname"
    host = host.lower()
    if not host:
        return None, "no host"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        reason = _ip_rejection(ip)
        return (None, reason) if reason else (str(ip), None)
    if NUMERIC_LABEL_RE.fullmatch(host.rsplit(".", 1)[-1]):
        # 010.1.1.10, 1.2.3.04, 0xa.1.2.3: browsers read these as other IP forms
        return None, "ambiguous numeric host"
    if not ASCII_HOST_RE.fullmatch(host) or host.endswith("-"):
        return None, "invalid hostname"
    path = urllib.parse.quote(_remove_dot_segments(path), safe=PATH_SAFE)
    if query and not path:
        path = "/"  # host?q is requested as host/?q
    entry = host + path
    if query:
        entry += "?" + urllib.parse.quote(query, safe=QUERY_SAFE)
    elif entry.endswith("/") and "/" not in entry[:-1]:
        entry = entry[:-1]  # "host/" and "host" block the same thing
    entry = entry.lower()
    reason = zia_rejection(entry)
    if reason:
        return None, reason
    return entry, None


def prepare_indicators(indicators):
    """Returns indicators ready for ingestion to Zscaler API
    indicators - list of Falcon indicator IDs, newest first
    returns: (unique canonical URLs in the same order, number rejected)
    """
    prepared = {}
    rejected = {}
    logging.info("Preparing Indicators for Zscaler API")
    for i in indicators:
        entry, reason = canonical_url(i)
        if entry is None:
            rejected.setdefault(reason, []).append(i)
        else:
            prepared.setdefault(entry, None)
    prepared = list(prepared)
    logging.info(f"Successfully prepared {len(prepared)} Indicators for Zscaler API "
                 f"({len(indicators) - len(prepared) - sum(len(v) for v in rejected.values())} duplicates merged)")
    for reason, ids in rejected.items():
        logging.info(f"Rejected {len(ids)} indicators: {reason}")
        write_rejected(f"not pushed: {reason}", ids)
    return prepared, sum(len(v) for v in rejected.values())



def check_falcon(falcon):
    """For --preflight: whether Falcon accepts the API client and its Indicators read scope.

    Asks for one indicator ID with the filter a run uses.
    falcon - falconpy APIHarness (it signs in on the first command)
    returns: (True, how many high-confidence indicators of the configured type there are, or None)
             or (False, why not)
    """
    returned = falcon.command("QueryIntelIndicatorIds", parameters={
        "limit": 1, "filter": f"{type_filter(cs_indicator_types)}+malicious_confidence:'high'"})
    status = returned.get("status_code")
    body = returned.get("body") or {}
    if status == 200:
        total = ((body.get("meta") or {}).get("pagination") or {}).get("total")
        return True, total if isinstance(total, int) and not isinstance(total, bool) else None
    errors = [str(e.get("message")) for e in body.get("errors") or [] if isinstance(e, dict)]
    reason = "; ".join(errors) or getattr(falcon, "token_fail_reason", None) or "no reason given"
    return False, f"QueryIntelIndicatorIds answered HTTP {status}: {reason}"


def _next_page_params(next_page):
    """Query parameters of a Next-Page header, values decoded but otherwise unchanged.

    The value is split on "&" and percent-decoded with unquote(), which keeps "+".
    That works whether the header sends the filter's "+" (FQL's AND) literally or
    as %2B. parse_qsl() would turn a literal "+" into a space.
    """
    query = urllib.parse.urlsplit(next_page).query
    params = {}
    for pair in query.split("&"):
        if pair:
            key, _, value = pair.partition("=")
            params[urllib.parse.unquote(key)] = urllib.parse.unquote(value)
    return params


def get_all_indicators(falcon):
    """Pull up to `limit` high-confidence indicator IDs, most recently updated first.

    Pages are followed through the Next-Page header exactly as the API returns it.
    The old code rebuilt the next filter from the first 10 characters of the marker.
    Markers compare as strings, so that skipped every remaining indicator sharing
    the page-boundary second.

    A 429 or 5xx is retried with the [HTTP] backoff. Any other error stops the run;
    the old loop never exited on an error and kept calling the API.

    Args:
        falcon: An authenticated falconpy APIHarness.

    Returns:
        (at most `limit` unique indicator IDs, complete). complete is False when the
        pull stopped before `limit` without the API reporting that nothing remains
        (a repeated or empty page, a missing Next-Page header, or no "total" in the
        reply): a shortened pull must not be used to remove indicators (see
        zscaler.sync).

    Raises:
        RuntimeError: If the API returns an error that retrying can't fix, or keeps
            failing after the configured retries.
    """
    current_page = datetime.datetime.now().timestamp()
    params = {"limit": 1000, "sort": "_marker.desc",
              "filter": f"_marker:<='{current_page}'+{type_filter(cs_indicator_types)}+malicious_confidence:'high'"}
    indicators_list = []
    seen = set()
    failures = 0
    complete = True
    while len(indicators_list) < limit:
        params["limit"] = min(1000, limit - len(indicators_list))
        returned = falcon.command("QueryIntelIndicatorIds", parameters=params)
        status = returned["status_code"]
        if status != 200:
            errors = (returned.get("body") or {}).get("errors") or []
            for err in errors:
                logging.info(f"[Falcon API] [{err.get('code')}] {err.get('message')}")
            error = RuntimeError(f"[Falcon API] QueryIntelIndicatorIds returned HTTP {status}: {errors}")
            if status == 429 or status >= 500:
                failures += 1
                wait_before_retry(failures, http_settings, error)
                continue
            raise error
        failures = 0
        body = returned.get("body") or {}
        resources = body.get("resources") or []
        new = [r for r in resources if r not in seen]
        seen.update(new)
        indicators_list.extend(new)
        total = ((body.get("meta") or {}).get("pagination") or {}).get("total")
        if not isinstance(total, int) or isinstance(total, bool):
            total = None
        logging.info(f"Retrieved: {len(indicators_list)}, Remaining: {total}")
        next_page = (returned.get("headers") or {}).get("Next-Page")
        if len(indicators_list) >= limit:
            break
        # "total" counts the indicators from this page on, so on the real last
        # page it is no larger than the page itself. A reply without it (the API
        # has always sent it) can't show that nothing remains.
        last_page = total is not None and total <= len(resources)
        if not new:
            # Nothing new on this page: stop rather than re-request it. That is the
            # end only if the API also says nothing remains.
            complete = not resources and total == 0
            break
        if not next_page:
            logging.info("Missing Next-Page header")
            complete = last_page
            break
        params = _next_page_params(next_page)

    indicators_list = indicators_list[:limit]
    by_type = ""
    if len(cs_indicator_types) > 1:
        counts = {t: sum(1 for i in indicators_list if i.startswith(t + "_")) for t in cs_indicator_types}
        by_type = " (" + ", ".join(f"{n} {t}" for t, n in counts.items()) + ")"
    logging.info(f"Total indicators retrieved: {len(indicators_list)}{by_type}"
                 + ("" if complete else " (pull ended early)"))
    return indicators_list, complete
