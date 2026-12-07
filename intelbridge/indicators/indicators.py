"""
indicators.py
Includes methods for pulling and formatting Falcon Indicators
"""
import configparser
import html.entities
import ipaddress
import requests
import logging
import re
import os
from auth.auth import cs_auth, http_settings
from util.util import log_http_error, wait_before_retry
from util.util import write_rejected

import datetime
import urllib.parse
config = configparser.ConfigParser(interpolation=None)
config.read('config.ini')
cs_config = config['CROWDSTRIKE']
cs_base_url = str(cs_config['base_url'])
cs_indicator_type = str(cs_config['type']) if 'type' in cs_config else 'url'
limit = int(cs_config['limit']) if int(cs_config['limit']) <= 275000 else 275000
dir = os.path.dirname(os.path.realpath(__file__))

# RFC 1918 private IPv4 networks. The previous string-prefix check ("10.",
# "172.", "192.") also matched addresses outside these ranges (172.5.x.x,
# 192.1.x.x) and hostnames such as 10.example.com.
PRIVATE_IPV4_NETWORKS = (
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
)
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
    """Builds Falcon API HTTP request and returns new indicators
    token - Falcon API Auth token
    deleted - boolean for deleted or new indicators
    returns: unformatted list of indicators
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
    """True if the URL still contains a real HTML character reference (e.g. double-encoded)."""
    return any(_decode_char_ref(m) != m.group(0) for m in CHAR_REF_RE.finditer(url))


def _is_rfc_1918(url):
    """True if the URL's host is a private (RFC 1918) IPv4 address."""
    host = re.split(r"[/?#]", url, maxsplit=1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # a hostname, never RFC 1918
    return any(ip in net for net in PRIVATE_IPV4_NETWORKS)


def zia_rejection(url):
    """The reason ZIA would refuse this URL in a custom category, or None.

    Args:
        url: A URL with the Falcon type prefix and the scheme removed.

    Returns:
        A short reason, or None if ZIA is expected to accept the URL. Patterns not
        covered here are still caught when the PUT is made (zscaler.put_chunks).
    """
    if len(url) > ZIA_MAX_URL_LENGTH:
        return f"longer than {ZIA_MAX_URL_LENGTH} characters"
    if '<' in url or '>' in url or has_char_ref(url):
        return "HTML content"
    if WAF_TRIGGER_RE.search(url):
        return "refused by the ZIA API firewall (script-like content)"
    if '\\' in url:
        return "backslash"
    return None


def filter(prepared, rejected, i):
    """Helper function for prepare_indicators,
    filters out or transforms malformed indicators that cant be indgested to Zscaler API
    prepared - list to append prepared indicators to
    rejected - dict of rejection reason -> list of rejected indicators
    i - indicator index
    returns: (prepared, rejected)
    """
    # prefix_regex - regex for removing URL type prefixes
    # http_regex - regex for removing protocol prefix from URL
    # final_regex - regex that confirms Zscaler API can handle the URL string
    # a_file - boolean that says weather or not this URL is a file
    file_regex = r"^url_file:"
    prefix_regex = r'^.*?_'
    http_regex = r"(?<=//).*"
    final_regex = r"(?!.*[-_.]$)^(https?:\/\/)*[a-z0-9-]+(\.[a-z0-9-]+)+([\/\?].+|[\/])?$"
    a_file = bool(re.search(file_regex, i))
    if not a_file:
        # removes prefix by trimming the first '_' and preceding chars
        i = re.sub(prefix_regex, '', i)
        # &amp; and similar are decoded first: ZIA refuses them, and the decoded
        # URL is the one the indicator means.
        i = decode_char_refs(i)
        has_http_prefix = re.search(http_regex, i)
        if has_http_prefix: i = has_http_prefix.group() 
        # remove the port suffix
        i = i.split(":", 1)[0]
        # Reject non-ASCII instead of stripping it: stripping turned exämple.com
        # into exmple.com, a different host than the malicious one.
        if not i.isascii():
            rejected.setdefault("non-ASCII characters", []).append(i)
            return prepared, rejected
        # confirm Indicator matches zscaler's required format
        if not re.search(final_regex, i, re.IGNORECASE):
            rejected.setdefault("regex filter rejected", []).append(i)
            return prepared, rejected
        if _is_rfc_1918(i):
            rejected.setdefault("private (RFC 1918) address", []).append(i)
            return prepared, rejected
        reason = zia_rejection(i)
        if reason:
            rejected.setdefault(f"rejected before push: {reason}", []).append(i)
            return prepared, rejected
        prepared.append(i)

    return prepared, rejected

def prepare_indicators(indicators):
    """Returns indicators ready for ingestion to Zscaler API
    indicators - list of unformatted indicators
    returns: (formatted URLs ready for Zscaler API ingestion, number rejected)
    """
    prepared = []
    rejected = {}
    logging.info("Preparing Indicators for Zscaler API")
    for i in indicators:
        prepared, rejected = filter(prepared, rejected, i)
    logging.info(f"Successfully prepared {len(prepared)} Indicators for Zscaler API")
    for reason, urls in rejected.items():
        logging.info(f"Rejected {len(urls)} indicators: {reason}")
        write_rejected(reason, urls)
    return prepared, sum(len(urls) for urls in rejected.values())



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
        A list of at most `limit` unique indicator IDs.

    Raises:
        RuntimeError: If the API returns an error that retrying can't fix, or keeps
            failing after the configured retries.
    """
    current_page = datetime.datetime.now().timestamp()
    params = {"limit": 1000, "sort": "_marker.desc",
              "filter": f"_marker:<='{current_page}'+type:'{cs_indicator_type}'+malicious_confidence:'high'"}
    indicators_list = []
    seen = set()
    failures = 0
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
        body = returned["body"]
        resources = body.get("resources") or []
        new = [r for r in resources if r not in seen]
        seen.update(new)
        indicators_list.extend(new)
        total = body.get("meta", {}).get("pagination", {}).get("total")
        logging.info(f"Retrieved: {len(indicators_list)}, Remaining: {total}")
        next_page = (returned.get("headers") or {}).get("Next-Page")
        if not new:
            break  # nothing new on this page: stop rather than re-request it
        if not next_page:
            logging.info("Missing Next-Page header")
            break
        params = _next_page_params(next_page)

    logging.info(f"Total indicators retrieved: {len(indicators_list)}")
    return indicators_list[:limit]
