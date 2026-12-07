"""
indicators.py
Includes methods for pulling and formatting Falcon Indicators
"""
import configparser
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

def filter(prepared, rejected, i):
    """Helper function for prepare_indicators,
    filters out or transforms malformed indicators that cant be indgested to Zscaler API
    prepared - list to append prepared indicators to
    i - indicator index
    returns: a lsit of formatted URLs ready for Zscaler API ingestion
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
        has_http_prefix = re.search(http_regex, i)
        if has_http_prefix: i = has_http_prefix.group() 
        # remove the port suffix
        i = i.split(":", 1)[0]
        # validate ascii encoding just in case
        encoded = i.encode('ascii', 'ignore')
        i = encoded.decode()
        # confirm Indicator matches zscaler's required format
        is_prepared = re.search(final_regex, i, re.IGNORECASE)
        # confirm Indicator is not a RFC1918 local IP
        is_rfc_1918 = i[:3] == "10." or i[:4] == "172." or i[:4] == "192."
        if is_prepared and not is_rfc_1918:
            prepared.append(i)
        else:
            rejected.append(i)

    return prepared, rejected

def prepare_indicators(indicators):
    """Returns indicators ready for ingestion to Zscaler API
    indicators - list of unformatted indicators
    returns: a list of formatted URLs ready for Zscaler API ingestion
    """
    prepared = []
    rejected = []
    logging.info("Preparing Indicators for Zscaler API")
    for i in indicators:
        prepared, rejected = filter(prepared, rejected, i)
    logging.info(f"Successfully prepared {len(prepared)} Indicators for Zscaler API")
    write_rejected("regex filter rejected", rejected)
    return prepared, len(rejected)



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
