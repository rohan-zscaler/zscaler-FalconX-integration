"""
zscaler.py
Methods for working with relevant Zscaler API endpoints
"""
import logging
import configparser
import requests
import sys
import time
import json
import math
from urllib.parse import urlsplit
from auth.auth import zs_auth, zs_logout
from util.util import (increment, load_http_settings, log_http_error, listSplit,
                       retry_after_seconds, wait_before_retry, write_data, write_rejected)


config = configparser.ConfigParser(interpolation=None)
config.read('config.ini')
zs_config = config['ZSCALER']
zs_hostname = str(zs_config['hostname'])
zs_url_category = "CrowdStrike"
log_config = config['LOG']
data_log = int(log_config['log_indicators'])
# Timeouts and retry limits from the optional [HTTP] section of config.ini.
http_settings = load_http_settings(config)
# Failures that are retried with backoff up to http_settings.max_retries. A
# response cut off mid-body (ChunkedEncodingError) is retried too: ADD_TO_LIST
# and REMOVE_FROM_LIST are idempotent, and every PUT echoes the whole category.
TRANSIENT_ERRORS = (requests.exceptions.ConnectionError, requests.exceptions.Timeout,
                    requests.exceptions.ChunkedEncodingError)
# New sessions to try for one request before giving up. If ZIA still refuses a
# fresh session, retrying won't help (role revoked, IP allowlist changed, ...).
MAX_AUTH_RETRIES = 3
# 409 means another change holds ZIA's edit lock; it clears on its own. It is
# retried every 10 s, independent of the [HTTP] retry settings: with
# max_retries=0 a single 409 would otherwise stop a run halfway through a push.
# (It used to be retried every 10 s with no limit.)
CONFLICT_RETRY_SECONDS = 10
MAX_CONFLICT_RETRIES = 30
# Total seconds one request may wait on 429 Retry-After before the run stops.
MAX_RATE_LIMIT_WAIT_SECONDS = 3600


def _path(url):
    """The path of a request URL, for log messages."""
    return urlsplit(url).path


def _send(method, url, headers, token, **kwargs):
    """Send one ZIA API request, retrying the responses that a retry can fix.

    - Connection errors, timeouts, truncated bodies and 5xx: the [HTTP] backoff.
    - 409 (edit lock): every 10 s, up to MAX_CONFLICT_RETRIES times.
    - 429: wait for Retry-After, up to MAX_RATE_LIMIT_WAIT_SECONDS in total.
    - 401 and 412: sign in again, at most MAX_AUTH_RETRIES times. A legacy API
      session ends after the tenant's API session timeout (5 minutes of
      inactivity by default) and then answers 401 SESSION_NOT_VALID.
    Redirects are not followed; a 3xx is returned like any other status.

    Args:
        method: HTTP method.
        url: Absolute request URL.
        headers: Request headers; the cookie is updated in place on re-auth.
        token: The current JSESSIONID.
        **kwargs: Passed through to requests.request (for example data=).

    Returns:
        (response, token): the first response that is not retried, and the
        session token that is valid now.

    Raises:
        requests.exceptions.RequestException: When retries are used up.
        RuntimeError: When fresh sessions keep being refused or a rate limit
            does not clear.
    """
    failures = 0
    conflicts = 0
    auth_retries = 0
    rate_limited_for = 0
    while True:
        try:
            response = requests.request(method, url, headers=headers, allow_redirects=False,
                                        timeout=http_settings.timeout, **kwargs)
        except TRANSIENT_ERRORS as err:
            failures += 1
            logging.info(f"[Zscaler API] {method} {_path(url)} connection error: {err}")
            wait_before_retry(failures, http_settings, err)
            continue
        status = response.status_code
        if status == 429:
            r = retry_after_seconds(response) + 1
            rate_limited_for += r
            if rate_limited_for > MAX_RATE_LIMIT_WAIT_SECONDS:
                log_http_error(response)
                raise RuntimeError(f"[Zscaler API] {_path(url)} still rate limited after "
                                   f"{MAX_RATE_LIMIT_WAIT_SECONDS} s; giving up.")
            logging.info(f"[Zscaler API] Rate limit reached: Sleeping for {r} seconds.")
            time.sleep(r)
            continue
        if status == 409:
            conflicts += 1
            if conflicts > MAX_CONFLICT_RETRIES:
                log_http_error(response)
                raise requests.exceptions.HTTPError(f"409 from {_path(url)} after "
                                                    f"{MAX_CONFLICT_RETRIES} retries", response=response)
            logging.info(f"[Zscaler API] 409 (edit lock) from {_path(url)}: retrying in "
                         f"{CONFLICT_RETRY_SECONDS} seconds ({conflicts}/{MAX_CONFLICT_RETRIES}).")
            time.sleep(CONFLICT_RETRY_SECONDS)
            continue
        if status >= 500:
            failures += 1
            logging.info(f"[Zscaler API] {method} {_path(url)} returned {status}; retrying.")
            error = requests.exceptions.HTTPError(f"{status} from {_path(url)}", response=response)
            wait_before_retry(failures, http_settings, error)
            continue
        if status in (401, 412):
            auth_retries += 1
            if auth_retries > MAX_AUTH_RETRIES:
                log_http_error(response)
                raise RuntimeError(f"[Zscaler API] {status} from {_path(url)} after "
                                   f"{MAX_AUTH_RETRIES} new sessions; giving up.")
            logging.info(f"[Zscaler API] {status} (session ended): signing in again "
                         f"({auth_retries}/{MAX_AUTH_RETRIES}).")
            token = zs_auth()
            headers["cookie"] = "JSESSIONID=" + str(token)
            continue
        return response, token

def refresh_token():
    """Refreshes Zscaler API Auth token
    returns: Zscaler API Auth token
    """
    return zs_auth()

def validate_category(token):
    """Queries Zscaler API to confirm the configured URL category exists
    token - Zscaler API Auth token
    returns: (category id and content, current Zscaler API Auth token)
    """
    logging.info(f"Confirming URL category {zs_url_category} exists")
    url = f"{zs_hostname}/api/v1/urlCategories?customOnly=true"
    headers = {'content-type': 'application/json',
               'cache-control': 'no-cache',
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               'cookie': "JSESSIONID=" + str(token)}
    response, token = _send("GET", url, headers, token)
    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Zscaler API] URL Category validation error: {err}")
        log_http_error(response)
        raise
    url_categories = response.json()
    if len(url_categories) == 0:
        logging.info("No URL categories found")
    else:
        for c in url_categories:
            if c['configuredName'] == zs_url_category:
                logging.info(f"Validated URL category {zs_url_category}")
                return {'id':c['id'], 'content':{'urls':c['urls'][1:], 'dbCategorizedUrls':c['dbCategorizedUrls']}}, token
    return create_catagory(token)

def create_catagory(token):
    """Posts to Zscaler API to create a new URL category with the configured name
    token - Zscaler API Auth token
    returns: (new category id and content, current Zscaler API Auth token)
    """
    logging.info(f"Creating URL category {zs_url_category}")
    url = f"{zs_hostname}/api/v1/urlCategories"
    headers = {'content-type': "application/json",
               'cache-control': "no-cache",
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               'cookie': "JSESSIONID=" + str(token)}
    # No "id": ZIA assigns it, and rejects an integer id with
    # 400 "Request body is invalid." (issue #40).
    payload = {
            "configuredName": zs_url_category,
            "customCategory": "true",
            "superCategory": "USER_DEFINED",
            "urls": ["mine.ppxxmr.com"]
        }
    response, token = _send("POST", url, headers, token, data=json.dumps(payload))
    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Zscaler API] URL Category creation error: {err}")
        log_http_error(response)
        raise
    c = response.json()
    return {'id':c['id'], 'content':{'urls':c['urls'][1:], 'dbCategorizedUrls':c['dbCategorizedUrls']}}, token

def split_indicators(indicators):
    """Splits a large list of indicators into chunks of 100 for URL lookup
    indicators: list of indicators
    returns: list of lists of indicators
    """
    chunks = [indicators[i:i + 100] for i in range(0, len(indicators), 100)]
    return chunks

def model_chunk(chunk):
    """Transforms Indicator chunks into a Zscaler API ingestable model
    chunk - list of unformatted indicators
    returns: list of formatted indicators
    """
    modeled_urls = []
    categorized = []
    alert = []
    if type(chunk) is not list:
            return {'urls': [], 'dbCategorizedUrls': []}
    for url in chunk:
        try:
            if url['urlClassificationsWithSecurityAlert']:
                alert.append(url['url'])
                pass
            elif 'urlClassifications' not in url:
                modeled_urls.append(url['url'])
            elif 'MISCELLANEOUS_OR_UNKNOWN' in url['urlClassifications']:
                modeled_urls.append(url['url'])
            else:
                modeled_urls.append(url['url'])
        except:
            e = sys.exc_info()[0]
            logging.info(str(e))
            pass
        
    logging.info(f"urlClassificationsWithSecurityAlert qty:{len(alert)} ")
    logging.info(f"misc qty:{len(categorized)} ")
    modeled_chunk = {'urls': modeled_urls,
                     }
    write_rejected("urlClassificationsWithSecurityAlert known by zscaler", alert)
    write_rejected("rejected by zscaler, misc reason", categorized)
    amount_rejected = len(alert) + len(categorized)
    return modeled_chunk, amount_rejected

def look_up_indicators(indicators, token):
    """Queries the Zscaler API with indicators to categorize them
    indicators: list of formatted indicators
    token - Zscaler Auth token
    returns: (indicators ready for ingestion, amount rejected, current Zscaler Auth token)
    """
    logging.info(f"[Zscaler API] Beginning URL look up loop")
    ingestable = {'urls':[]}
    url =  f"{zs_hostname}/api/v1/urlLookup"
    headers = {'content-type': "application/json",
               'cache-control': "no-cache",
               'cookie': "JSESSIONID=" + str(token)}
    chunks = split_indicators(indicators)
    amount_rejected = 0
    print(f"{'='*20}Zscaler API URL Lookup{'='*20}")
    progress = [0, 0, len(chunks), "Looking up URLs in indicator chunk"]
    for chunk in chunks:
        response, token = _send("POST", url, headers, token, data=json.dumps(chunk))
        if response.status_code == 400:
            logging.info(f"[Zscaler API] 400 Bad Request: One or more indicators in this chunk are incompatible with the URL look-up API. Skipping this chunk.")
            progress = increment(progress, len(chunk))
            time.sleep(60)
            continue
        try:
            response.raise_for_status()
        except requests.exceptions.HTTPError as err:
            logging.info(f"[Zscaler API] URL Lookup Error: {err}")
            log_http_error(response)
            raise
        classified_chunk = response.json()
        modeled_chunk, rejected = model_chunk(classified_chunk)
        amount_rejected = amount_rejected + rejected
        ingestable['urls'] += modeled_chunk['urls']
        progress = increment(progress, len(chunk))
        time.sleep(60)
    print(f"{'='*29}DONE{'='*29}")
    return ingestable, amount_rejected, token

def push_indicators(token, category, indicators, deleted):
    """Pushes new indicators to the Zscaler API
    token - Zscaler API Auth token
    category - Entity ID of Zscaler URL Category
    indicators - list of indicators to be pushed
    deleted - boolean for new or deleted indicators
    returns: (results of push, current Zscaler API Auth token)
    """
    action = "ADD_TO_LIST" if not deleted else "REMOVE_FROM_LIST"
    url = f"{zs_hostname}/api/v1/urlCategories/{category}?action={action}"
    headers = {'content-type': "application/json",
               'cache-control': "no-cache",
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               'cookie': "JSESSIONID=" + str(token)}
    progress = [0, 0, len(indicators), "Posting URLs in indicator chunk"]
    print(f"{'='*22 if deleted else '='*22}"
          f"{'Removing Old' if deleted else 'Posting New'}* URL's"
          f"{'='*21 if deleted else '='*22}")
    results, token = put_chunks(indicators, url, headers, progress, token)
    print(f"{'='*29}DONE{'='*29}")
    if data_log == 1:
        write_data(indicators, deleted)
    return results, token

def put_chunks(indicators, url, headers, progress, token):
    """Helper function for push_indicators that makes requests and tracks progress
    indicators - list of indicators
    url - Zscaler API URL
    headers - headers for HTTP request
    progress - progress object
    token - Zscaler API Auth token
    returns: (results of push, current Zscaler API Auth token)
    """
    results = []
    indicators = indicators['urls']
    partitions = math.ceil(len(indicators)/5000)
    partitioned_indicators = listSplit(indicators, partitions)
    for chunk in partitioned_indicators:
        payload = {"customCategory": "true",
                   "superCategory": "USER_DEFINED",
                   "urls": chunk,
                   "configuredName": zs_url_category
        }
        response, token = _send("PUT", url, headers, token, data=json.dumps(payload))
        try:
            response.raise_for_status()
        except requests.exceptions.HTTPError as err:
            logging.info(f"[Zscaler API] Add new URLs error: {err}")
            log_http_error(response)
            raise
        progress = increment(progress, len(chunk))
        results.append(response.json())
        time.sleep(1)
    return results, token

def save_changes(token):
    """Posts to Zscaler API to activate changes made in current etl_loop
    token - Zscaler API Auth token of the session that made the changes
    returns: HTTP results
    """
    logging.info(f"[Zscaler API] Activating changes")
    status_url = f"{zs_hostname}/api/v1/status"
    save_url = f"{zs_hostname}/api/v1/status/activate"
    headers = {'content-type': "application/json",
               'cache-control': "no-cache",
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               'cookie': "JSESSIONID=" + str(token)}
    status_response, token = _send("GET", status_url, headers, token)
    try:
        status_response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Zscaler API] Get change status error: {err}")
        log_http_error(status_response)
        raise
    status = status_response.json()
    logging.info(f"[Zscaler API] New change status: {json.dumps(status)}")
    activate_response, token = _send("POST", save_url, headers, token)
    try:
        activate_response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Zscaler API] Activate Changes error: {err}")
        log_http_error(activate_response)
        raise
    activate = activate_response.json()
    logging.info(f"[Zscaler API] Changes activated: {json.dumps(activate)}")

    try:
        zs_logout(token)
    except Exception as err:
        logging.warning(f"[Zscaler API] Session cleanup failed: {err}")

    return activate
