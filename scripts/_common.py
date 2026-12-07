"""
_common.py
Shared helpers for the live recon and probe scripts in this directory.

Credentials come from the integration's own config.ini, the same file the
integration reads in production. The file is looked up in this order:
--config PATH, $INTELBRIDGE_CONFIG, run/config.ini, then config.ini at the
repo root. The keys used are:

  [CROWDSTRIKE]  client, secret, base_url
  [ZSCALER]      auth_method = legacy | zidentity  (default: legacy)
                 legacy:    hostname, username, password, token
  [ZIDENTITY]    zidentity: vanity_domain, client_id, client_secret,
                            optional cloud, token_url, api_base

Only the settings for the chosen auth method are required. An environment
variable with the matching name below (for example ZIA_PASSWORD) overrides the
config.ini value. Nothing in this module prints or records a credential, token
or cookie value: responses are summarized by status, timing, size and
rate-limit headers, and error bodies are scrubbed of every known secret before
they are recorded.
"""
import configparser
import datetime
import json
import os
import pathlib
import sys
import time
from typing import Any, Optional
from urllib.parse import urlsplit

import requests

REPO = pathlib.Path(__file__).resolve().parent.parent
CONFIG_CANDIDATES = (REPO / "run" / "config.ini", REPO / "config.ini")
OUT_DIR = REPO / "scripts" / "out"
# Variable name -> (config.ini section, key).
CONFIG_KEYS = {
    "FALCON_CLIENT_ID": ("CROWDSTRIKE", "client"),
    "FALCON_CLIENT_SECRET": ("CROWDSTRIKE", "secret"),
    "FALCON_BASE_URL": ("CROWDSTRIKE", "base_url"),
    "ZIA_AUTH_METHOD": ("ZSCALER", "auth_method"),
    "ZIA_HOST": ("ZSCALER", "hostname"),
    "ZIA_USERNAME": ("ZSCALER", "username"),
    "ZIA_PASSWORD": ("ZSCALER", "password"),
    "ZIA_API_KEY": ("ZSCALER", "token"),
    "ZIDENTITY_VANITY_DOMAIN": ("ZIDENTITY", "vanity_domain"),
    "ZIDENTITY_CLIENT_ID": ("ZIDENTITY", "client_id"),
    "ZIDENTITY_CLIENT_SECRET": ("ZIDENTITY", "client_secret"),
    "ZIDENTITY_CLOUD": ("ZIDENTITY", "cloud"),
    "ZIDENTITY_TOKEN_URL": ("ZIDENTITY", "token_url"),
    "ZIDENTITY_API_BASE": ("ZIDENTITY", "api_base"),
}
AUTH_METHODS = ("legacy", "zidentity")
# Settings each auth method cannot run without.
AUTH_REQUIRED = {
    "legacy": ("ZIA_HOST", "ZIA_USERNAME", "ZIA_PASSWORD", "ZIA_API_KEY"),
    "zidentity": ("ZIDENTITY_VANITY_DOMAIN", "ZIDENTITY_CLIENT_ID", "ZIDENTITY_CLIENT_SECRET"),
}
FALCON_REQUIRED = ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET")
_values: dict[str, str] = {}
USER_AGENT = "Zscaler-FalconX-Intel-Bridge-recon"
TIMEOUT = (10, 180)

SECRET_VARS = (
    "FALCON_CLIENT_SECRET", "ZIA_PASSWORD", "ZIA_API_KEY", "ZIDENTITY_CLIENT_SECRET",
)
# Response headers worth recording when characterizing rate limiting.
RATE_HEADERS = (
    "retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset", "ratelimit-policy",
)


def find_config(explicit: Optional[str] = None) -> pathlib.Path:
    """The config.ini to use: --config, $INTELBRIDGE_CONFIG, run/config.ini, config.ini."""
    if explicit:
        return pathlib.Path(explicit).expanduser()
    if os.environ.get("INTELBRIDGE_CONFIG"):
        return pathlib.Path(os.environ["INTELBRIDGE_CONFIG"]).expanduser()
    return next((p for p in CONFIG_CANDIDATES if p.exists()), CONFIG_CANDIDATES[-1])


def load_credentials(explicit: Optional[str] = None) -> pathlib.Path:
    """Read credentials from config.ini, letting environment variables override.

    Args:
        explicit: A --config path, or None to search the default locations.

    Returns:
        The config file that was read.

    Raises:
        SystemExit: If the file is missing or auth_method is not a known value.
    """
    path = find_config(explicit)
    if not path.exists():
        sys.exit(f"Config file not found: {path}")
    # Default interpolation, exactly like the integration's own modules, so one
    # config.ini means the same thing to both (a literal % must be written %%).
    config = configparser.ConfigParser()
    config.read(path)
    _values.clear()
    for name, (section, key) in CONFIG_KEYS.items():
        value = os.environ.get(name, "").strip()
        if not value and config.has_option(section, key):
            value = config.get(section, key).strip()
        if value:
            _values[name] = value
    method = env("ZIA_AUTH_METHOD", "legacy").lower()
    if method not in AUTH_METHODS:
        sys.exit(f"{path}: [ZSCALER] auth_method must be one of {', '.join(AUTH_METHODS)}; got {method!r}")
    _values["ZIA_AUTH_METHOD"] = method
    return path


def auth_method() -> str:
    """The ZIA auth method chosen in config.ini ([ZSCALER] auth_method)."""
    return env("ZIA_AUTH_METHOD", "legacy")


def env(name: str, default: str = "") -> str:
    """Return a loaded credential or setting, or ``default`` when it is empty."""
    return _values.get(name) or default


def have(*names: str) -> bool:
    """True when every named variable is set and non-empty."""
    return all(env(n) for n in names)


def missing(*names: str) -> list[str]:
    """The config.ini locations (e.g. "[ZSCALER] password") of empty values."""
    return [f"[{CONFIG_KEYS[n][0]}] {CONFIG_KEYS[n][1]}" for n in names if not env(n)]


def scrub(text: str) -> str:
    """Replace every known secret value in ``text`` with [REDACTED]."""
    for name in SECRET_VARS + ("ZIA_USERNAME", "FALCON_CLIENT_ID", "ZIDENTITY_CLIENT_ID"):
        value = env(name)
        if len(value) >= 4:
            text = text.replace(value, "[REDACTED]")
    return text


def host_of(url: str) -> str:
    """The hostname of a URL, or the input itself when it has no scheme."""
    return urlsplit(url).hostname or url


def confirm_hosts(targets: dict[str, str], confirmed: list[str]) -> None:
    """Abort unless every target host was confirmed on the command line.

    The guardrail for live work: the operator sees exactly which hosts will be
    contacted and passes each one back with --confirm-host before anything is
    sent.

    Args:
        targets: Label -> hostname for every host the run will contact.
        confirmed: Hostnames passed with --confirm-host.
    """
    print("Hosts this run will contact:")
    for label, host in targets.items():
        mark = "confirmed" if host in confirmed else "NOT CONFIRMED"
        print(f"  {label:<22} {host:<45} [{mark}]")
    unconfirmed = [h for h in targets.values() if h not in confirmed]
    if unconfirmed:
        flags = " ".join(f"--confirm-host {h}" for h in dict.fromkeys(unconfirmed))
        print(f"\nNothing was sent. Re-run with: {flags}")
        sys.exit(2)


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string with seconds precision."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def describe(resp: requests.Response, elapsed: float, path: str) -> dict[str, Any]:
    """Summarize a response without credentials.

    Args:
        resp: The response.
        elapsed: Wall-clock seconds the request took.
        path: The request path to record (no host, no query secrets).

    Returns:
        Status, timing, size, server date, rate-limit headers and, for
        non-2xx responses, a scrubbed snippet of the body.
    """
    info: dict[str, Any] = {
        "at": utc_now(),
        "method": resp.request.method if resp.request is not None else None,
        "path": path,
        "status": resp.status_code,
        "elapsed_s": round(elapsed, 3),
        "bytes": len(resp.content or b""),
        "server_date": resp.headers.get("Date"),
    }
    rate = {h: resp.headers[h] for h in RATE_HEADERS if h in resp.headers}
    if rate:
        info["rate_headers"] = rate
    if not 200 <= resp.status_code < 300:
        info["body"] = scrub((resp.text or "")[:600])
    return info


def set_cookie_attributes(resp: requests.Response) -> list[dict[str, Any]]:
    """Cookie names and attributes from Set-Cookie headers, never the values."""
    raw_headers = getattr(resp.raw, "headers", None)
    values = raw_headers.getlist("Set-Cookie") if hasattr(raw_headers, "getlist") else []
    cookies = []
    for value in values:
        parts = [p.strip() for p in value.split(";")]
        name = parts[0].split("=", 1)[0]
        attrs = {}
        for part in parts[1:]:
            key, _, val = part.partition("=")
            attrs[key.lower()] = val if val else True
        cookies.append({"name": name, "attributes": attrs})
    return cookies


def obfuscate_api_key(api_key: str, now_ms: int) -> str:
    """Zscaler's legacy API-key obfuscation (same algorithm as intelbridge/auth/auth.py)."""
    n = str(now_ms)[-6:]
    r = str(int(n) >> 1).zfill(6)
    key = "".join(api_key[int(c)] for c in n)
    key += "".join(api_key[int(c) + 2] for c in r)
    return key


class ZiaClient:
    """Minimal ZIA API client for probes, signing in with either auth method.

    legacy:    POST /api/v1/authenticatedSession on [ZSCALER] hostname; the
               JSESSIONID cookie authenticates later calls. Each ZiaClient has
               its own requests.Session, so it is one independent ZIA session.
    zidentity: OAuth2 client-credentials token from ZIdentity; a bearer token
               authenticates calls to the OneAPI gateway (/zia/api/v1).

    Every request is recorded with describe().
    """

    def __init__(self, mode: str, label: str = ""):
        if mode not in AUTH_METHODS:
            raise ValueError(f"unknown auth method {mode!r}")
        self.mode = mode
        self.label = label or mode
        self.http = requests.Session()
        self.http.headers.update({"User-Agent": USER_AGENT, "Content-Type": "application/json",
                                  "cache-control": "no-cache"})
        self.log: list[dict[str, Any]] = []
        self.authenticated_at: Optional[float] = None
        self.expires_in: Optional[int] = None
        if mode == "legacy":
            self.base = env("ZIA_HOST").rstrip("/") + "/api/v1"
        else:
            self.base = self.zidentity_api_base().rstrip("/") + "/zia/api/v1"

    @staticmethod
    def zidentity_token_url() -> str:
        """Token endpoint: the override, or the ZIdentity URL derived from vanity domain and cloud."""
        if env("ZIDENTITY_TOKEN_URL"):
            return env("ZIDENTITY_TOKEN_URL")
        cloud = env("ZIDENTITY_CLOUD").lower()
        suffix = "" if cloud in ("", "production") else cloud
        return f"https://{env('ZIDENTITY_VANITY_DOMAIN')}.zslogin{suffix}.net/oauth2/v1/token"

    @staticmethod
    def zidentity_api_base() -> str:
        """API base: the override, or the OneAPI gateway for the configured cloud."""
        if env("ZIDENTITY_API_BASE"):
            return env("ZIDENTITY_API_BASE")
        cloud = env("ZIDENTITY_CLOUD").lower()
        return "https://api.zsapi.net" if cloud in ("", "production") else f"https://api.{cloud}.zsapi.net"

    def hosts(self) -> dict[str, str]:
        """Label -> hostname for every host this client contacts."""
        if self.mode == "legacy":
            return {"ZIA legacy API": host_of(env("ZIA_HOST"))}
        return {"ZIdentity token": host_of(self.zidentity_token_url()),
                "ZIA OneAPI": host_of(self.zidentity_api_base())}

    def _record(self, resp: requests.Response, started: float, path: str, **extra) -> dict:
        info = describe(resp, time.monotonic() - started, path)
        info["client"] = self.label
        if self.authenticated_at is not None:
            info["session_age_s"] = round(time.monotonic() - self.authenticated_at, 1)
        info.update(extra)
        self.log.append(info)
        return info

    def login(self) -> dict[str, Any]:
        """Authenticate and return a credential-free summary of the result."""
        started = time.monotonic()
        if self.mode == "legacy":
            now_ms = int(time.time() * 1000)
            payload = {"username": env("ZIA_USERNAME"), "password": env("ZIA_PASSWORD"),
                       "apiKey": obfuscate_api_key(env("ZIA_API_KEY"), now_ms), "timestamp": now_ms}
            resp = self.http.post(f"{self.base}/authenticatedSession", data=json.dumps(payload),
                                  timeout=TIMEOUT)
            extra = {"set_cookie": set_cookie_attributes(resp)}
            if resp.ok:
                try:
                    body = resp.json()
                    extra["body_keys"] = sorted(body) if isinstance(body, dict) else type(body).__name__
                    extra["auth_type"] = body.get("authType") if isinstance(body, dict) else None
                except ValueError:
                    pass
            info = self._record(resp, started, "POST /authenticatedSession", **extra)
        else:
            data = {"grant_type": "client_credentials", "client_id": env("ZIDENTITY_CLIENT_ID"),
                    "client_secret": env("ZIDENTITY_CLIENT_SECRET"),
                    "audience": "https://api.zscaler.com"}
            resp = requests.post(self.zidentity_token_url(), data=data, timeout=TIMEOUT,
                                 headers={"User-Agent": USER_AGENT})
            extra = {}
            if resp.ok:
                body = resp.json()
                self.http.headers["Authorization"] = f"Bearer {body['access_token']}"
                self.expires_in = int(body.get("expires_in") or 3600)
                extra = {"expires_in": body.get("expires_in"), "token_type": body.get("token_type"),
                         "scope": body.get("scope"), "body_keys": sorted(body)}
            info = self._record(resp, started, "POST oauth2/v1/token", **extra)
        if resp.ok:
            self.authenticated_at = time.monotonic()
        return info

    def request(self, method: str, path: str, **kwargs) -> tuple[requests.Response, dict]:
        """Send one request relative to the API base and record it.

        Connection errors and timeouts are recorded as status 0 and re-raised.
        """
        started = time.monotonic()
        kwargs.setdefault("timeout", TIMEOUT)
        try:
            resp = self.http.request(method, f"{self.base}{path}", **kwargs)
        except requests.exceptions.RequestException as err:
            info = {"at": utc_now(), "method": method, "path": path, "status": 0,
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "error": scrub(f"{type(err).__name__}: {err}"), "client": self.label}
            self.log.append(info)
            raise
        return resp, self._record(resp, started, f"{method} {path.split('?')[0]}")

    def logout(self) -> Optional[dict]:
        """End a legacy session (ZIA activates its pending changes); no-op for zidentity."""
        if self.mode != "legacy" or self.authenticated_at is None:
            return None
        _, info = self.request("DELETE", "/authenticatedSession")
        self.authenticated_at = None
        return info


def falcon_client():
    """An authenticated falconpy Uber-class client from the FALCON_* variables."""
    from falconpy import APIHarness  # imported lazily so ZIA-only probes need no falconpy
    return APIHarness(client_id=env("FALCON_CLIENT_ID"), client_secret=env("FALCON_CLIENT_SECRET"),
                      base_url=env("FALCON_BASE_URL", "https://api.crowdstrike.com"),
                      user_agent=USER_AGENT, timeout=TIMEOUT)


def write_out(name: str, data: Any) -> pathlib.Path:
    """Write JSON results to scripts/out/<UTC stamp>-<name>.json (git-excluded)."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = OUT_DIR / f"{stamp}-{name}.json"
    path.write_text(json.dumps(data, indent=2, default=str))
    return path
