"""
lookup_cache.py
Remembers recent /urlLookup verdicts so the same URL isn't looked up every run.

The cache is state/lookup_cache.json, relative to the directory the bridge runs
from (next to config.ini and logs/), readable only by its owner. Each entry is a
canonical URL with Zscaler's verdict and when it was checked:

    {"evil.example.com/a": {"flagged": true, "checked": 1796680000}}

"flagged" means /urlLookup returned a security-alert classification for it.
Entries expire after [ZSCALER] lookup_cache_days (default 7; 0 disables the
cache), each somewhere in the last quarter of that, so that URLs looked up in one
run aren't all looked up again in one later run. A missing or unreadable file is
treated as an empty cache: slower, never unsafe.
"""
import hashlib
import json
import logging
import os
import pathlib
import tempfile
import time

STATE_DIR = pathlib.Path("state")
CACHE_FILE = STATE_DIR / "lookup_cache.json"
DEFAULT_TTL_DAYS = 7
# Timestamps further in the future than this (a clock set back) are not trusted.
CLOCK_SLACK_SECONDS = 300


def write_json(path, data):
    """Write `data` to `path` atomically (temporary file, fsync, rename), readable only by its owner."""
    STATE_DIR.mkdir(mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=path.name + ".", suffix=".tmp")  # created 0600
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _sync_dir()
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _sync_dir():
    """Make a rename in state/ durable (POSIX; a no-op where directories can't be opened)."""
    try:
        fd = os.open(STATE_DIR, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _lifetime(url, days):
    """Seconds an entry for `url` stays valid: between 75% and 100% of `days`, fixed per URL."""
    spread = int.from_bytes(hashlib.sha256(url.encode("utf-8", "surrogatepass")).digest()[:4], "big") / 2**32
    return days * 86400 * (0.75 + 0.25 * spread)


def ttl_days(section):
    """Read the optional [ZSCALER] lookup_cache_days (a whole number, 0 or more)."""
    raw = section.get('lookup_cache_days')
    if raw is None or not raw.strip():
        return DEFAULT_TTL_DAYS
    try:
        value = int(raw)
    except ValueError:
        value = -1
    if value < 0:
        raise ValueError(f"config.ini [ZSCALER] lookup_cache_days must be a whole number of days, "
                         f"0 or more; got {raw!r}")
    return value


def load(days, now=None):
    """The unexpired cache entries, or {} if the cache is disabled, missing or unreadable."""
    if days == 0 or not CACHE_FILE.exists():
        return {}
    now = time.time() if now is None else now
    try:
        data = json.loads(CACHE_FILE.read_text())
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError) as err:
        logging.warning(f"Ignoring unreadable lookup cache {CACHE_FILE} ({err}); looking URLs up again.")
        return {}
    return {url: v for url, v in data.items()
            if isinstance(v, dict) and isinstance(v.get('checked'), (int, float)) and isinstance(v.get('flagged'), bool)
            and now - _lifetime(url, days) <= v['checked'] <= now + CLOCK_SLACK_SECONDS}


def save(cache, days):
    """Write the cache atomically, readable only by its owner. No-op when disabled."""
    if days == 0:
        return
    write_json(CACHE_FILE, cache)
