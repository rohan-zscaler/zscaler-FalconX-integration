"""
run_state.py
Small records in state/ (next to config.ini and logs/, readable only by the owner)
that let one run know what the previous one did.

- run_state.json exists only while a run is between its first change and its
  activation: {"category": "CUSTOM_06", "started": 1796680000}. If a run stops in
  between, its changes stay pending in ZIA. The next run recognizes them as its
  own only if the record names the same category (or none: the run was creating
  it) and is under MAX_UNFINISHED_AGE_SECONDS old. A run that finds nothing
  pending deletes the record, since nothing of its own can be left over.
- last_run.json holds the size of the last trusted Falcon pull and the `limit` it
  was pulled with. A pull that comes back far smaller is not trusted to remove
  indicators (see zscaler.sync); "smaller_since" records when such pulls began.
- lock: held for a whole cycle, from signing in to activating, so two runs never
  interleave. It is not held while looping mode sleeps between cycles.

With READ_ONLY set (--dry-run, --preflight), nothing here writes or deletes a
record; every function still gives the answer a real run would get. The lock
works as usual.
"""
import errno
import json
import logging
import os
import time

from zscaler.lookup_cache import CLOCK_SLACK_SECONDS, STATE_DIR, write_json

# The URL a new category is created with (zscaler.SEED_URL; not imported from
# there, which imports this module).
SEED_URL = "mine.ppxxmr.com"

RUN_STATE_FILE = STATE_DIR / "run_state.json"
LAST_RUN_FILE = STATE_DIR / "last_run.json"
LOCK_FILE = STATE_DIR / "lock"
# A run record older than this is not trusted to explain pending changes.
MAX_UNFINISHED_AGE_SECONDS = 2 * 24 * 3600
# URLs of each kind a run record keeps, to tell later whether its writes landed:
# spread over the first SAMPLE_SPAN, which the first write carries.
SAMPLE_SIZE = 20
SAMPLE_SPAN = 5000
# Much smaller pulls needed, over SMALLER_PULL_ACCEPTED_AFTER_SECONDS, before the
# smaller feed is accepted (zscaler.sync). A gap longer than SMALLER_PULL_GAP_SECONDS
# between them starts the count again.
SMALLER_PULLS_NEEDED = 3
SMALLER_PULL_GAP_SECONDS = 36 * 3600
# True while a run must leave state/ as it found it (see the module docstring).
READ_ONLY = False


def _write(path, data):
    if not READ_ONLY:
        write_json(path, data)


def _read(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as err:
        logging.warning(f"Ignoring unreadable {path} ({err}).")
        return None


def mark_started(category_id, adds=(), removes=(), created=False):
    """Record that this run is about to change the category (None: about to create it).

    A few of the URLs it is about to add and remove are kept, so that a later run
    can tell whether any of these writes landed (landed()).
    """
    _write(RUN_STATE_FILE, {"category": category_id, "started": int(time.time()), "created": created,
                            "adds": _sample(adds), "removes": _sample(removes)})


def _sample(urls):
    """Up to SAMPLE_SIZE URLs spread over the first SAMPLE_SPAN, the first one included."""
    first = list(urls)[:SAMPLE_SPAN]
    return first[::max(1, len(first) // SAMPLE_SIZE)][:SAMPLE_SIZE]


def landed(record, present):
    """Whether the category's URLs (`present`, a set) show any write the record describes.

    Called once the record's category has been found. A record of creating it
    (category None, or created) has landed if the category holds nothing but the
    seed; once it holds more, only other runs can have put it there.
    """
    if record.get("created") or record.get("category") is None:
        return present <= {SEED_URL}
    adds, removes = record.get("adds"), record.get("removes")
    adds = adds if isinstance(adds, list) else []
    removes = removes if isinstance(removes, list) else []
    return any(u in present for u in adds) or any(u not in present for u in removes)


def mark_finished():
    """Record that this run's changes were activated, or that it made none."""
    if READ_ONLY:
        return
    try:
        RUN_STATE_FILE.unlink()
    except FileNotFoundError:
        pass


def unfinished(category_id=None, now=None):
    """The record of a recent previous run that stopped before activating, or None.

    A record for another category, an old record, or an unreadable file is not
    trusted: the pending changes are then treated as someone else's.
    """
    record = _read(RUN_STATE_FILE)
    if not isinstance(record, dict) or not isinstance(record.get("started"), (int, float)):
        return None
    now = time.time() if now is None else now
    if not -CLOCK_SLACK_SECONDS <= now - record["started"] <= MAX_UNFINISHED_AGE_SECONDS:
        return None
    if category_id is not None and record.get("category") not in (category_id, None):
        return None
    return record


def started_within(seconds, now=None):
    """True if a record of an unfinished run exists and is younger than `seconds`."""
    record = _read(RUN_STATE_FILE)
    if not isinstance(record, dict) or not isinstance(record.get("started"), (int, float)):
        return False
    now = time.time() if now is None else now
    return -CLOCK_SLACK_SECONDS <= now - record["started"] < seconds


def _last_pull():
    """The valid fields of last_run.json: candidates, limit, smaller_since."""
    record = _read(LAST_RUN_FILE)
    if not isinstance(record, dict):
        return {}
    out = {}
    if isinstance(record.get("candidates"), int) and record["candidates"] > 0:
        out["candidates"] = record["candidates"]
        if isinstance(record.get("limit"), int) and record["limit"] > 0:
            out["limit"] = record["limit"]
    if isinstance(record.get("smaller_since"), (int, float)):
        out["smaller_since"] = record["smaller_since"]
        if isinstance(record.get("smaller_pulls"), int):
            out["smaller_pulls"] = record["smaller_pulls"]
        if isinstance(record.get("smaller_last"), (int, float)):
            out["smaller_last"] = record["smaller_last"]
    return out


def pull_baseline(limit):
    """Distinct indicators a healthy pull should yield now, or None if no trusted pull is recorded.

    That is the size of the last trusted pull, scaled down if `limit` has been
    lowered since: a smaller limit is a deliberate change, not a broken pull.
    """
    record = _last_pull()
    if "candidates" not in record:
        return None
    size = record["candidates"]
    if record.get("limit") and limit < record["limit"]:
        size = size * limit / record["limit"]
    return int(size)


def record_trusted_pull(size, limit):
    """Remember the size of a trusted, non-empty pull; this also stops any smaller-feed clock."""
    if size > 0:
        _write(LAST_RUN_FILE, {"candidates": size, "limit": limit, "at": int(time.time())})


def smaller_pull_accepted(min_age_seconds, now=None):
    """Note that this complete, non-empty pull came back much smaller than expected.

    The first such pull starts a clock in last_run.json, and only a trusted pull
    stops it (record_trusted_pull). Returns True once SMALLER_PULLS_NEEDED much
    smaller pulls, this one included, span min_age_seconds: the smaller feed is
    then accepted.
    """
    record = _last_pull()
    now = time.time() if now is None else now
    since = record.get("smaller_since")
    last = record.get("smaller_last", since)
    if since is None or since > now + CLOCK_SLACK_SECONDS or now - last > SMALLER_PULL_GAP_SECONDS:
        record.update(smaller_since=int(now), smaller_last=int(now), smaller_pulls=1)
        _write(LAST_RUN_FILE, {**record, "at": int(now)})
        return False
    record["smaller_pulls"] = record.get("smaller_pulls", 1) + 1
    record["smaller_last"] = int(now)
    _write(LAST_RUN_FILE, {**record, "at": int(now)})
    return record["smaller_pulls"] >= SMALLER_PULLS_NEEDED and now - since >= min_age_seconds


class RunLock:
    """An exclusive, non-blocking lock on state/lock for the duration of a cycle.

    Uses fcntl where available (Linux, macOS). Elsewhere the run is not locked and
    a warning is logged.
    """

    def __init__(self):
        self.fd = None

    def acquire(self):
        """True if this process now holds the lock, False if another run holds it."""
        try:
            import fcntl
        except ImportError:
            logging.warning("Run lock unavailable on this platform; do not start two runs at once.")
            return True
        STATE_DIR.mkdir(mode=0o700, exist_ok=True)
        self.fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError as err:
            os.close(self.fd)
            self.fd = None
            if err.errno in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                return False
            # The filesystem can't lock (some NFS, SMB or container mounts).
            logging.warning(f"Run lock unavailable on this filesystem ({err}); do not start two runs at once.")
            return True

    def release(self):
        if self.fd is not None:
            import fcntl
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None
