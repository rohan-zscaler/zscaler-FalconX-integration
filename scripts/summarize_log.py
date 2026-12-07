"""
summarize_log.py
Summarize an integration log without exposing secrets.

The integration's log_http_error() dumps whole HTTP exchanges, which on the
fork branches can include the password, the obfuscated API key and the
JSESSIONID. This script never prints those blocks. It keeps only log records
that match known-safe patterns, scrubs every configured secret from them, and
adds counts and phase timings.

Usage:
  .venv/bin/python scripts/summarize_log.py run/baseline-1/logs/<file>.log [--config run/baseline-1/config.ini]
"""
import argparse
import collections
import datetime
import re
import sys

import _common as c

TS = re.compile(r"^(\d\d/\d\d/\d{4} \d\d:\d\d:\d\d [AP]M) (.*)$")
SAFE = [
    r"^Intel Bridge main routine", r"^Initializing", r"^Starting Pull/Prepare/Push", r"^Looping",
    r"^Confirming URL category", r"^Validated URL category", r"^Creating URL category",
    r"^Retrieved: \d+", r"^Total indicators retrieved", r"^Missing Next-Page",
    r"^Preparing Indicators", r"^Successfully prepared",
    r"^\[Zscaler API\] Beginning URL look up", r"^\[Zscaler API\] /urlLookup chunk",
    r"^urlClassificationsWithSecurityAlert qty",
    r"^\[Zscaler API\] Proactive JSESSIONID refresh", r"^\[Zscaler API\] 40\d", r"^\[Zscaler API\] 41\d",
    r"^\[Zscaler API\] Rate limit", r"^\[Zscaler API\] Connection", r"^\[Zscaler API\] 400 Bad Request",
    r"^\[Zscaler API\] Safely removing", r"^\[Zscaler API\] Pushing new indicators",
    r"^\[Zscaler API\] Activating changes", r"^\[Zscaler API\] New change status",
    r"^\[Zscaler API\] Changes activated", r"^\[Zscaler API\] Activate Changes error",
    r"^\[Zscaler API\] .*error", r"^\[Zscaler API\] Session cleanup", r"^Successfully logged out",
    r"^Error logging out", r"^Error authenticating", r"^Finished loop", r"^Total run time",
    r"^Indicators (attempted|pushed|removed|rejected)", r"^Authenticating (user|client)",
    r"^Logging out user", r"^\[Falcon API\]", r"^\[\w+\] ",
]
SAFE_RE = [re.compile(p) for p in SAFE]
COUNTERS = {
    "proactive_refresh": r"Proactive JSESSIONID refresh",
    "zia_auth": r"^Authenticating user",
    "http_401": r"\b401\b", "http_403": r"\b403\b", "http_409": r"\b409\b", "http_412": r"\b412\b",
    "http_429": r"Rate limit reached|\b429\b", "lookup_400_skip": r"400 Bad Request: One or more",
    "put_400_drop": r"400 Bad Request .*DROPPING", "connection_error": r"Connection refused",
    "http_failure_dumps": r"^HTTP related failure",
}


# Records whose continuation lines are known to be safe to show (the end-of-loop summary).
SAFE_CONTINUATION = re.compile(r"^Finished loop")
CONT_LINE = re.compile(r"^\s*(Total run time|Indicators (attempted|pushed|removed|rejected)):")


def records(path):
    """Yield (timestamp, first_line, continuation_lines) for each log record."""
    ts, first, extra = None, None, []
    with open(path, errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            m = TS.match(line)
            if m:
                if first is not None:
                    yield ts, first, extra
                ts, first, extra = m.group(1), m.group(2), []
            elif first is not None:
                extra.append(line)
    if first is not None:
        yield ts, first, extra


def rejected_summary(directory):
    """Count rejected-log entries by label and URL count, never printing the URLs."""
    import ast
    import pathlib
    counts = collections.Counter()
    urls = collections.Counter()
    for f in sorted(pathlib.Path(directory).glob("*.log")):
        for line in f.read_text(errors="replace").splitlines():
            m = re.match(r"^[\d: -]+: (.*?): (\[.*\])$", line)
            if not m:
                continue
            label = re.sub(r"\{.*", "", m.group(1))[:120]
            try:
                n = len(ast.literal_eval(m.group(2)))
            except (ValueError, SyntaxError):
                n = -1
            counts[label] += 1
            urls[label] += max(n, 0)
    return counts, urls


def parse_ts(s):
    return datetime.datetime.strptime(s, "%m/%d/%Y %I:%M:%S %p")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("log")
    p.add_argument("--config", help="config.ini whose secrets to scrub (default: the scripts' lookup)")
    p.add_argument("--max-lines", type=int, default=200)
    p.add_argument("--rejected", help="logs/rejected_log directory to count (labels and URL counts only)")
    args = p.parse_args()
    c.load_credentials(args.config)

    counts = collections.Counter()
    phases = {}
    lookup_sent = lookup_recv = 0
    shown = 0
    summary_lines: list[str] = []
    first_ts = last_ts = None
    put_400_messages = collections.Counter()
    for ts, line, extra in records(args.log):
        first_ts = first_ts or ts
        last_ts = ts
        for name, pat in COUNTERS.items():
            if re.search(pat, line):
                counts[name] += 1
        m = re.search(r"/urlLookup chunk \w+: sent=(\d+) received=(\d+)", line)
        if m:
            lookup_sent += int(m.group(1))
            lookup_recv += int(m.group(2))
        for key, pat in (("lookup_start", "Beginning URL look up"), ("remove_start", "Safely removing"),
                         ("add_start", "Pushing new indicators"), ("activate_start", "Activating changes"),
                         ("activated", "Changes activated"), ("finished", "Finished loop")):
            if pat in line and key not in phases:
                phases[key] = ts
        if line.startswith("HTTP related failure"):
            continue  # the raw exchange dump: never shown
        m = re.search(r"DROPPING chunk of (\d+).*?Response: (\{.*?\})", line)
        if m:
            put_400_messages[c.scrub(m.group(2))[:160]] += 1
            counts["put_400_dropped_urls"] += int(m.group(1))
        if any(r.search(line) for r in SAFE_RE) and "chunk balanced" not in line:
            if shown < args.max_lines:
                print(f"{ts}  {c.scrub(line)[:300]}" + (f"  (+{len(extra)} lines)" if extra else ""))
                shown += 1
            if SAFE_CONTINUATION.search(line):
                summary_lines.extend(c.scrub(x.strip()) for x in extra if CONT_LINE.match(x))
    print("\n== end-of-loop summary ==")
    for x in summary_lines:
        print(f"  {x}")
    if put_400_messages:
        print("\n== PUT 400 drop reasons ==")
        for msg, n in put_400_messages.most_common():
            print(f"  {n:>4}  {msg}")
    if args.rejected:
        rc, ru = rejected_summary(args.rejected)
        print("\n== rejected_log (entries / URLs) ==")
        for label in rc:
            print(f"  {rc[label]:>4} / {ru[label]:>5}  {label}")
    print("\n== counts ==")
    for k, v in sorted(counts.items()):
        print(f"  {k:<20} {v}")
    print(f"  lookup_sent          {lookup_sent}\n  lookup_received      {lookup_recv}")
    print("\n== phases ==")
    for k, v in phases.items():
        rel = (parse_ts(v) - parse_ts(first_ts)).total_seconds() if first_ts else 0
        print(f"  {k:<16} {v}  (t+{rel:.0f}s)")
    if first_ts and last_ts:
        print(f"  total            {(parse_ts(last_ts) - parse_ts(first_ts)).total_seconds():.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
