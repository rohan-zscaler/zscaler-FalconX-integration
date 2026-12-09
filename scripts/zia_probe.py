"""
zia_probe.py
Live probes of ZIA API behavior that the integration's design depends on.

Every probe that writes uses only throwaway categories named
"ProbeTest-<YYYYMMDD>-<suffix>". No policy references these categories, so
activating them changes no enforcement. The test URLs are subdomains of
example.com and TEST-NET addresses, except where a probe explicitly samples
the local Falcon corpus.

Probes (one per run; each needs its own approval):
  session      Is the legacy session timeout idle-based or absolute, and what
               does a dead session return? Read-only: GET /status only.
  token        zidentity: how long a bearer token lasts, and what expiry returns.
               Read-only.
  concurrency  Can one admin hold N legacy sessions at once? Read-only.
  create       Category creation: the integration's payload (issue #40)
               against a modern payload.
  activation   Pending-change visibility across sessions, and what activates
               changes: another session's logout, expiry, the owner's logout,
               /status/activate from another session.
  expiry       Does a legacy session timing out activate its pending changes?
               (An observer keeps its own session alive and never logs out.)
  validator    Single-URL ADD_TO_LIST over crafted URL patterns: which ones
               400, whether the body names the URL, how accepted URLs are
               stored, ADD/REMOVE idempotency, and a mixed batch.
  size         The largest accepted PUT (bounded by remaining quota).
  rate         Burst behavior on /urlLookup and PUT: the 429 and Retry-After.
  editlock     Two sessions writing to the same category concurrently (409s).
  cleanup      Delete every ProbeTest-* category, activate, log out.

Credentials are read from config.ini at the repo root (see scripts/_common.py).

Usage (from the repo root):
  .venv/bin/python scripts/zia_probe.py <probe> [--auth legacy|zidentity] --confirm-host <host> ...

--auth defaults to [ZSCALER] auth_method. session, expiry, concurrency and editlock
are legacy-only; token is zidentity-only.
"""
import argparse
import collections
import concurrent.futures
import json
import re
import sys
import time
from typing import Any, Optional

import _common as c

DATE = time.strftime("%Y%m%d", time.gmtime())
PREFIX = "ProbeTest-"
SEED = f"seed-{DATE}.probe.example.com"
WRITE_GAP_S = 1.1  # keep writes under the documented 1/sec limit
_last_write = 0.0

# What the integration sends when it adds URLs (intelbridge/zscaler/zscaler.py put_chunks).
def put_payload(name: str, urls: list[str]) -> dict[str, Any]:
    return {"customCategory": "true", "superCategory": "USER_DEFINED", "urls": urls,
            "configuredName": name}


VALIDATOR_CASES = [
    ("plain", "plain.probe.example.com"),
    ("path", "path.probe.example.com/a/b"),
    ("trailing_slash", "slash.probe.example.com/"),
    ("uppercase", "UPPER.Probe.Example.com/A/B"),
    ("scheme_http", "http://scheme.probe.example.com/x"),
    ("scheme_https", "https://schemes.probe.example.com/x"),
    ("port", "port.probe.example.com:8080"),
    ("port_path", "portpath.probe.example.com:8080/x"),
    ("query", "query.probe.example.com/a?b=1&c=2"),
    ("html_path", "html.probe.example.com/index.html"),
    ("js_query", "js.probe.example.com/t.js?site=abc123"),
    ("oauth_error", "oauth.probe.example.com/oauth2/authorize?error=access_denied&error_description=denied"),
    ("entity_amp", "amp.probe.example.com/a?b=1&amp;c=2"),
    ("entity_numeric", "num.probe.example.com/a&#x2F;b"),
    ("entity_decimal", "dec.probe.example.com/a&#47;b"),
    ("entity_lt", "lt.probe.example.com/a&lt;b&gt;"),
    ("percent_space", "pct.probe.example.com/a%20b"),
    ("percent_script", "pcts.probe.example.com/%3Cscript%3E"),
    ("brackets", "brk.probe.example.com/a[1]"),
    ("parens", "par.probe.example.com/a(1)"),
    ("markdown_link", "[md.probe.example.com](http://md.probe.example.com)"),
    ("angle", "ang.probe.example.com/<b>"),
    ("script_tag", "scr.probe.example.com/<script>x</script>"),
    ("double_quote", 'dq.probe.example.com/a"b'),
    ("single_quote", "sq.probe.example.com/a'b"),
    ("whitespace", "ws.probe.example.com/a b"),
    ("backslash", "bs.probe.example.com\\a"),
    ("colon_in_path", "colon.probe.example.com/a:b"),
    ("double_slash_query", "dsq.probe.example.com/r?u=http://x.probe.example.com/y"),
    ("fragment", "frag.probe.example.com/a#frag"),
    ("userinfo", "user@ui.probe.example.com/x"),
    ("ipv4", "203.0.113.10/x"),
    ("ipv4_port", "203.0.113.11:8443/x"),
    ("ipv6", "[2001:db8::1]/x"),
    ("idn_unicode", "exämple-idn.probe.example.com"),
    ("idn_punycode", "xn--exmple-idn-v8a.probe.example.com"),
    ("unicode_path", "upath.probe.example.com/ä"),
    ("wildcard", ".wild.probe.example.com"),
    ("len_250", "l250.probe.example.com/" + "a" * 226),
    ("len_1100", "l1100.probe.example.com/" + "a" * 1076),
    ("trailing_dot", "tdot.probe.example.com."),
]


# --- helpers -------------------------------------------------------------------------
def out_json(resp) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


def pace_write() -> None:
    """Keep at least WRITE_GAP_S seconds between write calls."""
    global _last_write
    wait = WRITE_GAP_S - (time.monotonic() - _last_write)
    if wait > 0:
        time.sleep(wait)
    _last_write = time.monotonic()


def fresh(z: c.ZiaClient, max_age: float = 200) -> c.ZiaClient:
    """Return a client whose session or token is younger than max_age seconds.

    Legacy: logs out the old session and logs in a new one, but only while /status
    is ACTIVE. A logout activates pending changes, and /status is tenant-wide, so
    while anything is pending the old session is kept instead: its timeout is idle
    based, so the status read that checks it also keeps it alive.
    """
    if z.mode == "zidentity":
        max_age = 0.8 * (z.expires_in or 3600)
    if z.authenticated_at is not None and time.monotonic() - z.authenticated_at < max_age:
        return z
    if z.mode == "legacy" and z.authenticated_at is not None:
        code, state, _ = status(z)
        if code == 200 and state != "ACTIVE":
            return z
        if code == 200:
            z.logout()
    nz = c.ZiaClient(z.mode, z.label)
    nz.log = z.log  # keep one combined log
    info = nz.login()
    if info["status"] != 200:
        raise RuntimeError(f"re-login failed: {info}")
    return nz


def status(z: c.ZiaClient) -> tuple[int, Optional[str], dict]:
    resp, info = z.request("GET", "/status")
    body = out_json(resp)
    return resp.status_code, (body or {}).get("status") if isinstance(body, dict) else None, info


def find_category(z: c.ZiaClient, name: str) -> Optional[dict]:
    resp, _ = z.request("GET", "/urlCategories/lite")
    for x in out_json(resp) or []:
        if x.get("configuredName") == name:
            return x
    return None


def create_category(z: c.ZiaClient, name: str, payload_style: str = "modern") -> tuple[Any, dict]:
    if payload_style == "integration":  # exactly what create_catagory() sends today
        payload = {"id": 0, "configuredName": name, "customCategory": "true",
                   "superCategory": "USER_DEFINED", "urls": [SEED]}
    else:
        payload = {"configuredName": name, "customCategory": True, "superCategory": "USER_DEFINED",
                   "type": "URL_CATEGORY", "urls": [SEED],
                   "description": "Throwaway category for intelbridge API probes; safe to delete."}
    pace_write()
    resp, info = z.request("POST", "/urlCategories", data=json.dumps(payload))
    return out_json(resp), info


def put_urls(z: c.ZiaClient, cat_id: str, name: str, urls: list[str], action: str) -> tuple[Any, dict]:
    pace_write()
    resp, info = z.request("PUT", f"/urlCategories/{cat_id}?action={action}",
                           data=json.dumps(put_payload(name, urls)))
    return out_json(resp), info


def get_category(z: c.ZiaClient, cat_id: str) -> dict:
    resp, _ = z.request("GET", f"/urlCategories/{cat_id}")
    return out_json(resp) or {}


def ensure_probe_category(z: c.ZiaClient, suffix: str) -> tuple[c.ZiaClient, dict]:
    name = f"{PREFIX}{DATE}-{suffix}"
    found = find_category(z, name)
    if found:
        return z, found
    body, info = create_category(z, name)
    if info["status"] != 200:
        raise RuntimeError(f"could not create {name}: {info}")
    return z, {"id": body["id"], "configuredName": name}


def mentions(body: str, url: str) -> bool:
    """True when an error body names the URL (or its host)."""
    host = re.split(r"[/:?#]", url.split("://")[-1].lstrip("."), 1)[0]
    return bool(body) and (url in body or (len(host) > 6 and host in body))


# --- probes --------------------------------------------------------------------------
def probe_session(args) -> dict[str, Any]:
    """Three idle patterns from one start time.

    A: GET every 30 s (active).  B: one GET at ttl+60 (fully idle).
    C: GETs at ttl-60 and ttl+120 (gap shorter than ttl).
    If A dies near ttl the lifetime is absolute. If A outlives 2x ttl and C is
    alive at its second check, the timeout is idle-based (sliding).
    """
    ttl = args.ttl
    clients = {k: c.ZiaClient("legacy", k) for k in ("A-active", "B-idle", "C-gap")}
    for z in clients.values():
        if z.login()["status"] != 200:
            raise RuntimeError(f"{z.label} login failed: {z.log[-1]}")
    t0 = time.monotonic()
    plan = {"B-idle": [ttl + 60], "C-gap": [ttl - 60, ttl + 120]}
    deaths: dict[str, Any] = {}
    horizon = args.max_minutes * 60 if args.max_minutes else max(2.5 * ttl, ttl + 300)
    next_a = 0.0
    while time.monotonic() - t0 < horizon and len(deaths) < 3:
        now = time.monotonic() - t0
        due = []
        if "A-active" not in deaths and now >= next_a:
            due.append("A-active")
            next_a = now + 30
        for k, checks in plan.items():
            if k not in deaths and checks and now >= checks[0]:
                checks.pop(0)
                due.append(k)
        for k in due:
            code, state, info = status(clients[k])
            print(f"  t+{now:6.0f}s {k:<9} -> {code} {state or info.get('body', '')[:120]}")
            if code != 200:
                deaths[k] = {"t_s": round(now), "status": code, "body": info.get("body")}
        if all(not plan[k] for k in plan) and "A-active" in deaths:
            break
        time.sleep(5)
    # A dead session: does a second request return the same thing?
    for k, d in deaths.items():
        code, _, info = status(clients[k])
        d["second_attempt"] = {"status": code, "body": info.get("body")}
    alive = [k for k in clients if k not in deaths]
    for k in alive:
        clients[k].logout()
    verify = c.ZiaClient("legacy", "verify")
    verify.login()
    verify.logout()
    a_dead = deaths.get("A-active", {}).get("t_s")
    verdict = ("absolute lifetime (active session died)" if a_dead and a_dead < 1.5 * ttl
               else "idle-based (active session outlived the ttl)" if not a_dead else "inconclusive")
    log = [e for z in clients.values() for e in z.log] + verify.log
    return {"ttl_assumed_s": ttl, "deaths": deaths, "alive_at_end": alive, "verdict": verdict,
            "log": sorted(log, key=lambda e: e["at"])}


def probe_token(args) -> dict[str, Any]:
    """Hold one ZIdentity token and GET /status every 60 s until it stops working."""
    z = c.ZiaClient("zidentity")
    info = z.login()
    expires = int(info.get("expires_in") or 3600)
    t0 = time.monotonic()
    death = None
    while time.monotonic() - t0 < expires + 300:
        code, state, i = status(z)
        print(f"  t+{time.monotonic() - t0:6.0f}s -> {code} {state or i.get('body', '')[:120]}")
        if code != 200:
            death = {"t_s": round(time.monotonic() - t0), "status": code, "body": i.get("body")}
            break
        time.sleep(60)
    return {"expires_in": expires, "death": death, "log": z.log}


def probe_concurrency(args) -> dict[str, Any]:
    """Open N legacy sessions, check each is usable, then log all out."""
    sessions = []
    for n in range(args.n):
        z = c.ZiaClient("legacy", f"S{n + 1}")
        info = z.login()
        print(f"  login S{n + 1}: {info['status']}")
        if info["status"] != 200:
            break
        sessions.append(z)
        time.sleep(0.6)  # authenticatedSession is limited to 2/sec
    usable = {}
    for z in sessions:
        code, state, _ = status(z)
        usable[z.label] = code
    for z in sessions:
        z.logout()
    return {"requested": args.n, "opened": len(sessions), "status_by_session": usable,
            "log": [e for z in sessions for e in z.log]}


def probe_create(args) -> dict[str, Any]:
    """Create one category with the integration's payload and one with a modern payload."""
    z = c.ZiaClient(args.mode)
    z.login()
    results = {}
    for style in ("integration", "modern"):
        name = f"{PREFIX}{DATE}-create-{style}"
        if find_category(z, name):
            results[style] = "already exists"
            continue
        body, info = create_category(z, name, style)
        results[style] = {"status": info["status"], "body": info.get("body"),
                          "response_keys": sorted(body) if isinstance(body, dict) else None}
        print(f"  {style:<12} -> {info['status']} {info.get('body', '')[:200]}")
    z.logout()
    return {"results": results, "log": z.log}


def probe_activation(args) -> dict[str, Any]:
    """Which events activate pending changes, and who can see them."""
    steps: list[dict[str, Any]] = []

    def step(name, **kw):
        kw["step"] = name
        kw["at"] = c.utc_now()
        steps.append(kw)
        print(f"  {name}: {kw}")

    if args.mode == "zidentity":
        z = c.ZiaClient("zidentity")
        z.login()
        step("status_initial", status=status(z)[1])
        z, cat = ensure_probe_category(z, "activation-zidentity")
        step("after_create", status=status(z)[1])
        put_urls(z, cat["id"], cat["configuredName"], ["zidentity-a.probe.example.com"], "ADD_TO_LIST")
        step("after_add", status=status(z)[1])
        for wait in (60, 300):
            time.sleep(wait)
            step(f"after_wait_{wait}s", status=status(z)[1])
        pace_write()
        resp, info = z.request("POST", "/status/activate")
        step("activate", http=info["status"], body=out_json(resp))
        step("final", status=status(z)[1])
        return {"steps": steps, "log": z.log}

    ttl = args.ttl
    a = c.ZiaClient("legacy", "A-owner")
    a.login()
    step("A_status_initial", status=status(a)[1])
    if status(a)[1] != "ACTIVE":
        raise RuntimeError("tenant has pending changes before the probe; activate or wait, then re-run")
    name = f"{PREFIX}{DATE}-activation"
    body, info = create_category(a, name)
    if info["status"] != 200:
        raise RuntimeError(f"create failed: {info}")
    cat_id = body["id"]
    step("A_created_category", id=cat_id, A_status=status(a)[1])

    b = c.ZiaClient("legacy", "B-observer")
    b.login()
    step("B_new_session_sees", status=status(b)[1],
         category_visible=bool(find_category(b, name)))
    b.logout()
    obs = c.ZiaClient("legacy", "C-observer")
    obs.login()
    st = status(obs)[1]
    step("C_after_B_logout", status=st)

    if st != "ACTIVE":
        # Leave A idle until it expires; C keeps its own session alive and watches /status.
        t0 = time.monotonic()
        changed_at = None
        while time.monotonic() - t0 < ttl + 240:
            time.sleep(30)
            obs = fresh(obs, max_age=min(200, ttl * 0.6))
            s = status(obs)[1]
            if s == "ACTIVE":
                changed_at = round(time.monotonic() - t0)
                break
        step("C_watch_A_expiry", became_active_after_s=changed_at, ttl_assumed_s=ttl)

    # Owner logout activates?
    a2 = c.ZiaClient("legacy", "A2-owner")
    a2.login()
    put_urls(a2, cat_id, name, ["owner-logout.probe.example.com"], "ADD_TO_LIST")
    step("A2_added", A2_status=status(a2)[1], C_status=status(obs)[1])
    a2.logout()
    obs = fresh(obs, max_age=min(200, ttl * 0.6))
    step("C_after_A2_logout", status=status(obs)[1])

    # Activation from another session?
    a3 = c.ZiaClient("legacy", "A3-owner")
    a3.login()
    put_urls(a3, cat_id, name, ["cross-activate.probe.example.com"], "ADD_TO_LIST")
    step("A3_added", A3_status=status(a3)[1])
    obs = fresh(obs, max_age=min(200, ttl * 0.6))
    pace_write()
    resp, info = obs.request("POST", "/status/activate")
    step("C_activates", http=info["status"], body=out_json(resp),
         C_status=status(obs)[1], A3_status=status(a3)[1])
    a3.logout()
    stored = get_category(obs, cat_id).get("urls")
    step("final", status=status(obs)[1], stored_urls=stored)
    obs.logout()
    log = sorted(a.log + b.log + obs.log + a2.log + a3.log, key=lambda e: e["at"])
    return {"steps": steps, "category": name, "log": log}


def probe_expiry(args) -> dict[str, Any]:
    """Does a session timing out activate its pending changes?

    Owner A makes one change and then goes silent (no logout). Observer O
    keeps its own session alive with GET /status every 30 s (the timeout is
    idle-based) and never logs out until the end, so the only event that can
    activate A's change is A's session expiring.
    """
    o = c.ZiaClient("legacy", "O-observer")
    o.login()
    code, st, _ = status(o)
    if st != "ACTIVE":
        raise RuntimeError(f"tenant not ACTIVE before the probe (status {st!r}); re-run when it is")
    a = c.ZiaClient("legacy", "A-owner")
    a.login()
    a, cat = ensure_probe_category(a, "expiry")
    _, put = put_urls(a, cat["id"], cat["configuredName"], [f"expiry-{int(time.time())}.probe.example.com"],
                      "ADD_TO_LIST")
    last_a = time.monotonic()
    _, a_state, _ = status(a)
    print(f"  A added a URL ({put['status']}); A sees {a_state}")
    flipped_after = None
    timeline = []
    while time.monotonic() - last_a < args.ttl + 240:
        time.sleep(30)
        code, st, info = status(o)
        t = round(time.monotonic() - last_a)
        timeline.append({"t_since_A_last_request_s": t, "status": st or info.get("body")})
        print(f"  t+{t:4d}s since A's last request: O sees {st or info.get('body', '')[:80]}")
        if st == "ACTIVE":
            flipped_after = t
            break
    code, _, info = status(a)
    a_after = {"status": code, "body": info.get("body")}
    o.logout()
    return {"ttl_assumed_s": args.ttl, "activated_after_s": flipped_after, "timeline": timeline,
            "a_session_after": a_after,
            "verdict": ("expiry activates pending changes" if flipped_after
                        else "no activation observed within ttl+240 s"),
            "log": sorted(a.log + o.log, key=lambda e: e["at"])}


def probe_validator(args) -> dict[str, Any]:
    z = c.ZiaClient(args.mode)
    z.login()
    z, cat = ensure_probe_category(z, f"validator-{args.mode}")
    cat_id, name = cat["id"], cat["configuredName"]
    cases = list(VALIDATOR_CASES)
    if args.from_corpus:
        cases += corpus_samples(args.from_corpus)
    results = []
    for label, url in cases:
        z = fresh(z)
        body, info = put_urls(z, cat_id, name, [url], "ADD_TO_LIST")
        err = info.get("body", "")
        r = {"label": label, "url": url, "status": info["status"], "body": err,
             "names_url": mentions(err, url) if info["status"] != 200 else None}
        results.append(r)
        print(f"  {label:<20} {info['status']} {err[:140]}")
    # How accepted URLs are stored.
    z = fresh(z)
    stored = get_category(z, cat_id).get("urls") or []
    accepted = [r for r in results if r["status"] == 200]
    # Idempotency: ADD something already present, REMOVE something absent.
    z = fresh(z)
    _, dup_add = put_urls(z, cat_id, name, [VALIDATOR_CASES[0][1]], "ADD_TO_LIST")
    _, absent_rm = put_urls(z, cat_id, name, ["never-added.probe.example.com"], "REMOVE_FROM_LIST")
    # Mixed batch: 9 good + 1 known-bad (if any case was rejected).
    rejected = [r for r in results if r["status"] == 400]
    mixed = None
    if rejected:
        batch = [f"mixed{i}.probe.example.com/x" for i in range(9)] + [rejected[0]["url"]]
        z = fresh(z)
        _, mi = put_urls(z, cat_id, name, batch, "ADD_TO_LIST")
        mixed = {"bad_url": rejected[0]["url"], "status": mi["status"], "body": mi.get("body"),
                 "names_url": mentions(mi.get("body", ""), rejected[0]["url"])}
    # Remove everything that was accepted, plus the mixed goods, to free quota.
    z = fresh(z)
    removal_urls = [r["url"] for r in accepted] + [f"mixed{i}.probe.example.com/x" for i in range(9)]
    _, rm = put_urls(z, cat_id, name, removal_urls, "REMOVE_FROM_LIST")
    remove_by_stored = None
    if rm["status"] != 200:
        # Retry removal using the stored forms, which is what a diff-based sync would send.
        z = fresh(z)
        leftovers = [u for u in get_category(z, cat_id).get("urls") or [] if u != SEED]
        _, rs = put_urls(z, cat_id, name, leftovers, "REMOVE_FROM_LIST")
        remove_by_stored = {"status": rs["status"], "body": rs.get("body"), "n": len(leftovers)}
    z = fresh(z)
    after = get_category(z, cat_id).get("urls") or []
    if z.mode == "legacy":
        z.logout()
    return {
        "category": name, "results": results, "stored_after_adds": stored,
        "idempotency": {"add_existing": {"status": dup_add["status"], "body": dup_add.get("body")},
                        "remove_absent": {"status": absent_rm["status"], "body": absent_rm.get("body")}},
        "mixed_batch": mixed,
        "remove_as_sent": {"status": rm["status"], "body": rm.get("body")},
        "remove_by_stored_form": remove_by_stored,
        "remaining_after_cleanup": after,
        "log": z.log,
    }


def corpus_samples(n: int) -> list[tuple[str, str]]:
    """Up to n Falcon corpus URLs per interesting feature, from the newest recon corpus."""
    import recon
    files = sorted(c.OUT_DIR.glob("*-falcon-corpus.json"))
    if not files:
        print("  (no falcon corpus found; run recon.py first)")
        return []
    ids = json.loads(files[-1].read_text())["current"]
    picked: dict[str, list[str]] = collections.defaultdict(list)
    for i in ids:
        v = recon.strip_type_prefix(i)
        for f in recon.features(v):
            if f in ("query", "scheme_http", "scheme_https"):
                continue
            if len(picked[f]) < n:
                picked[f].append(v)
    return [(f"corpus:{f}", v) for f, vs in picked.items() for v in vs]


def probe_size(args) -> dict[str, Any]:
    """Grow the PUT size until it fails, staying inside the remaining URL quota."""
    z = c.ZiaClient(args.mode)
    z.login()
    resp, _ = z.request("GET", "/urlCategories/urlQuota")
    quota = out_json(resp) or {}
    remaining = int(quota.get("remainingUrlsQuota", 0))
    z, cat = ensure_probe_category(z, f"size-{args.mode}")
    cat_id, name = cat["id"], cat["configuredName"]
    results = []
    for size in args.sizes:
        if size > remaining * 0.5:
            results.append({"size": size, "skipped": f"exceeds half of remaining quota {remaining}"})
            continue
        urls = [f"s{size}-{i}.probe.example.com" for i in range(size)]
        z = fresh(z, max_age=120)
        _, add = put_urls(z, cat_id, name, urls, "ADD_TO_LIST")
        z = fresh(z, max_age=120)
        _, rm = put_urls(z, cat_id, name, urls, "REMOVE_FROM_LIST") if add["status"] == 200 else (None, {})
        r = {"size": size, "add_status": add["status"], "add_elapsed_s": add["elapsed_s"],
             "add_body": add.get("body"), "remove_status": rm.get("status"),
             "remove_elapsed_s": rm.get("elapsed_s")}
        results.append(r)
        print(f"  size {size:<6} add {add['status']} in {add['elapsed_s']}s  remove {rm.get('status')}")
        if add["status"] != 200:
            break
    if z.mode == "legacy":
        z.logout()
    return {"quota_before": quota, "results": results, "log": z.log}


def probe_rate(args) -> dict[str, Any]:
    """Back-to-back calls with no pacing until the first 429 (or the call cap)."""
    z = c.ZiaClient(args.mode)
    z.login()
    out: dict[str, Any] = {}
    for target in args.targets:
        calls = []
        z = fresh(z)
        if target == "put":
            z, cat = ensure_probe_category(z, f"rate-{args.mode}")
        for n in range(args.calls):
            if target == "lookup":
                resp, info = z.request("POST", "/urlLookup", data=json.dumps([f"rate{n}.probe.example.com"]))
            else:
                action = "ADD_TO_LIST" if n % 2 == 0 else "REMOVE_FROM_LIST"
                resp, info = z.request("PUT", f"/urlCategories/{cat['id']}?action={action}",
                                       data=json.dumps(put_payload(cat["configuredName"],
                                                                   ["rate.probe.example.com"])))
            calls.append({"n": n, "status": info["status"], "elapsed_s": info["elapsed_s"],
                          "rate_headers": info.get("rate_headers"), "body": info.get("body")})
            if info["status"] == 429:
                print(f"  {target}: 429 after {n + 1} calls; headers={info.get('rate_headers')}")
                break
        else:
            print(f"  {target}: no 429 in {args.calls} back-to-back calls")
        out[target] = calls
        time.sleep(65)  # let the per-second and per-minute windows drain
    if z.mode == "legacy":
        z.logout()
    out["log"] = z.log
    return out


def probe_editlock(args) -> dict[str, Any]:
    """Two sessions PUT to the same category at the same instant, several rounds."""
    a = c.ZiaClient("legacy", "A")
    b = c.ZiaClient("legacy", "B")
    a.login()
    b.login()
    a, cat = ensure_probe_category(a, "editlock")
    rounds = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for n in range(args.rounds):
            urls = {"A": [f"lock-a{n}.probe.example.com"], "B": [f"lock-b{n}.probe.example.com"]}
            futs = {k: pool.submit(z.request, "PUT", f"/urlCategories/{cat['id']}?action=ADD_TO_LIST",
                                   data=json.dumps(put_payload(cat["configuredName"], urls[k])))
                    for k, z in (("A", a), ("B", b))}
            r = {k: f.result()[1] for k, f in futs.items()}
            rounds.append({k: {"status": v["status"], "body": v.get("body")} for k, v in r.items()})
            print(f"  round {n}: A {r['A']['status']}  B {r['B']['status']}")
            time.sleep(2)
    a.logout()
    b.logout()
    return {"rounds": rounds, "log": sorted(a.log + b.log, key=lambda e: e["at"])}


def probe_cleanup(args) -> dict[str, Any]:
    z = c.ZiaClient(args.mode)
    z.login()
    resp, _ = z.request("GET", "/urlCategories/lite")
    probes = [x for x in out_json(resp) or [] if str(x.get("configuredName", "")).startswith(PREFIX)]
    deleted = []
    for x in probes:
        z = fresh(z)
        pace_write()
        _, info = z.request("DELETE", f"/urlCategories/{x['id']}")
        deleted.append({"name": x["configuredName"], "status": info["status"], "body": info.get("body")})
        print(f"  delete {x['configuredName']}: {info['status']}")
    z = fresh(z)
    pace_write()
    resp, info = z.request("POST", "/status/activate")
    activation = {"status": info["status"], "body": out_json(resp)}
    print(f"  activate: {activation}")
    if z.mode == "legacy":
        # Log out only once nothing is pending: /status is tenant-wide, and another
        # admin's activation can hold this one (INPROGRESS).
        _, state, _ = status(z)
        if state == "ACTIVE":
            z.logout()
        else:
            print(f"  not logging out: /status is {state!r}; the session is left to expire")
    return {"deleted": deleted, "activation": activation, "log": z.log}


PROBES = {
    "session": (probe_session, "legacy"), "token": (probe_token, "zidentity"),
    "concurrency": (probe_concurrency, "legacy"), "create": (probe_create, None),
    "activation": (probe_activation, None), "expiry": (probe_expiry, "legacy"),
    "validator": (probe_validator, None),
    "size": (probe_size, None), "rate": (probe_rate, None),
    "editlock": (probe_editlock, "legacy"), "cleanup": (probe_cleanup, None),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("probe", choices=sorted(PROBES))
    parser.add_argument("--auth", dest="mode", choices=("configured",) + c.AUTH_METHODS,
                        default="configured", help="ZIA auth method (default: [ZSCALER] auth_method)")
    parser.add_argument("--config", help="config.ini to read (default: run/config.ini, then config.ini)")
    parser.add_argument("--confirm-host", action="append", default=[])
    parser.add_argument("--ttl", type=int, default=300, help="expected session timeout in seconds")
    parser.add_argument("--max-minutes", type=float, default=0, help="session probe horizon override")
    parser.add_argument("--n", type=int, default=5, help="concurrency: sessions to open")
    parser.add_argument("--from-corpus", type=int, default=0,
                        help="validator: also test up to N Falcon corpus URLs per feature")
    parser.add_argument("--sizes", type=int, nargs="+", default=[1000, 5000, 10000, 20000])
    parser.add_argument("--targets", nargs="+", choices=("lookup", "put"), default=["lookup", "put"])
    parser.add_argument("--calls", type=int, default=10, help="rate: back-to-back calls per target")
    parser.add_argument("--rounds", type=int, default=5, help="editlock: concurrent rounds")
    args = parser.parse_args()

    fn, forced_mode = PROBES[args.probe]
    config_path = c.load_credentials(args.config)
    if args.mode == "configured":
        args.mode = c.auth_method()
    if forced_mode and args.mode != forced_mode:
        print(f"The {args.probe} probe only applies to {forced_mode} auth; using {forced_mode}.")
        args.mode = forced_mode
    print(f"Config: {config_path}   auth method for this run: {args.mode}")
    gaps = c.missing(*c.AUTH_REQUIRED[args.mode])
    if gaps:
        print(f"{args.mode} auth is not configured: {', '.join(gaps)} empty")
        return 1
    c.confirm_hosts(c.ZiaClient(args.mode).hosts(), args.confirm_host)
    print(f"\n[{args.probe} / {args.mode}] started {c.utc_now()}")
    started = c.utc_now()
    try:
        result = fn(args)
    except Exception as err:
        result = {"error": c.scrub(f"{type(err).__name__}: {err}")}
        print(f"  ERROR: {result['error']}")
    result.update({"probe": args.probe, "mode": args.mode, "started": started, "finished": c.utc_now()})
    path = c.write_out(f"probe-{args.probe}-{args.mode}", result)
    summary = {k: v for k, v in result.items() if k not in ("log", "results", "steps")}
    print("\n" + json.dumps(summary, indent=2, default=str)[:4000])
    print(f"\nFull result: {path.relative_to(c.REPO)}")
    return 0 if "error" not in result else 1


if __name__ == "__main__":
    sys.exit(main())
