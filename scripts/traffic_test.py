"""
traffic_test.py
Does ZIA block the requests that the bridge's canonical entries are meant to block?

The bridge pushes lower-case entries: a bare IP for an IP indicator (any port),
host/path for a domain indicator (port dropped), with the query kept. ZIA's API
accepts those entries but can't say how its URL matching treats them, so this
test sends real requests through ZIA and records which ones it blocks.

Plain http:// targets are used throughout, so the result depends only on URL
matching, not on whether SSL inspection is on. (For https://, ZIA sees the path
and query only with SSL inspection.)

  setup    (needs ZIA API credentials) creates the category
           ProbeTest-<date>-traffic holding the entries below, activates it,
           and writes the plan to scripts/out/traffic_plan.json. Then, in the
           portal, add a URL Filtering rule: Block, for that category, for the
           test machine's user or location, at order 1. Activate it, and wait
           2-3 minutes.
  check    (no credentials) on the test machine, whose traffic must go through
           ZIA: sends each request and prints blocked / allowed / unclear.
           Pass --proxy http://<gateway>:<port> to use an explicit proxy.
  cleanup  delete the portal rule first, then run
           `zia_probe.py cleanup --confirm-host <host>`, which deletes all
           ProbeTest-* categories and activates.

Usage (from the repo root):
  .venv/bin/python scripts/traffic_test.py setup --config run/config.ini --confirm-host <host>
  .venv/bin/python scripts/traffic_test.py check [--proxy http://host:port]
"""
import argparse
import json
import pathlib
import socket
import sys
import time

import requests

HERE = pathlib.Path(__file__).resolve().parent
PLAN = HERE / "out" / "traffic_plan.json"
BIN, PORTS = "httpbin.org", "portquiz.net"  # httpbin echoes any path; portquiz answers on every port


def entries(ip):
    """(entry, why) as the bridge would push them: lower case, no scheme."""
    return [
        (f"{BIN}/anything/casetest", "path case"),
        (f"{BIN}/anything/qtest?id=abc", "query string"),
        (f"{BIN}/anything/enc%3cx", "case of percent escapes"),
        (ip, "bare IP, every port"),
        (f"{PORTS}/porttest", "domain entry without a port"),
        (f"{PORTS}:8080/portcontrol", "control: an explicit port, to see that port 8080 goes through ZIA"),
    ]


def checks(ip):
    """(case, URL, what a block shows, what being allowed shows)."""
    return [
        ("C0", f"http://{BIN}/anything/unlisted", "control: should be ALLOWED", "-"),
        ("C1", f"http://{BIN}/anything/casetest", "control: should be BLOCKED", "-"),
        ("C2", f"http://{BIN}/anything/CaseTest", "path matching folds case", "path matching is case-sensitive"),
        ("C3", f"http://{BIN}/anything/casetest/deeper", "an entry covers the paths below it", "path entries match exactly"),
        ("C4", f"http://{BIN}/anything/qtest?id=abc", "an exact query matches", "query entries never match"),
        ("C5", f"http://{BIN}/anything/qtest?id=abc&x=1", "an entry matches extra parameters", "the query must match exactly"),
        ("C6", f"http://{BIN}/anything/qtest?id=xyz", "the query is ignored (over-blocks)", "a different query isn't blocked (intended)"),
        ("C7", f"http://{BIN}/anything/qtest", "the query is ignored (over-blocks)", "a query entry needs the query (intended)"),
        ("C8", f"http://{BIN}/anything/enc%3Cx", "escapes fold case (browsers send %3C)", "escapes are case-sensitive: lower-case entries miss"),
        ("C9", f"http://{ip}/", "a bare IP blocks port 80", "a bare IP doesn't block port 80"),
        ("C10", f"http://{ip}:8080/some/path", "a bare IP blocks every port", "a bare IP blocks its default port only"),
        ("C11", f"http://{PORTS}/porttest", "control: should be BLOCKED", "-"),
        ("C12", f"http://{PORTS}:8080/porttest", "a domain entry covers other ports", "a domain entry without a port misses other ports"),
        ("C13", f"http://{PORTS}:8080/portcontrol", "control: port 8080 goes through ZIA", "port 8080 bypasses ZIA: C10 and C12 are void"),
        ("C14", f"http://{PORTS}:8080/unlisted", "an IP entry also blocks hostnames that resolve to it: C12 is void",
         "IP entries match IP literals only"),
    ]


def setup(args):
    sys.path.insert(0, str(HERE))
    import _common as c
    import zia_probe as zp
    c.load_credentials(args.config)
    c.confirm_hosts(c.ZiaClient("legacy").hosts(), args.confirm_host)
    ip = socket.gethostbyname(PORTS)
    z = c.ZiaClient("legacy", "traffic-test")
    if z.login()["status"] != 200:
        sys.exit("ZIA sign-in failed")
    if zp.status(z)[1] != "ACTIVE":
        sys.exit("ZIA has pending changes; not adding to them (nothing was changed)")
    name = f"{zp.PREFIX}{zp.DATE}-traffic"
    body, info = zp.create_category(z, name)
    if info["status"] != 200:
        sys.exit(f"could not create {name}: HTTP {info['status']}")
    urls = [e for e, _ in entries(ip)]
    _, info = zp.put_urls(z, body["id"], name, urls, "ADD_TO_LIST")
    if info["status"] != 200:
        sys.exit(f"could not add the entries: HTTP {info['status']} {info.get('body')}")
    zp.pace_write()
    _, info = z.request("POST", "/status/activate")
    z.logout()
    PLAN.parent.mkdir(exist_ok=True)
    PLAN.write_text(json.dumps({"category": name, "id": body["id"], "ip": ip, "entries": entries(ip),
                                "created": c.utc_now()}, indent=2))
    print(f"Created and activated {name} ({body['id']}) with {len(urls)} entries; {PORTS} is {ip}.")
    print(f"Plan written to {PLAN}. Now add the Block rule in the portal (see --help), activate, wait 2-3 min.")


def classify(resp):
    text = resp.text[:20000].lower()
    if "zscaler" in text and ("block" in text or "not allowed" in text or "policy" in text):
        return "BLOCKED"
    if '"url"' in text and "httpbin" in resp.url or "port test successful" in text or resp.headers.get(
            "content-type", "").startswith("application/json"):
        return "allowed"
    return f"unclear (HTTP {resp.status_code})"


def check(args):
    plan = json.loads(PLAN.read_text()) if PLAN.exists() else None
    ip = plan["ip"] if plan else socket.gethostbyname(PORTS)
    proxies = {"http": args.proxy} if args.proxy else None
    print(f"{PORTS} = {ip}" + ("" if plan else " (no plan file: resolved now)"))
    print(f"{'case':<5} {'result':<22} meaning")
    for case, url, if_blocked, if_allowed in checks(ip):
        try:
            resp = requests.get(url, proxies=proxies, timeout=20, allow_redirects=False,
                                headers={"User-Agent": "intelbridge-traffic-test"})
            result = classify(resp)
        except requests.exceptions.RequestException as err:
            result = f"error ({type(err).__name__})"
        meaning = if_blocked if result == "BLOCKED" else if_allowed if result == "allowed" else "check by hand"
        print(f"{case:<5} {result:<22} {meaning}\n      {url}")
        time.sleep(1)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup")
    s.add_argument("--config")
    s.add_argument("--confirm-host", action="append", default=[])
    k = sub.add_parser("check")
    k.add_argument("--proxy")
    args = p.parse_args()
    setup(args) if args.cmd == "setup" else check(args)


if __name__ == "__main__":
    main()
