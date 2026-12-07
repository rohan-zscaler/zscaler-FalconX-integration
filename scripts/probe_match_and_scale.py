"""(b) Does /urlLookup report custom-category membership, and how does matching treat port/path/fragment/case?
(c) Does a 20K-URL category read back completely, and how big/slow is it?"""
import json, sys, time
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
import _common as c, zia_probe as zp

c.load_credentials()
assert c.host_of(c.env("ZIA_HOST")) == "zsapi.zscalertwo.net"
z = c.ZiaClient("legacy", "match"); z.login()
out = {}

# ---- (b) matching via urlLookup -------------------------------------------------
z, cat = zp.ensure_probe_category(z, "match")
entries = ["hostonly.probe-match.example.com", "portm.probe-match.example.com:8080",
           "pathm.probe-match.example.com/a/b", "fragm.probe-match.example.com/x#frag",
           "UPPERM.Probe-Match.example.com/Y", "203.0.113.77", "203.0.113.78:8443/p?q=1"]
zp.put_urls(z, cat["id"], cat["configuredName"], entries, "ADD_TO_LIST")
zp.pace_write(); z.request("POST", "/status/activate")
time.sleep(5)
queries = {
    "exact host": "hostonly.probe-match.example.com",
    "host + path under host-only entry": "hostonly.probe-match.example.com/any/path",
    "port entry, exact": "portm.probe-match.example.com:8080",
    "port entry, host without port": "portm.probe-match.example.com",
    "port entry, other port": "portm.probe-match.example.com:9090",
    "path entry, exact": "pathm.probe-match.example.com/a/b",
    "path entry, deeper path": "pathm.probe-match.example.com/a/b/c",
    "path entry, host only": "pathm.probe-match.example.com",
    "fragment entry, without fragment": "fragm.probe-match.example.com/x",
    "fragment entry, exact": "fragm.probe-match.example.com/x#frag",
    "uppercase entry, lowercase query": "upperm.probe-match.example.com/Y",
    "uppercase entry, path case differs": "upperm.probe-match.example.com/y",
    "ip entry, ip+port+path": "203.0.113.77:8080/x",
    "ip+port+query entry, exact": "203.0.113.78:8443/p?q=1",
    "ip+port+query entry, other query": "203.0.113.78:8443/p?q=2",
    "ip+port+query entry, bare ip": "203.0.113.78",
}
time.sleep(1)
resp, info = z.request("POST", "/urlLookup", data=json.dumps(list(queries.values())))
look = resp.json() if resp.ok else info
out["lookup_status"] = info["status"]
by_url = {x.get("url"): x for x in look} if isinstance(look, list) else {}
print("urlLookup", info["status"], "items", len(by_url))
for label, q in queries.items():
    x = by_url.get(q) or {}
    cls = x.get("urlClassifications")
    print(f"  {label:<40} {q:<48} -> {cls} {x.get('urlClassificationsWithSecurityAlert') or ''}")
out["lookup"] = {label: by_url.get(q) for label, q in queries.items()}
out["custom_id"] = cat["id"]

# ---- (c) 20K-URL category read -----------------------------------------------------
z = zp.fresh(z, max_age=60)
z, big = zp.ensure_probe_category(z, "scale")
urls = [f"s{i}.probe-scale.example.com/p{i}" for i in range(20000)]
for part in (urls[:10000], urls[10000:]):
    z = zp.fresh(z, max_age=120)
    _, info = zp.put_urls(z, big["id"], big["configuredName"], part, "ADD_TO_LIST")
    print("PUT 10k:", info["status"], info["elapsed_s"], "s")
z = zp.fresh(z, max_age=60)
t0 = time.monotonic(); resp, info = z.request("GET", f"/urlCategories/{big['id']}")
d = resp.json() if resp.ok else {}
got = d.get("urls") or []
print(f"GET 20k category: {info['status']} {info['bytes']} bytes in {info['elapsed_s']}s; urls returned={len(got)} "
      f"customUrlsCount={d.get('customUrlsCount')} all_present={set(urls) <= set(got)}")
resp, info2 = z.request("GET", "/urlCategories/lite")
print(f"GET /urlCategories/lite: {info2['status']} {info2['bytes']} bytes in {info2['elapsed_s']}s")
resp, info3 = z.request("GET", "/urlCategories?customOnly=true")
print(f"GET customOnly listing (current code path): {info3['status']} {info3['bytes']} bytes in {info3['elapsed_s']}s")
resp, _ = z.request("GET", "/urlCategories/urlQuota"); print("quota with 20k probe URLs:", resp.json())
out["scale"] = {"get": info, "returned": len(got), "all_present": set(urls) <= set(got), "lite": info2, "customOnly": info3}

# ---- cleanup -----------------------------------------------------------------------
for x in (big, cat):
    z = zp.fresh(z, max_age=120)
    zp.pace_write(); _, di = z.request("DELETE", f"/urlCategories/{x['id']}")
    print("delete", x["configuredName"], di["status"])
zp.pace_write(); z.request("POST", "/status/activate")
resp, _ = z.request("GET", "/urlCategories/urlQuota"); print("quota after cleanup:", resp.json())
print("status:", zp.status(z)[1])
z.logout()
c.write_out("probe-match-scale-legacy", {**out, "log": z.log})
