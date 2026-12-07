"""Does the expiry of a change-free session activate a LIVE session's pending change?

A: makes a change, then stays alive with GET /status every 30 s (never logs out until the end).
B: logs in, makes one GET, then goes idle and expires. B never changes anything.
Watch A's /status. If it flips to ACTIVE about 300 s after B's last request, B's expiry activated A's change.
"""
import sys, time
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
import _common as c, zia_probe as zp

c.load_credentials()
assert c.host_of(c.env("ZIA_HOST")) == "zsapi.zscalertwo.net"
a = c.ZiaClient("legacy", "A-live-owner"); a.login()
if zp.status(a)[1] != "ACTIVE":
    sys.exit("tenant not ACTIVE at start")
a, cat = zp.ensure_probe_category(a, "expiry2")
time.sleep(1)
print("A status after create:", zp.status(a)[1], flush=True)
b = c.ZiaClient("legacy", "B-idle-nochange"); b.login(); time.sleep(0.6)
print("B sees:", zp.status(b)[1], flush=True)
b_last = time.monotonic()
flip = None
while time.monotonic() - b_last < 600:
    time.sleep(30)
    s = zp.status(a)[1]
    t = round(time.monotonic() - b_last)
    print(f"  t+{t:4d}s since B's last request: A sees {s}", flush=True)
    if s == "ACTIVE":
        flip = t
        break
code, _, info = zp.status(b)
print("B session now:", code, info.get("body"), flush=True)
print("VERDICT:", f"activated {flip}s after B went idle -> a change-free session's expiry activates live sessions' changes"
      if flip else "no activation within 600 s of B going idle", flush=True)
# Clean up: activate whatever is left, delete the probe category, and log out.
zp.pace_write(); a.request("POST", "/status/activate")
zp.pace_write(); a.request("DELETE", f"/urlCategories/{cat['id']}")
zp.pace_write(); a.request("POST", "/status/activate")
print("final status:", zp.status(a)[1], flush=True)
a.logout()
c.write_out("probe-expiry2-legacy", {"flip_s": flip, "log": sorted(a.log + b.log, key=lambda e: e["at"])})
