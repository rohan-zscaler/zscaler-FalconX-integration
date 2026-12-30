# ZIA/Falcon Integration: The Intel Bridge

This tool seamlessly integrates CrowdStrike's Falcon's Threat Intelligence with zscaler's Zero Trust Exchange to provide an extra layer of security and visibility for web access. CrowdStrike's Falcon Intel module includes access to  cutting edge database of Indicators of Compromise curated by intelligence experts. 

During runtime, the integration maintains a custom URL category in zscaler ZIA. Left to run indefinitely and unsupervised, it will automatically populate its URL Category with the newest Falcon Intel Indicators. This occurs in a 12 hour loop, and can be left running on a server for eternity or scheduled as a chron job.

# Getting Started
The bridge creates its custom URL category on its first run and maintains it from then on. If an older version of the bridge already keeps a `CrowdStrike` category, leave it in place: the first run migrates its entries to the canonical form without dropping coverage (see the Patch Notes). Otherwise, check that no category made for something else is named `CrowdStrike`, or set `category_name` (see `category_name` below).
## Requirements
- zscaler ZIA
- CrowdStrike Falcon Intel
- Python 3.10+ (required by the pinned `requests` and `urllib3` releases; Python 2 will not work)

[zscaler URL Category documentation](https://help.zscaler.com/zia/adding-custom-url-categories)

## CrowdStrike OAuth2 Token Scope
In the Falcon UI, navigate to API Clients and Keys. Then, click Add a New API Client. Create a client with READ permissions for Indicators (Falcon Intel). Save the resulting values, as you will need them to run the integration.

## Download Repository
```bash
git clone https://github.com/CrowdStrike/zscaler-FalconX-integration.git
cd zscaler-FalconX-integration
```

## Install Dependencies
Install them in a virtual environment: newer Linux distributions refuse a plain `pip install` into the system Python. On Debian or Ubuntu, first install `python3-venv` and `python3-pip`; on RHEL 8 or 9, whose `python3` is older than 3.10, install `python3.11` and `python3.11-pip` and use `python3.11` below.
```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```
Then run the bridge with `.venv/bin/python intelbridge` wherever this README says `python3 intelbridge`.

## Configure
Input your configurations in config.ini. Do not use quotes or ticks for any of these values. Values are read literally: a `%` in a password or secret is written as a single `%`. Put comments on their own line, starting with `#`: text after a value on the same line becomes part of the value. Edit the template's lines in place: a section or setting that appears twice stops the bridge at startup, and so does a missing `[CROWDSTRIKE]`, `[ZSCALER]`, `[CHRON]` or `[LOG]` section (`[HTTP]` is optional).

Most of the fields are self-explanatory, but be sure to put some thought into the LIMIT field. This field determines how many malicious URLs the Intel Bridge will maintain in your ZIA tenant. Zscaler offers different subscription tiers with varying maximum custom URLs (from 25K to 275K). Consider this, as well as your existing custom URL categories when you choose a value: when the quota is full, the category holds the newest indicators that fit, and every run reports the rest and exits with status 1 until `limit` or the quota changes. So for example, if you have a limit of 25K, and are already using 10K in another URL category, consider a value like 14000. That way, you won't go over the limit, and you leave yourself some wiggle room.

**`[CROWDSTRIKE]`**

| Setting | What it does |
|---|---|
| `client` | Your Falcon API client ID |
| `secret` | Your Falcon API client secret |
| `base_url` | Your Falcon API base URL (for example https://api.crowdstrike.com) |
| `limit` | Required. Number of indicators to keep (the template has 10000). A value above 275,000 is read as 275,000 |
| `type` | Optional. Which Falcon indicators to pull: url (Default), domain, or url,domain. With url,domain, one query pulls both, newest first across both types, and they share `limit` and the category: how many of each make the newest `limit` depends on Falcon's recent updates. A domain is pushed as its bare host, `evil.com`, which doesn't cover its subdomains. Any other value stops the bridge at startup. The template leaves it out |

**`[ZSCALER]`**

| Setting | What it does |
|---|---|
| `auth_method` | Optional. How the bridge signs in to ZIA: legacy (Default), with the four settings below, or zidentity, with a ZIdentity API client in [ZIDENTITY] (see below) |
| `hostname` | Your ZIA API base URL, with nothing after the host name (for example https://zsapi.zscalertwo.net, not the admin portal address) (legacy only) |
| `username` | Your ZIA Username (legacy only) |
| `password` | Your ZIA Password (legacy only) |
| `token` | Your ZIA API token (legacy only) |
| `category_name` | Optional. Name of the custom URL category the bridge keeps (Default CrowdStrike). See below before changing it |
| `lookup_interval` | Optional. Seconds between URL lookup calls (Default 10, about 360 calls per hour, under ZIA's documented 400 per hour) |
| `lookup_cache_days` | Optional. Days to remember each URL lookup result (Default 7). 0 turns the cache off |
| `skip_zscaler_flagged` | Optional. true (Default) skips URLs that Zscaler already flags as malicious. false pushes every indicator and makes no lookups |
| `activate_pending_changes` | Optional. Default false: if ZIA has pending changes that the bridge didn't make (when a run starts, or just before its first write), the run stops without changing or activating anything. With true, the bridge tries to activate them, but ZIA queues that activation behind other admins' unfinished edits and the run stops anyway, so it only helps clear the bridge's own leftovers; leave it false unless the admin or API client is used by the bridge alone |

**`[ZIDENTITY]`**

| Setting | What it does |
|---|---|
| `vanity_domain` | Only with auth_method=zidentity. The first part of your ZIdentity sign-in address: for https://acme.zslogin.net, acme |
| `client_id` | Only with auth_method=zidentity. The API client's ID |
| `client_secret` | Only with auth_method=zidentity. The API client's secret |
| `cloud` | Optional. The ZIdentity cloud, not your ZIA cloud: leave it blank (production, Default) unless your ZIdentity address is on zsloginbeta.net, then beta (its addresses follow the same pattern, untested). For any other address, set token_url and api_base |
| `token_url` | Optional. Overrides the token endpoint (Default https://<vanity_domain>.zslogin.net/oauth2/v1/token) |
| `api_base` | Optional. Overrides the OneAPI gateway, as https://host with nothing after it (Default https://api.zsapi.net) |

**`[CHRON]`**

| Setting | What it does |
|---|---|
| `disable_loop` | Required. 0 (as in the template) runs a cycle every 12 hours and keeps running. 1 runs one cycle and exits, for cron or a systemd timer |

**`[LOG]`**

| Setting | What it does |
|---|---|
| `log_indicators` | Required. 1 logs each indicator added or removed in logs/data_log. 0 (as in the template) doesn't |

**`[HTTP]`**

| Setting | What it does |
|---|---|
| `connect_timeout` | Seconds allowed to establish a connection (Default 10) |
| `read_timeout` | Seconds allowed to wait for a response (Default 120) |
| `max_retries` | Retries after a connection error, a timeout or a 5xx from ZIA, or a 429 or 5xx from Falcon. 0 disables retrying (Default 5) |
| `retry_backoff` | Seconds before the first retry. The wait doubles on each retry (Default 30) |

**`category_name`.** Changing it makes the bridge create and fill a new category with the new name. It leaves the old category as it is: the old one keeps its entries, which still count against the custom URL quota, and stays in any policy rule that uses it. The new category is in no rule until you add it. Once the new category is in your URL filtering rules, delete the old one in the ZIA Admin Portal. The bridge replaces a category's URLs with the Falcon feed, so the name must not be one that a category made for anything else already has: if a category with that name exists and doesn't hold the bridge's seed URL (`mine.ppxxmr.com`, which every category the bridge creates holds), the run stops with an error rather than use it, even if the category is empty: its policy rules would then apply to the feed. To have the bridge fill a category you made for it, add `mine.ppxxmr.com` to the category first. Under the default name, the bridge uses any existing `CrowdStrike` category, whoever made it (as older versions did), and replaces its URLs with the Falcon feed: if one exists for another purpose, set `category_name`.

**False positives.** The bridge has no allowlist, and an entry deleted from its category by hand comes back on the next run while Falcon still lists it. To unblock a legitimate site, put it in a custom category of its own with an Allow rule placed above the rule that blocks the bridge's category, and activate; the bridge never changes other categories or rules.

### Signing in with ZIdentity (OneAPI)

With `auth_method=zidentity`, the bridge signs in as a ZIdentity API client instead of a ZIA admin, and calls ZIA through Zscaler's OneAPI gateway. To set it up:
1. In the ZIdentity Admin Portal, under Integration > API Clients, add an API client with client-secret authentication.
2. Give it access to your ZIA tenant, with an admin role that can edit URL categories and activate changes.
3. Copy the secret when it is shown: it is shown only once. Put the client's ID and secret in `[ZIDENTITY]`, with your vanity domain, and set `auth_method=zidentity`. The `[ZSCALER]` `hostname`, `username`, `password` and `token` are then not used.

Each run gets one access token (valid for 24 hours on the tenant tested) and gets a new one only if ZIA refuses it. What differs from legacy sign-in, as tested on a ZIA tenant (December 2026):
- There is no session: the bridge never logs out. In the portal's Activation menu, the client is listed as an admin named `oauth-…`.
- Changes the client saved go live when it activates them, or automatically after about 30 minutes without a request from it: seen once, between 1,750 and 1,810 seconds, on a tenant whose UI session timeout is 1,800 seconds. Zscaler documents an admin's saved changes being activated after 30 minutes of inactivity, configurable in Advanced Settings.
- In tests, another admin's Activate (in the portal or through the API) and a legacy admin's logout didn't take them live: those activations were queued behind them. Zscaler documents Force Activate, for super and full admins in the portal, as pushing everything at once; it wasn't tried.
- `--preflight` can't read the client's role through the ZIA API, so that check is SKIP.

Give the bridge an API client of its own: anything else that signs in with the same client edits as the same admin.

The `[HTTP]` section is optional: if it, or any value in it, is missing, the defaults above are used, so existing config files keep working. Invalid values (for example a negative timeout) stop the Intel Bridge at startup with a message naming the setting. With the defaults, a request that keeps failing is retried after 30, 60, 120, 240 and 480 seconds before the run stops with an error.
# Running the Integration
With Python 3.10+ installed, from the directory that holds `config.ini`:
```bash
python3 intelbridge
```
`python3 intelbridge --version` prints the installed version (the release's tag, without the `v`). Before the first run, `--preflight` checks that the credentials and permissions work, and `--dry-run` shows what the run would change. Neither writes to ZIA or activates anything. Run them as the user the bridge runs as (for example `sudo -u intelbridge python3 intelbridge --preflight`): whichever runs first creates `logs/` and `state/`, readable only by its own user.

## Preflight
```bash
python3 intelbridge --preflight
```
A preflight checks what a run depends on and writes nothing. Each check is logged as PASS, WARN, FAIL or SKIP (not checked):
- `state/`, `logs/rejected_log/` and `logs/data_log/` are writable;
- the Falcon API client is accepted and may read indicators (it reports how many high-confidence indicators of the configured `type` there are);
- the ZIA sign-in works;
- `/status`: pending changes are a warning, since a run would stop on them;
- the category exists (or the first run will create it), and a `category_name` doesn't name someone else's category;
- the URL quota can be read, and has room for `limit` indicators;
- `/urlLookup` answers, when runs make lookups;
- the ZIA admin's role, where the admin may read administrator management (`/adminUsers`, `/adminRoles/lite`): an auditor role fails, policy access other than `READ_WRITE` is a warning, and a reply that doesn't show the role's permissions is SKIP. On the tenant tested, `/adminRoles/lite` returned the role's name but not its permissions, so expect SKIP. With `auth_method=zidentity` it is always SKIP: an API client's role is set in ZIdentity and doesn't show through the ZIA API. Whether the admin may edit URL categories and activate can't be checked without writing, so a real run shows that.

It exits with status 1 if any check failed, 75 if another run holds the lock, and 0 otherwise. It takes the lock like a run; if it can't create `state/lock`, it fails at once, without signing in to ZIA. It writes nothing to ZIA, to `state/` or to the rejected and data logs: every ZIA request but a read, a URL lookup, signing in and signing out is refused before it is sent. At the end it reads `/status` again, and logs out only if nothing is pending, since a logout would activate pending changes; otherwise it leaves its session to expire. (With `auth_method=zidentity` there is no session to end.) Each ZIA request is sent once, without the retries and new sessions a run uses: a check that keeps failing fails in seconds and leaves no extra sessions behind. A 429 is still waited out, and a `/urlLookup` that is rate limited or unavailable is a warning, since a run waits or retries.

## Dry run
```bash
python3 intelbridge --dry-run
```
A dry run does what a run does up to its first change, then reports and exits instead. It pulls from Falcon, signs in to ZIA, checks for pending changes, reads the category and the quota, looks up the new indicators and applies the trust guard. Then it logs:
- the category and how many entries it holds, or that a real run would create it;
- the Falcon pull, and how many indicators are kept (in the feed and already in the category), new (and how many of those Zscaler already flags), stale and evicted (kept ones retired to make room when the quota is full; they aren't counted as kept);
- the trust guard's verdict, with the numbers it compared;
- the quota budget: how many URLs fit, before and after the removals;
- what a real run would do, and the exit status it would have.

It doesn't write to ZIA, create the category or activate anything: every ZIA request but a read, a URL lookup, signing in and signing out is refused before it is sent. It writes nothing to `logs/rejected_log/` or `logs/data_log/`; its own log in `logs/` is the only file it writes there. It leaves `state/` as it was: it doesn't record the pull as trusted, start or advance the count of much smaller pulls, or write or delete `run_state.json`. It does save new URL lookup results in `lookup_cache.json`. They are the verdicts a real run would cache, so the real run that follows doesn't look the same URLs up again. Its lookups count against ZIA's `/urlLookup` budget like a real run's.

A dry run takes the lock like a real run (status 75 if another run holds it) and runs once even in looping mode. While it runs, scheduled runs exit 75 and do nothing, and at a high `limit` a dry run's lookups can take hours. It stops where a real run would stop for pending changes, with status 1. Otherwise it exits with the status a real run would have, as far as that is known before writing: 1 if the plan already makes the run degraded (removals held back, indicators left out for the quota, no usable indicators), 0 if not. ZIA can still refuse URLs during the real run.

It signs in to ZIA like a real run, so what follows about a dedicated admin applies to it too. At the end it reads `/status` again. If changes became pending while it ran (someone started editing during the lookups), it reports that a real run would stop before its first write, exits with status 1 and doesn't log out, since a logout would activate those changes. If nothing is pending, it logs out. If changes were pending when it started, it never logs out and leaves its session to expire, as a run that stops does.

## Working directory and `state/`
Run it from the directory that holds `config.ini` (under cron, `cd` there first): `logs/` and `state/` are found relative to it. `state/` must be writable and must persist between runs (in a container, put it on a volume). It is readable only by the user running the bridge and holds:
- `lookup_cache.json`: recent URL lookup results.
- `last_run.json`: the number of distinct indicators in the last trusted Falcon pull and the `limit` it was pulled with, and, while Falcon returns a much smaller feed, since when.
- `run_state.json`: present only while a run has changes that aren't activated yet, with a few of the URLs it was about to add and remove. A run that fails part way activates what it has changed so far, so this file outlives a run only when that activation fails too or ZIA doesn't show it as `ACTIVE` within 30 seconds, or when the run is killed.
- `lock`: held from signing in to activating, so two runs started from the same directory can't overlap. It is not held while looping mode waits between cycles. It needs `fcntl` (Linux, macOS) and a filesystem that supports it; otherwise a warning is logged and runs aren't locked. On a network filesystem the lock may hold only among processes on one host (NFS mounted with `nolock`, for example, locks locally without an error), so never run the bridge from two hosts against one category.

Deleting `lookup_cache.json` or `last_run.json` is safe; the next run looks indicators up again, or compares what the category would hold with what it holds now. Don't delete `run_state.json` while ZIA shows pending changes: it's how the next run recognizes them as the bridge's own (it checks that some of the writes it describes show in the category), so it can activate them. It is trusted for 2 days; after that, pending changes are treated as someone else's.

**Use a dedicated ZIA admin for the bridge.** An activation that ZIA shows as `ACTIVE` pushes live at least all of that admin's pending changes. In tests, ending one of the admin's sessions also activated the admin's other live sessions' pending changes; this was seen for logout, and apparently for expiry too. On the tenant tested, `/status` also showed another identity's pending changes (an API client's to the admin, and the other way round), so the bridge's check sees them. While another identity has saved changes it hasn't activated, ZIA queues an activation: it answers `INPROGRESS` ("Activation queued" in the portal), and nothing goes live until every admin with saved changes activates, or their sessions end by logout or inactivity (Zscaler's "Saving and Activating Changes", and seen on the tenant tested). Until ZIA shows `ACTIVE`, the bridge keeps `run_state.json` and logs a warning. If people use the bridge's admin account in the portal, their unfinished edits can go live together with the bridge's changes. The bridge stops when it sees pending changes it didn't make (`activate_pending_changes`): at the start, and again before its first write. It doesn't log out onto them: a run that stops, or that had nothing to change and finds changes pending at its end (someone started editing during its lookups, which can take hours at a high `limit`), leaves its session to expire. Expiry apparently activates them too, so this can't fully protect them. Nor can it tell its leftovers apart from changes made on top of them: if an admin activates a stopped run's changes and starts other edits before the bridge runs again, the next run activates those edits too. With `auth_method=zidentity`, the same applies to the bridge's API client: give it a client of its own.

## Exit status
With `disable_loop=1`, the process exits with status 0 after a clean run and with status 1 when:
- the run was degraded:
  - indicators from Falcon are not in the category because the URL quota is full (the newest that fit are);
  - indicators were set aside without finding the offending URL;
  - stale indicators were kept because the Falcon pull couldn't be trusted (see step 7 below);
  - indicators missing after a removal had to be added again, the category couldn't be read back after a removal, or its seed URL couldn't be restored;
  - Falcon returned no usable indicators;
  - ZIA queued the run's activation behind other admins' pending changes (it didn't show `ACTIVE` within 30 seconds), so its changes aren't live yet;
- the run stopped because of pending changes it can't tell are its own, or couldn't activate at its start (logged as ERROR): nothing was synced, and if the changes stay pending, someone has to activate or discard them;
- an error stopped the run (an outage that outlasted the retries, refused credentials, and so on).

An error that stops a run, a dry run or a preflight (with its traceback), or a `config.ini` error that keeps it from starting (a missing section or setting, a bad value, a line that can't be parsed, a file this user can't read or that isn't UTF-8), is written to the run's log file in `logs/` as well as to stderr, so a cron job that discards stderr still has it. A bad value is named by its section and setting, never quoted, and a line that can't be parsed by its number only, since either can be part of a secret. Whole numbers (`limit`, `disable_loop`, `log_indicators`) are digits only: `limit=10000`, not `10,000`, and no comment on the same line. The exceptions go only to stderr: a `logs/` folder this user can't write (often left by a run as root), and a missing Python package that keeps the log from starting.

It exits with status 75 (`EX_TEMPFAIL`) without signing in anywhere when another run holds `state/lock`. That run is doing the work, so a scheduler that starts runs more often than one takes (hourly cron while a long first run is still going) should treat 75 as success.

Stale entries that ZIA refuses to remove, and that a full replace of the category's list couldn't take out either (see step 8 below), stay in the category; they're logged as a warning and don't make the run degraded. In looping mode, a run that stops (pending changes, the lock, an error) tries again in an hour; a degraded run waits the usual 12 hours. Changing `config.ini` needs a restart of a looping bridge.

`--preflight` and `--dry-run` have exit statuses of their own; see above.

## Deploying
**Don't restart a failed run at once.** With `auth_method=zidentity` there is no session, but the same advice applies: whether the 30-minute rule above counts per token or per client wasn't tested, and if it counts per token, a failed run's idle token could activate a run started within 30 minutes of it mid-run. With legacy sign-in: when a run fails, its ZIA session stays open until the tenant's API session timeout ends it (`apiSessionTimeout` in ZIA's advanced settings; 300 seconds of inactivity on the tenant tested). When it expires, ZIA activates the pending changes of the admin's other live sessions. A run started in the meantime would have its half-made changes activated mid-run. Every step of a run is safe to activate, so this costs no coverage, but it is an activation at a moment nobody chose. So don't let a supervisor restart the bridge right after a failure (systemd `Restart=` without a long `RestartSec=`, a container restart policy). Schedule single runs instead, or use looping mode, which waits an hour after a failed cycle. A schedule makes this unlikely, not impossible: a run that fails within the session timeout before the next scheduled start still leaves its session open into that run.

**cron.** Set `[CHRON] disable_loop=1`, `cd` to the directory that holds `config.ini` (`logs/` and `state/` are found relative to it), and treat exit status 75 as success: it means the previous run is still going, which a long first run can be. For example, a script:
```sh
#!/bin/sh
# /opt/intel-bridge/run.sh
cd /opt/intel-bridge || exit 1
.venv/bin/python intelbridge >/dev/null 2>&1
s=$?
echo "$(date '+%Y-%m-%d %H:%M') exit $s" >> logs/runs.txt
case $s in
  0|75) ;;
  *) echo "Intel Bridge exited with status $s; see /opt/intel-bridge/logs/" ;;
esac
```
and a crontab line that runs it every hour:
```
0 * * * * /bin/sh /opt/intel-bridge/run.sh
```
cron mails what a job prints, so this mails only when a run fails, stops or is degraded, if the host can send mail; many servers can't, so `logs/runs.txt` keeps each run's time and exit status as well. The run's own log is in `logs/`, so its console output is discarded.

**systemd.** Use a timer that starts a one-shot service, again with `disable_loop=1`:
```ini
# /etc/systemd/system/intel-bridge.service
[Unit]
Description=CrowdStrike Falcon to ZIA Intel Bridge (one run)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=intelbridge
WorkingDirectory=/opt/intel-bridge
ExecStart=/opt/intel-bridge/.venv/bin/python intelbridge
# 75: another run in this directory (a manual run, a dry run, a preflight)
# holds the lock. That's not a failure.
SuccessExitStatus=75
# No Restart=: a failed run's session can activate the next run's changes.
```
```ini
# /etc/systemd/system/intel-bridge.timer
[Unit]
Description=Run the Intel Bridge every hour

[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
```
Enable it with `systemctl enable --now intel-bridge.timer`. With `Persistent=true`, a run missed while the host was down starts as soon as it boots; drop it if runs must stay in a change window. systemd never runs a second instance of the service: if the timer fires while a run is still going, nothing new starts. A `Type=oneshot` service has no start timeout by default, which a long first run needs. If you run looping mode as a long-running service instead, set `Restart=on-failure` only together with a `RestartSec=` well above the API session timeout (for example `RestartSec=15min`).

**Docker.** The bridge finds `config.ini`, `logs/` and `state/` in its working directory, so set the image's `WORKDIR` to the directory that holds `intelbridge/`, and mount into it:
- `config.ini`, read-only;
- `state/` on a named volume or a host directory, so that it persists between containers: it holds the trust guard's baseline, the record that lets a run recognize a stopped run's changes, and the lock;
- `logs/`, writable, if you want the logs outside the container. The bridge creates `logs/data_log/` and `logs/rejected_log/` if they're missing.

Run the container as a user that can write to `state/` and `logs/`. Run it with `--rm` and no restart policy, started by cron or a systemd timer on the host (`docker run` passes the exit status through). In looping mode the process doesn't exit after a failed cycle (it waits an hour), so a restart policy only acts at boot and after a crash; `--restart=unless-stopped` brings the container back after a reboot, but also restarts it at once after a crash, so single runs from the host's scheduler are the safer choice. Containers on one host that share one `state/` volume can't overlap, because the lock is there; containers with separate `state/` directories, or on different hosts, aren't locked against each other, so never point two of them at the same category.

**Where the log goes.** Besides `logs/`, the bridge writes its log to standard error. Under systemd that goes to the journal and under Docker to `docker logs`, which other users may be able to read (on many systems, members of the `adm` or `systemd-journal` groups), and error messages there can include indicators. If that matters, add `StandardError=null` to the service, or run the container with `--log-driver none`; the log in `logs/` is complete without it.

# How a run works

1. **Pull** up to `limit` high-confidence indicators of the configured `type` (or types) from Falcon, newest first, before signing in to ZIA: a Falcon problem stops the run before anything changes in ZIA. The pull counts as complete only when it reaches `limit` or Falcon reports that nothing remains.
2. **Check for pending changes.** If ZIA shows pending changes (any status but `ACTIVE`) that aren't left over from the bridge's own unfinished run, the bridge stops. It creates the category only when nothing else is pending. A just-created category, or an earlier run's leftovers, is activated at once, and the run waits (up to 30 seconds) for `/status` to show it, so the rest of the run is an ordinary one. If ZIA doesn't show `ACTIVE` by then (it queues an activation behind other admins' pending changes), the run stops before its first write. A run started within 5 minutes of one that stopped reads `/status` again 30 seconds later, since a write can take a few seconds to show.
3. **Normalize** each indicator to one canonical entry, then merge duplicates:
   - An IP address becomes the bare IP, meant to block that server on every port.
   - A domain URL becomes host/path?query, without scheme, credentials, port or fragment.
   - A domain indicator (`type = domain`) becomes its bare host, under the same rules as a URL's host. Subdomains are not added. A URL and a domain indicator for the same host become one entry.
   - Everything is lower case, as ZIA's URL format guidelines require.
   - As browsers do: a backslash before the query is read as `/`, tabs and newlines are removed, `.`/`..` segments (also `%2e`) are resolved, and `host?q` becomes `host/?q`.
   - Non-ASCII hosts become punycode; non-ASCII and other unsafe characters in paths and queries are percent-encoded (a few that browsers send as they are, such as `[` and `|`, are encoded too).

   These are not pushed, and the reason is logged:
   - IPs that aren't publicly routable: RFC 1918, loopback, link-local, carrier-grade NAT, documentation and reserved ranges, multicast (also when written with fullwidth or other non-ASCII digits).
   - IPv6 addresses.
   - Ambiguous numeric hosts such as `010.1.1.10` or `0x7f.1`.
   - Invalid hostnames, and schemes without `//` such as `mailto:`, which name no web host.
   - File indicators.
   - URLs that ZIA refuses: HTML content after decoding, firewall triggers (also percent-encoded), longer than 1,024 characters.
   - Undecodable input.
4. **Compare** with the category. Indicators already in it are left alone: they're not removed and re-added, so they stay in force throughout. Entries no longer in the feed, or not in the canonical form, are **stale**; feed indicators not in the category are **new**.
5. **Look up** only the new indicators. Those Zscaler already flags are skipped, and results are cached for `lookup_cache_days`.
6. **Add the new indicators that fit in the free URL quota**, newest first.
7. **Remove the stale indicators**, but only if the pull is trustworthy: complete, not empty, and at least half the size of the last trusted pull (scaled down if `limit` was lowered). Before any pull is recorded, what the category would hold for the feed after this run must be at least half of what it holds now. Otherwise they're kept and the run is marked degraded. A much smaller feed is accepted as the feed's new size after three such pulls over at least 24 hours; an empty pull never is.
8. **Add the remaining new indicators** into the room the removals freed. If the quota is full, the category keeps the newest indicators that fit, kept and new alike: older kept ones are retired and older new ones left out, so a feed larger than the quota settles instead of changing every run. Room that ZIA's refusals leave unused goes back to the retired ones.

   **Entries ZIA refuses to remove.** ZIA validates a removal like an addition, so entries that older versions stored in forms ZIA now refuses (HTML entities such as `&amp;`, backslashes, schemes such as `http://`) can't be removed one by one. When the removal refuses stale entries, the bridge takes them out with one full replace instead: it reads the category and sends it back unchanged except that those entries are taken out of its URL list. Every other field, the seed URL and every kept and new indicator stay. This happens only after a trusted pull, only for stale entries, never while removed indicators are being added back, and only for categories that hold at most 10,000 URLs afterwards, since the whole list goes in one request (10,000 URLs is the largest single request seen accepted live, in about 30 seconds). A larger category keeps those entries, with a warning, as before.

The read and the replace are each sent once: no retries and no new session. Sent again after a wait, the replace would undo whatever was written to the category meanwhile. If either fails, the entries stay until a later run. An edit to the category by another session in the moment between the read and the replace is lost, so don't edit the bridge's category by hand while it runs. After a replace, the read-back in step 9 also compares the category's other fields (description, keywords, IP ranges, URLs that keep their parent category, and so on) with what was read before it, and a difference makes the run degraded. If the replace's reply is lost, what it took is counted from that read-back. Tested live on throwaway categories up to the cap: at 10,000 URLs the replace took 23 seconds, removed exactly the entries it was given, and left the seed, every other URL and the category's other fields as they were. *Not verified:* removing real leftover entries this way, since ZIA no longer accepts those forms, so none could be created to test with; and anything above 10,000 URLs.

9. **Check** that a removal took nothing that should stay: the category is read back, and anything missing is added again (the seed URL too, after a full replace).
10. **Activate**, if anything changed.

Adding before removing means that when the first run after an upgrade rewrites existing entries into the canonical form, their threats stay covered even if the run stops partway, provided ZIA matches the canonical form as it did the old one (see "Not verified" below). The exception is when the URL quota has no room to spare; then additions have to wait for removals.

# Development

From the repo root, with `requirements-dev.txt` installed:

```bash
python -m pytest -q
```
```bash
ruff check
```

The tests make no network calls: HTTP is mocked, and sockets and DNS are blocked. `ruff check` looks for errors, not style (`ruff.toml`): syntax errors, undefined names, unused imports and variables (pyflakes), likely bugs (bugbear), insecure calls and hard-coded secrets (bandit), and syntax the supported Pythons have better forms for (pyupgrade).

**Mutation check.** `scripts/mutation/` holds hand-written mutants, each of which breaks the bridge in one small way. The check passes only if the tests catch every one:

```bash
mkdir -p /tmp/mut-src
git archive HEAD intelbridge tests | tar -x -C /tmp/mut-src
python scripts/mutation/mutate.py /tmp/mut-src /tmp/mut-work \
    scripts/mutation/mutants*.py
```

It takes about 10 minutes.
- **A mutant that survives** marks a gap in the tests.
- **A mutant reported NOT-APPLIED** targets code that has changed. Update it or drop it in the same change.

**CI.**
- The tests (Python 3.10 to 3.15 on Linux, 3.13 on macOS) and the lint run on every pull request.
- The mutation check runs every Monday, and on demand under **Actions → Mutation → Run workflow**.

# Patch Notes

**Reliability fixes**

- **Category creation works.** The create request no longer sends `"id": 0`, which ZIA rejects with `400 Request body is invalid.` (#40).
- **A bad Falcon pull can't empty the category.**
  - If Falcon returns no usable indicators, nothing is removed.
  - A pull that is incomplete, or less than half the size of the last trusted one, adds its new indicators and keeps the previous ones. An empty pull never lowers that baseline.
  - If URLs had to be set aside in bulk, the removed indicators are added back before activating.
- **A URL that ZIA refuses no longer stops the run.**
  - Before pushing, HTML character references such as `&amp;` are decoded (#44), `<` and `>` are percent-encoded and a backslash is read as `/`. URLs that ZIA is known to refuse are filtered out: script-like content (also percent-encoded), references still present after one decode (also with the `;` percent-encoded, `&amp%3b`, which ZIA reads as `;`), and more than 1,024 characters.
  - If ZIA still rejects a push, the bridge narrows it down to the offending URLs, sets those aside and pushes the rest.
  - A full URL quota is filled with what fits, and the rest is reported.
- **One ZIA session per run.** The bridge signs in again only after ZIA reports that the session has ended, and activates in that same session. Before, a session that timed out from inactivity before activation (for example during a long Falcon pull at a high `limit`) left the run's changes unactivated.
- **Falcon API errors stop the run with a message.** Previously the bridge called the API in a loop. In looping mode the bridge logs the error and tries again in an hour. Paging follows the API's `Next-Page` header exactly, so no indicators are skipped at page boundaries.
- **URL lookups are faster.** They are paced at 10 seconds instead of 60, so 1,000 URLs take under 2 minutes. Lookup failures no longer drop indicators.
- **Looping waits 12 hours between cycles.** It used to wait 16.7 minutes.
- **Better filtering.** Private-address filtering uses the real RFC 1918 ranges. Non-ASCII hosts are converted to punycode and non-ASCII paths are percent-encoded, instead of being silently stripped.
- **Runs can't overlap, and a failed run leaves nothing half-done pending.** A lock in `state/` is taken before signing in. A run that fails part way activates what it has changed so far (every step of the sync is safe to activate). If it can't, or it is killed, it leaves a record, so the next run recognizes the pending changes as its own and activates them first. When the quota is full this can briefly make fewer indicators live: retired ones are gone before their replacements are added.
- **Sign in with ZIdentity (OneAPI).** `auth_method=zidentity` signs in as a ZIdentity API client and calls ZIA through the OneAPI gateway; legacy sign-in stays the default.
- **Falcon is pulled before ZIA is touched.** A wrong Falcon secret or a missing scope no longer leaves a half-created category behind.

**Upgrade notes**

- **Leftover entries in refused forms.** Entries that older versions stored in forms ZIA now refuses can't be removed one by one, so until now they stayed, with a warning on every run. The first trusted run now tries to remove them with one full replace of the category's list, if the category holds at most 10,000 URLs; if that fails, they stay, as before.
- **First run migrates the category.** It rewrites existing entries in the canonical form:
  - lower case;
  - `host/` becomes `host`;
  - fragments are dropped;
  - IP port and path variants become the bare IP.

  Entries not in canonical form count as stale, so the first run removes and adds more than usual. On a 2,000-indicator sample, 470 of the category's 1,276 entries (37%) were stale on the first run, mostly `host/` → `host` and case changes.

  New forms are added before old ones are removed, as far as the quota allows. Later runs only change what the feed changes.
- **Stops on pending changes.** By default, a run now stops when ZIA has pending changes the bridge didn't make. See `activate_pending_changes`.
- **`%%` in config.ini.** If you wrote `%%` to work around a crash, change it back to `%`.
- **URL lookups use most of ZIA's documented budget.** While they run, they use about 360 of the 400 `/urlLookup` calls per hour that ZIA documents. Only new indicators are looked up, and recent results are cached. Raise `lookup_interval` if other API clients use the same admin.
- **Exit status.** With `disable_loop=1`, a degraded or stopped run exits with status 1. A run that finds another run holding the lock exits with status 75; it used to exit with 1.
- **Not verified against real traffic.** ZIA's API can't confirm how its URL matching treats:
  - case in paths (for example GitHub raw paths);
  - query strings;
  - bare-IP entries for every port.

  The canonical form follows ZIA's documented URL format guidelines.

**URL Lookup**

Each new indicator is checked with ZIA's `/urlLookup`. Indicators that Zscaler already flags with a security alert are skipped, because Zscaler's own threat categories cover them when your policy blocks those categories. If it doesn't, set `skip_zscaler_flagged = false` to push every indicator.

**Logs**

Each run writes its log to `./logs/`. Rejected and skipped indicators are appended to `./logs/rejected_log/`, with the reason for each batch. Log files are created readable only by the user running the bridge, like the files in `state/` (files from older versions keep their permissions). The log names the ZIA user only by its domain (`****@example.com`) and the Falcon client ID only by its last 4 characters. `logs/`, `logs/data_log/` and `logs/rejected_log/` are created if they are missing.

After each run the log reports counts like these (illustrative):

```
Indicators from Falcon: 1000 (864 distinct, 0 unusable);
Already in the category: 395;
New: 469 (230 already flagged by Zscaler, skipped);
Indicators pushed: 239 of 239;
Indicators rejected by ZIA: 0;
Indicators skipped, URL quota full: 0;
Removed: 70 of 70 (70 stale);
```


# Support & Community Forums

:fire: Is something going wrong? :fire:<br/>
GitHub Issues are used to report bugs. Submit a ticket here:<br/>
[https://github.com/CrowdStrike/zscaler-FalconX-integration/issues/new/choose](https://github.com/CrowdStrike/zscaler-FalconX-integration/issues/new/choose)

**Be sure to include details from the most recent files in the ./log directory**
