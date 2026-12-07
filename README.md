# ZIA/Falcon Integration: The Intel Bridge

This tool seamlessly integrates CrowdStrike's Falcon's Threat Intelligence with zscaler's Zero Trust Exchange to provide an extra layer of security and visibility for web access. CrowdStrike's Falcon Intel module includes access to  cutting edge database of Indicators of Compromise curated by intelligence experts. 

During runtime, the integration maintains a custom URL category in zscaler ZIA. Left to run indefinitely and unsupervised, it will automatically populate its URL Category with the newest Falcon Intel Indicators. This occurs in a 12 hour loop, and can be left running on a server for eternity or scheduled as a chron job.

# Getting Started
First, remove any CrowdStrike related URL Categories from your ZIA tenant from previous iterations of the integration. You only need to do this once, the script handles its creation and maintenence.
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

## Install Dependencies with pip3
```bash
pip3 install -r requirements.txt
```

## Configure
Input your configurations in config.ini. Do not use quotes or ticks for any of these values. Values are read literally: a `%` in a password or secret is written as a single `%`.

Most of the fields are self-explanatory, but be sure to put some thought into the LIMIT field. This field determines how many malicious URLs the Intel Bridge will maintain in your ZIA tenant. Zscaler offers different subscription tiers with varying maximum custom URLs (from 25K to 275K). Consider this, as well as your existing custom URL categories when you choose a value, as going over the limit will cause runtime errors. So for example, if you have a limit of 25K, and are already using 10K in another URL category, consider a value like 14000. That way, you won't go over the limit, and you leave yourself some wiggle room.


```ini
[CROWDSTRIKE]
client=Your Falcon API Client ID
secret=Your Falcon API Client Secret
type=Type of indicators to push (ex: url, domain Default url)
base_url=Your Falcon API Base URL (ex: https://api.crowdstrike.com)
limit=Number of indicators to maintain (Max: 275,000 Default 10,000)
[ZSCALER]
hostname=Your zscaler Hostname (Hostname only requires the base URL (i.e. https://zsapi.zscalerthree.net))
username=Your ZIA Username
password=Your ZIA Password
token=Your ZIA API token
lookup_interval=Optional. Seconds between URL lookup calls (Default 10, about 360 calls per hour, under ZIA's documented 400 per hour)
[CHRON]
disable_loop=Change this value to 1 if you are running the Intel Bridge via Chron job. This will force the program to quit after running. (Default 0, looping enabled)
[LOG]
log_indicators=Change this value to 1 for indicators to be logged in logs/data_log as they are deleted and loaded.
[HTTP]
connect_timeout=Seconds allowed to establish a connection (Default 10)
read_timeout=Seconds allowed to wait for a response (Default 120)
max_retries=Retries after a connection error, timeout or URL lookup error; 0 disables retrying (Default 5)
retry_backoff=Seconds before the first retry; the wait doubles on each retry (Default 30)
```

The `[HTTP]` section is optional: if it, or any value in it, is missing, the defaults above are used, so existing config files keep working. Invalid values (for example a negative timeout) stop the Intel Bridge at startup with a message naming the setting. With the defaults, a request that keeps failing is retried after 30, 60, 120, 240 and 480 seconds before the run stops with an error.
# Running the Integration
With Python 3.10+ installed:
```bash
python3 intelbridge
```

With `disable_loop=1`, the process exits with status 0 after a clean run and status 1 after a degraded one. A run is degraded when:
- the URL quota was full;
- indicators were set aside without finding the offending URL;
- previous indicators could not be removed;
- the new indicator set was empty or much smaller than the category.

Each reason is logged as a WARNING, so cron or a scheduler can alert on it.

# Patch Notes

**Reliability fixes**

- **Category creation works.** The create request no longer sends `"id": 0`, which ZIA rejects with `400 Request body is invalid.` (#40).
- **The live category is never emptied by a bad run.**
  - If there are no new indicators, nothing is removed or activated.
  - If the new set is less than half the size of the category, the new indicators are added and the previous ones are kept.
  - If URLs had to be set aside in bulk, the removed indicators are added back before activating.
- **A URL that ZIA refuses no longer stops the run.**
  - Before pushing, HTML character references such as `&amp;` are decoded (#44). URLs that ZIA is known to refuse are filtered out: `<` or `>`, script-like content, backslashes, and more than 1,024 characters.
  - If ZIA still rejects a push, the bridge narrows it down to the offending URLs, sets those aside and pushes the rest.
  - A full URL quota is filled with what fits, and the rest is reported.
- **One ZIA session per run.** The bridge signs in again only after ZIA reports that the session has ended, and activates in that same session. Before, a session that timed out from inactivity before activation (for example during a long Falcon pull at a high `limit`) left the run's changes unactivated.
- **Falcon API errors stop the run with a message.** Previously the bridge called the API in a loop. Paging follows the API's `Next-Page` header exactly, so no indicators are skipped at page boundaries.
- **URL lookups are faster.** They are paced at 10 seconds instead of 60, so 1,000 URLs take under 2 minutes. Lookup failures no longer drop indicators.
- **Looping waits 12 hours between cycles.** It used to wait 16.7 minutes.
- **Better filtering.** Private-address filtering uses the real RFC 1918 ranges. Non-ASCII indicators are rejected instead of being silently altered.

**Upgrade notes**

- **`%%` in config.ini.** If you wrote `%%` there to work around a crash, change it back to `%`.
- **URL lookups use most of ZIA's documented `/urlLookup` budget.** About 360 of the documented 400 calls per hour go to lookups while they run. Other API clients that use the same ZIA admin account may see rate limiting during that time. Raise `lookup_interval` to leave them more room.
- **Exit status.** With `disable_loop=1`, a degraded run exits with status 1. It used to exit with 0.
- **Rejected-URL log.** `logs/rejected_log/` is now appended to, with one line per reason or batch. Before, only the day's last batch was kept.

**URL Lookup**

Each candidate URL is checked with ZIA's `/urlLookup`. URLs that Zscaler already flags with a security alert are skipped, since Zscaler's own threat categories cover them. Everything else is pushed to your custom category.

**Logs**

Rejected indicators are appended to `./logs/rejected_log/`, with the reason for each batch. After each run the log reports counts such as:

```
Indicators attempted: 474;
Indicators pushed: 474;
Indicators rejected: 478;
Indicators skipped, URL quota full: 0;
Previous indicators removed: 443;
```

"Attempted" is what was sent to ZIA, and "pushed" is what ZIA accepted. ZIA merges duplicate URLs, so the category can end up with fewer distinct entries than were pushed.


# Support & Community Forums

:fire: Is something going wrong? :fire:<br/>
GitHub Issues are used to report bugs. Submit a ticket here:<br/>
[https://github.com/CrowdStrike/zscaler-FalconX-integration/issues/new/choose](https://github.com/CrowdStrike/zscaler-FalconX-integration/issues/new/choose)

**Be sure to include details from the most recent files in the ./log directory**
