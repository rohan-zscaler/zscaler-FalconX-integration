# Pilot runbook: replacement text (findings 3–7)

For the Claude Docs runbook, rev 81. Each item quotes the current text and gives its replacement. Paste after the code branch `fix/config-values-never-logged` is merged, and move the runbook's commit pin (the Version row and the `git checkout` install line) to the merge commit: items 2 and 6 describe behaviour that exists only from that commit on.

## 1. Config rules: whole numbers (finding 7)

**Rules for config.ini**: add a bullet after "Comments go on their own line…".

> Whole numbers (limit, disable_loop, log_indicators) are digits only: limit=10000, not 10,000 or 10 000. A number the bridge can't read (a comma, a space, a comment after it, or nothing at all) stops it at startup with a message that names the setting, such as `config.ini [CROWDSTRIKE] limit must be a whole number`. No setting's value is ever written to the log.

## 2. When a run fails: the log really has it now (findings 2, 3)

**Current** (the "An ERROR line or a traceback" item):

> The run's log file ends with the error and its traceback; logs/cron-output.txt has a copy.

**Replace with:**

> The run's log file ends with the error: for a setting in config.ini, a message naming it; for anything else, the error and its traceback. logs/cron-output.txt has a copy. A missing Python package is the one error that only logs/cron-output.txt has: reinstall with .venv/bin/python -m pip install -r requirements.txt. If logs/ itself can't be written, neither file gets anything, and runs.txt gets no line (see Day to day).

## 3. The trust guard: what it checks, and what it doesn't (finding 3)

**Current** (in "The category turns over"):

> Across the 12 hours between scheduled runs, expect most of the category to change. A large remove count is normal; the trust guard holds back removals when the pull itself looks wrong. The category holds fewer entries than limit: 585 to 705 at limit = 1000 there.

**Replace with:**

> Across the 12 hours between scheduled runs, expect most of the category to change. These figures are from limit = 1000; at 10,000 they may differ. The category holds fewer entries than limit: 585 to 705 at limit = 1000 there.
>
> A large remove count is normal, and the bridge won't tell you when one isn't. The trust guard holds back removals only when the pull is incomplete, empty, or has fewer than half as many distinct indicators as the last trusted pull. On a first run, or with no record in state/, it instead compares the result with what the category holds now. It never checks how much of the category a run removes, or how much the new pull overlaps the last one: the run that removed 366 of 696 passed because its pull was the usual size. Every trusted pull also becomes the next run's yardstick, so a feed that shrinks by a little less than half on each run is trusted every time.
>
> So watch the size yourself. Each run's summary has a line `Indicators from Falcon: N (M distinct, U unusable)`; compare M with the previous run's. Tell the Zscaler contact if M drops by about 30% or more from one run to the next, even if the run exits 0, unless you just lowered limit. Tell them too if, right after a change to type, limit or base_url, a run removes far more than earlier runs did.

**Current** (the "Not removing N stale indicators" item):

> "Not removing N stale indicators": the pull couldn't be trusted to remove anything: it was incomplete, had no usable indicators, or was much smaller than the last trusted pull. A smaller feed is accepted once it has lasted over 24 hours across three pulls.

**Replace with:**

> "Not removing N stale indicators": the pull couldn't be trusted to remove anything: it was incomplete, had no usable indicators, or had fewer than half as many distinct indicators as the last trusted pull. A smaller feed is accepted once it has lasted over 24 hours across three pulls. The guard looks only at the pull's size; "The category turns over" says what it doesn't catch.

## 4. Is a run still going? (finding 4)

`ps aux | grep intelbridge` always shows a line (grep's own, and every process of the user intelbridge), so it can never "show none". `pgrep -af 'python intelbridge'` matches what run.sh starts (`.venv/bin/python intelbridge`) and a run started by hand, never itself, and prints nothing when no run is going.

**Upgrade step, current:**

> pause the schedule and let a run in progress finish (ps aux | grep intelbridge shows none)

**Replace with:**

> pause the schedule and let a run in progress finish: pgrep -af 'python intelbridge' prints nothing when none is going

**Exit-status table, row 75, current:**

> None. If it repeats for hours, a run is really still going (a long first run, a dry run left open in tmux, or a hung process): look with ps aux | grep intelbridge. Check too that the preflight's first line says single run mode: with disable_loop=0, a run never exits and each cron start adds another process

**Replace with:**

> None. A preflight that exits 75 means the same: a run holds the lock, so it checked nothing. If it repeats for hours, a run is really still going (a long first run, a dry run left open in tmux, or a hung process): pgrep -af 'python intelbridge' lists it. Check too that the preflight's line containing `Preflight: category` ends with single run mode: with disable_loop=0, a run never exits and each cron start adds another process

## 5. Upgrade: save config.ini where the bridge's user can reach it (finding 5)

Run as `sudo -H -u intelbridge cp config.ini ~/config.ini.mine`, the `~` is expanded by the admin's shell, so the copy lands in the admin's home, or fails because the bridge's user can't write there. The next step, `git checkout -- config.ini`, then discards the edits. A stray copy in the admin's home also outlives the rollback, since `userdel -r` removes only the bridge's home.

**Current:**

> save your config (cp config.ini ~/config.ini.mine), discard your edits so git can switch (git checkout -- config.ini), git fetch, git checkout <new commit>, and .venv/bin/python -m pip install -r requirements.txt. Then compare the new template with your saved copy (diff ~/config.ini.mine config.ini) and put your values into the new file,

**Replace with:**

> save your config with sudo -H -u intelbridge sh -c 'cp -p config.ini "$HOME/config.ini.mine"', and check that the copy is there (sudo -H -u intelbridge sh -c 'ls -l "$HOME/config.ini.mine"') before going on: the next step throws away your edits. Then discard them so git can switch (git checkout -- config.ini), git fetch, git checkout <new commit>, and .venv/bin/python -m pip install -r requirements.txt. Compare the new template with your saved copy, also as the bridge's user (sudo -H -u intelbridge sh -c 'diff "$HOME/config.ini.mine" config.ini'), and put your values into the new file,

And at the end of the same step, **current:**

> Then resume. To go back, follow the same steps with the previous commit.

**Replace with:**

> Then resume. Once a scheduled run on the new commit has exited 0, delete the saved copy, which holds your secrets: sudo -H -u intelbridge sh -c 'rm "$HOME/config.ini.mine"'. To go back, follow the same steps with the previous commit.

## 6. "The preflight's first line" (finding 6)

That line is the fourth the preflight prints, and like every log line it starts with a timestamp. Before it come "Log utility started", "Intel Bridge main routine starting..." and "Initializing Intel Bridge". Replace each use with the line that contains `Preflight: category`.

**Check before the first run, current:**

> First check that the bridge read your settings: the preflight's first line must read Preflight: category CrowdStrike-Falcon, limit 1000, indicator type url, domain, single run mode. (with your category name).

**Replace with:**

> First check that the bridge read your settings: the preflight's line containing Preflight: category must read, after the timestamp, Preflight: category CrowdStrike-Falcon, limit 1000, indicator type url, domain, single run mode. (with your category name).

**Upgrade step, current:**

> Run the preflight and check its first line as on day one,

**Replace with:**

> Run the preflight and check its line containing Preflight: category as on day one,

The exit-status 75 row is covered in item 4.
