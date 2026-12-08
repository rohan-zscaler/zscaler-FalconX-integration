"""
sync.py
Plans the change from the category's current URLs to the indicators Falcon wants.

A URL that is in both is kept: it is not removed and re-added, so it stays in
force for the whole run. Only URLs that have left the feed are removed, and only
new ones are added. The caller adds new URLs before removing stale ones wherever
the quota allows, so a migration that rewrites many entries never leaves their
threats uncovered in between. When the quota is full, the category keeps the
newest URLs that fit, kept and new alike (newest_that_fit).

Stale URLs are removed only when the pull can be trusted:
- the Falcon pull completed (see indicators.get_all_indicators),
- it produced at least one usable indicator, and
- it produced at least MIN_REPLACEMENT_RATIO as many distinct indicators as the
  last trusted pull (run_state.pull_baseline), or, before any pull is recorded,
  as the category holds. A much smaller pull usually means a problem, not a real
  change in the feed, and removing on that basis would strip protection. A pull
  that keeps coming back smaller for SMALLER_PULL_ACCEPTED_AFTER_SECONDS is
  accepted as the feed's new size; an empty pull never is.
"""
from dataclasses import dataclass, field

MIN_REPLACEMENT_RATIO = 0.5
# How long a much smaller feed must persist before it is trusted to remove.
SMALLER_PULL_ACCEPTED_AFTER_SECONDS = 24 * 3600


@dataclass
class SyncPlan:
    """What a run should change. All lists keep the order they came in."""
    keep: list        # current URLs that are still in the feed (feed order)
    new: list         # feed URLs not in the category yet (newest first)
    stale: list       # current URLs no longer in the feed
    remove: bool      # whether URLs may be removed this run
    held_back: str    # why stale URLs may not be removed, if they may not
    trusted: bool     # whether this pull may be used to remove anything at all
    smaller: bool = False   # trusted only because a much smaller feed persisted
    distrust: str = ""      # why the pull isn't trusted, even with nothing stale to hold back
    evicted: list = field(default_factory=list)   # kept URLs retired to make room


def plan_sync(candidates, current, pull_complete, baseline=None, accept_smaller=False, size=None):
    """Compare the canonical feed with the category.

    Args:
        candidates: Canonical indicator URLs from Falcon, newest first, before the
            Zscaler lookup (zscaler.look_up_indicators only runs on `new`).
        current: The category's URLs, without the seed.
        pull_complete: False when the Falcon pull ended early.
        baseline: Distinct indicators expected from a healthy pull (see
            run_state.pull_baseline), or None to compare with the category.
        accept_smaller: True when pulls this much smaller have persisted long
            enough to be accepted as the feed's new size.
        size: The number compared with `baseline` or the category, when it isn't
            the number of candidates: without a baseline, what the category will
            hold for the feed (kept plus new URLs that pass the Zscaler lookup),
            since the category holds only what passed it.

    Returns:
        A SyncPlan.
    """
    wanted, present = set(candidates), set(current)
    keep = [u for u in candidates if u in present]
    new = [u for u in candidates if u not in present]
    stale = [u for u in current if u not in wanted]
    compare_with = baseline if baseline is not None else len(present)
    size = len(wanted) if size is None else size
    distrust = ""
    smaller = False
    if not pull_complete:
        distrust = "the Falcon pull did not complete"
    elif not wanted:
        distrust = "Falcon returned no usable indicators"
    elif size < MIN_REPLACEMENT_RATIO * compare_with:
        if accept_smaller:
            smaller = True
        else:
            what = "the last trusted pull" if baseline is not None else "the category"
            distrust = (f"only {size} indicators against {compare_with} in {what} "
                        f"(below {MIN_REPLACEMENT_RATIO:.0%})")
    held_back = distrust if stale else ""
    return SyncPlan(keep=keep, new=new, stale=stale, remove=bool(stale) and not distrust,
                    held_back=held_back, trusted=not distrust, smaller=smaller, distrust=distrust)


def newest_that_fit(plan, candidates, to_add, slots):
    """What a full category holds: the newest `slots` of the kept and new URLs together.

    Kept URLs older than that are retired, and new URLs older than that are left
    out. Ranking kept and new URLs together is what makes this settle: with a feed
    larger than the quota, each run keeps the same newest URLs instead of retiring
    newer kept ones for older new ones and back again.

    Args:
        plan: The SyncPlan; nothing is retired unless it is trusted.
        candidates: The feed, newest first (the order of plan.keep and to_add).
        to_add: New URLs that may be added.
        slots: URLs the category can hold for the feed once stale ones are gone.

    Returns:
        (kept URLs to retire, oldest first; new URLs to add; new URLs left out)
    """
    if not plan.trusted:
        return [], to_add, []
    keep, add = set(plan.keep), set(to_add)
    held = set([u for u in candidates if u in keep or u in add][:max(0, slots)])
    retire = [u for u in reversed(plan.keep) if u not in held]
    return retire, [u for u in to_add if u in held], [u for u in to_add if u not in held]
