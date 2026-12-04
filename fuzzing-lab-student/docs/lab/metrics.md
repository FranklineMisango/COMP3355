# Metrics reference

> Generated from `web/metrics.py` by `tools/export_metrics_doc.py`.
> The hover tooltips and the *Metrics explained* card on the website use
> exactly this text. Change a definition in `web/metrics.py`, then rerun
> the script (`--check` fails when the file is out of date).

## Scoring

```text
composite = 0.6 × coverage + 1.0 × new coverage + 1.5 × uniqueness + bugs
final     = Σ composite over all targets
```

> **NOTE**: please be noted that such a scoring metric is subject to subsequent changes. Therefore, please do not do something like score-driven fuzzing! Just try to improve your fuzzing engines as much as possible and your efforts will be rewarded.

The leaderboard is refreshed every **6 hours**; at each refresh the
coverage of every seed evaluated during the period is merged into the new
baseline. The weights are configuration:
`FLAB_WEIGHT_COVERAGE` / `FLAB_WEIGHT_NEW_COVERAGE` / `FLAB_WEIGHT_UNIQUENESS`.

One seed is evaluated for at most **10 minutes** (`FLAB_EVAL_TIMEOUT`); only the
coverage and sanitizer output produced inside that window counts.
Sanitizer findings are only *candidates*; the tutor confirms the real bugs and each award adds `FLAB_BUG_AWARD` (10).

## What students see: published vs live

Two numbers describe the same work, and the difference is *when* they are
computed:

* **published (official)** - the snapshot written by the leaderboard
  update; it is what the ranking is sorted by and it moves only when the
  period elapses. The **official score and rank** are always these.
* **live (unpublished)** - the same formula computed from the data as it
  is right now, so a student sees their own progress immediately after a
  submission. It is not stored, and it can move *down* as well as up:
  coverage and new coverage only grow within a period, but uniqueness
  falls when a classmate reaches a branch you had to yourself.

At the next leaderboard update the live numbers become the published ones
(unless classmates submitted in between, which can only change
uniqueness). When the update merges the period's coverage into the
baseline, everybody's **new coverage restarts from zero** - that is the
period changing, not work being lost.

## The metrics that matter

| Metric | What it means | How it is computed | In detail |
|---|---|---|---|
| `baseline` (coverage baseline) | The class-wide coverage frozen at the last leaderboard update; every new submission is measured against it. | `baseline(next) = baseline(now) ∪ every seed evaluated since baseline(now) was frozen` | When the leaderboard is refreshed (every 6 hours), the coverage maps of all seeds evaluated in the period are merged together and become the new baseline. Until the next refresh the baseline does not change, so two students who find the same new branch in the same period are both measured against the same reference. The very first baseline is the coverage of the shipped preliminary corpus (targets/<target>/bin-*/coverage-baseline.json). |
| `coverage` (coverage) | Share of the target's executable branches your seeds reached. | `coverage % = 100 × \|union of your covered branches\| ÷ \|target branches\|` | Coverage is cumulative over everything you ever submitted: the branch is counted if any one of your seeds reached it, no matter when. Seeds that only repeat a branch you already had add nothing. It is the absolute progress metric: it never goes down and it is identical for two students who reached the same branches. |
| `new_coverage` (new coverage) | Branches your seeds reached that were not in the frozen leaderboard baseline. | `new coverage % = 100 × \|your covered branches − baseline\| ÷ \|target branches\|` | This is the part of your coverage that is new relative to the baseline of the current leaderboard period. It answers "how much did I move the class forward beyond what was already known?" and it is measured against the same frozen baseline for everybody until the next leaderboard update. A branch you found in an earlier period is no longer new, but it still counts towards coverage. |
| `uniqueness` (uniqueness) | Branches that only you reached — no other student found them. | `uniqueness % = 100 × \|your covered branches that no other student covered\| ÷ \|target branches\|` | Uniqueness is the strictest metric: it looks at all students at once and keeps only the branches where you are the single finder. It is live (it follows the class) but it is refreshed together with the leaderboard. Coverage, new coverage and uniqueness are three different questions — how far did you get, how much of it was new, and how much of it is only yours. |
| `composite` (composite) | The per-target score that combines the coverage metrics and bugs. | `composite = 0.6 × coverage + 1.0 × new coverage + 1.5 × uniqueness + bugs` | Default weights: coverage 0.6, new coverage 1.0, uniqueness 1.5 (new coverage and uniqueness are weighted higher than plain coverage, so finding branches nobody else has reached earns more than re-covering known branches). Bugs are added on top. The weights are configuration, not policy: the tutor can change them with FLAB_WEIGHT_COVERAGE / FLAB_WEIGHT_NEW_COVERAGE / FLAB_WEIGHT_UNIQUENESS and the tooltips follow. |
| `final` (final) | Your total score: the sum of the composites of every target. | `final = Σ composite(target) over all targets` | Every target weighs the same; submitting nothing for a target adds a zero composite for it. The ranking table is sorted by this number. |

## Reference: every metric

The rest of the glossary, for when a number on the page needs looking up.

| Metric | What it means | How it is computed | In detail |
|---|---|---|---|
| `baseline` (coverage baseline) | The class-wide coverage frozen at the last leaderboard update; every new submission is measured against it. | `baseline(next) = baseline(now) ∪ every seed evaluated since baseline(now) was frozen` | When the leaderboard is refreshed (every 6 hours), the coverage maps of all seeds evaluated in the period are merged together and become the new baseline. Until the next refresh the baseline does not change, so two students who find the same new branch in the same period are both measured against the same reference. The very first baseline is the coverage of the shipped preliminary corpus (targets/<target>/bin-*/coverage-baseline.json). |
| `coverage` (coverage) | Share of the target's executable branches your seeds reached. | `coverage % = 100 × \|union of your covered branches\| ÷ \|target branches\|` | Coverage is cumulative over everything you ever submitted: the branch is counted if any one of your seeds reached it, no matter when. Seeds that only repeat a branch you already had add nothing. It is the absolute progress metric: it never goes down and it is identical for two students who reached the same branches. |
| `new_coverage` (new coverage) | Branches your seeds reached that were not in the frozen leaderboard baseline. | `new coverage % = 100 × \|your covered branches − baseline\| ÷ \|target branches\|` | This is the part of your coverage that is new relative to the baseline of the current leaderboard period. It answers "how much did I move the class forward beyond what was already known?" and it is measured against the same frozen baseline for everybody until the next leaderboard update. A branch you found in an earlier period is no longer new, but it still counts towards coverage. |
| `uniqueness` (uniqueness) | Branches that only you reached — no other student found them. | `uniqueness % = 100 × \|your covered branches that no other student covered\| ÷ \|target branches\|` | Uniqueness is the strictest metric: it looks at all students at once and keeps only the branches where you are the single finder. It is live (it follows the class) but it is refreshed together with the leaderboard. Coverage, new coverage and uniqueness are three different questions — how far did you get, how much of it was new, and how much of it is only yours. |
| `bugs` (bugs (awarded)) | Bonus the tutor awards for the bugs you found: 10 points per confirmed bug. | `bugs = 10 × bugs awarded by the tutor` | The central evaluator reruns every seed against the same target built with AddressSanitizer and UndefinedBehaviorSanitizer, but a sanitizer report is only a *candidate*. Nothing is awarded automatically: the tutor reviews the candidates for each student and target, confirms the real bugs, and every confirmed bug adds 10 points. Because the bonus is bounded and manual, coverage decides the ranking and one noisy target cannot dominate the board. |
| `memory_errors` (candidate memory errors) | Distinct sanitizer findings the evaluator recorded for your seeds; the tutor decides which of them count as bugs. | `one entry per distinct (error type, top stack frames) per student and target` | Each seed is executed a second time against a sanitizer build of the same pinned target. A report such as heap-buffer-overflow, use-after-free or a signed-integer overflow is stored with its type and stack as a *candidate* bug, deduplicated per student and target. A candidate adds no score on its own; the tutor confirms the real bugs and awards the bug bonus. |
| `composite` (composite) | The per-target score that combines the coverage metrics and bugs. | `composite = 0.6 × coverage + 1.0 × new coverage + 1.5 × uniqueness + bugs` | Default weights: coverage 0.6, new coverage 1.0, uniqueness 1.5 (new coverage and uniqueness are weighted higher than plain coverage, so finding branches nobody else has reached earns more than re-covering known branches). Bugs are added on top. The weights are configuration, not policy: the tutor can change them with FLAB_WEIGHT_COVERAGE / FLAB_WEIGHT_NEW_COVERAGE / FLAB_WEIGHT_UNIQUENESS and the tooltips follow. |
| `final` (final) | Your total score: the sum of the composites of every target. | `final = Σ composite(target) over all targets` | Every target weighs the same; submitting nothing for a target adds a zero composite for it. The ranking table is sorted by this number. |
| `history` (history) | Your cumulative coverage after your most recently evaluated submission. | `history % = 100 × \|union of all your evaluated seeds\| ÷ \|target branches\|` | The submission table shows what a single delivery covered; the history column shows the running total after that delivery, so you can see the score grow. It is the same union as the coverage metric, evaluated at the moment of the last submission, which is why one delivery may show 30 % while the coverage column already shows 40 %. |
| `seeds` (seeds) | How many seed files you delivered for the target. | `seeds = Σ files per submission` | A seed counts when it was evaluated, whether it triggered new coverage or not. Re-submitting identical bytes is allowed but adds no score. |
| `evaluation_time_limit` (evaluation time limit) | One seed runs for at most 10 minutes; only what it reached inside that window counts. | `run the seed for at most 10 minutes, then record the coverage and sanitizer output produced so far` | A seed that loops forever cannot stall the queue. When the limit is reached the target is stopped, the counters written up to that moment are collected, and the result is scored as `timed out` with exactly that coverage — a slow seed is not punished beyond the data it actually produced. The limit is FLAB_EVAL_TIMEOUT (600 s). |
| `leaderboard_period` (leaderboard update) | How often the public leaderboard and its baseline are refreshed. | `update every 6 hours, at most one update per period` | Submissions and evaluations run continuously, but the numbers on the leaderboard, the hall of fame and the frozen baseline move only when the period elapses (the website refreshes lazily on the first request after the period, and the maintenance worker also checks). The tutor can force an update with `python3 deploy.py leaderboard --force`. |
| `kept_seed` (kept seed) | Only seeds that triggered new coverage are kept; the rest are deleted after evaluation. | `keep a seed ⟺ its coverage map is not a subset of the class coverage at evaluation time` | A seed that opens at least one branch nobody had reached yet is stored under kept-seeds/<student>/ so the tutor can replay it. A seed that only repeats known coverage is discarded immediately. When one student's kept seeds exceed 5 GiB, that student's kept files are compressed into a tar.gz archive. |

## Quick reference

* **baseline** — the class coverage frozen at the last leaderboard update;
  every submission in the period is measured against the same reference.
* **new coverage** — the part of your coverage that is not in that baseline.
* **uniqueness** — the branches nobody but you reached.
* **bugs / memory errors** — distinct findings from the ASan/UBSan rerun of
  your seeds, plus the tutor's manual bonus.
* **history** — your cumulative coverage after your latest evaluation.
* **composite / final** — one target's score, and the sum over all targets
  that the ranking is sorted by.

See also [leaderboard.md](leaderboard.md) (the 6-hour cycle, the frozen
baseline, kept seeds) and [credentials.md](credentials.md) (random
passwords, public-key hand-out).
