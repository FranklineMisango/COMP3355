# The leaderboard, the baseline and kept seeds

How *student submission → central evaluation → leaderboard* works, together
with the sanitizer pass and the time limit. The definition of every number the
website shows lives in [metrics.md](metrics.md) (the same text as the hover
tooltips).

## 1. In one picture

Students may submit at any time and evaluation runs continuously, but the
leaderboard, the hall of fame and the "new coverage" baseline are refreshed
only once per period.

```text
submit ──► queue ──► worker evaluates each seed ──► rows written immediately
                          │                          (history is live)
                          │
          ┌───────────────┴────────────────────────────────────────┐
          │  every 6 hours (or a forced/scheduled update):         │
          │  1. merge the coverage map of every seed evaluated      │
          │     during the period into the new baseline             │
          │  2. store one immutable snapshot of all                 │
          │     (student, target) scores                            │
          └────────────────────────────────────────────────────────┘
```

| Knob | Default | Meaning |
|---|---|---|
| `FLAB_LEADERBOARD_HOURS` | `6` | period between two leaderboard updates |
| `FLAB_WEIGHT_COVERAGE` / `FLAB_WEIGHT_NEW_COVERAGE` / `FLAB_WEIGHT_UNIQUENESS` | `0.70` / `0.15` / `0.15` | composite weights |
| `FLAB_EVAL_TIMEOUT` | `600` | wall-clock ceiling for one seed, in seconds |
| `FLAB_ASAN_ENABLED` | `1` | run the AddressSanitizer pass |
| `FLAB_BUG_AWARD` | `10` | points per bug the tutor confirms (sanitizer findings are candidates only) |
| `FLAB_KEPT_SEED_BYTES` | `5368709120` (5 GiB) | per-student ceiling before kept seeds are compressed |

## 2. The frozen baseline

* After an update the baseline is **frozen**: nothing a student submits during
  the period changes it.
* Therefore two students who submit ten minutes apart are measured with the
  same ruler for "new coverage".
* When the period elapses,
  `baseline(next) = baseline(now) ∪ coverage of every seed evaluated since`.
* The very first baseline is the coverage of the preliminary corpus shipped
  with the handout, so "coverage you get for free from the handout" is never
  new coverage. The build records that coverage in
  `targets/<slug>/bin-*/coverage-baseline.json` (the hit counts of the run
  `scripts/build-eval-targets.sh` makes on a preliminary seed). A build whose
  report carries no branch counts — an LLVM one, for instance — is seeded by
  `tools/seed_corpus_baseline.py`, which `deploy.py up` runs once after the
  containers are up. The *branch universe* (every executable branch, the
  denominator of the percentages) always comes from that same file's full
  branch list; the baseline is only the part the corpus already reaches.

Implementation: `web/leaderboard.py` (pure functions over SQLite) plus
`update_leaderboard()` in `web/app.py`. The tables are
`evaluation_baselines` (the frozen baseline), `leaderboard_snapshots` (one row
per update) and `leaderboard_scores` (one row per student, target and update).

The update runs lazily on the first request after the period
(`/api/ranking`, `/api/my-score`, `/api/hall-of-fame/…`), from the maintenance
thread, from the worker supervisor, or explicitly:

```bash
python3 tools/update_leaderboard.py --status    # when it ran, when it runs again
python3 tools/update_leaderboard.py             # update if the period elapsed
python3 tools/update_leaderboard.py --force     # merge the period now
python3 deploy.py leaderboard --force           # same thing inside Docker
make leaderboard FORCE=1                        # ... or through make
```

> A cron job or a host-run script must use the **same coverage backend** as the
> website (`FLAB_EVAL_BACKEND`, e.g. `gcov`): branch ids are only comparable
> inside one backend. The script warns on stderr when the database holds seeds
> from another backend. `deploy.py leaderboard` runs inside the web container,
> so its environment always matches.

## 3. What a student is measured on

Uniqueness used to be a single number; it is now split in two:

| Metric | Measured against | When it moves |
|---|---|---|
| coverage | every executable branch of the target | never down (union of your history) |
| new coverage | the frozen baseline | resets every period |
| uniqueness | all students | follows the class, snapshotted at each update |
| bugs | the ASan/UBSan findings of your seeds | at every update |

`composite = 0.70 × coverage + 0.15 × new coverage + 0.15 × uniqueness + bugs`
and `final = Σ composite`. Submissions that are still queued or running are
shown as `(+N in the queue)` in *My score* but are not part of the snapshot.

## 4. One seed: 10 minutes, then a sanitizer pass

Every seed is evaluated twice against the same pinned target:

1. **coverage** — the engine-free, coverage-instrumented binary runs the seed
   once. The seed may run for at most `FLAB_EVAL_TIMEOUT` (600 s = 10 min).
   When the limit is hit the target is stopped, the counters written up to that
   moment are collected and the row is marked `timed out` **with that
   coverage** — only the data produced inside the window counts.
2. **memory errors** — the same seed is run against an AddressSanitizer +
   UndefinedBehaviorSanitizer build of the target. Each distinct finding
   (error type + top stack frames) is recorded once per student and target as a
   *candidate*. A candidate scores nothing on its own: the tutor reviews the
   candidates (Administrator panel → *Bug review*, or
   `POST /api/admin/finding`) and each **confirmed** bug adds `FLAB_BUG_AWARD`
   (10 by default) to the `bugs` metric. The bonus is therefore manual and
   bounded, so coverage decides the ranking and one noisy target cannot
   dominate the board.

Both passes happen inside the usual throwaway container (no network, read-only
root, CPU/memory/PID limits). `tools/evaluate-real-seed.sh` and
`python3 tools/validate_real_targets.py` exercise them from the command line;
`FLAB_ASAN_ENABLED=0` turns the sanitizer pass off.

### When a submission is interrupted

A *seed* is capped at ten minutes, but a *submission* is many seeds, and they
are evaluated **in parallel by the whole worker pool**: an idle worker takes
the next seed of whichever submission has been waiting longest, so one big
submission uses every worker the tutor has configured. 5000 libsndfile seeds
run through a 32-worker pool in minutes, not hours. A submission can still be
interrupted (the machine reboots, a worker dies, an operator restarts the lab).

Only the seeds that were already evaluated count. Their coverage is kept and
merged into your score exactly as if you had submitted a smaller batch; seeds
that were never evaluated count for nothing, and you can simply submit them
again. Nothing here rewards work that did not happen, and nothing throws away
work that did. The pages show it: "my score" and "my recent submissions" mark
the finished seeds, and the administrator can resume an interrupted submission
without losing the part that already ran.

## 5. Seed retention

For every evaluated seed:

* it **opened new coverage** (its coverage set is not a subset of the class
  coverage at evaluation time) → keep it;
* it **did not** → delete it immediately after evaluation.

Kept seeds live in
`data/docker/kept-seeds/<student>/<target>/seed<i>-<original name>`, where `i`
counts that student's kept seeds **for that target** (0-based, in the order they
were kept — e.g. `kept-seeds/achal/tinyxml2/seed0-r1-0.bin`,
`kept-seeds/achal/tinyxml2/seed1-r1-2.bin`). The same file is indexed by the
`kept_seeds` table, which also keeps the true original name, its size, the
submission it came from and the branches it opened. Two seeds of the same
submission are compared with each other as well, so a duplicate inside one
submission is kept once.

When a student's kept seeds exceed `FLAB_KEPT_SEED_BYTES` (5 GiB) **on disk**,
their raw files are packed into `kept-seeds-00NN.tar.gz` and removed;
`deploy.py storage --prune` runs the same compression on demand.

```bash
python3 deploy.py storage            # usage, limits and kept-seed report
python3 deploy.py storage --prune    # clean up and compress now
```

## 6. Hall of fame

The hall of fame is **not** a seed archive any more: it lists the ten best
students of a target and their scores. There is no seed download and no
per-seed coverage view on that board; a seed's own map is readable by its owner
and by the tutor only.

## 7. Published vs live (unpublished) numbers

A student's page shows two versions of the same three metrics plus the
composite:

| | published (official) | live (unpublished) |
|---|---|---|
| source | the latest `leaderboard_snapshots` / `leaderboard_scores` row | `student_summary()` recomputed on the spot |
| moves | when the leaderboard is refreshed (`FLAB_LEADERBOARD_HOURS`, default 6 h) | after every evaluation (cached for `FLAB_LIVE_CACHE_SECONDS`, default 5 s) |
| decides | `final` and the rank in the ranking table | nothing: it is labelled *unpublished* |
| formula | `composite = 0.70·coverage + 0.15·new + 0.15·unique + bugs` | identical, against the **same frozen baseline** |

Consequences worth knowing:

* the live row is a preview of the next refresh, not a separate scoring rule;
* `coverage` and `new_coverage` only grow inside a period, but `uniqueness` —
  and therefore the composite and any live comparison — falls when another
  student reaches a branch you had to yourself;
* right after a refresh the published row keeps the finished period's credit
  while the live row begins the new period, so `new_coverage` restarts at 0:
  the baseline just absorbed the branches. This is the period changing, not
  work being lost;
* `/api/my-score` carries `live` per target and `live_final`; the ranking
  endpoint and the hall of fame stay strictly published (there is no live
  ranking on purpose).

## 7. Endpoints

| Endpoint | What it returns |
|---|---|
| `GET /api/ranking` | `{ranking, leaderboard, weights}`; `leaderboard` carries the last/next update time |
| `GET /api/my-score` | your scores, per-target new coverage, history, queued submissions and the ASan findings (an administrator session gets `has_final_score: false` - the tutor does not take part in the ranking) |
| `GET /api/metrics` | the metric glossary used by the tooltips and `docs/metrics.md` |
| `GET /api/reports/<target>` | per-seed coverage, new branches, uniqueness, kept flag and memory errors |
| `GET /api/hall-of-fame/<target>` | the top ten students (no seeds, no downloads) |
| `POST /api/admin/storage/prune` | same as `deploy.py storage --prune` |
