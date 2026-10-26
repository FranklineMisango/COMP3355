# How the lab works

## The big picture

This is a **seed-generation contest**. You may use any fuzzer you like; what is
scored is the set of seed files you submit.

```text
Tutor / lab infrastructure                   You
---------------------------                  ---
Pick a fixed target (e.g. cjson)
Pin the upstream source commit
Build the canonical coverage binary
Publish this handout  ─────────────────────►
                                             Build the same target from source
                                             Fuzz it with any engine
                                             Minimise interesting inputs
                                             Submit seed files to the website
                                                        │
Central evaluator                                       │
-----------------                                       v
Take the submitted seed files
Run each one once against the canonical binary
Measure branch coverage (llvm-cov)
Merge with your whole submission history
Produce your score, your report and the class coverage map
```

Two properties keep it fair:

* the fuzzer that produced a seed does not matter — only the bytes are
  evaluated;
* the evaluator never fuzzes. Each seed is executed exactly once, so a lucky
  crash-storm cannot inflate a score.

## What you submit

You submit **seed files**. One submission may contain many files, but:

| Rule | Value |
|---|---|
| Total size of one submission | at most **20 MiB** |
| Files per submission | **not limited** - pack as many seeds as fit in the 20 MiB |
| Targets | one target per submission |

You never submit source code, a modified target, a fuzzer, or a corpus
directory.

## The queue: one submission at a time

All students share one central evaluation queue. Several evaluator workers (N
consumers) take submissions off the queue and evaluate them concurrently, but
**your own submissions are serialised**:

* you submit **one batch at a time**: a new submission is accepted once the
  previous one has finished evaluating; a `409` answer from `submit-seeds.sh`
  means "still busy";
* the website always shows where a submission is: *queued* → *evaluating* →
  *evaluation finished / submission complete*, and the submission table records
  both the submission time and the time the evaluation finished.

## Scoring

For each target the evaluator keeps the **union of the branches covered by all
your submissions**, so old seeds keep contributing. Submissions and evaluations
run continuously, but the public leaderboard (and the baseline it measures you
against) is refreshed **once every 6 hours** — see
`docs/leaderboard.md` in the lab repository and the "Metrics explained" card on
the website.

```text
target_score = 0.70 * branch coverage (%)
             + 0.15 * new coverage (%)     # not in the frozen baseline
             + 0.15 * branch uniqueness (%) # only you found it
             + bug bonus
final_score  = sum of target_score over all targets
```

* **branch coverage** — your covered branches divided by the number of branches
  the target has (everything you ever submitted, unioned);
* **new coverage** — the part of your coverage that was **not in the baseline**
  frozen at the last leaderboard update. Two students who find the same new
  branch in the same period both get credit for it;
* **branch uniqueness** — the branches **only you** found among all students.
  It follows the class, so it can drop when somebody else reaches a branch you
  had alone;
* **bug bonus** — memory errors your seeds trigger. Every seed is executed
  twice: once against the coverage binary (the score above) and once against an
  **AddressSanitizer + UndefinedBehaviorSanitizer** build of the same pinned
  target. A report such as `heap-buffer-overflow`, `use-after-free` or a signed
  integer overflow is a real defect; each **distinct** finding (same error type
  and stack) scores once for you on that target, so five seeds that hit the
  same bug are worth one bonus. The tutor can still add a manual bonus.

Each seed gets **ten minutes** of execution (`FLAB_EVAL_TIMEOUT`). A seed that
loops forever is stopped at the limit, and the coverage it produced inside the
window is kept — your report marks it `timed out`. A slow seed is therefore
never punished beyond the data it actually produced, and it never blocks the
queue for the rest of the class.

**Hover any metric name on the website** (ranking headers, "My score", the
coverage map) and a tooltip explains what it means and how it is computed; the
same definitions are in the lab's `docs/metrics.md`. The tutor can adjust any
cell of the ranking table manually, for example after reviewing a crash; the
change appears at the next leaderboard update (or immediately if the tutor
forces one).

## Official score or live score?

The website shows **two** numbers for the same work, and the difference is
*when* they are computed:

| | official (published) | live (unpublished) |
|---|---|---|
| where | "Official (published)" table in **My score**; the **Ranking** | "Live (unpublished)" table in **My score** |
| when it moves | only when the leaderboard is refreshed (every 6 hours) | after **every** evaluation — a few seconds after you submit |
| what it decides | your score and your rank | your own progress; nothing official |

Both use the same formula and are measured against the **same frozen
baseline**, so the live table is a preview: at the next refresh the published
numbers catch up with it (unless a classmate's submission changed the
uniqueness part in between — see below).

Things that surprise people, and why they are normal:

* **New coverage is 0 for the corpus you were given.** The first baseline *is*
  what that corpus already reaches, so repeating it earns coverage, not *new*
  coverage. Submit mutations to move the new-coverage number.
* **Uniqueness can fall.** It counts branches *only you* found; when a
  classmate reaches the same branch, your number goes down — in the live table
  immediately, and in the official one at the next refresh.
* **At a refresh your new coverage restarts from 0.** The period's coverage has
  just been merged into the baseline (that is what "every 6 hours" means). The
  published row keeps the credit you earned in the period that ended; the live
  row starts the new period.

The **Submit a seed** card is at the top of the page, and the live numbers in
"My score" react to it within seconds, so you do not have to wait for the next
refresh to see progress.

## Your feedback report

After you sign in, every target card has a **My report** button. For each seed
file you have submitted it shows:

* how many branches the seed covered;
* how many of them were **new for the class** when it ran (that is what decides
  whether the seed is kept);
* which of those branches are **unique** to you (nobody else covered them);
* which of them were **already covered** by other students;
* any **sanitizer finding** it triggered (memory errors count towards your bug
  bonus);
* whether the seed hit the ten-minute limit (`timed out`) and when it was
  evaluated.

Each row also has a **coverage map** button: it opens the target's source code
coloured by **that single seed**, so you can see exactly which lines it reached
and which executable lines it left untouched.

The **My score** card on your dashboard shows how the numbers fit together:

* the **final score** (Σ over targets of the composite above);
* per target: how many submissions and seeds you have, your coverage, how much
  of it is **new** against the frozen baseline, your uniqueness and the
  composite — plus `(+N in the queue)` when a submission is still being
  evaluated;
* the **progression**: what each submission covered on its own and what your
  cumulative coverage was after it (the **history** column). This is why a
  single delivery can show `30 %` while your score table shows a higher number —
  the score uses the union of everything you have ever submitted.

The **Coverage map** button opens the class-wide picture of the same target as
**source code**:

```text
green   line executed by at least one submitted seed (hover for hits and how
        many students reached it)
red     line is executable but nobody has reached it yet
plain   line is not executable, so it can never be covered
```

The file list on the left shows each project file with its coverage bar, and the
selector at the top switches between **whole class** and **myself**. (Your tutor
can look at individual students; you only see the class and yourself.) Use it to
find the parts of the target nobody has attacked yet — that is where the
uniqueness points are.

Above the code you get three comparison rows: **you**, the **class average** and
the **best in class** — the last one is anonymous, so you can see how far the
leading student has got without knowing who it is. Each row shows coverage
(share of the target's executable code reached), uniqueness (share of the
class's covered branches that only that row found) and the number of covered
lines. The line underneath summarises the class as a whole.

## Hall of fame

Every target card also has a **Hall of fame** button. It lists the **top 10
students** of that target — coverage, new coverage, uniqueness, bug bonus and
the composite — for the latest leaderboard period.

It does **not** publish any seed: there is no download link and no per-seed
coverage view for the hall of fame. The only per-seed map you can open is your
own (from your feedback report); the class-wide map stays available to every
signed-in student.

## Life cycle of a submitted file

```text
submit ──► queued ──► evaluating ──► completed             file deleted
                          │
                          └────────► cancelled by the tutor
                                     files deleted, coverage not counted
```

Your seed file is deleted from the server as soon as the evaluation finishes,
**unless it opened coverage nobody had reached yet**: those seeds are archived
by the tutor (so a crash report can be replayed). Your report marks them as
`kept`; everything else shows `deleted`. The coverage result, the file name, the
size and the timestamps are kept in the database, so your history and reports
stay complete.

Re-submitting a seed that only repeats known coverage adds nothing: it is
evaluated (so you still see it in your report), but it is not archived and it
does not change your coverage. If one student's archived seeds grow past 5 GiB,
the server compresses them automatically.

## What the evaluator runs

The canonical binary is built from the pinned source with coverage
instrumentation (GCC `--coverage`, i.e. gcov) and **no fuzzing engine**:

```text
targets/<slug>/bin-gcov/target   <your-seed-file>
```

It executes the harness once per file and writes gcov counters; `gcov` then
turns them into the branch and per-line numbers used by the ranking, the
reports and the coverage map. The result is a deterministic function of your
bytes, identical for every student, which is what makes the ranking meaningful.
