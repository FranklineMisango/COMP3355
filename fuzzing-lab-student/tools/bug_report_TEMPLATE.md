# Bug report template (email to the tutors)

> Fill one of these per distinct finding. The evaluator only awards
> `FLAB_BUG_AWARD` (10) after the tutor confirms a *real* memory-safety bug,
> and the tutors only accept reports you send by email (never seeds alone).
> Read README §7 before writing — do **not** contact upstream maintainers
> yourself.

**Subject:** `[COMP3355 fuzzing] <target> — <error type>`

---

**1. Target and commit**

- Target: `<slug>`
- Pinned commit: `<copy from targets/<slug>/manifest.json source_commit>`
- Harness entry point: `<entry>`

**2. Manifestation**

- Sanitizer: `AddressSanitizer` (not UBSan)
- Error type: `<heap-buffer-overflow | use-after-free | stack-buffer-overflow | …>`
- What I observed: one short sentence — what the fuzzer was doing when it hit
  the report.

**3. Root cause (the part the tutor actually grades)**

Explain the defect in the source with the stack trace. Point at the exact
lines and describe *why* the access is out of bounds / freed / etc. Example
shape:

- the function `<fn>` at `<file>:<line>` reads/writes `N` bytes into a buffer
  of `M < N` bytes;
- the size comes from `<field>` which is attacker-controlled and not validated
  because `<reason>`;
- consequence: `<read past end / write past end / access after free>`.

**4. Reproducer**

- Seed file: `<attached, or the path in tools/triage output>`
- Command used to reproduce locally:
  ```bash
  ./build/<slug>/libfuzzer/<entry> <seed> -runs=1
  ```

**5. Stack trace (first frames)**

```text
<paste the sanitizer report from tools/triage_bugs.py output>
```

---

### Notes

- Only **AddressSanitizer** findings are worth emailing. UBSan reports such as
  `signed-integer-overflow`, `shift-exponent-is-too-large`,
  `float-cast-overflow`, `inf-is-outside-the-range` are almost never real bugs
  and will not be confirmed — do not email those.
- Minimise the seed first (the smaller the reproducer, the stronger the report).
- One email per distinct (error type + stack), not per seed.
