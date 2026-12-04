---
name: code-review
description: "A parameterizable SECOND review gate that runs AFTER the build and after the primary review (the post-build cross-inspection, or whatever review your flow ran first). A fresh read-only Codex session judges the finished work on up to five acceptance dimensions — dod (everything implemented, Definition of Done met), quality (readability, clean-code rules, documentation), security, docs (documentation completeness and docstring coverage of the diff), tests (are the changed paths actually covered, and do the tests fail when the code is broken) — each with its own verdict line, findings arbitrated by Claude, up to two bounded rechecks after fixes. Use when the user says \"/code-review\", \"second review\", \"acceptance review\", \"DoD check\", \"verify the build against the plan\", \"code quality review of what we just built\", \"security review of the change\", or at the end of a claudex-loop/build run when an extra acceptance gate is wanted. Scope is selectable: `scope=dod,quality,security,docs,tests` (default: `dod,quality,security`; add `docs,tests` whenever the diff changes behaviour). NOT a plan review (that is plan-review) and NOT the primary correctness inspection (that is claudex-loop's built-in post-build cross-inspection) — this is the acceptance layer on top. Anything in the diff that faces the network — routes, auth, sessions, webhooks, `ports:`, proxy/tunnel config — additionally gets a separate EXPOSURE PASS on the `exposure-review` role (a stronger model at bounded effort, default gpt-6.1-sol/high, its own role entry) with its own verdict `EXPOSURE: SAFE/UNSAFE`. It is mandatory, not a scope you can drop."
---

# code-review — Post-Build Acceptance Review (second gate)

The built-in post-build cross-inspection answers *"does the diff implement the
plan correctly?"*. This skill is the **acceptance layer on top** — a second,
independent pass by a fresh read-only Codex session over the finished work:

| Scope | Question | Verdict line |
|---|---|---|
| `dod` | Is EVERYTHING implemented — every plan item, every Definition-of-Done criterion? Any silent scope cuts or scope creep? | `DOD: COMPLETE` / `DOD: INCOMPLETE` |
| `quality` | Readability, clean-code rules (naming, function size, duplication, dead code, error handling), and documentation — do comments/docs match the code? | `QUALITY: ACCEPTABLE` / `QUALITY: REVISE` |
| `security` | Injection, secrets in code, authz gaps, unsafe deserialization, path traversal, risky dependencies — anchored to the actual diff | `SECURITY: PASS` / `SECURITY: FAIL` |
| `docs` | Does every new/changed public unit carry documentation in the codebase's own style, and did the prose that describes this behaviour (README, CLAUDE.md/AGENTS.md, runbooks) move with it? | `DOCS: COMPLETE` / `DOCS: INCOMPLETE` |
| `tests` | Is every changed code path covered — error paths and edge cases, not just the happy one — and would the tests actually FAIL if the change were wrong? | `TESTS: ADEQUATE` / `TESTS: INSUFFICIENT` |
| *exposure pass* (automatic) | For the parts of the change that face the network: can someone outside the machine reach, forge, inject, exhaust or read what they should not? A separate session on the `exposure-review` role, checklist-driven (Step 2b). | `EXPOSURE: SAFE` / `EXPOSURE: UNSAFE` |

Doctrine unchanged: *whoever made the thing never checks the thing.* The
verifier is a **fresh** Codex session — not the plan-review thread, not the
build thread — so it sees the result cold.

## Actor (resolved, never assumed)

This skill does not decide which model runs it. Before anything else, resolve
`code-review` and `exposure-review` and check the gates:

```bash
python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --explain
python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --spec exposure-review   # e.g. codex model=gpt-6.1-sol effort=high sandbox=read-only
```

Use the actors it prints — the diff being graded was written by `roles.build`. The
exposure pass runs on its own model and effort (`--spec` shows them; the skill passes
them to the wrapper as `--model`/`--effort` and never chooses them itself). **A non-zero exit means stop:** the role
assignment violates a gate (a maker set to grade its own work, or an adversary
role with an open sandbox), and no run may start on it. Where this document says
"Codex" or "Claude" below, read it as the resolved actor for that role.
Reference: `ROLES.md`.

When an adversary role resolves to `claude`, it runs as the plugin agent `claudex-reader` (`Read`, `Grep`, `Glob` only: no shell, no write, no network, no MCP
connector) — never as a sub-agent with the session's tools. Measured 2026-10-27: a
sub-agent without a tool list reached the session's write-capable claude.ai connectors
through ToolSearch; `claudex-reader` reached none. See `ROLES.md`.
## Tunables (read from skill args, else default)

| Var | Default | Meaning |
|-----|---------|---------|
| `scope` | `dod,quality,security` | Comma-list of the dimensions to run. Any subset, any order. Add `docs,tests` whenever the diff changes behaviour — leave them off for pure refactors, config and docs-only changes. |
| `DOCSTRING_MIN` | `80` | Percent of new/changed public units that must be documented before `docs` can pass. The number is evidence, not the verdict — a documented-but-lying docstring still fails. |
| `SPEC_FILE` | `PLAN.md` | The locked plan the work was built against (DoD source when no `DOD_FILE`). |
| `DOD_FILE` | _none_ | Optional explicit Definition-of-Done checklist. Without it, `dod` is judged against `SPEC_FILE`'s Goal/Approach/Out-of-scope. |
| `BASE_REF` | merge-base with `main`/`master` | Git ref the change is diffed against. Pass explicitly when the branch layout is unusual. |
| `LOG_FILE` | `PLAN-REVIEW-LOG.md` | The run's transcript — this skill appends to the same artifact the loop used. |
| `MAX_RECHECK` | `2` | Rechecks after accepted fixes (initial pass + N rechecks; the gate ALWAYS terminates). Raised from 1 to 2 (2026-09-18): with one recheck, the fix for the recheck's own finding was never verified, so two gates in a row ended red on a single unreviewed fix. |
| `BASELINE_FILE` | newest `docs/audit/*-baseline.md`, else none | Known pre-existing debt from an `audit` run. Everything listed there is NOT this change's fault: raise it again only where the change makes it worse or touches that code. Without this, every review of a legacy repo re-litigates the same findings and the real ones drown. |
| `EXPOSURE` | `auto` | `auto` = classify the diff (Step 1, item 6); `yes` = run the exposure pass regardless; `no` = an explicit, logged claim that nothing in the diff faces the network. `no` is refused when the classification says otherwise. |
| `THIRD_REVIEWER` | `off` | An **optional** extra pass by a reviewer that is neither the producer nor the primary adversary. `off` (default) = this gate is Codex-only and complete as it stands. `coderabbit` = additionally run the CodeRabbit CLI over the same diff and fold its findings into Step 3's arbitration. Anything else is refused rather than guessed at. |
| `SECURITY_PREFILTER` | `on` | With `security` in `scope`: run Claude Code's `security-review` over the change **before** Codex is asked (Step 0). Advisory only — see there. `off` skips it, logged. |
| `EXPOSURE_FILES` | from classification | Comma-list of the exposed files/components to hand the exposure pass in full. Pass it when the auto-list is wrong; the log records both. |

| `SCRATCH_DIR` | harness scratchpad, else `<repo>/.claudex-tmp/` | Disposable staging for the assembled prompt, the `-o` capture and stderr. An **absolute** path: the fallback adapter and `stage-plan` accept it as `CLAUDEX_SCRATCH_DIR` only then. ⛔ Never `/tmp`. |

Echo the resolved values (and the active Codex model, read from
`~/.codex/config.toml`) before the first call.

### Where files go

- **Durable, in the repo:** `LOG_FILE` (and `BASELINE_FILE` when one exists) — committed.
- **Disposable, in `SCRATCH_DIR`:** the assembled prompt, the `-o` capture and the stderr
  file, named **per round** (`code-review-r<n>.txt`,
  `verify-prompt-r<n>.txt`, `codex-stderr-r<n>.txt`). A fixed filename reused across the
  initial pass and the recheck destroys the first verdict on a failed write.
- **Everything a bash block writes itself** — a `>` redirection, the staged copies, the
  review packages, the check and decision outputs, the adapter's `--out` — and the
  scanner reports (`scan-verdict.txt`, `grype.txt`, `hadolint.txt`) and the fallback's
  `exposure-system-r<n>.txt` go into one
  **run folder** that this review creates exclusively, once, before the first such block:

  ```bash
  : "${SCRATCH_DIR:?set SCRATCH_DIR to the absolute scratch folder of this review}"
  REVIEW_RUN_DIR=$(mktemp -d "$SCRATCH_DIR/code-review-XXXXXXXX") || exit 2
  echo "REVIEW_RUN_DIR=$REVIEW_RUN_DIR"
  ```

  Every Bash call is a new shell: hand `REVIEW_RUN_DIR=<path>` over by hand, like
  `ROUND`. Never write straight into `$SCRATCH_DIR` or `.claudex-tmp/` from a block: a
  fixed name there can be a link the reviewed repo shipped, and `: > file` would truncate
  whatever it points at (plan 2026-12-02, F77). A fresh `mktemp -d` folder holds nothing
  anyone else put there.

⛔ **Never `/tmp`.** World-readable, so the diff, the spec and any scanner findings sit
where every other user on the machine can read them — and this skill deliberately puts
secret-scanner output in there. On macOS it is also a symlink to `/private/tmp`, which
breaks path matching against `git rev-parse --show-toplevel`. Prefer the harness
scratchpad; otherwise `<repo>/.claudex-tmp/`, gitignored in the same step. Quote the path.
(upstream [issue #10](https://github.com/chaseai-yt/claudex-loop/issues/10))

<!-- claudex-target:begin -->
### Review target (`target=`)

The skill argument `target=<absolute path>` (same `key=value` grammar as
`scope=` / `SPEC_FILE=`) names the directory under review. If it is missing,
ASK the human for it. ⛔ Never derive it from `$PWD`, `$(pwd)`, `.`, the
harness's working directory, or the output of any command — a value the
session derives from itself confirms itself, which is the incident this
exists for.

Precondition: the session must have been STARTED in exactly this directory.
A `cd` does not persist between tool calls, and a `cd … &&` in front of the
wrapper call is denied by the guard — reviewing some other repo from here is
not supported; start a session there instead.

Show the value to the human BEFORE the first wrapper call:

```bash
# TARGET is the literal value of the skill argument target= -- substituted by whoever
# runs this block. Copied unchanged it fails closed: the wrapper refuses a non-absolute value.
TARGET='<target= argument>'
echo "Review scope: $TARGET"
```

The wrapper refuses with exit 2 when `$TARGET` is not the working directory —
that is a STOP: tell the human, do not retry with a different value. A
different exit 2, `unrecognized arguments: --expect-workdir`, is not a scope
mismatch — this repo's `tools/codex_ro.py` predates 2.5.0 and does not know
the flag yet. Update it from the plugin
(`python <plugin>/scripts/wrapper_drift.py --repo . --update --private-root <your projects folder>`, see `setup`)
and rerun. ⛔ Never drop the flag to make the error go away.
<!-- claudex-target:end -->

## Flow

### Step 0 — Security pre-filter (same provider, advisory, before Codex)

Only when `scope` contains `security` and `SECURITY_PREFILTER` is `on`. Invoke Claude
Code's built-in skill `security-review` over the change (it reviews the pending
changes of the current branch against `BASE_REF`). It is cheap, and it clears the
obvious — a hard-coded key, an unquoted shell argument, a missing auth check —
before Codex quota and rechecks are spent on it.

⛔ **It filters; it does not grade.** When Claude built the change, this is the maker
looking at its own work, which is exactly what the doctrine forbids as a verdict:

- It is **never a `SECURITY` verdict** and **never counts as a pass**. "No findings"
  is not evidence of anything; the Codex pass below runs in full regardless.
- Log it the moment it returns: `## Security pre-filter (security-review, same
  provider, advisory)` + its report verbatim + Claude's dispositions (`accepted →
  <what changed>` / `rejected → <why>`). Fix the accepted ones **now**, so Step 1
  assembles the diff with the fixes in it.
- Its findings are **not shown to the reviewer** — not in the verify prompt, not in
  a recheck. Codex reads the change cold; handed the maker's list, it would check
  that list instead of the change.
- Not available (another host, the skill missing) or `SECURITY_PREFILTER=off`: log
  `## Security pre-filter — skipped (<reason>)` and go on. A skipped pre-filter costs
  nothing but the head start; it never blocks the gate.
- It runs in the **main session, with the main session's tools** (it needs `git diff`),
  not in `claudex-reader`. That is a named residual, not a confinement: the pre-filter
  is not isolated from the session's MCP connectors.

### Step 1 — Assemble the evidence (Claude, no user input needed)

1. `git diff <BASE_REF>...HEAD` (plus `git status --short` for untracked files
   that belong to the change). If the diff is empty, stop — nothing to verify.
   **Staged, not yet committed** — the normal case after `build` Step 3 and the claudex-loop
   inspection, which stage the work and pin `git write-tree` *before* this gate: the change
   is `git diff --cached <BASE_REF>`, not `...HEAD` (which would show nothing, or only older
   commits). Then bind the gate to the tree, as the inspection does:

   ```bash
   git diff --name-only                  # must be empty: unstaged edits are not reviewed
   GATE_TREE=$(git write-tree)           # record it in LOG_FILE with the gate result
   git diff --cached "$BASE_REF"         # the evidence
   ```

   Before the commit, check the index against `$GATE_TREE` with the one finalization rule
   all three review steps share (claudex-loop inspection, `build` Step 3, this gate). The
   gate writes `LOG_FILE` and flips `SPEC_FILE`'s marker; `tree_check.py` allows exactly
   that — the log only GROWS at the end, the spec differs only in its `claudex-gate:` line —
   and nothing else, not even another edit inside those two files:

   ```bash
   python "${CLAUDE_PLUGIN_ROOT}/scripts/tree_check.py" --tree "$GATE_TREE" --log "$LOG_FILE" --spec "$SPEC_FILE"
   ```

   Exit 1 lists what changed beyond that: the commit would carry bytes this gate never saw
   — rerun the gate on the new tree. Do not re-pin `$GATE_TREE` to make it pass. A
   `BASELINE_FILE` the gate updated is not covered: re-review it, or keep it out of the
   commit. (A plan or log the repo gitignores is outside every tree and needs no check.)
2. Read `SPEC_FILE` (and `DOD_FILE` if given). **If `scope` contains `dod` and the plan's
   marker names a due point** (`claudex-gate: pending; due-after: <step>`), say one sentence
   before anything is sent: *"Per the plan the closing gate is due after `<step>`. Is
   `<step>` reached? If not, `DOD: INCOMPLETE` is the expected result."* This is a notice,
   not a stop — a deliberate interim review must stay possible — but then drop `dod` or
   expect that verdict, log the run as an interim review, and leave the marker alone (see
   "Close the plan's gate marker"). The gate compares FINISHED work with the plan; asked
   mid-build it spends quota on an answer that was known beforehand (2026-09-21: a session
   building wave 0 of 5 had the gate on its to-do list because a hook had called it owed).
3. **Only when `docs` or `tests` is selected** — measure, don't guess. Run
   whatever the repo already has and inline the *numbers* in the prompt; a
   threshold check beats an opinion, and it is what makes `DOCSTRING_MIN`
   meaningful. Typical: `interrogate -v <changed pkgs>` (Python docstring
   coverage; a static scanner, it may run on the host) and the **total** test
   coverage, which loads the repository's code and therefore runs only in the
   sandbox, on the tree this gate pinned:

   ```bash
   python -I "${CLAUDE_PLUGIN_ROOT}/scripts/sandbox_run.py" --repo . --scratch "$SCRATCH_DIR" \
     --tree "$GATE_TREE" --image python-test [--deps <hashed requirements file>] --export coverage.xml \
     -- python -m pytest --cov --cov-report=xml:/out/coverage.xml -q
   ```

   (For a committed target with no staged change, `git rev-parse <ref>^{tree}` is the
   tree.) Read the total from `RUN_DIR/out/coverage.xml`. **Pass rule: only
   `COMMAND_STATUS=exited` with `COMMAND_EXIT=0` counts**; `timeout`, `oom`,
   `output_limit`, `not_started` are failures, and runner exit `2` (refused) or `5`
   (infrastructure) is not a test result. Log `MANIFEST_SHA256=` with the tree id; a
   manifest for another tree is no evidence for this gate. An export reported missing
   means no coverage data. There is no host fallback: if Docker or the image is missing,
   or the program is not one of the image's tools, the step is refused (runner exit
   `2`) — say so in the prompt ("no coverage data available, judge from the diff"); the
   human may run it themselves. A dependency the image lacks that the code imports fails
   inside the container (`COMMAND_EXIT` != 0): that is "no coverage data —
   dependencies outside the image - the requirements are not hashed (B1.5)", not a
   coverage number.

   **Dependencies (B1.5).** When the repository has a fully hashed requirements file that the command needs (`requirements*.txt`, every line `name==version --hash=sha256:...`, no markers, no options), add `--deps <its path in the pinned tree>` (repeatable, at most 4) and use the **same** `--deps` on every run of this gate: the initial run, both mutation runs of Step 3b and every rerun after a fix. The runner selects wheels by hash alone from PyPI, installs them offline inside the container and checks the declared closure before the command starts; it prints `REQUIREMENTS_SHA256=` next to `MANIFEST_SHA256=`: log both with the tree id. `COMMAND_STATUS=deps_failed` (install or closure check failed) is a failure, never a pass, and is reported as a dependency problem, not as a test result. Unhashed or marker-bearing requirements are not run: report "dependencies outside the image - the requirements are not hashed (B1.5)" with the hint `uv pip compile --generate-hashes --python-version 3.13 --python-platform x86_64-manylinux_2_28` (output that still carries environment markers is refused as well), never a host run. The honest limit: the closure check proves only what the package metadata declares; a test that skips on a missing optional import still passes, and that is the project's test, not the runner's verdict.

   Coverage of the *changed lines* (`diff-cover`) is not part of
   B1: it reads git on the host, and host git is unhardened until T23, so it is not run.
   Do not invent a number. Missing tooling is a `tests` finding, not a reason to skip.
4. **Anything the reviewer must cite by line, hand it over WITH line numbers.** A
   unified diff carries hunk headers, so the reviewer has to do arithmetic to name a
   line — and models miscount. Where you inline whole files rather than a diff, prefix
   every line with its number (`  1234| code`). The `audit` skill learned this the
   expensive way: its first run produced sound findings at wrong addresses, and each
   one cost a manual search to place. Note this is the opposite of the output rule
   below — number the material going IN, forbid re-listing it coming OUT.
5. Build the verify prompt with the spec and the **diff inlined** — do not rely
   on Codex opening files by path: its shell calls can be policy-blocked and
   fresh files may be untracked, and then it reviews the repo but not the
   change. Repo files stay readable for context (it is read-only, not blind).
6. **Classify exposure.** The change touches an exposed component when the diff
   changes any of: HTTP/WebSocket routes, handlers or middleware; authentication,
   sessions, tokens or identity headers; webhook or callback receivers; anything that
   binds a socket; `ports:` in compose, Dockerfiles `EXPOSE`, reverse-proxy, tunnel or
   ingress config (Caddy, nginx, Traefik, NPM, cloudflared); CORS/CSP/cookie settings;
   upload handlers; IaC or DNS. Consult the repo's own inventory first — an
   `## Exposed surface` section in `AGENTS.md`/`CLAUDE.md` or `docs/exposure.md` — and
   fall back to the pattern list. **Ambiguous means exposed.** Record the verdict and
   the file list in `LOG_FILE` as `### Exposure classification`; with `EXPOSURE=no` the
   entry says who claimed it and why. A change to a component that is reachable from
   the internet is the one case where "probably fine" has already cost people their
   secrets.

### Step 2 — The verify prompt (one session, all selected scopes)

> You are the acceptance reviewer for finished work. The plan it was built
> against and the full diff are inlined below. You are read-only — read any
> repo files you need for context, modify nothing. Judge ONLY the requested
> dimensions, each in its own section, findings numbered and anchored to
> file:line, each with what concretely is wrong and a one-line fix. Do NOT
> reproduce, re-list or line-number the inlined material — cite it and move
> on; your output budget is for findings.
> {BASELINE_FILE given:} Known pre-existing findings from an earlier audit are inlined
> as well. They are NOT this change's fault — do not raise them again unless this change
> makes one measurably worse or touches the code they sit in.
> Do not re-litigate plan decisions —
> the plan is the contract, not the defendant.
> {scope contains dod:} Section DOD — walk the plan's Goal/Approach (and the
> Definition-of-Done list if provided) item by item: implemented, partially
> implemented, or missing? Flag silent scope cuts AND unrequested extras. End
> the section with exactly `DOD: COMPLETE` or `DOD: INCOMPLETE`.
> {scope contains quality:} Section QUALITY — readability and clean-code:
> naming, function size, duplication, dead code, error handling, magic values;
> documentation and comments that lie about the code are findings. Style nits
> without consequence are not. End with exactly `QUALITY: ACCEPTABLE` or
> `QUALITY: REVISE`.
> {scope contains docs:} Section DOCS — for every public unit the diff adds
> or changes: is it documented, and does the documentation match what the code
> now does? Infer the format from neighbouring code (docstring style, language,
> whether params/returns/raises are listed) — do not impose a house style the
> repo does not use. A docstring that describes the OLD behaviour is worse than
> none and is a finding. Look beyond the code too: if this change alters
> behaviour that README, CLAUDE.md/AGENTS.md, a runbook or a config example
> describes, that prose is now stale — name the file. Coverage below
> {DOCSTRING_MIN}% of new/changed public units means INCOMPLETE; above it,
> lying or contentless docs still mean INCOMPLETE. End with exactly
> `DOCS: COMPLETE` or `DOCS: INCOMPLETE`.
> {scope contains tests:} Section TESTS — for every behaviour the diff adds or
> changes: is there a test that exercises it, and **would that test fail if the
> change were wrong?** Name specifically: uncovered error paths and edge cases
> (empty, null, boundary, concurrent, permission-denied, malformed input),
> tests that assert nothing meaningful (`assertTrue(True)`, asserting a mock
> was called rather than an outcome, snapshot tests that would absorb any
> change), tests coupled to implementation detail instead of behaviour, and new
> tests that do not follow the framework, fixtures and naming the repo already
> uses. Judge coverage of the CHANGE, not of the repo. End with exactly
> `TESTS: ADEQUATE` or `TESTS: INSUFFICIENT`.
> {scope contains security:} Section SECURITY — for THIS change: every new or
> altered route has authentication and per-object authorisation (a dashboard, API or
> debug endpoint without login is a finding, never a note); secrets stay out of code,
> config defaults, logs, responses and URLs; injection (SQL, shell, template), path
> traversal, SSRF, unsafe deserialisation at every input the change adds; webhook and
> callback signatures verified fail-closed; bind addresses and `ports:` (loopback vs
> all interfaces); trusted-header or IP-based identity shortcuts; dependency and
> supply-chain risk from the inlined scanner output. For each of these say what you
> examined and what you found — a PASS that names nothing it checked is not a PASS.
> End with exactly `SECURITY: PASS` or `SECURITY: FAIL`.

⛔ **Close the whole reply with the verdicts, one per line, nothing after them.**
Append this to the prompt verbatim, listing only the scopes you selected:

> Finish your reply with the verdict lines for every dimension you were asked to
> judge — one per line, as the last non-blank lines, with no prose, no summary and
> no closing remark after them. Repeat them there even though each section already
> ends in its own.

Each section still ends in its verdict, for a human reading top to bottom. The
closing block is what a machine reads: `fallback_review.py`'s `validate()` checks the
last non-blank lines, because a verdict buried mid-reply is how a model gets to say
`APPROVED` and then keep talking. Without this instruction the section-verdict style
above satisfies a Codex round but fails every fallback round — which is exactly the
moment the gate is needed. (CodeRabbit, 2026-08-30.)

**Before assembling the `security` section, run the machines** — the same standing
four as `audit`, scoped to the changed files, with their output pasted into the
prompt as evidence. A model reading a diff will not spot a secret that a scanner
finds in a second, and it cannot know a dependency's CVEs at all:

| Tool | Run it when | Command |
|---|---|---|
| **gitleaks** | always | `attack_classes.py scan-verdict` (block below) — never `gitleaks` directly |
| **grype** | the diff touches dependencies or an image | `grype dir:. -o table` |
| **hadolint** | the diff touches a `Dockerfile` | `hadolint <Dockerfile>` |
| **actionlint** | the diff touches `.github/workflows/` | `actionlint` |

The secret scan of the working tree goes through the plugin's evaluator, which starts
gitleaks itself with the plugin's rules (`-c config/gitleaks.toml -i
config/gitleaksignore.empty --ignore-gitleaks-allow`, so a repository `.gitleaks.toml`,
`.gitleaksignore` or `gitleaks:allow` comment cannot hide a token), `--redact`,
`--exit-code 99` and the report on stdout, finds the binary only on PATH entries outside
the repo and the working directory, and judges exit code and report of the same process:

```bash
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" scan-verdict --repo "$TARGET" --dir "$TARGET"
```

`SCAN: clean` (exit 0) is the only clean result. `SCAN: findings <n>` (exit 1) lists rule
id and `file:line`, never a value. `SCAN: no-evidence <reason>` (exit 2: gitleaks missing,
timed out, a different exit code, a broken report) is **no scan** — say so in the prompt
and in `LOG_FILE`, never as clean. The history is not scanned on the host (T33): say so.

⛔ **The scanner puts no secret value into the prompt.** Its findings go into a prompt bound
for a remote model; the evaluator redacts and prints rule and place only. That covers the
scanner's output, not the inlined diff: a reported secret stays in the diff you inline
unless you cut that hunk, and a `no-evidence` scan proves nothing about it. State in
`LOG_FILE` which
tools ran and which were absent — a tool that never ran is not a `PASS`, and
`SECURITY: PASS` on an unscanned diff is a claim nobody checked.

Write the assembled prompt to a temp file and feed it via **stdin** — never as
a command-line argument: with the diff inlined the prompt easily exceeds the
OS argument-size limit ("Argument list too long", found the first time this
skill reviewed its own diff). Otherwise plan-review mechanics apply:

```bash
ROUND=0   # the acceptance round; incremented per recheck, up to MAX_RECHECK
# Same rule as the exposure pass below: the model comes from the role config.
SPEC=$(python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --spec code-review) || exit 2
MODEL=$(echo "$SPEC" | sed -n 's/.*model=\([^ ]*\).*/\1/p')
EFFORT=$(echo "$SPEC" | sed -n 's/.*effort=\([^ ]*\).*/\1/p')

python tools/codex_ro.py --expect-workdir "$TARGET" --model "$MODEL" --effort "$EFFORT" \
  --prompt-file "$SCRATCH_DIR/verify-prompt-r$ROUND.txt" \
  --out-file "$SCRATCH_DIR/code-review-r$ROUND.txt" \
  --err-file "$SCRATCH_DIR/codex-stderr-r$ROUND.txt"
```

The wrapper feeds the prompt over stdin itself, which is the same reason the raw form
used `-` : with the diff inlined, a prompt passed as an argument blows past the OS
argument-size limit ("Argument list too long" — found the first time this skill reviewed
its own diff).

Capture the session id from the `THREAD_ID=` line the wrapper prints on stdout (the raw
JSON stream stays in its stream file); rechecks run in a new shell, so carry it over by
hand. 10-minute ceiling
(`timeout: 600000` via Claude Code's Bash tool). stderr goes to a **file**: a
quota/auth failure can present as exit 0 + empty output file, and the real
error (429/401) only appears there. **Wrapper exit 3 (blind) and exit 4 (the read-only
sandbox was not applied to the answering turn; see the `#   applied:` header line, and
check `git status` — the reviewer may have written files) are INVALID ROUNDS** — not a
review and never a pass, whatever the verdict lines say; the same holds for the exposure
pass. On resume, force `-c
sandbox_mode="read-only"` (resume rejects `-s`) and feed the recheck prompt
via stdin the same way.

### Step 2b — Exposure pass (separate session, `exposure-review` role)

Runs whenever Step 1 classified the change as exposed (or `EXPOSURE=yes`), **after**
the acceptance pass and in a **separate fresh session** — a second pair of eyes with
a different model, not a longer look by the same one. The `security` scope above
asks "did this change introduce a hole?"; this pass asks the attacker's question:
*standing outside the machine, what can I reach, forge, inject, exhaust or read?*

Input, all numbered (`  1234| code`): the exposed files **entire**, not just their
hunks — a route is only judged with its middleware, its auth decorator and the config
that publishes it; the diff; every deployment file that publishes something
(compose, Dockerfile, proxy/tunnel config, `.env.example`); the Step-2 scanner
output. Everything else is context by path. Do NOT hand it the whole diff of a large
change — the bounded input is what lets a stronger model run at medium effort inside
the ceiling.

⛔ **The input is built only from `stage-plan` copies** (plan 2026-12-02 D, F38): never read
a repo file directly into the prompt, not with `cat`, not with the Read tool. Each exposed
file and deployment file is copied by `stage-plan` into the run folder (allowed roots, no
link below the root, no credential-like name, size limit), numbered there, and
`review_package.py` makes one package out of those copies, the scanner output and —
`DIFF_MODE=staged` (`git diff --cached "$BASE_REF"`) or `commits` (`"$BASE_REF"...HEAD`),
`none` for a large change — the diff without textconv, binaries or credential-named paths.
A file `stage-plan` refuses for a credential-like name (`.env.example`) is not sent; the
package lists it as `excluded: <name> (credential-like name, not sent)`, so the reviewer
knows it exists. Any other refusal ends the pass: "exposure pass incomplete"
(`no-review`). `EXPOSURE_FILES` is the comma-list of repo-relative paths from Step 1.
The scanner output the checklist calls inlined (items 5 and 11, AC9) goes in as
`stage-plan` copies too: save the Step-2 reports in the run folder first —
`scan-verdict` as `$REVIEW_RUN_DIR/scan-verdict.txt`, grype as `$REVIEW_RUN_DIR/grype.txt`,
hadolint (all Dockerfiles) as `$REVIEW_RUN_DIR/hadolint.txt`, each only when the tool ran;
a report that is missing is a tool that did not run, and the log says so. For `ATTEMPT=2` of the fallback, first write the earlier answer and the
`REASON:` lines of its check to `$REVIEW_RUN_DIR/exposure-previous-r$ROUND.txt`
(`cat <answer> "$REVIEW_RUN_DIR/exposure-check-r$ROUND-a1.txt" > ...`).

```bash
# Exposure input: stage-plan copies only, packaged by review_package.py (plan D, F38/F51).
set -C   # noclobber: every output below is a new file; a planted name refuses (F77)
: "${TARGET:?the review target (skill argument target=) is not handed over}"
: "${SCRATCH_DIR:?set SCRATCH_DIR to the absolute scratch folder of this review}"
: "${REVIEW_RUN_DIR:?set REVIEW_RUN_DIR to the run folder this review created}"
: "${ROUND:?set ROUND to this exposure round number}"
: "${ATTEMPT:?set ATTEMPT to the attempt number this input is for}"
: "${DIFF_MODE:?set DIFF_MODE to staged, commits or none}"
: "${EXPOSURE_FILES:?set EXPOSURE_FILES to the comma-list of exposed and deployment files}"
set --
I=0
OLD_IFS=$IFS; IFS=,; set -f
for F in $EXPOSURE_FILES; do
  I=$((I + 1))
  COPY="$REVIEW_RUN_DIR/exposure-copy-r$ROUND-a$ATTEMPT-$I.txt"
  STAGE_OUT=$(env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" stage-plan --review-root "$TARGET" --plan "$F" --to "$COPY")
  STAGE_EXIT=$?
  if [ "$STAGE_EXIT" -eq 0 ]; then
    { echo "file: $F"; awk '{ printf "%6d| %s\n", NR, $0 }' < "$COPY"; } > "$REVIEW_RUN_DIR/exposure-part-r$ROUND-a$ATTEMPT-$I.txt" || exit 2
    set -- "$@" --part "$REVIEW_RUN_DIR/exposure-part-r$ROUND-a$ATTEMPT-$I.txt"
  elif [ "$STAGE_EXIT" -eq 1 ] && printf '%s\n' "$STAGE_OUT" | grep -q 'reads as a credential file'; then
    set -- "$@" --excluded "$F"
  else
    printf '%s\n' "$STAGE_OUT" >&2
    echo "exposure input refused for $F: exposure pass incomplete (no-review)" >&2; exit 2
  fi
done
IFS=$OLD_IFS; set +f
for REPORT in scan-verdict grype hadolint; do
  [ -f "$REVIEW_RUN_DIR/$REPORT.txt" ] || continue
  env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" stage-plan --review-root "$TARGET" --plan "$REVIEW_RUN_DIR/$REPORT.txt" --to "$REVIEW_RUN_DIR/exposure-scan-r$ROUND-a$ATTEMPT-$REPORT.txt" || { echo "$REPORT report not staged: exposure pass incomplete (no-review)" >&2; exit 2; }
  set -- "$@" --part "$REVIEW_RUN_DIR/exposure-scan-r$ROUND-a$ATTEMPT-$REPORT.txt"
done
if [ "$ATTEMPT" = 2 ]; then
  [ -f "$REVIEW_RUN_DIR/exposure-previous-r$ROUND.txt" ] || { echo "ATTEMPT=2 needs exposure-previous-r$ROUND.txt" >&2; exit 2; }
  set -- "$@" --part "$REVIEW_RUN_DIR/exposure-previous-r$ROUND.txt"
fi
case "$DIFF_MODE" in
  staged)  set -- "$@" --base "${BASE_REF:?set BASE_REF}" --staged ;;
  commits) set -- "$@" --base "${BASE_REF:?set BASE_REF}" ;;
  none)    ;;
  *) echo "DIFF_MODE must be staged, commits or none" >&2; exit 2 ;;
esac
# The report is read only when this block created it: a refused redirection (a planted
# name, F77) leaves REPORT_MADE empty and the name is never opened (inspection R2, 25).
REPORT_MADE=
{ REPORT_MADE=1; python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/review_package.py" --repo "$TARGET" --out-dir "$REVIEW_RUN_DIR" \
  --name "exposure-input-r$ROUND-a$ATTEMPT.md" "$@"; } > "$REVIEW_RUN_DIR/exposure-package-r$ROUND-a$ATTEMPT.txt"
PACKAGE_EXIT=$?
[ -n "$REPORT_MADE" ] || { echo "package report name exists already: exposure pass incomplete (no-review)" >&2; exit 2; }
cat "$REVIEW_RUN_DIR/exposure-package-r$ROUND-a$ATTEMPT.txt"
[ "$PACKAGE_EXIT" -eq 0 ] || { echo "no exposure package: exposure pass incomplete (no-review)" >&2; exit 2; }
```

The wrapper prompt `exposure-prompt-r$ROUND.txt` is the prompt below followed by the
package `exposure-input-r$ROUND-a1.md` verbatim. For the fallback, write the prompt text
alone — no package, no repo content — as a **new** file
`$REVIEW_RUN_DIR/exposure-system-r$ROUND.txt` in the run folder (never under a fixed name
directly in `$SCRATCH_DIR`, where a planted link could redirect it; plan 2026-12-02 F77).

> You are the exposure reviewer. The component below faces the network: someone
> outside this machine can send it bytes. You are read-only. Judge ONLY the inlined
> exposed component, its deployment config and the diff — not code quality, not the
> plan. Findings numbered, anchored to file:line citing the inlined numbers verbatim,
> each with the concrete attack and a one-line fix, severity CRITICAL/HIGH/MEDIUM/LOW.
> Work through this checklist item by item and say for each what you examined and
> what you found — "checked, nothing" is a result, silence is not:
> 1. **Reachability** — what listens where: bind addresses (`0.0.0.0` vs loopback),
>    compose `ports:`, reverse-proxy hosts, tunnels, public DNS. Name every endpoint
>    that is reachable from outside the machine.
> 2. **Authentication on every route** — no dashboard, API, health, metrics, debug or
>    admin endpoint without login or token. Default credentials. Signup open when it
>    should be an allowlist. Unauthenticated-by-design must be stated as such, per route.
>    (see AC3, AC7)
> 3. **Authorisation per object** — can one user reach another's records by id (IDOR)?
>    Admin-only actions gated on the server, not in the UI? (see AC2)
> 4. **Identity shortcuts** — trusted headers (`X-Forwarded-User`, `X-*-User`), IP
>    allowlists, "internal" flags: can they be forged from outside, and are they
>    disableable at all?
> 5. **Secrets** — in env readable by tasks or agents, in logs, error pages, responses,
>    URLs, client bundles. Every secret that leaves the process boundary. (see AC4, AC9)
> 6. **Input at the trust boundary** — injection (SQL, shell, template), path traversal,
>    SSRF (URL fetchers, webhooks), unsafe deserialisation, uploads (type, size, path),
>    missing size limits. (see AC1, AC10)
> 7. **Webhooks and callbacks** — signature verified with a constant-time compare, secret
>    required (fail-closed when unset), replay considered, sender allowlisted.
> 8. **Transport and browser** — TLS, CORS origins, CSRF, cookie flags (Secure, HttpOnly,
>    SameSite), security headers, WebSocket origin checks.
> 9. **Abuse** — rate limiting on login and expensive routes, brute-force lockout,
>    resource exhaustion. (see AC8)
> 10. **Execution** — anything that runs code or commands from a request (agents, task
>     runners, eval, YOLO modes): the container boundary and its mounts ARE the sandbox;
>     what is mounted, and writable?
> 11. **Dependencies and images** — the inlined grype/hadolint output for exposed
>     images and manifests; anything running as root that need not.
> 12. **Leakage** — stack traces, version banners, directory listings, verbose errors.
>
> <!-- claudex-attack-classes:begin -->
> **Attack classes.** After the checklist, answer each of these ten classes for the inlined material. A class with nothing in scope is `n/a` with the reason taken from the material; silence is not an answer.
> - AC1 Stored XSS: for every field a user can store (names, comments, filenames, LLM output), trace it to every place it is rendered; flag any output that bypasses autoescaping (safe/Markup/mark_safe/innerHTML/dangerouslySetInnerHTML/v-html) or lacks wp_kses/esc_* in WordPress.
> - AC2 IDOR/BOLA: for every endpoint taking an object identifier, verify that the query or a guard binds the object to the authenticated principal (or tenant); an authentication-only dependency is a finding.
> - AC3 Forced browsing and path normalisation: list every admin/internal route and verify authentication is enforced in the application itself for every path variant (trailing slash, double slash, encoded dot/slash, semicolon parameters, case) as seen through the production reverse-proxy config, not only in the proxy rules.
> - AC4 Secrets in the browser bundle: identify every value reachable from client code (public-prefixed env vars, inlined config, sourcemaps); flag any secret-class credential (service_role/secret key, private API key, LLM key, DB URL) and any build step that copies server env into the bundle.
> - AC5 Row-level security: for every table reachable by a client-facing role, confirm RLS is enabled, the application role has no BYPASSRLS, FORCE ROW LEVEL SECURITY is set where the application connects as the table owner, a policy exists per command (USING for SELECT/UPDATE/DELETE, WITH CHECK for INSERT/UPDATE), and no view or security-definer function exposes rows past the policy.
> - AC6 Prompt injection in product AI: for every place where untrusted text (user input, retrieved documents, web pages, tool outputs) reaches a model, verify that tool execution, permissions, tenant filtering and approval are enforced in code outside the model, and that model output is treated as untrusted at every sink.
> - AC7 Mass assignment: check that every create/update endpoint binds input to an explicit allowlisted schema, and that role, permission, tenant, status and price fields can only be set by server-side code or an authorized admin path, never from the request body.
> - AC8 Brute force on login and one-time codes: for every login, OTP, activation and recovery-code endpoint, verify a server-side attempt limit per account and per code (not only per IP), single-use short-lived codes generated by a CSPRNG with sufficient entropy, and that the limit still blocks the correct code after the threshold.
> - AC9 Secrets in Git and history: verify that no credential, key or token appears in the working tree (the inlined scanner result is the evidence), that pre-commit and push-time scanning are configured, and that any found secret is documented as revoked and rotated. The working tree counts as scanned only when the inlined scanner result is `SCAN: clean` or `SCAN: findings`; with `SCAN: no-evidence` nothing was scanned, and the AC9 evidence says so; history not scanned by this gate — report AC9 as `checked` only for a scanned working tree and say that history is out of scope.
> - AC10 Malicious uploads: for every upload endpoint, verify an authenticated caller, extension allowlist plus content (magic byte) validation, random server-side file names, size/decompression limits, storage outside the web root, and download with Content-Disposition: attachment and nosniff (SVG never inline on the app origin).
>
> **Closing block.** Head every finding with a line that starts with `F<n> [CRITICAL|HIGH|MEDIUM|LOW]` (for example `F1 [HIGH] ...`), one id per finding, never reused. End the reply with these lines, nothing after them and no blank line between them: `AC1: <status> — <evidence>` and so on, one line per class from AC1 to AC10 in this order, where `<status>` is `finding F<n>` (several: `finding F<n>, F<m>`), `checked` or `n/a`, and `<evidence>` (at least 12 characters) names what you examined or why the class does not apply; then `Checked: <items>, n/a: <items>` for the twelve checklist items; then exactly `EXPOSURE: SAFE` or `EXPOSURE: UNSAFE` as the last line, the only line of the reply that starts with `EXPOSURE:`. Any CRITICAL or HIGH finding means `EXPOSURE: UNSAFE`.
> <!-- claudex-attack-classes:end -->
>
> Any route reachable from outside without authentication that is not explicitly
> public-by-design is CRITICAL.

Mechanics as Step 2, with the model and effort the resolver printed:

```bash
ATTEMPT=1   # per round: 1, and 2 only for the one format rerun below
# Every Bash call is a new shell: hand over the model= and effort= of `claudex_roles.py --spec exposure-review`.
: "${SCRATCH_DIR:?set SCRATCH_DIR to the scratch folder of this review}"
: "${ROUND:?set ROUND to this exposure round number}"
: "${EXPOSURE_MODEL:?set EXPOSURE_MODEL to the model= value of claudex_roles.py --spec exposure-review}"
: "${EXPOSURE_EFFORT:?set EXPOSURE_EFFORT to the effort= value of claudex_roles.py --spec exposure-review}"
python tools/codex_ro.py --expect-workdir "$TARGET" --model "$EXPOSURE_MODEL" --effort "$EXPOSURE_EFFORT" \
  --prompt-file "$SCRATCH_DIR/exposure-prompt-r$ROUND.txt" \
  --out-file "$SCRATCH_DIR/exposure-r$ROUND-a$ATTEMPT.txt" --err-file "$SCRATCH_DIR/exposure-stderr-r$ROUND-a$ATTEMPT.txt"
```

Take `EXPOSURE_THREAD_ID` from the `THREAD_ID=` line the wrapper prints for attempt 1; the
rerun below resumes exactly that session.

Wrapper exit 3 (blind) or exit 4 (the read-only sandbox was not applied — `#   applied:`
line; check `git status`) is no exposure verdict: log it as INVALID, never as SAFE; so
are exit 1, 124 and an empty answer file. (`EXPOSURE_MODEL`/`EXPOSURE_EFFORT` are the
`model=`/`effort=` fields of `claudex_roles.py --spec exposure-review`. There is no
"without the wrapper" variant: this call is a review, and reviews go through
`tools/codex_ro.py`.) Log it as `## Exposure pass — <model>/<effort>` + report verbatim,
then dispositions as in Step 3.

**The verdict comes from the coverage check, not from reading the last line.** After a
wrapper exit 0, check exactly this attempt's answer file — the checker proves that every
attack class is answered and that the closing block does not contradict itself (form, not
truth; whether the answers are right stays with the human at the gate):

```bash
# A new shell: nothing from the wrapper call survives. Hand every value over by hand.
: "${SCRATCH_DIR:?set SCRATCH_DIR to the scratch folder the wrapper call wrote into}"
: "${ROUND:?set ROUND to the round number of the wrapper call this check judges}"
: "${ATTEMPT:?set ATTEMPT to the attempt number of the wrapper call this check judges}"
: "${WRAPPER_EXIT:?set WRAPPER_EXIT to the exit code that wrapper call returned}"
: "${REVIEW_RUN_DIR:?set REVIEW_RUN_DIR to the run folder this review created}"
if [ "$WRAPPER_EXIT" != 0 ]; then
  echo "wrapper exit $WRAPPER_EXIT: no exposure verdict, log INVALID" >&2; exit 2
fi
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" check --mode exposure --attempt "$ATTEMPT" \
  --answer "$SCRATCH_DIR/exposure-r$ROUND-a$ATTEMPT.txt" > "$REVIEW_RUN_DIR/exposure-check-r$ROUND-a$ATTEMPT.txt"
DECISION_EXIT=$?
DECISION_SOURCE=check
DECISION_OUT="$REVIEW_RUN_DIR/exposure-check-r$ROUND-a$ATTEMPT.txt"
```

Run the check and the `claudex-coverage-decision` block below in **one** Bash call (shell
variables do not survive between calls). That call is a new shell, separate from the
wrapper call: start it with `ATTEMPT=<n>` (the attempt the wrapper block just ran) and
`WRAPPER_EXIT=<code>` (the exit code that wrapper call returned), together with
`SCRATCH_DIR=<path>`, `REVIEW_RUN_DIR=<path>` and `ROUND=<n>` of this round; the check refuses without any of the five, and on a wrapper
exit other than 0 it stops before the checker runs. `DECISION` is the only thing the skill acts on:
exactly one `DECISION:` line whose value fits the real exit code (`check`: `accept` only
on 0 and with exactly one `COVERAGE: COMPLETE` line, `revise`/`rerun`/`unsafe` on 0 or 1; `adapter`: `accept` only on 0, the others on 0
or 5). Anything else -- exit 2/3, a crash, empty output, no or several `DECISION:` lines,
a value that does not fit the exit -- is `no-review`.

<!-- claudex-coverage-decision:begin -->
```bash
# The one place a skill turns checker or adapter output into a decision (plan T29a, B.6).
# Inputs: DECISION_SOURCE (check|adapter), DECISION_EXIT (its real exit code) and
# DECISION_OUT (the file holding its stdout). Output: DECISION=<value>. Taken over only
# when there is exactly one DECISION: line and the exit code fits it; else no-review.
DECISION=no-review
if [ -s "$DECISION_OUT" ]; then
  # One snapshot of the file; every line that starts with DECISION: counts, a malformed
  # one included, so a valid line next to a broken one is ambiguous and stays no-review.
  # Only a CR that ends a line goes (CRLF output); a CR inside a token stays and breaks it.
  OUT_TEXT=$(awk '{ sub(/\r$/, ""); print }' < "$DECISION_OUT")
  LINES=$(printf '%s\n' "$OUT_TEXT" | grep -c '^DECISION:')
  D=$(printf '%s\n' "$OUT_TEXT" | sed -n 's/^DECISION: \([a-z-]*\)$/\1/p')
  # A checker accept also needs exactly one COVERAGE: line, and that one COMPLETE.
  COMPLETE=no
  if [ "$(printf '%s\n' "$OUT_TEXT" | grep -c '^COVERAGE:')" = 1 ] &&
     printf '%s\n' "$OUT_TEXT" | grep -qx 'COVERAGE: COMPLETE'; then
    COMPLETE=yes
  fi
  if [ "$LINES" = 1 ]; then
    case "$DECISION_SOURCE:$D:$DECISION_EXIT:$COMPLETE" in
      check:accept:0:yes | adapter:accept:0:*) DECISION=accept ;;
      check:revise:[01]:* | check:rerun:[01]:* | check:unsafe:[01]:*) DECISION=$D ;;
      adapter:revise:[05]:* | adapter:rerun:[05]:* | adapter:unsafe:[05]:*) DECISION=$D ;;
    esac
  fi
fi
echo "DECISION=$DECISION"
```
<!-- claudex-coverage-decision:end -->

Log the check output with the report. Then, by `DECISION`:

- `accept` — `EXPOSURE: SAFE`, complete.
- `unsafe` — `EXPOSURE: UNSAFE`: the answer says `UNSAFE` somewhere or heads a CRITICAL/HIGH
  finding. It fails the gate; a format rerun is never used to replace it.
- `rerun` — the closing block is incomplete and nothing in the answer signals `UNSAFE`.
  **One** rerun: resume this session and ask for the **complete** report again (all
  findings, then the closing block exactly as specified; the `REASON:` lines of the check
  say what was wrong). Only the new answer is judged, nothing is pieced together:

  ```bash
  ATTEMPT=2
  # An empty id makes the wrapper open a FRESH session instead of resuming this one.
  : "${EXPOSURE_THREAD_ID:?set EXPOSURE_THREAD_ID to the THREAD_ID attempt 1 printed}"
  : "${SCRATCH_DIR:?set SCRATCH_DIR to the scratch folder of this review}"
  : "${ROUND:?set ROUND to the round number of the attempt this rerun repeats}"
  : "${EXPOSURE_MODEL:?set EXPOSURE_MODEL to the model= value of claudex_roles.py --spec exposure-review}"
  : "${EXPOSURE_EFFORT:?set EXPOSURE_EFFORT to the effort= value of claudex_roles.py --spec exposure-review}"
  python tools/codex_ro.py --expect-workdir "$TARGET" --resume "$EXPOSURE_THREAD_ID" --model "$EXPOSURE_MODEL" --effort "$EXPOSURE_EFFORT" \
    --prompt-file "$SCRATCH_DIR/exposure-rerun-r$ROUND.txt" \
    --out-file "$SCRATCH_DIR/exposure-r$ROUND-a$ATTEMPT.txt" --err-file "$SCRATCH_DIR/exposure-stderr-r$ROUND-a$ATTEMPT.txt"
  ```

  then the check and the decision block again, in a new call started with `ATTEMPT=2` and
  the `WRAPPER_EXIT` of this rerun.
- `no-review` — "exposure pass incomplete": not `SAFE`, shown at the gate like a pass that
  did not run; the user decides.

Rechecks after fixes resume this session, once per `MAX_RECHECK`; every recheck is a new
`ROUND` with `ATTEMPT=1` and goes through the same check and decision. Write the recheck
prompt (the fixes since the last round, then the complete report again with the closing
block exactly as specified) to `exposure-recheck-prompt-r$ROUND.txt` of the new round and
start it with this block, never with the format-rerun block above:

<!-- claudex-exposure-recheck:begin -->
```bash
ATTEMPT=1   # a recheck is attempt 1 of a new round; its format rerun is the rerun block above
# An empty id makes the wrapper open a FRESH session instead of resuming this one.
: "${EXPOSURE_THREAD_ID:?set EXPOSURE_THREAD_ID to the THREAD_ID of this exposure session}"
: "${SCRATCH_DIR:?set SCRATCH_DIR to the scratch folder of this review}"
: "${ROUND:?set ROUND to the new round number of this recheck}"
: "${EXPOSURE_MODEL:?set EXPOSURE_MODEL to the model= value of claudex_roles.py --spec exposure-review}"
: "${EXPOSURE_EFFORT:?set EXPOSURE_EFFORT to the effort= value of claudex_roles.py --spec exposure-review}"
python tools/codex_ro.py --expect-workdir "$TARGET" --resume "$EXPOSURE_THREAD_ID" --model "$EXPOSURE_MODEL" --effort "$EXPOSURE_EFFORT" \
  --prompt-file "$SCRATCH_DIR/exposure-recheck-prompt-r$ROUND.txt" \
  --out-file "$SCRATCH_DIR/exposure-r$ROUND-a$ATTEMPT.txt" --err-file "$SCRATCH_DIR/exposure-stderr-r$ROUND-a$ATTEMPT.txt"
```
<!-- claudex-exposure-recheck:end -->

### Step 2c — Third reviewer (OFF unless asked for)

Skip this entirely unless `THIRD_REVIEWER` names one. **Not everyone has one, and the
gate is complete without it** — Codex plus the exposure pass is the designed shape, not a
degraded one. This step exists because a reviewer that produced none of the findings
sometimes sees what the other two cannot, and that is worth having as an option rather
than a dependency.

`THIRD_REVIEWER=coderabbit`:

<!-- claudex-coderabbit-gate:begin -->
```bash
# The CLI sends the diff to a remote API: only after a provably clean secret scan of the
# working tree, and only when the user asked for it in this session (CODERABBIT_CONFIRMED=yes).
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" scan-verdict --repo "$TARGET" --dir "$TARGET"
SCAN_EXIT=$?
if [ "$SCAN_EXIT" -ne 0 ]; then
  echo "third reviewer not called: the working tree has no clean secret scan (exit $SCAN_EXIT)"
else
  echo "the old side of the diff is not secret-scanned"
  if [ "$CODERABBIT_CONFIRMED" = yes ]; then
    # The CLI takes the repo from its working directory: run it in exactly the $TARGET
    # that was scanned, never in whatever checkout this shell stands in.
    (
      cd -- "$TARGET" || { echo "third reviewer not called: cannot enter $TARGET"; exit 2; }
      coderabbit --version || echo "not installed — say so and continue without it"
      coderabbit auth status
      coderabbit review --agent --uncommitted --include-untracked --config CLAUDE.md AGENTS.md
    )
  else
    echo "third reviewer not called: the user has not asked for it in this session"
  fi
fi
```
<!-- claudex-coderabbit-gate:end -->

- **Missing or unauthenticated is not a failure of this gate.** Report it in one line
  ("third reviewer requested but unavailable: <reason>") and finish the review without
  it. ⛔ Never silently drop it — a check that did not run is not a check that passed.
- The login is interactive and refuses a non-TTY environment: the **user** runs
  `coderabbit auth login` in their own terminal. Do not ask them for a token.
- ⛔ **Run the secret scan first** — the block above does it. The CLI sends the diff to a
  remote API: on a finding **or** without scan evidence (`SCAN: no-evidence`) there is no
  remote call. **Named limit:** `--uncommitted` also sends the old side of the diff, and a
  key deleted a moment ago stands there, not in the working tree. Scanning that side safely
  needs git reads without repo filters, `fsmonitor` or lazy fetch (T33). Until then say
  "the old side of the diff is not secret-scanned" before the call, and call CodeRabbit
  only when the user explicitly asks for it in this session. Name hits by rule and file,
  never by value. The scan and the upload are two reads of the live working tree: an edit
  between them is not covered, so nothing may change the tree while this block runs (no
  parallel build or session writing to it).
- `--include-untracked` matters: without it, `--uncommitted` covers tracked edits only,
  and brand-new files — usually the ones most worth reviewing — are silently skipped.
- Findings go into Step 3's arbitration like any other, **verified against the code
  first**. Expect false positives about intent; expect the count not to converge across
  repeated passes. Severity is the signal, not volume.

### Step 3 — Arbitrate and fix (Claude has final say)

1. Append to `LOG_FILE` **the moment the reply arrives**:
   `## Second review (code-review) — <scopes> — <model>` + the full report
   verbatim. This happens BEFORE arbitration and regardless of the outcome —
   an invalid reply is logged too, as `## Second review — INVALID ATTEMPT
   (<reason>), does not count` (a fallback run does this itself via
   `--append-log`). Findings never live only in the chat transcript; if it
   isn't in the log, it didn't happen.
2. Parse the verdict line of every selected scope; the exposure pass's verdict is its
   `DECISION` (Step 2b), never a grep of its last line. A missing verdict line, or a report with
   all-pass verdicts and zero findings on a non-trivial diff, is an **invalid
   review** — do not record it as a pass; rerun or surface it.
3. For each finding: accept (fix it, re-pin the tree, rerun the affected tests/proof
   through `scripts/sandbox_run.py` on the new tree — same pass rule and same `--deps`
   as Step 1.3, never on the host) or reject
   *with a logged reason*. Append `### Claude's dispositions` to `LOG_FILE` —
   one line per finding, `accepted → <what changed>` or `rejected → <why>`.
4. If anything was fixed and rechecks remain: resume the SAME session —
   "Fixes applied for findings <ids>. Re-verify the same scopes against the
   updated diff (inlined below). Same verdict rules." — and repeat once per
   `MAX_RECHECK`. Each recheck is logged the same way:
   `## Second review — recheck <k>` + report verbatim + dispositions.

### Step 3b — Close `docs` / `tests` findings by writing them (Claude)

A `DOCS: INCOMPLETE` or `TESTS: INSUFFICIENT` finding is closed by *writing*
the missing docstring or test — Codex is read-only and names the gap; filling
it is the builder's job, done between the initial pass and the recheck. That
split is deliberate: the material written here goes through the same
adversarial gate as the production code, which is exactly what a
generate-and-ship tool cannot offer.

- **Match the repo, not a house style.** Read two or three neighbouring
  functions/tests first: docstring format and language, test framework,
  fixtures, naming, file layout. A correct docstring in the wrong format is a
  new inconsistency.
- **Every generated test must be shown to fail.** Break the code it covers
  (invert a condition, return the wrong value), confirm the test goes red, restore
  the code, confirm it goes green. Both runs go through `scripts/sandbox_run.py`
  and each on its own pinned tree: the runner executes exactly the bytes of the
  tree it is given, so re-using `$GATE_TREE` would run the unchanged code twice
  and "prove" nothing. Pin the broken version and the restored version
  separately, from a private index (`--pin`, no `git add`, other sessions' staged
  work stays alone), after writing each version to the working tree:

  ```bash
  python -I "${CLAUDE_PLUGIN_ROOT}/scripts/sandbox_run.py" --repo . --scratch "$SCRATCH_DIR" \
    --pin <changed path> [<changed path> ...] --image python-test [--deps <same file as Step 1.3>] -- python -m pytest -q -rf <the new test id>
  ```

  Record the `TREE=` of the first call as `BROKEN_TREE` and of the second (code
  restored) as `RESTORED_TREE`; the two ids must differ — equal ids mean the
  break was never pinned, and the check is void. Expected result against
  `BROKEN_TREE`: `COMMAND_STATUS=exited` with `COMMAND_EXIT=1` ("tests were collected,
  ran, and some failed"), and the captured output names the new test in a `FAILED <test
  id>` line. Any other non-zero exit is not a red test: `2` (collection or import
  error, interrupted), `4` (usage error) and `5` (no tests collected) mean the
  assertion never ran — a mutation that breaks the import "proves" a test that was
  never executed. Expected result against `RESTORED_TREE`: `COMMAND_STATUS=exited`
  with `COMMAND_EXIT=0` (green). `timeout`, `oom`, `not_started` or runner exit
  `2`/`5` on either tree is not a result. Log both trees, both exit codes, the
  `FAILED` line and `MANIFEST_SHA256=` for each in `LOG_FILE`. An untested test
  proves nothing and is worse than no test, because it reads as coverage.
- **Never weaken an assertion to make a test pass.** If a new test fails, either
  the code is wrong (fix the code) or the expectation is wrong (say so, with
  the reasoning) — loosening the assert is falsifying the gate.
- **Docstrings describe behaviour, contract and failure modes** — parameters,
  return value, raised exceptions, side effects. Restating the function name in
  a sentence adds nothing and will be flagged again on the recheck.
- **Stale prose counts as a docs finding.** If the change made a line in
  README, CLAUDE.md/AGENTS.md, a runbook or a config example wrong, fix that
  line in the same pass.

Then run the recheck as in Step 3 (4.) — the recheck is what turns the written
material into a verdict, so never report `docs`/`tests` as green off the back of
your own generation.

### Step 4 — Report to the human (the gate)

Present a per-scope table: verdict, findings raised / fixed / rejected, and
the one-line reason for every rejection — and append that same table to
`LOG_FILE` under `## Second review — gate result` so the log, not the chat,
carries the outcome. All selected scopes green → the gate passes. Any scope
red after the last recheck → the gate FAILS visibly; hand the open findings
to the user to decide. Never average a red scope away — `SECURITY: FAIL` with
`DOD: COMPLETE` is a failed gate, not a mixed result. `EXPOSURE: UNSAFE` fails the
gate on its own, whatever the scopes say; an exposed change with no exposure verdict
(pass not run, invalid, skipped, or `DECISION: no-review` — "exposure pass incomplete") is
**not reviewed** — report it as such, not as green with a footnote.

**Close the plan's gate marker.** If `SPEC_FILE` carries `claudex-gate: pending`, change
that **state word** to `done` once the gate result is in `LOG_FILE` — pass or fail; the
marker says the gate *ran*, the log says how it went. Leave a `due-after:` on the marker
standing; it is the record of when the gate was due. If the gate was skipped (quota out
and no fallback, or declined), log `## Closing gate skipped — <reason>` and set the state
word to `skipped`. The `gate_reminder` hook stops mentioning the plan once the state is no
longer `pending`. ⛔ An **interim review** — this skill run on a finished piece before the
plan's due point — closes nothing: log it as `## Interim review (<scopes>)`, not as the
gate, and leave the marker on `pending`.

## If Codex is unavailable (quota, credits, outage)

**The exact same fallback scenarios as the review loop apply** — see
[FALLBACK.md](../../FALLBACK.md). Concretely for this gate:

- **Preflight before the gate:** `python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/codex_usage.py"`
  (remaining 5-hour/weekly windows + reset times from the local session rollouts), the
  plugin's copy, isolated, never a `scripts/` or `tools/` copy of the reviewed repo. Exit 1
  → don't start; tell the user when Codex is back.
- **Terminal-failure signals** during the gate: 429/"usage limit"/401 in the
  stderr file, or an empty output file on exit 0 twice in a row.
- **Then the USER picks — never automatically, never silently:**
  1. **Wait** for the reset; rechecks resume the same verify thread.
  2. **Switch** to a configured fallback reviewer. The adapter reuses the
     gate's own prompt and verdict grammar:

     ```bash
     # SPEC (+ DoD) + scanner reports + diff in one package = everything the reviewer
     # needs, since fallbacks only see inlined text anyway (Step 1). Spec, DoD and the
     # reports reach it only as stage-plan copies, the diff only through review_package.py
     # (no textconv, no binaries, no credential-named paths) -- plan 2026-12-02 D,
     # F21/F37/F59. The system prompt is a grading brief this block writes itself: role,
     # dimensions and verdict grammar, NO repo content (inspection R1, finding 1). The
     # native verify prompt of Step 2 carries spec and diff and is never handed over.
     set -C   # noclobber: every output below is a new file; a planted name refuses (F77)
     : "${TARGET:?the review target (skill argument target=) is not handed over}"
     : "${SCRATCH_DIR:?set SCRATCH_DIR to the absolute scratch folder of this review}"
     : "${REVIEW_RUN_DIR:?set REVIEW_RUN_DIR to the run folder this review created}"
     : "${ROUND:?set ROUND to the acceptance round this fallback replaces}"
     : "${LOG_FILE:?set LOG_FILE to the review log the round is appended to}"
     : "${SPEC_FILE:?set SPEC_FILE to the plan the work was built against}"
     : "${BASE_REF:?set BASE_REF to the ref the change is diffed against}"
     : "${DIFF_MODE:?set DIFF_MODE to staged (git diff --cached BASE_REF) or commits (BASE_REF...HEAD)}"
     : "${SCOPE:?set SCOPE to the selected scopes, e.g. dod,quality,security}"
     if [ "$DIFF_MODE" = staged ]; then
       : "${GATE_TREE:?set GATE_TREE to the tree Step 1 pinned (git write-tree)}"
     fi
     # The docs threshold the native prompt uses (Parameters, default 80), validated here:
     # a whole percent 0-100, nothing else (inspection R2, finding 27).
     DOCSTRING_MIN="${DOCSTRING_MIN:-80}"
     case "$DOCSTRING_MIN" in
       *[!0-9]*) echo "DOCSTRING_MIN must be a whole percent 0-100, got: $DOCSTRING_MIN" >&2; exit 2 ;;
     esac
     [ "$DOCSTRING_MIN" -le 100 ] || { echo "DOCSTRING_MIN must be a whole percent 0-100, got: $DOCSTRING_MIN" >&2; exit 2; }
     env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" stage-plan --review-root "$TARGET" \
       --plan "$SPEC_FILE" --to "$REVIEW_RUN_DIR/spec-r$ROUND.md" || { echo "spec not staged: gate not run (no-review)" >&2; exit 2; }
     set -- --part "$REVIEW_RUN_DIR/spec-r$ROUND.md"
     if [ -n "${DOD_FILE:-}" ]; then
       env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" stage-plan --review-root "$TARGET" \
         --plan "$DOD_FILE" --to "$REVIEW_RUN_DIR/dod-r$ROUND.md" || { echo "DoD not staged: gate not run (no-review)" >&2; exit 2; }
       set -- "$@" --part "$REVIEW_RUN_DIR/dod-r$ROUND.md"
     fi
     # Known debt from an audit (BASELINE_FILE), as the native prompt inlines it: a
     # stage-plan copy in the package, and the grading rule for it in the brief below.
     if [ -n "${BASELINE_FILE:-}" ]; then
       env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" stage-plan --review-root "$TARGET" \
         --plan "$BASELINE_FILE" --to "$REVIEW_RUN_DIR/baseline-r$ROUND.md" || { echo "baseline not staged: gate not run (no-review)" >&2; exit 2; }
       set -- "$@" --part "$REVIEW_RUN_DIR/baseline-r$ROUND.md"
     fi
     # The Step-2 scanner reports the prompt calls "inlined", saved in the run folder;
     # each goes in as a stage-plan copy, and a refused one ends the gate (no-review).
     for REPORT in scan-verdict grype hadolint; do
       [ -f "$REVIEW_RUN_DIR/$REPORT.txt" ] || continue
       env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" stage-plan --review-root "$TARGET" --plan "$REVIEW_RUN_DIR/$REPORT.txt" --to "$REVIEW_RUN_DIR/verify-scan-r$ROUND-$REPORT.txt" || { echo "$REPORT report not staged: gate not run (no-review)" >&2; exit 2; }
       set -- "$@" --part "$REVIEW_RUN_DIR/verify-scan-r$ROUND-$REPORT.txt"
     done
     case "$DIFF_MODE" in
       # Staged: the package must be the tree this gate pinned in Step 1 (GATE_TREE);
       # review_package.py refuses when the index has moved since (inspection R1, finding 3).
       staged)  set -- "$@" --base "$BASE_REF" --staged --expect-tree "$GATE_TREE" ;;
       commits) set -- "$@" --base "$BASE_REF" ;;
       *) echo "DIFF_MODE must be staged or commits" >&2; exit 2 ;;
     esac
     # Build --require-verdicts FROM the selected scope. Hard-coding all five
     # rejected a perfectly good reply whenever the scope was smaller -- and the
     # default scope IS smaller (dod,quality,security), so during a Codex outage
     # the documented fallback path failed on every default run (audit 2026-08-30).
     # `case`, not `declare -A`: macOS still ships bash 3.2, which has no
     # associative arrays and would fail here with a syntax error.
     # The same loop writes the grading brief, trimmed to the same scopes.
     REQUIRE=""
     {
       echo "You are the acceptance reviewer for finished work. The user message is a review package: the plan the work was built against (and the Definition of Done when given), the scanner reports and the diff, each under its own === heading; paths listed under EXCLUDED were deliberately not sent. You see nothing else, so judge only that material. Judge ONLY the dimensions below, each in its own section, findings numbered and anchored to file:line, each with what concretely is wrong and a one-line fix. Do NOT reproduce or re-list the package; cite it and move on. Do not re-litigate plan decisions: the plan is the contract, not the defendant."
       if [ -n "${BASELINE_FILE:-}" ]; then
         echo "Known pre-existing findings from an earlier audit are in the package under their own heading (the baseline). They are NOT this change's fault: do not raise them again unless this change makes one measurably worse or touches the code they sit in."
       fi
       for s in $(echo "$SCOPE" | tr ',' ' '); do
         case "$s" in
           dod)      g="DOD:COMPLETE|INCOMPLETE"
                     echo "Section DOD: walk the plan's Goal/Approach (and the Definition-of-Done list if given) item by item: implemented, partially implemented, or missing? Flag silent scope cuts AND unrequested extras. End the section with exactly 'DOD: COMPLETE' or 'DOD: INCOMPLETE'." ;;
           quality)  g="QUALITY:ACCEPTABLE|REVISE"
                     echo "Section QUALITY: naming, function size, duplication, dead code, error handling, magic values; documentation and comments that lie about the code are findings, style nits without consequence are not. End with exactly 'QUALITY: ACCEPTABLE' or 'QUALITY: REVISE'." ;;
           security) g="SECURITY:PASS|FAIL"
                     echo "Section SECURITY: authentication and per-object authorisation on every new or altered route; secrets in code, config defaults, logs, responses and URLs; injection, path traversal, SSRF, unsafe deserialisation at every input the change adds; webhook signatures verified fail-closed; bind addresses and ports; trusted-header identity shortcuts; dependency risk from the scanner reports. Say what you examined for each. End with exactly 'SECURITY: PASS' or 'SECURITY: FAIL'." ;;
           docs)     g="DOCS:COMPLETE|INCOMPLETE"
                     echo "Section DOCS: is every public unit the diff adds or changes documented, and does the documentation match what the code now does, in the format of the neighbouring code? Name prose (README, CLAUDE.md, runbooks, config examples) the change made stale. A docstring that describes the OLD behaviour is worse than none and is a finding. Coverage below $DOCSTRING_MIN% of new/changed public units means INCOMPLETE; above it, lying or contentless docs still mean INCOMPLETE. End with exactly 'DOCS: COMPLETE' or 'DOCS: INCOMPLETE'." ;;
           tests)    g="TESTS:ADEQUATE|INSUFFICIENT"
                     echo "Section TESTS: for every behaviour the diff adds or changes, is there a test that exercises it and would fail if the change were wrong? Name uncovered error paths and edge cases and assertions that cannot fail. End with exactly 'TESTS: ADEQUATE' or 'TESTS: INSUFFICIENT'." ;;
           *) echo "unknown scope: $s" >&2; exit 2 ;;
         esac
         REQUIRE="${REQUIRE:+$REQUIRE,}$g"
       done
       echo "Finish your reply with the verdict lines for every dimension you were asked to judge, one per line, as the last non-blank lines, with no prose after them. Repeat them there even though each section already ends in its own."
     } > "$REVIEW_RUN_DIR/verify-system-r$ROUND.txt" || exit 2

     # The report is read only when this block created it: a refused redirection (a planted
     # name, F77) leaves REPORT_MADE empty and the name is never opened (inspection R2, 25).
     REPORT_MADE=
     { REPORT_MADE=1; python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/review_package.py" --repo "$TARGET" --out-dir "$REVIEW_RUN_DIR" \
       --name "verify-input-r$ROUND.md" "$@"; } > "$REVIEW_RUN_DIR/verify-package-r$ROUND.txt"
     PACKAGE_EXIT=$?
     [ -n "$REPORT_MADE" ] || { echo "package report name exists already: gate not run (no-review)" >&2; exit 2; }
     cat "$REVIEW_RUN_DIR/verify-package-r$ROUND.txt"
     [ "$PACKAGE_EXIT" -eq 0 ] || { echo "no review package: gate not run (no-review)" >&2; exit 2; }

     env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py" --review-root "$TARGET" \
       --chain --plan "$REVIEW_RUN_DIR/verify-input-r$ROUND.md" \
       --system-file "$REVIEW_RUN_DIR/verify-system-r$ROUND.txt" \
       --require-verdicts "$REQUIRE" \
       --append-log "$LOG_FILE" \
       --out "$REVIEW_RUN_DIR/code-review-r$ROUND.txt"
     ```

     `--append-log` is required, not optional: every fallback round is recorded,
     valid or invalid (FALLBACK.md). It must name a `*log.md` file (the adapter refuses
     anything else as a ledger), and with `env -C "$TARGET"` a relative `LOG_FILE` is
     read from the review root. And the verdict lines must CLOSE the reply —
     the parser checks the last non-blank lines, not the whole text.

     The brief grades like the native prompt: `DOCSTRING_MIN` (default 80, refused unless
     a whole percent 0-100) sets the docs threshold, and a `BASELINE_FILE` goes into the
     package as a `stage-plan` copy with the rule that its findings are not this change's
     fault. A refused baseline means the gate did not run. The package report is read
     only after this block created it; a name that already exists is `no-review`.

     The adapter is always the plugin's file, run isolated (`-I -B`) from the review root
     with `--review-root "$TARGET"`; it refuses any other working directory, and its
     `--out` only in the scratch (`<root>/.claudex-tmp/` or `CLAUDEX_SCRATCH_DIR`). A
     refused spec, a refused package or an empty diff means the gate did **not** run
     (`no-review`), never a pass. Reviewer profiles come from `~/.claudex/fallback.env`
     (the repo's `.env` is not read); a remote reviewer's host must be listed in
     `~/.claudex/allowed_egress.yaml`, and environment variables or a repo
     `config/allowed_egress.yaml` can only narrow that list. The adapter scans everything
     it sends for secrets first and sends nothing on a hit or without scan evidence.

     **The exposure pass falls back through the plugin adapter only**, in its
     attack-class mode, with its own input package per attempt — the Step-2b input block's
     `exposure-input-r$ROUND-a$ATTEMPT.md` (for `ATTEMPT=2` built with
     `exposure-previous-r$ROUND.txt`, the first answer and the `REASON:` lines of its check,
     asking for the complete report again) — and the Step-2b prompt alone,
     `$REVIEW_RUN_DIR/exposure-system-r$ROUND.txt` (Step 2b: prompt text only, no repo
     content), as `--system-file`. The block refuses a missing brief, or one that is a link,
     as `no-review`:

     <!-- claudex-exposure-fallback:begin -->
     ```bash
     # Exposure rounds never start a repo copy of the adapter (plan T29a, B.7): the adapter is
     # the plugin file, run isolated from the review root, and only when adapter-check lets it.
     : "${SCRATCH_DIR:?set SCRATCH_DIR to the absolute scratch folder of this review}"
     : "${REVIEW_RUN_DIR:?set REVIEW_RUN_DIR to the run folder this review created}"
     : "${ROUND:?set ROUND to the round number of the attempt this fallback replaces}"
     : "${ATTEMPT:?set ATTEMPT to the attempt number this fallback replaces}"
     : "${LOG_FILE:?set LOG_FILE to the review log the round is appended to}"
     ADAPTER="${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"
     python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" adapter-check --repo "$TARGET" || ADAPTER=
     DECISION_SOURCE=adapter
     DECISION_OUT="$REVIEW_RUN_DIR/exposure-decision-r$ROUND-a$ATTEMPT.txt"
     DECISION_EXIT=2
     # Created new, never truncated: a name that already exists here -- a link or hard link
     # leading out of the run folder (F77) -- refuses, and its target stays untouched.
     ( set -C; : > "$DECISION_OUT" ) || { echo "decision file exists already: exposure pass incomplete (no-review)" >&2; exit 2; }
     SYSTEM_FILE="$REVIEW_RUN_DIR/exposure-system-r$ROUND.txt"
     if [ -n "$ADAPTER" ] && { [ ! -f "$SYSTEM_FILE" ] || [ -L "$SYSTEM_FILE" ]; }; then
       echo "no exposure brief in the run folder: exposure pass incomplete (no-review)" >&2
     elif [ -n "$ADAPTER" ]; then
       env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "$ADAPTER" --review-root "$TARGET" \
         --chain --attack-classes exposure --attempt "$ATTEMPT" \
         --round "$ROUND" --plan "$REVIEW_RUN_DIR/exposure-input-r$ROUND-a$ATTEMPT.md" \
         --system-file "$SYSTEM_FILE" \
         --append-log "$LOG_FILE" --out "$REVIEW_RUN_DIR/exposure-fallback-r$ROUND-a$ATTEMPT.txt" > "$DECISION_OUT"
       DECISION_EXIT=$?
     fi
     ```
     <!-- claudex-exposure-fallback:end -->

     The fallback answer goes to its own file, `exposure-fallback-r$ROUND-a$ATTEMPT.txt` in
     the run folder, never to the native `exposure-r$ROUND-a$ATTEMPT.txt`: the adapter clears
     its `--out` before preflight, so a shared path would erase the native attempt's answer
     that the switch was made after. For `ATTEMPT=2` take the first answer from whichever of
     the two files attempt 1 actually wrote.

     `adapter-check` looks at the two former adapter paths of the target repo
     (`tools/fallback_review.py`, `scripts/fallback_review.py`) without running anything. On
     `ADAPTER: blocked` (exit 1, or any other failure) the block above starts **no** fallback and
     the decision is `no-review`, with the message "local fallback adapter is modified; fallback
     disabled until you confirm the switch to the plugin adapter". The user confirms once per
     repo with the line `fallback_adapter_switch_ok: <repo realpath>` in `~/.claude/claudex.yaml`.
     The value is the fully qualified path `adapter-check` prints, compared as written (an alias confirms nothing).
     The repo copy is never started, in no mode: the DoD/docs/tests fallback above calls the
     plugin adapter directly as well.

     Run the block above and then the `claudex-coverage-decision` block (Step 2b) in the same
     Bash call. The
     adapter checks the answer itself with the same checker and decision table, writes the
     report **and** `effective decision: <DECISION>` into one log entry, and prints exactly
     one line, `DECISION: <value>`, on stdout (everything else goes to stderr). Exit 5 means
     received but incomplete (`revise`, `rerun` or `unsafe` in the `DECISION:` line); exit
     2 and 3 are no review, as before; there is no switch to the next provider. A `rerun`
     is a fresh, stateless call with `--attempt 2` and the first answer inlined in the
     prompt. Say in the log that it ran on a fallback model — the role's model choice was
     not honoured, and the gate result must say so.

     `--system-file` is the grading brief the block writes into the run folder
     (`verify-system-r$ROUND.txt`: role, the selected scopes' sections and verdict lines,
     the closing-block rule — no spec, no DoD, no diff, no scanner text). ⛔ Never hand the
     Step-2 verify prompt to the adapter: it inlines spec and the unfiltered diff, and both
     messages reach the provider, so it would bypass every exclusion of the package
     (inspection R1, finding 1). `--require-verdicts` is built from the same scopes; the adapter
     enforces that every selected verdict line appears (missing = invalid,
     exit 3), applies the rubber-stamp gate when everything passes with zero
     findings, and binds the result to the SHA256 of the combined input.
     `--chain` walks `CLAUDEX_REVIEWERS` of `~/.claudex/fallback.env` with per-provider preflight, skips
     reported, first viable provider wins. Log such rounds as
     `## Second review — <model> (via <reviewer>, fallback)` and say the gate
     ran text-only (no repo context beyond the inlined material).
  3. **Skip** the gate with an explicit log entry
     (`## Second review skipped — Codex quota exhausted (<window>, resets
     <time>), decided by <user>`) — skipped is a recorded state, silent
     skipping never.

## Hard rules

- Fresh session for the initial pass — never reuse the plan-review or build
  thread; rechecks resume the verify thread only.
- The `security-review` pre-filter (Step 0) is advisory: it never sets or replaces the
  `SECURITY` verdict, and its findings never reach the Codex prompt.
- Codex is read-only every call (`-s read-only`; resume: `-c sandbox_mode="read-only"`).
- Diff and spec go INLINE in the prompt; repo access is context, not the
  delivery mechanism.
- Every selected scope ends in its exact verdict line; anything else is an
  invalid review, not a pass.
- Claude arbitrates — incorporate real findings, reject bad ones with logged
  reasons; the gate result and all dispositions live in `LOG_FILE`.
- The gate ALWAYS terminates: initial pass + `MAX_RECHECK` rechecks.
- **The exposure pass is not a scope and cannot be deselected.** `EXPOSURE=no` is a
  logged claim that nothing in the diff faces the network; when the classification
  disagrees, the run refuses it. Skipping it for quota is a recorded skip (as for any
  gate), and the gate result then reads "exposed change, exposure not reviewed".
- **The requested scope is carried out in full.** Dropping a dimension, or judging it
  more shallowly than the others, is not a smaller review — it is a different one, and
  saying so afterwards does not repair it. If the work does not fit, do it in blocks; if
  a real limit is hit, name it and ask.
- Code changes during this skill are limited to fixing accepted findings
  (docstrings and tests written per Step 3b included) — no new features under
  the flag of verification.
- A test written to close a finding is not done until it has been observed
  failing against deliberately broken code and passing against the real code.

## What NOT to do

- Don't run it INSTEAD of the post-build cross-inspection — it assumes the
  correctness pass already happened and deliberately looks elsewhere.
- Don't re-open plan decisions ("should have used X") — plan critique
  belonged in Phase 2; here the plan is the contract.
- Don't let a scope's verdict be inferred from vibes — no verdict line, no
  verdict.
- Don't run `security` alone as a substitute for a real security process on
  high-stakes code — it is one adversarial pass, not a pentest.
- Don't close a `tests` finding with a characterization test that merely
  records whatever the code currently does — that locks in the bug you were
  supposed to catch. The test must encode the INTENDED behaviour from the spec.
- Don't let a coverage percentage decide `docs` or `tests`. The number is
  evidence for the reviewer; 100% coverage of vacuous assertions is still
  `INSUFFICIENT`.
- Don't feed the exposure pass the whole change of a large diff, and don't fold it
  into the acceptance session to save a call. It gets the exposed components entire
  and nothing else, in its own session, on its own model — that is what makes it a
  second opinion rather than a longer first one.
