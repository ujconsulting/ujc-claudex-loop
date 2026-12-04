---
name: plan-review
description: "A standalone adversarial PLAN-review loop where Claude Code (builder) and OpenAI Codex (read-only critic) tag-team an implementation plan before any code is written. Use this when you ALREADY have a plan or a clear idea and just want the cross-model stress-test — no requirements interview first. Claude drafts/loads the plan into PLAN.md, Codex reviews it in a read-only sandbox and returns VERDICT:APPROVED or VERDICT:REVISE, Claude revises and re-submits to the SAME Codex session (context preserved) until APPROVED or a configurable MAX_ROUNDS cap is hit. Human approves the converged plan before code. Use when the user says \"/plan-review\", \"codex review my plan\", \"have Codex review my plan\", \"argue this plan with Codex\", \"adversarial plan review\", \"make Claude and Codex argue/fight over the plan\", or is about to build something high-stakes (auth, schema, concurrency, migrations, payments) and wants a second-model sanity check on the PLAN before implementation. For a guided requirements interview BEFORE the review, use /grill-me-codex instead. NOT for reviewing already-written CODE (that is the Codex plugin's /codex:review) and NOT for trivial changes."
---

# plan-review — Adversarial Plan-Review Loop

Two models, one plan, a bounded argument. **Claude is the builder and orchestrator. Codex is a read-only critic** that can read the repo and the plan but cannot touch a single file. They communicate strictly through `PLAN.md` + a Codex session that persists across rounds. The human enters at exactly two points: kickoff and final sign-off.

This is a **deliberate, high-stakes tool** — reach for it on auth, data models, concurrency, migrations, payments, anything expensive to get wrong. Skip it for obvious/cheap work.

## Actor (resolved, never assumed)

This skill does not decide which model runs it. Before anything else, resolve
`plan-review` and check the gates:

```bash
python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --explain
```

Use the actor it prints — the plan under review was written by `roles.plan`. **A non-zero exit means stop:** the role
assignment violates a gate (a maker set to grade its own work, or an adversary
role with an open sandbox), and no run may start on it. Where this document says
"Codex" or "Claude" below, read it as the resolved actor for that role.
Reference: `ROLES.md`.

When an adversary role resolves to `claude`, it runs as the plugin agent `claudex-reader` (`Read`, `Grep`, `Glob` only: no shell, no write, no network, no MCP
connector) — never as a sub-agent with the session's tools. Measured 2026-10-27: a
sub-agent without a tool list reached the session's write-capable claude.ai connectors
through ToolSearch; `claudex-reader` reached none. See `ROLES.md`.
## Prerequisites (verify once, fast)

- Codex CLI installed **and alive**: `codex --version` must actually PRINT a version
  (need ≥ 0.162.1 for codex — the minimum for the default `gpt-6.1-sol`; `gpt-6.1-sol`
  is HTTP 400 on older CLIs, and the wrapper refuses it there up front). **Empty output with a
  non-zero exit is neither a hang nor an auth failure** — it is a dead binary, and
  retrying it burns the round. Exit 137 (SIGKILL) on macOS means a stale npm-global
  `codex` is shadowing the current CLI, which now ships inside the ChatGPT desktop app:
  `/Applications/ChatGPT.app/Contents/Resources/codex`. Remedy — symlink it into a PATH
  dir ahead of the stale one (`ln -sfn "/Applications/ChatGPT.app/Contents/Resources/codex" ~/.local/bin/codex`),
  then have the *user* run `sudo npm uninstall -g @openai/codex` (it needs their
  password; don't attempt it yourself). ⛔ Never delete `~/.codex/` — `config.toml`,
  `auth.json` and the sessions live there and the bundled binary still uses them.
  (upstream [issue #10](https://github.com/chaseai-yt/claudex-loop/issues/10))
- Codex authenticated: a prior `codex login` (ChatGPT account is fine). If a run returns an auth/model error, surface it to the user — do not silently retry.
- **Start every call from the repo root.** Outside a git repo Codex refuses with
  `Not inside a trusted directory and --skip-git-repo-check was not specified` — before
  the model is reached, so with no verdict file and no `THREAD_ID=` line: the same
  signature as an expired token. The wrapper passes the flag that message names and
  warns rather than refusing: it gates a startup **trust** check and does not widen the
  sandbox. Measured on [upstream PR #15](https://github.com/chaseai-yt/claudex-loop/pull/15),
  reproduced here on codex-cli 0.149.1 — read-only in a non-git directory exits 1
  without the flag and 0 with it, and the sandbox roots are unchanged either way. This
  skill claimed the opposite until 2026-09-09, on reasoning inherited from upstream
  issue #10 and never measured. `build` still wants a repo, for diff isolation.
- **The model comes from the role config, never from this skill.**
  `python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --spec plan-review` prints the actor with its model
  and effort; pass those to the wrapper. This line used to say *"do NOT pin `-m` unless
  the user asks"* while `setup` and `docs/betrieb.md` both recorded the verified
  configuration as a pin (2026-08-30: `gpt-5.6-terra`/high, because `gpt-5.6-sol` ran
  into the 10-minute ceiling on real plans) — following the wrong half of that made normal
  reviews time out (audit 2026-08-30). Since 2026-10-11 the role config says
  `gpt-6.1-sol`/high (since 2026-11-14; `medium` before; `gpt-6-sol`/medium before that, measured at ~4:48 min for a real round). One place decides; this is not it. (Pinning
  `gpt-5.x-codex` variants still fails on ChatGPT-account auth — that is a model-name
  constraint, and it belongs in the role config too.)
- **Echo the resolved model before Round 1** so the user can confirm, together with the
  resolved tunables. If the user objects, stop before burning a round.
- **Sandbox flag differs between the two commands.** `codex exec` accepts `-s read-only`. `codex exec resume` does NOT — it rejects `-s` ("unexpected argument"). On resume, read-only is reachable only via `-c sandbox_mode="read-only"`, because `config.toml` may default `sandbox_mode` to `danger-full-access` (+ `approval_policy="never"`) — which would let Codex WRITE files mid-loop. Verified end-to-end on 2026-06-04. `tools/codex_ro.py` is what makes that safe rather than careful: it emits that key exactly once, and since 2.8.0 a caller `-c` accepts only `model_verbosity` (`low`/`medium`/`high`, once) — every other key exits 2, `sandbox_mode`, `approval_policy`, `profile` and `mcp_servers` included.

## Tunable variables (read from skill args, else default)

| Var | Default | Meaning |
|-----|---------|---------|
| `MAX_ROUNDS` | `5` | Hard cap on review rounds. The loop ALWAYS terminates at this. |
| `PLAN_FILE` | `PLAN.md` | Where the evolving plan lives (repo root). |
| `LOG_FILE` | `PLAN-REVIEW-LOG.md` | Append-only transcript of the argument (every round's critique + what changed). The artifact. |
| `SCRATCH_DIR` | harness scratchpad, else `<repo>/.claudex-tmp/` | Disposable staging for Codex's `-o` capture and stderr. ⛔ Never `/tmp`. |

If the user invoked the skill with an argument like `rounds=3`, use that for `MAX_ROUNDS`. Echo the resolved values back before starting.

### Where files go

Two kinds of file, and mixing them is how evidence gets lost:

- **Durable, in the repo:** `PLAN_FILE` and `LOG_FILE`. These are the deliverables, and
  they get committed.
- **Disposable, in `SCRATCH_DIR`:** the `-o` capture and the stderr file, named **per
  round** — `codex-verdict-r<n>.txt`, `codex-stderr-r<n>.txt`. One fixed filename reused
  every round means a failed write silently destroys the previous round's critique, and a
  lost critique is indistinguishable from a round that found nothing.

⛔ **Never `/tmp`.** It is world-readable: on a shared machine every plan critique sits
where any other user can read it. On macOS it is additionally a symlink to `/private/tmp`,
and `git rev-parse --show-toplevel` resolves symlinks while transcript paths do not — so
anything staged there breaks later path matching. Resolve `SCRATCH_DIR` in this order: the
harness's session scratchpad if it provides one, otherwise `<repo>/.claudex-tmp/`, created
and added to `.gitignore` in the same step. Quote it in every command — the scratchpad path
usually contains spaces on Windows.

**A round is not complete until its output is copied into `LOG_FILE`.** The scratch file
is a staging buffer, not the record. (upstream [issue #10](https://github.com/chaseai-yt/claudex-loop/issues/10))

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

### Step 0 — Kickoff (human gate #1)

The invocation itself is the kickoff. Confirm scope in one line: what is being planned. If the user gave no task, ask for it (one question). Then proceed — do NOT ask for approval round-by-round; that comes at the end.

### Step 1 — Claude plans

Do real planning: read the relevant code, think through the approach, surface decisions and tradeoffs. Then write the plan to `PLAN_FILE` in this structure:

```markdown
# Plan: <task>
_Round 0 — initial draft by Claude_

## Goal
<one paragraph>

## Approach
<numbered steps, concrete>

## Network surface and attack classes
<every plan carries this table with all ten rows (AC1 stored XSS, AC2 IDOR/BOLA, AC3 forced browsing and path normalisation, AC4 secrets in the browser bundle, AC5 row-level security, AC6 prompt injection in product AI, AC7 mass assignment, AC8 brute force on login and one-time codes, AC9 secrets in Git and history, AC10 malicious uploads). `yes` = the plan builds or changes something of that class: say where, and copy the class's required test template from ${CLAUDE_PLUGIN_ROOT}/docs/attack-classes.md into `## Verification` as its own item starting with `[AC<n>]`, with this plan's routes and roles in place of the placeholders. `no` = say why not. A plan without any network surface marks all ten `no`, each with its reason. A plan that rolls out a publicly reachable instance adds the sentence: "Before installing a public instance the client may run the security-checker; this plan does not depend on it.">

| class | applies? | where in this plan / why not | required test |
|---|---|---|---|
| AC1 | yes or no | <where, or why not> | <`[AC1]` item in Verification, or –> |
| … one row each for AC2 … AC10 | | | |

## Key decisions & tradeoffs
<the contestable choices — name them explicitly so Codex has something to bite>

## Verification
<how the build proves it works: commands, inputs, expected result. Prove it on the ordinary output of the program that produces the input — real files, real calls, the cases users actually hit — not only on hand-written fixtures shaped like the rule under test. When existing behaviour changes, run old and new code over the same inputs and name the intended differences; any other difference is a finding. Every class marked `yes` above owns an item here that starts with `[AC<n>]` and carries the adapted required test (at least a sentence)>

## Risks / open questions
<what you're unsure about>

## Out of scope
<bounds>
```

Initialize `LOG_FILE`:
```markdown
# Plan Review Log: <task>
Started <stamp the user's local time if known, else "session start">. MAX_ROUNDS=<n>.
```

Show the user the plan inline and say you're sending it to Codex for adversarial review.

### Step 2 — The loop

Maintain `ROUND` (start 1) and `THREAD_ID` (empty until round 1 returns).

**The review prompt** sent to Codex each round (adjust the task line):

> You are an adversarial reviewer for an implementation plan. Be skeptical and specific — your job is to find what breaks, not to be agreeable. The plan is inlined below in full; review THAT text, and read any repo files you need for context (you are read-only). Identify concrete flaws: security holes, race conditions, missing edge cases, schema conflicts, wrong assumptions, observability gaps, simpler alternatives. For each, give a one-line fix.
>
> <!-- claudex-plan-attack-questions:begin -->
> **Network surface and attack classes.** Every plan carries the table `## Network surface and attack classes`. For each class marked `yes` answer the question; for classes marked `no`, check that the reason holds. A missing table, a missing row, a `yes` without a required test in `## Verification`, or a `no` without a reason is a `gap`.
> - AC1 Stored XSS: where is text rendered that a user or a model wrote (lists, detail pages, admin views, e-mail, exports)?
> - AC2 IDOR/BOLA: what is the permission model per object type, who may read, change and delete it, and where is that enforced?
> - AC3 Forced browsing and path normalisation: where does authentication run (proxy, application or both), and which routes are public by design?
> - AC4 Secrets in the browser bundle: which keys does the client need, and which build variables are public?
> - AC5 Row-level security: what is the tenant model, who may see which rows, and which role connects (anon, authenticated, owner)?
> - AC6 Prompt injection in product AI: which tools can the model call and with whose rights, where are the approval points, and which foreign text reaches the model (retrieval data flow)?
> - AC7 Mass assignment: what is the role model and the registration flow, which fields may the user set, and who assigns roles?
> - AC8 Brute force on login and one-time codes: which code type, length and lifetime, what is the limit per account and per code, and what happens after the lockout?
> - AC9 Secrets in Git and history: where do secrets live, who rotates them, and is a pre-commit hook set up?
> - AC10 Malicious uploads: what is the upload policy (types, size, storage location, delivery), and who may upload?
>
> **Closing block.** Head every finding with a line that starts with `F<n> [CRITICAL|HIGH|MEDIUM|LOW]` (for example `F1 [HIGH] ...`), one id per finding, never reused; a remark that is not a finding goes on a line starting with `Nit:`. End the reply with these lines, nothing after them and no blank line between them: `AC1: <status> — <evidence>` and so on, one line per class from AC1 to AC10 in this order, where `<status>` is `finding F<n>` (several: `finding F<n>, F<m>`), `checked`, `n/a` or `gap`, and `<evidence>` (at least 12 characters) names the plan section you checked or the reason; or, only when every row of the plan's table is `no`, the single line `AC1-AC10: n/a — <reason>`. Then exactly `VERDICT: APPROVED` or `VERDICT: REVISE` as the last line, the only line of the reply that starts with `VERDICT:`. `VERDICT: APPROVED` only when there is no finding and no `gap`.
> <!-- claudex-plan-attack-questions:end -->
>
> The plan's own file list is a starting point, not the review scope. For every shared resource the plan touches — a file it rewrites, a table it writes, a queue, a lock, a cache — enumerate **every** writer of that resource in the repo, then say which ones the plan leaves unfixed. A defect class present in two of three writers is present in the third until you have opened it and shown otherwise. Name the files you did not open, so the gap is recorded rather than assumed empty.
>
> Where a code comment claims a guarantee, check that the code actually provides it. A comment describing the precise race it prevents, above code that does not prevent it, is the most reliable place to find a live bug.
>
> Do NOT modify any files. End your reply with EXACTLY one line: `VERDICT: APPROVED` if the plan is sound enough to implement, or `VERDICT: REVISE` if it still has material problems.
>
> `=== BEGIN PLAN (<PLAN_FILE>, sha256 <hash>) ===` … `=== END PLAN ===`

⛔ **Hash the bytes you inline — read the file ONCE.** Hashing `PLAN_FILE` and then
reading it again for the prompt are two reads, and anything that writes the plan between
them (you, an editor autosave, a parallel session) makes the label certify a text the
reviewer never saw. Read once into a variable, hash that variable, inline that variable.
The shape is upstream [PR #21](https://github.com/chaseai-yt/claudex-loop/pull/21), where
the same double read let an unapproved revision become the dispatched work order.

The scope paragraph is from [upstream PR #12](https://github.com/chaseai-yt/claudex-loop/pull/12) by @Dwodgaming, and it closes an inconsistency in this repo: `audit` has demanded a coverage note ("not examined: …") from the start and calls silence about scope a false completeness claim — while the plan review demanded nothing of the kind. Same doctrine, enforced in one place and not the other. On the run it came from, two of three writers to one file were reviewed and fixed; the third was never opened and held the same defect.

⛔ **Inline the plan; never tell Codex to read `PLAN.md`.** Two separate defects lived in
this one line until 2026-08-30. First, a plan read from disk is a plan the review is not
bound to: inlining carries the text and its hash, and works whether or not the file is
saved. (The reason originally given here — that a fresh plan is untracked and that is why
reads come back `rejected: blocked by policy` — was **wrong**, and wrong in a way that hid
a much larger fault for three weeks. On Windows that message means no sandbox backend was
selected at all and **no** shell call runs, repo files included. Measured 2026-09-16;
`docs/betrieb.md` §4 carries the correction and `codex_ro.py` 2.4.0 the fix.)
Second, `PLAN_FILE` is advertised as configurable above while this prompt hard-coded
`PLAN.md`, so a run with a non-default plan got a verdict on a different (possibly
stale) file and the user signed off believing otherwise. Inline the resolved file's
text; use its path only as a label.

```bash
# Once per invocation: a private, exclusively created folder for everything this run
# sends and receives -- plan copies, prompts, answers, stderr, check and adapter output.
# Parallel runs with the same round numbers do not collide. Shell variables do not
# survive between Bash calls: every later block of this run first sets PLAN_RUN_DIR to
# the path printed here (and ROUND to the round number), and refuses to run without.
PLAN_RUN_DIR=$(mktemp -d "$SCRATCH_DIR/plan-review-XXXXXXXX") || exit 2
echo "PLAN_RUN_DIR=$PLAN_RUN_DIR"
```

Every round, **before** building the prompt, copy the plan once and build everything from
that copy — the copy IS the one read: hash it, inline it, and hand the same file to the
check. The live plan is not read again for the check. The round number is set **here,
once per round** -- `ROUND=1` in the first round, one higher in each later one -- and
every later block of the round sets the same `PLAN_RUN_DIR` and `ROUND` again; no block
increments it. `stage-plan` applies the fallback adapter's source rules (allowed roots,
credential names, size) to the live plan, creates the copy exclusively and prints its
hash. It runs in the review root (`env -C "$TARGET"`): `--review-root "$TARGET"` must
name the working directory itself (else exit 2), and `--to` must lie in the scratch
(`<repo>/.claudex-tmp/` or the accepted `CLAUDEX_SCRATCH_DIR`).

```bash
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" \
  stage-plan --review-root "$TARGET" --plan "$PLAN_FILE" --to "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" || exit 2
```

**Round 1** (creates the session — capture `THREAD_ID`). Write the prompt, with the plan
inlined, to `$PLAN_RUN_DIR/review-prompt-r$ROUND.txt`, a file **you** create:

```bash
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
# Model and effort come from the role config. Reading them and NOT passing them
# leaves the wrapper on its own defaults, which is the same drift the tunables
# section above warns about. (CodeRabbit, 2026-08-30.)
SPEC=$(python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --spec plan-review) || exit 2
MODEL=$(echo "$SPEC" | sed -n 's/.*model=\([^ ]*\).*/\1/p')
EFFORT=$(echo "$SPEC" | sed -n 's/.*effort=\([^ ]*\).*/\1/p')

python tools/codex_ro.py --expect-workdir "$TARGET" --model "$MODEL" --effort "$EFFORT" \
  --prompt-file "$PLAN_RUN_DIR/review-prompt-r$ROUND.txt" \
  --out-file "$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt" \
  --err-file "$PLAN_RUN_DIR/codex-stderr-r$ROUND.txt"
```

⛔ **Two things this replaced.** `"$(cat REVIEW_PROMPT)"` read a bare relative filename
that no step creates: on a clean repo `cat` fails and Codex is launched with an empty
prompt; on a repo shipping a file by that name, the repository under review writes the
reviewer's instructions. And the raw `codex exec` bypassed the wrapper, against
`docs/betrieb.md`'s own rule — *"Auch Ping und Resume laufen über den Wrapper"* — giving
up the sandbox pin, the path bounds, the stderr file, the timeout and the MCP shutdown
in one go.
Take `THREAD_ID` from the `THREAD_ID=` line the wrapper prints on stdout (`THREAD_ID=<id>`); the raw JSON event stream stays in the wrapper's stream file and never reaches you. Rounds 2..MAX run in a new shell, so carry that id over and set `THREAD_ID=<id>` there. The same goes for model and effort: the new shell has no `MODEL` or `EFFORT` either, so set `MODEL=<model>` and `EFFORT=<effort>` there too, with the `model=` and `effort=` values of `claudex_roles.py --spec plan-review` (the line round 1 resolved them from). The resume block refuses without them -- an empty `--effort` is refused by the wrapper and the round never reaches the check. The critique text lands in `$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt` (Codex's last message). Read that file.

> Note: stderr goes to a **file**, not `/dev/null` — it carries cosmetic MCP/auth noise, but it is also the ONLY place a quota or auth failure shows up. Read it whenever a round looks odd.
>
> ⛔ **An empty verdict file is a FAILURE, not a quiet success.** A 429 or 401 presents as exit 0 + a valid `thread_id` + an empty verdict file (see [FALLBACK.md](../../FALLBACK.md)) — which is precisely why "the file and the thread exist, so carry on" is the wrong test. This skill said to confirm success by the file's *presence* until 2026-08-30, and then waited for TWO empty results before treating it as terminal; the first failed review had no fail-closed path at all. Require a **non-empty reply whose last non-blank line is a valid verdict**. Anything else: read the stderr file, log the round as `## Round <n> — INVALID (no verdict)` with the reply verbatim, and stop to ask the user. One retry is defensible for a first empty file; a second is not.
>
> **Timeout guard:** the wrapper takes `--timeout` (default 600s) and returns 124 when it trips. Via Claude Code's Bash tool also pass `timeout: 600000` on the tool call — the default 2-minute tool timeout is shorter than a real review and would kill it mid-run. A tripped ceiling is a failed run: stop and tell the user rather than retrying blind. The wrapper supplies stdin EOF itself, so the old mandatory `< /dev/null` is no longer yours to remember.

**Rounds 2..MAX** (resume the SAME session — Codex remembers its earlier critiques, won't re-litigate settled points):

```bash
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
: "${THREAD_ID:?set THREAD_ID to the THREAD_ID round 1 printed; empty would start a fresh session}"
: "${MODEL:?set MODEL to the model= value of claudex_roles.py --spec plan-review, as in round 1}"
: "${EFFORT:?set EFFORT to the effort= value of claudex_roles.py --spec plan-review, as in round 1}"
python tools/codex_ro.py --expect-workdir "$TARGET" --resume "$THREAD_ID" --model "$MODEL" --effort "$EFFORT" \
  --prompt-file "$PLAN_RUN_DIR/review-prompt-r$ROUND.txt" \
  --out-file "$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt" \
  --err-file "$PLAN_RUN_DIR/codex-stderr-r$ROUND.txt"
```

The re-review prompt inlines the REVISED plan text again (same reason as Round 1) and
asks whether the prior findings are addressed. `resume` rejects `-s`, so read-only is
reachable only through `-c sandbox_mode` — and a later `-c` beats an earlier one, which
is exactly why this goes through the wrapper: it emits that key once and accepts no
caller `-c` but `model_verbosity`.

**Each round, after Codex returns:**
1. Read `$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt`. Append to `LOG_FILE`: `## Round <n> — Codex` + the full critique.
2. **Decide by the coverage check** (block below), never by grepping the last line. After a
   wrapper exit 0 it checks exactly this round's answer against the copy that was sent.
   - `DECISION=accept` (`VERDICT: APPROVED` with a complete block) → break the loop, go to Step 3 (converged).
   - `DECISION=revise` — `VERDICT: REVISE`, **or an incomplete or contradictory closing block**
     (an `APPROVED` with a `gap`, a finding head, a missing class, a plan without the
     network-surface table, a `yes` without its `[AC<n>]` test). An incomplete block counts
     as `REVISE`: its `REASON:` lines go into the next round as findings, and an `APPROVED`
     with an incomplete block does not end the loop. Claude reads the critique, decides **what's actually worth acting on** (Claude has final say — Codex advises, it does not command). Revise `PLAN_FILE` — and for every change a disposition makes, change or mark as superseded **every** passage that still states the old behaviour, acceptance criteria and `## Verification` included: search the whole plan for the replaced condition (the flag, field or rule name) before sending the revision. A passage left standing hands the next reviewer, the builder and the inspector a plan that says both. Append to `LOG_FILE`: `### Claude's response` + what you changed and what you rejected and why. Then step 3; only when it allows another round does that round set `ROUND` one higher in its copy block.
   - **`DECISION=no-review`, a missing answer or an empty file → INVALID ROUND.** Log it as such with the reply verbatim, read the stderr file, and stop to tell the user. It does not count towards `MAX_ROUNDS` and it never counts as an approval.
   - **Wrapper exit 3 → INVALID ROUND, whatever the verdict says.** No command of the reviewer succeeded and the shell was refused, could not start, or was denied access, or the evidence is incomplete — so nothing shows the reviewer read anything; treat the verdict as written from the prompt alone. Log `## Round <n> — INVALID (exit 3, reviewer read nothing)`.
   - **Wrapper exit 4 → INVALID ROUND, not a review, whatever the verdict says.** The read-only sandbox was not applied to the answering turn (see the `#   applied:` header line of the output); the reviewer may have written files. Check `git status` before anything else, then log `## Round <n> — INVALID (exit 4, sandbox not read-only)`.
3. If `ROUND >= MAX_ROUNDS` → break to Step 3 (deadlock). `ROUND` still holds the number
   of the round just completed (it is set only in the copy block), so `>` would let one
   round past the cap. Only when `ROUND < MAX_ROUNDS` does the next round start, and only
   its copy block sets `ROUND` one higher.

The check of step 2:

```bash
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
: "${WRAPPER_EXIT:?set WRAPPER_EXIT to the exit code the wrapper call of this answer returned}"
if [ "$WRAPPER_EXIT" != 0 ]; then
  echo "wrapper exit $WRAPPER_EXIT: no plan verdict, log the round INVALID" >&2; exit 2
fi
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" check --mode plan \
  --answer "$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt" --plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" \
  > "$PLAN_RUN_DIR/check-r$ROUND.txt"
DECISION_EXIT=$?
DECISION_SOURCE=check
DECISION_OUT="$PLAN_RUN_DIR/check-r$ROUND.txt"
```

Run the check and the `claudex-coverage-decision` block below in **one** Bash call (shell
variables do not survive between calls). That call is a new shell, separate from the
wrapper call: start it with `PLAN_RUN_DIR=<path>` and `ROUND=<n>` of this round and
`WRAPPER_EXIT=<code>` (the exit code that wrapper call returned); the check refuses without
any of the three, and on a wrapper exit other than 0 it stops before the checker runs --
an INVALID ROUND as in step 2, never a verdict. `DECISION` is the only thing the skill acts on:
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

**If Codex dies mid-loop (quota, credits, outage):** don't dead-end and don't retry blind — full protocol in [FALLBACK.md](../../FALLBACK.md). Check remaining quota + reset time with `python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/codex_usage.py"` (reads Codex's local session rollouts, no API call; also run it before round 1). On a confirmed terminal failure (429/"usage limit"/401 in the stderr file, or an empty verdict file on exit 0 twice in a row), halt and let the USER choose: **wait** for the reset (resume the same `$THREAD_ID` — session memory survives), **switch** to a configured fallback reviewer (the **plugin** adapter in its attack-class mode, blocks below — any OpenAI-compatible endpoint via the profiles in `~/.claudex/fallback.env` (a repo `.env` is no longer read), plan-text only, plan-hash-bound, judged by the same coverage checker and decision table; it writes the round into `LOG_FILE` itself as `## Round <n> — <model> (via <reviewer>, fallback — plan-text only, no repo access)`, invalid attempts included). **`--append-log` is required** and `--plan` takes this round's sent copy of the resolved `PLAN_FILE`, never a literal `PLAN.md` — this line once had both wrong, so the documented escape hatch would have exited on its own argument check at the one moment it is needed. A remote reviewer's host must be released in `~/.claudex/allowed_egress.yaml` (`CLAUDEX_EGRESS_ALLOW`, `CLAUDEX_EGRESS_ALLOWLIST` and a repo `config/allowed_egress.yaml` can only narrow that release); loopback profiles need nothing. Or **skip** the review with an explicit log entry and take the plan to sign-off marked **not cross-reviewed**. Never automatically, never silently.

The fallback round, when the user picked it:

<!-- claudex-plan-fallback:begin -->
```bash
# Plan rounds never start a repo copy of the adapter (plan T29a, B.7): the adapter is the
# plugin file, run isolated, and only when adapter-check lets it. It runs in the review
# root: --review-root must be the working directory itself (plan 2026-12-02 H.4), and with
# env -C a relative LOG_FILE is read from there.
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
: "${LOG_FILE:?set LOG_FILE to the review log the round is appended to}"
ADAPTER="${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" adapter-check --repo "$TARGET" || ADAPTER=
DECISION_SOURCE=adapter
DECISION_OUT="$PLAN_RUN_DIR/adapter-r$ROUND.txt"
DECISION_EXIT=2
: > "$DECISION_OUT"
if [ -n "$ADAPTER" ]; then
  env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "$ADAPTER" --attack-classes plan \
    --review-root "$TARGET" --plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" --log "$LOG_FILE" \
    --round "$ROUND" --append-log "$LOG_FILE" \
    --out "$PLAN_RUN_DIR/fallback-verdict-r$ROUND.txt" > "$DECISION_OUT"
  DECISION_EXIT=$?
fi
```
<!-- claudex-plan-fallback:end -->

`adapter-check` looks at the two former adapter paths of the target repo
(`tools/fallback_review.py`, `scripts/fallback_review.py`) without running anything. On
`ADAPTER: blocked` (exit 1, or any other failure) the block above starts **no** fallback and
the decision is `no-review`, with the message "local fallback adapter is modified; fallback
disabled until you confirm the switch to the plugin adapter". The user confirms once per
repo with the line `fallback_adapter_switch_ok: <repo realpath>` in `~/.claude/claudex.yaml`.
The value is the fully qualified path `adapter-check` prints, compared as written (an alias confirms nothing).
The repo copy is never started, in no mode: plan and exposure rounds go through this gate,
and the DoD and docs gates call the plugin adapter
(`python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"`) directly (plan 2026-12-02 D).
`--append-log` must name the review ledger (`*log.md`, never `AGENTS.md`, `CLAUDE.md`, a
`SKILL.md` or a file under `skills/`, `.claude/`, `.codex/`); `--out` must lie in the scratch.

Run the block above and then the `claudex-coverage-decision` block (Step 2) in the same Bash call. The adapter checks the answer itself with the same checker, writes report **and** `effective decision: <DECISION>` into one log entry and prints only `DECISION: <value>` on stdout; exit 5 = received but incomplete (`revise`), exit 2/3 = no review, no switch to the next provider. On `revise` from an incomplete block
the log entry's status line lists **every** coverage reason; each goes into the next round
as a finding, exactly as the `REASON:` lines of a native round do. In this mode the complete closing block replaces the old round-1 minimum finding count.

### Step 3 — Resolution (human gate #2)

**If APPROVED:** first compare the live plan with the copy that was approved:

```bash
# The approval holds for the copy that was sent, not for whatever the file says now.
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
python -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$PLAN_RUN_DIR/plan-sent-r$ROUND.md"
cmp -s -- "$PLAN_FILE" "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" || echo "plan changed since the approving round"
```

Show the SHA-256. If it prints "plan changed since the approving round", say so at the gate: the approval does not carry over automatically. Then present to the user — the final `PLAN_FILE`, a 3-bullet summary of what the argument improved, and the round count. Ask: *"Plan survived N rounds of Codex. Implement it now — Codex builds it (`/build`), Claude builds it, or stop here?"* Only on a yes is code written. **No code is written during the loop.** If the user picks Codex, invoke the `build` skill with `SPEC_FILE=PLAN.md` and the same `LOG_FILE` — roles flip (Codex writes, Claude reviews the diff) and the build rounds append to the same log.

**If MAX_ROUNDS hit without APPROVED (deadlock):** Do NOT pretend it converged. Surface the unresolved disagreements explicitly: list each point Codex still flags and Claude's counter-position. Hand it to the human to break the tie. This is a legitimate, useful outcome — a flagged disagreement beats a false "approved." If the human then decides to build anyway, the build owes the same closing gate as an approved one.

**Either way, write the gate anchor into `PLAN_FILE`** — the section `## Closing gate (after the build)` with the marker `<!-- claudex-gate: pending; due-after: <last plan step> -->`, exactly as specified in the `claudex-loop` skill (Resolution) — including what may go into the due point and that the user sees it with the sign-off question. The plan outlives this session; the build usually happens in another one that never loads this skill, and the marker is what tells it — and the `gate_reminder` hook at `git commit` — that a gate is still ahead, and after which step it is due. A plan without stages gets `due-after: build`.

**When Claude builds** (now or later): after the proof passes, run the post-build cross-inspection (fresh read-only Codex session on plan + diff, `MAX_INSPECTION_ROUNDS=2`, logged under `## Post-build inspection`) and then the closing gate `/claudex-loop:code-review SPEC_FILE=<PLAN_FILE> LOG_FILE=<LOG_FILE> scope=dod,quality,security` — both as described in the `claudex-loop` skill. Default on, never a blocker: with the Codex quota out, the user picks wait / fallback / skip, and a skip is logged and flips the marker to `skipped`. A finished build sets it to `done`.

**Either way, close with the residual risk: which files no round ever opened.** An `APPROVED` verdict covers the surface that was actually read, and rounds tend to keep re-reading the files the plan names. Track the set of files opened across all rounds, diff it against the files touching the same shared state, and report the remainder as **unreviewed** rather than sound. This is the cheapest finding in the loop and the easiest to skip.

## Hard rules

- Codex is read-only EVERY round — `-s read-only` for the first call, `-c sandbox_mode="read-only"` for every resume (resume has no `-s`). It never writes. If you're tempted to give it write access, stop — that's a different skill.
- The loop ALWAYS terminates at `MAX_ROUNDS`. No unbounded recursion.
- **Findings ledger:** every reviewer output — each Codex round, each fallback round (valid or an INVALID attempt, labeled as such), any cold-read — is appended to `LOG_FILE` verbatim when it arrives, followed by Claude's per-finding disposition (accepted → what changed / rejected → why). Nothing about a review lives only in the chat; the plugin adapter's `--append-log <LOG_FILE>` does it mechanically for fallback rounds.
- Claude is the final arbiter on every REVISE — incorporate good critiques, reject bad ones *with a reason logged*. Don't cave to Codex on everything (that defeats the cross-model check) and don't ignore it (that defeats the point).
- Code only after human gate #2.
- `LOG_FILE` is the deliverable — it tells the whole story of the argument. Keep it complete.

## What NOT to do

- Don't use this to review existing code — that's `/codex:review`.
- Don't pin a `-codex` model variant on ChatGPT-account auth — it 400s.
- Don't skip the log — the argument transcript is the most valuable artifact.
- Don't let Codex edit files. Read-only, always.
