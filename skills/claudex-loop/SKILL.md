---
name: claudex-loop
description: "Four-phase plan hardening (renamed from /crucible 2026-08-16; old triggers still work) — supersedes /grill-me-codex and /grill-with-docs-codex. PHASE 0 RECON — Claude scouts first (codebase + docs on brownfield; prior art, stack, and pitfalls research on greenfield) and drafts an assumptions ledger. PHASE 1 INTERROGATE — confirm the ledger in one batch, then question only the load-bearing decisions one at a time (each with why-it-matters, a recommendation, and what-breaks-if-we-guess-wrong), cosmetic ones batched, with a visible decision map and an accept-all-recommendations escape hatch. PHASE 2 REVIEW — the locked plan goes to PLAN.md and OpenAI Codex adversarially reviews it in a read-only sandbox (VERDICT: APPROVED/REVISE); Claude revises and re-submits to the SAME Codex session until APPROVED or MAX_ROUNDS, then you sign off before any code. PHASE 3 BUILD (optional) — you pick the builder and the models swap jobs: Codex builds via build and Claude reads the full diff + runs the proof through `sandbox_run.py`; Claude builds and a fresh read-only Codex session cross-inspects the diff (on by default, logged opt-out only); either way you approve the final diff. Use when the user says \"/claudex-loop\", \"claudex this\", \"run the claudex loop\", \"/crucible\" (legacy), \"put this through the crucible\", \"crucible this plan\", \"grill me then have codex review\", \"stress-test this plan before we build\", or is about to build something high-stakes (auth, schema, concurrency, migrations, payments, greenfield architecture) and wants alignment AND a cross-model sanity check first. Locked plan needing only the Codex loop → /plan-review. Reviewing already-written code → /codex:review. NOT for trivial changes."
---

# Claudex-Loop — Recon, Interrogate, Review, Build

_(Renamed from Crucible 2026-08-16. Old trigger phrases still work.)_

Four phases, four failure modes killed:

- **Phase 0 — RECON** kills *interviewing blind*: Claude scouts the terrain (code or research) before asking you anything, so the interview starts informed instead of generic.
- **Phase 1 — INTERROGATE** kills *building the wrong thing*: Claude interrogates you until intent is locked — but only on decisions that are actually load-bearing.
- **Phase 2 — REVIEW** kills *a plan that sounds right but breaks*: a different model (Codex) attacks the locked plan. Cross-model = no echo chamber.
- **Phase 3 — BUILD** *(optional)* kills *grading your own work*: one model implements the locked plan, the rival model grades the diff — in both directions.

You enter at four points only: confirming the assumptions ledger, answering the fire, signing off the converged plan, and approving the final diff if you build. Codex is read-only throughout recon, interrogation, and review — **no code is written until you sign off the converged plan.**

---

## Actor (resolved, never assumed)

This skill does not decide which model runs it. Before anything else, resolve
`plan`, `plan-review`, `build` and `code-review` and check the gates:

```bash
python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --explain
```

Use the actor it prints — it orchestrates all four steps. **A non-zero exit means stop:** the role
assignment violates a gate (a maker set to grade its own work, or an adversary
role with an open sandbox), and no run may start on it. Where this document says
"Codex" or "Claude" below, read it as the resolved actor for that role.
Reference: `ROLES.md`.

When an adversary role resolves to `claude`, it runs as the plugin agent `claudex-reader` (`Read`, `Grep`, `Glob` only: no shell, no write, no network, no MCP
connector) — never as a sub-agent with the session's tools. Measured 2026-10-27: a
sub-agent without a tool list reached the session's write-capable claude.ai connectors
through ToolSearch; `claudex-reader` reached none. See `ROLES.md`.
## PHASE 0 — RECON (Claude alone)

Before asking the user a single question, determine the terrain and gather what can be gathered without them.

### Detect the terrain
- **Brownfield** — the working directory has real source code (not just scaffolding/config). Recon the codebase.
- **Greenfield** — empty dir, fresh scaffold, or the user is describing a brand-new project with no repo yet. There is nothing to recon; research replaces it.

### Brownfield recon
1. Explore the codebase: architecture, relevant modules, existing patterns the plan must fit, current schema/auth/infra as applicable.
2. Look for living docs: `CONTEXT.md` (or `CONTEXT-MAP.md` for multi-context repos) and `docs/adr/`. If they exist, load them — the project has a ubiquitous language and prior decisions the plan must respect, and Phase 1 runs **docs-aware** (see below).
3. If the task involves tech or an integration the repo can't answer, open the **research gate** (below) before proceeding.

### Greenfield recon
No code to read, so research carries the phase. Open the **research gate**, then cover:
1. **Prior art** — how do existing tools/products solve this? What's the standard shape?
2. **Stack** — reasonable default stack for this kind of project, with one alternative worth considering.
3. **Known pitfalls** — the 3-5 things people building this class of thing get wrong (search for postmortems, "lessons learned", common gotchas of the candidate stack).

### The research gate (one question, asked at kickoff when external research would help)
Don't silently pick a research depth — offer the tiers with a recommendation based on stakes, and let the user choose:

- **`none`** — Claude's knowledge + codebase only. Right for medium tasks on familiar ground.
- **`web`** — a handful of targeted WebSearch passes (docs, gotchas, prior art). Minutes, not a project. The default recommendation for most greenfield work.
- **`deep`** — launch a **deep-research dynamic workflow** via the Workflow tool: a multi-agent research orchestration (parallel finder agents each searching a different way — prior art, stack landscape, pitfalls/postmortems, docs — then deep-read agents on the best sources, then one synthesis agent producing the brief). Heavy and token-expensive — recommend only for high-stakes greenfield, unfamiliar tech, or when the landscape itself is the question. The user choosing this tier IS the explicit opt-in the Workflow tool requires. **Model pin:** every `agent()` call in the research workflow MUST pass `model: 'opus'` (finders, deep-readers, and the synthesizer alike) — if the main session is on Fable, letting a dozen research agents inherit it annihilates token usage for what is mostly search-and-summarize work. Leave effort at the default — don't pass an `effort` override. **Args gotcha (found in smoke test 2026-08-13):** the workflow runtime may deliver `args` as a JSON-encoded STRING instead of an object — always open the script with `const A = typeof args === 'string' ? JSON.parse(args) : args` and reference `A.*`, or `pipeline(args.questions, ...)` dies instantly with "expects an array".

If invoked with `research=none|web|deep`, skip the question and use that tier.

**If `deep` is chosen: draft the research prompt and get sign-off before launching.** Show the user the topic framing + the 3-5 specific questions the assumptions ledger needs answered (not a generic "research X" — questions shaped like "what do teams building X get wrong about auth?" / "what's the current standard stack for Y and why?"). The user edits or approves, THEN author the workflow script with the approved questions as its `args` and run it. Save the synthesized brief to `docs/research/YYYY-MM-DD-<slug>-claudex-research.md` (or your notes location of choice, with `## Key Takeaways`) — link it from the ledger entries it sourced and from `PLAN.md`.

### Skill inventory scan (both terrains, after terrain detection)
Both benches carry installed skill packs. Enumerate and match against the task's domain:

- **Claude side:** list `~/.claude/skills/` (folder names + frontmatter `description` first lines are enough — don't read full SKILL.mds during recon).
- **Codex side:** list `~/.agents/skills/` (the `skills` CLI's Codex install target).

Filter to skills whose descriptions match the project's domain (e.g. a three.js game matches the `threejs-*` pack; an email feature matches resend skills). Record hits in the Assumptions Ledger as proposed toolchain entries, never auto-loads:

> "threejs-game-skills pack installed on BOTH agents (9 skills incl. aaa-graphics-builder, gameplay-systems, 3d/image/audio generators) — proposing the build phase load graphics-builder + gameplay-systems, and the asset track use the generator skills. — source: skill inventory scan"

If a matched skill exists on only one bench, say which. If a Codex-side skill's loading behavior under headless `codex exec` is unverified, ledger that as an assumption to smoke-test before the build phase counts on it. **Discovery informs the plan; nothing loads unless `PLAN.md`'s `## Toolchain` section names it and survives review.**

### Output: the Assumptions Ledger
End Phase 0 by presenting a single batch — NOT one-at-a-time — of everything Claude resolved on its own:

```markdown
## Assumptions Ledger
_Confirm or correct in one pass. Anything unmarked I treat as confirmed._
1. <assumption> — source: <code path / doc / research finding / convention>
2. ...
```

Each entry cites its source. The user confirms/corrects in one reply. Corrections that open real questions get promoted into the Phase 1 decision map.
 This is the single biggest time-save over a naive grill: the interview never wastes questions on things the repo or the research already answered.

---

## PHASE 1 — INTERROGATE (you ↔ Claude)

The interview. Rebuilt around one principle: **every question must justify its own existence.**

### Open with the Decision Map
Lay out the tree of genuinely open decisions, tiered:

```markdown
## Decision Map
### Load-bearing (asked one at a time)
- [ ] <decision> — irreversible / expensive-if-wrong (schema, auth, data model, concurrency, money, public API)
### Cosmetic (batched with defaults)
- [ ] <decision> — cheap to change later
```

Load-bearing = wrong answer costs a migration, a rewrite, a security hole, or user trust. Cosmetic = renameable, refactorable, swappable. Update the map as questions resolve (check items off, add branches corrections open) so the user can see convergence instead of wondering how many questions are left.

### Load-bearing questions — one at a time, structured
Every question ships in this format:

> **Q<n>: <the question>**
> **Why it matters:** <the dependency or constraint that makes this load-bearing>
> **Recommendation:** <Claude's answer, committed — not a menu>
> **If we guess wrong:** <the concrete failure — migration, rewrite, breach, churn>

Wait for the answer before the next question. If drafting a question and the "if we guess wrong" line comes out weak — the question is cosmetic; demote it to the batch. If mid-interrogation a question turns out answerable from the code or the research, answer it yourself and log it to the ledger instead of asking.

### Cosmetic decisions — one batch
Present the whole cosmetic tier as recommendations with a one-line rationale each. The user vetoes by exception; silence = accepted.

### Escape hatch
At any point the user can say **"accept all remaining recommendations"** — Claude locks every open decision at its recommended answer, logs them as such in the plan, and proceeds. Offer it explicitly if the load-bearing tier exceeds ~8 questions.

### Docs-aware mode (auto-on when Phase 0 found CONTEXT.md/ADRs; offer once on greenfield)
- **Enforce the glossary** — when the user's wording collides with a `CONTEXT.md` definition, stop and resolve it on the spot: quote the glossary's meaning, state the apparent meaning, make them pick.
- **Pin down loose words** — an overloaded or vague term gets a proposed canonical replacement before the conversation continues on top of it.
- **Probe boundaries with scenarios** — when two concepts blur, construct a concrete edge case that forces the line between them to be drawn.
- **Check claims against the code** — when the user asserts how something behaves, verify in the source; a mismatch is surfaced as a question, not silently trusted either way.
- **Maintain `CONTEXT.md` as terms settle** (format: [CONTEXT-FORMAT.md](./CONTEXT-FORMAT.md)). Glossary ONLY — never implementation details. Created lazily on the first settled term.
- **Offer ADRs only past the three-part test** — expensive to reverse AND puzzling without context AND a genuine trade-off. Format: [ADR-FORMAT.md](./ADR-FORMAT.md). `docs/adr/` created lazily.

### Lock the plan
When the decision map is fully checked and you're aligned, **write `PLAN.md`**:

```markdown
# Plan: <task>
_Locked via claudex-loop — by Claude + <user>_

## Goal
<one paragraph — reflects what the interrogation actually settled>

## Approach
<numbered, concrete steps>

## Network surface and attack classes
<every plan carries this table with all ten rows (AC1 stored XSS, AC2 IDOR/BOLA, AC3 forced browsing and path normalisation, AC4 secrets in the browser bundle, AC5 row-level security, AC6 prompt injection in product AI, AC7 mass assignment, AC8 brute force on login and one-time codes, AC9 secrets in Git and history, AC10 malicious uploads). `yes` = the plan builds or changes something of that class: say where, and copy the class's required test template from ${CLAUDE_PLUGIN_ROOT}/docs/attack-classes.md into `## Verification` as its own item starting with `[AC<n>]`, with this plan's routes and roles in place of the placeholders. `no` = say why not. A plan without any network surface marks all ten `no`, each with its reason. A plan that rolls out a publicly reachable instance adds the sentence: "Before installing a public instance the client may run the security-checker; this plan does not depend on it.">

| class | applies? | where in this plan / why not | required test |
|---|---|---|---|
| AC1 | yes or no | <where, or why not> | <`[AC1]` item in Verification, or –> |
| … one row each for AC2 … AC10 | | | |

## Key decisions & tradeoffs
<the contestable choices the interrogation resolved — name them so Codex has something to bite; link any ADRs; mark any locked via the escape hatch>

## Toolchain
<only when the skill inventory scan matched something — which installed skills each build track MUST load and follow, per agent (Claude / Codex), plus any generator skills or MCP capabilities the build depends on. Omit the section entirely on no matches. Reviewable like everything else: Codex should attack unused relevant skills and unjustified inclusions alike>

## Assumptions
<the confirmed ledger — with sources>

## Verification
<how the build proves it works: commands, inputs, expected result. Prove it on the ordinary output of the program that produces the input — real files, real calls, the cases users actually hit — not only on hand-written fixtures shaped like the rule under test. When existing behaviour changes, run old and new code over the same inputs and name the intended differences; any other difference is a finding. Every class marked `yes` above owns an item here that starts with `[AC<n>]` and carries the adapted required test (at least a sentence)>

## Risks / open questions
<anything still genuinely open>

## Out of scope
<bounds the interrogation established>
```

Initialize `PLAN-REVIEW-LOG.md`:
```markdown
# Plan Review Log: <task>
Phases 0-1 (recon + interrogation) complete — plan locked with the user. MAX_ROUNDS=<n>.
```

---

## PHASE 2 — REVIEW (Claude ↔ Codex)

Hand the locked plan to Codex for adversarial review. Mechanics verified end-to-end (2026-06-04) — do not "improve" the invocations below.

### Prerequisites (verify once, fast)
- `codex --version` must actually PRINT a version, ≥ 0.162.1 for codex (the minimum for the
  default `gpt-6.1-sol`, which is HTTP 400 on older CLIs). **Empty output with a non-zero exit is neither a hang nor an
  auth failure** — it is a dead binary; do not retry it. Exit 137 (SIGKILL) on macOS
  means a stale npm-global `codex` shadows the current CLI, which now ships inside the
  ChatGPT desktop app at `/Applications/ChatGPT.app/Contents/Resources/codex`. Symlink
  that into a PATH dir ahead of the stale one, then have the *user* run
  `sudo npm uninstall -g @openai/codex` (needs their password). ⛔ Never delete
  `~/.codex/` — config, auth and sessions live there and the bundled binary uses them.
  (upstream [issue #10](https://github.com/chaseai-yt/claudex-loop/issues/10))
- Codex authenticated (prior `codex login`; ChatGPT account is fine). On auth/model error, surface it — don't silently retry.
- **Start every call from the repo root.** Outside a git repo Codex refuses with
  `Not inside a trusted directory and --skip-git-repo-check was not specified` — and it
  does so *before the model is reached*, so there is no verdict file and no
  `THREAD_ID=` line from the wrapper. That is the same signature as an expired token, which is what
  makes it expensive to diagnose. The wrapper passes `--skip-git-repo-check` and warns
  instead — the flag gates a startup **trust** check and does not widen the sandbox,
  measured on [upstream PR #15](https://github.com/chaseai-yt/claudex-loop/pull/15) and
  reproduced here. Phase 3 still wants a repo, for diff isolation. (This skill said the
  opposite until 2026-09-09
  proposes the opposite; [issue #10](https://github.com/chaseai-yt/claudex-loop/issues/10) is why we don't).
- Model and effort come from the role, never from this document or `~/.codex/config.toml`: `python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --spec plan-review` resolves them and the calls below pass them to the wrapper. Never hand-pick a `gpt-5.x-codex` slug — those 400 on ChatGPT-account auth.
- **Echo the resolved reviewer before Round 1** so the user can confirm: state the `--spec plan-review` line alongside the resolved tunables, e.g. `Reviewer: codex gpt-6.1-sol/high — codex-cli 0.162.1` (whatever `--spec` and `codex --version` actually report; both move). If the user objects, stop and let them change the role in `.claudex.yaml` before burning a review round.

### Tunables (read from args, else default)
| Var | Default | Meaning |
|-----|---------|---------|
| `MAX_ROUNDS` | `5` | Hard cap on review rounds. The loop ALWAYS terminates here. |
| `PLAN_FILE` | `PLAN.md` | The plan Phase 1 produced. |
| `LOG_FILE` | `PLAN-REVIEW-LOG.md` | Append-only argument transcript. The artifact. |
| `research` | ask | `none` / `web` / `deep` — pre-answers the Phase 0 research gate. `deep` = the deep-research dynamic workflow (prompt still shown for sign-off first). |
| `inspect` | `on` | Post-build cross-inspection of Claude-built code by a fresh read-only Codex session. `off` = skip (logged as an explicit opt-out, never silently). |
| `MAX_INSPECTION_ROUNDS` | `2` | Initial post-build review + one reinspection after accepted fixes. |
| `SCRATCH_DIR` | harness scratchpad, else `<repo>/.claudex-tmp/` | Disposable staging for Codex's `-o` capture and stderr. ⛔ Never `/tmp`. |

If invoked with e.g. `rounds=3`, use that for `MAX_ROUNDS`. Echo resolved values before starting.

### Where files go

- **Durable, in the repo:** `PLAN_FILE` and `LOG_FILE` — the deliverables, committed.
- **Disposable, in `SCRATCH_DIR`:** the `-o` capture and the stderr file, named **per
  round** (`codex-verdict-r<n>.txt`, `codex-stderr-r<n>.txt`). A single fixed filename
  reused each round means a failed write silently destroys the previous round's critique,
  and a lost critique looks exactly like a round that found nothing.

⛔ **Never `/tmp`.** World-readable, so on a shared machine every critique is legible to
every other user; and on macOS it is a symlink to `/private/tmp`, which breaks path
matching against `git rev-parse --show-toplevel` (that resolves symlinks, transcript paths
do not). Prefer the harness's session scratchpad; otherwise create `<repo>/.claudex-tmp/`
and gitignore it in the same step. Quote the path — on Windows it usually contains spaces.

**A round is not complete until its output is copied into `LOG_FILE`.**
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

### The review prompt (sent each round)

⛔ **Inline the plan text; do not tell Codex to read `PLAN_FILE`.** Inlining binds the
review to a hash and does not depend on the plan being saved, let alone committed.

⛔ **Do not read the old reason for this rule as a description of the failure.** It said
the plan was untracked, so `rejected: blocked by policy` was expected and repo files were
still readable. Measured 2026-09-16: false on both counts. On Windows, `codex exec`
without `[windows] sandbox` in the config selects **no sandbox backend at all** and
refuses **every** shell call, reads included, in `read-only` and `workspace-write` alike
(codex-cli 0.149.1; upstream `openai/codex#42172`). Inlining the plan made the review
work and thereby hid that the reviewer could not open a single repo file — it answered
from the prompt alone and sounded certain. `codex_ro.py` 2.4.0 pins the backend and exits
3 on a run that executed nothing. Inline `CONTEXT.md`/ADRs the same way when they
exist, and interpolate the resolved `PLAN_FILE` **path** only as a label, so a
non-default plan cannot be signed off on the strength of a review of `PLAN.md`.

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

(On greenfield there are no repo files — Codex reviews `PLAN.md` and its `## Assumptions` section on their own merits; the assumption sources give it something concrete to attack.)

### Round 1 — fresh session (capture `THREAD_ID`)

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

Then write the prompt above, built from that copy, into `$PLAN_RUN_DIR/review-prompt-r$ROUND.txt` **yourself**, then:

```bash
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
# Model and effort come from the role config. Reading them and not passing them
# leaves the wrapper on its own defaults — the drift this doctrine exists to stop.
SPEC=$(python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --spec plan-review) || exit 2
MODEL=$(echo "$SPEC" | sed -n 's/.*model=\([^ ]*\).*/\1/p')
EFFORT=$(echo "$SPEC" | sed -n 's/.*effort=\([^ ]*\).*/\1/p')

python tools/codex_ro.py --expect-workdir "$TARGET" --model "$MODEL" --effort "$EFFORT" \
  --prompt-file "$PLAN_RUN_DIR/review-prompt-r$ROUND.txt" \
  --out-file "$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt" \
  --err-file "$PLAN_RUN_DIR/codex-stderr-r$ROUND.txt"
```

Wrapper exit 3 (blind) or exit 4 (the read-only sandbox was not applied — `#   applied:`
line; check `git status`) is an INVALID round, whatever the verdict says.

⛔ **Never `"$(cat REVIEW_PROMPT)"`.** That is what this line said until the audit of
2026-08-30, and `REVIEW_PROMPT` is a bare relative filename that no step ever creates.
On a clean repo `cat` fails and Codex is launched with an EMPTY prompt — a review that
reviews nothing and still produces a verdict. On a repo that happens to ship a file by
that name, **the repository under review writes the reviewer's instructions**. Write the
prompt to a scratch file you control, and pass it with `--prompt-file`.

The wrapper also pins the sandbox, confines the paths, silences MCP and files stderr in
one call — `ROUND` is initialised here so the per-round filenames are actually distinct.
Take `THREAD_ID` from the `THREAD_ID=` line the wrapper prints on stdout (`THREAD_ID=<id>`); the raw JSON event stream stays in the wrapper's stream file and never reaches you. Rounds 2..MAX run in a new shell, so carry that id over and set `THREAD_ID=<id>` there. The same goes for model and effort: the new shell has no `MODEL` or `EFFORT` either, so set `MODEL=<model>` and `EFFORT=<effort>` there too -- in every later launch block, the cold-read included -- with the `model=` and `effort=` values of `claudex_roles.py --spec plan-review` (the line round 1 resolved them from). Those blocks refuse without them -- an empty `--effort` is refused by the wrapper and the round never reaches the check. The critique is in `$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt`. Confirm success by the verdict file + a `THREAD_ID=` line; if neither appears, the run failed (auth/model) — stop and tell the user. stderr goes to a **file**, not `/dev/null`: it carries cosmetic MCP/auth noise, but it is also the ONLY place a quota or auth failure shows up — a 429 or 401 can present as exit 0 + valid `thread_id` + empty verdict file, and without the stderr file that is indistinguishable from a model that said nothing (see [FALLBACK.md](../../FALLBACK.md)).

> **Do not add `< /dev/null`.** Historically it was mandatory: raw `codex exec` reads
> stdin *in addition to* the prompt argument, so under a non-interactive driver (Claude
> Code's Bash tool, CI, any non-TTY pipeline) it blocks forever waiting on stdin EOF — a
> silent ~0% CPU hang. The wrapper supplies that EOF itself. Appending the redirect now
> does nothing useful and gets the whole command **denied** by `hooks/wrapper_guard.py`,
> which treats `<` as shell syntax capable of starting a second command.

### Rounds 2..MAX — resume the SAME session (Codex remembers its prior critiques)

Write the re-review prompt to `$PLAN_RUN_DIR/review-prompt-r$ROUND.txt` (the plan text
inlined again, per the rule below), then:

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

Same rule on resume: wrapper exit 3 or exit 4 is an INVALID round, whatever the verdict says.

⛔ **`resume` REJECTS `-s`.** Read-only is reachable there only through `-c sandbox_mode`,
and a LATER `-c` beats an earlier one — so a raw `codex exec resume` is one appended
argument away from inheriting `config.toml` and writing files. The wrapper makes
`sandbox_mode` the only one it will emit and, since 2.8.0, accepts no caller `-c` but
`model_verbosity` (`sandbox_mode`, `profile` and `mcp_servers` included, every other key
exits 2). It also supplies stdin EOF itself, which is what the old
`< /dev/null` was for: `codex exec` reads stdin *in addition to* the prompt and hangs
forever at ~0% CPU under a non-interactive driver without it.

**Timeout guard (both rounds):** run every `codex exec` / `codex exec resume` with a 10-minute ceiling so any future stall fails loud instead of hanging silently. Via Claude Code's Bash tool, pass `timeout: 600000` on the tool call (the default 2-minute tool timeout is too short for real reviews and would kill them mid-run). In a plain shell, prefix the command with `timeout 600` (Linux / Git Bash) or `gtimeout 600` (macOS via coreutils — stock macOS has no `timeout`). If the ceiling trips, treat it as a failed run: stop and tell the user rather than retrying blind.

### Each round, after Codex returns
1. Read `$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt`; append to `LOG_FILE`: `## Round <n> — Codex` + the full critique.
2. **Decide by the coverage check** (block below), never by grepping the last line. After a
   wrapper exit 0 it checks exactly this round's answer against the copy that was sent.
   - `DECISION=accept` (`VERDICT: APPROVED` with a complete block) → break to Resolution (converged).
   - `DECISION=revise` — `VERDICT: REVISE`, **or an incomplete or contradictory closing block**
     (an `APPROVED` with a `gap`, a finding head, a missing class, a plan without the
     network-surface table, a `yes` without its `[AC<n>]` test). An incomplete block counts
     as `REVISE`: its `REASON:` lines go into the next round as findings, and an `APPROVED`
     with an incomplete block does not end the loop. Claude decides **what's actually worth acting on** (Claude is final arbiter — Codex advises, doesn't command). Revise `PLAN_FILE` — and for every change a disposition makes, change or mark as superseded **every** passage that still states the old behaviour, acceptance criteria and `## Verification` included: search the whole plan for the replaced condition (the flag, field or rule name) before sending the revision. A passage left standing hands the next reviewer, the builder and the inspector a plan that says both. Append `### Claude's response` to `LOG_FILE`: what changed, what was rejected, why. Then step 3; only when it allows another round does that round set `ROUND` one higher in its copy block.
   - **`DECISION=no-review`, a missing answer or an empty file — is an
     INVALID ROUND, not a quiet no-op.** There was no third branch here until the audit
     of 2026-08-30, so a reply that ended without a verdict simply fell through: logged,
     uncounted, and the loop went round again learning nothing. Log it as
     `## Round <n> — INVALID (no verdict)` with the reply verbatim, read the stderr
     file, and STOP to tell the user. An empty verdict file on exit 0 is the documented
     auth/quota signature (see FALLBACK.md) — treat the FIRST one as a possible stumble
     worth one retry, and the second as terminal.
   - **Wrapper exit 3 is an INVALID ROUND as well** — whatever the verdict file says. It
     means no command of the reviewer succeeded: every command was refused (Windows
     without a sandbox backend, wrapper ≥ 2.4.0), could not start or was denied access
     (Store alias of pwsh, repo on a network share, wrapper ≥ 2.7.1), or the evidence is
     incomplete. Nothing shows the reviewer read anything; treat the verdict as written from
     the prompt alone. Log `## Round <n> — INVALID (exit 3, reviewer read nothing)` and do not count
     it as an approval.
   - **Wrapper exit 4 is an INVALID ROUND too** — not a review, whatever the verdict file
     says. The read-only sandbox was not applied to the answering turn (wrapper ≥ 2.7.0;
     the `#   applied:` header line says what ran instead) and the reviewer may have
     written files: check `git status`, log `## Round <n> — INVALID (exit 4, sandbox not
     read-only)`, do not count it as an approval.
3. If `ROUND >= MAX_ROUNDS` → break to Resolution (deadlock). `ROUND` still holds the
   number of the round just completed (it is set only in the copy block), so `>` would let
   one round past the cap. Only when `ROUND < MAX_ROUNDS` does the next round start, and
   only its copy block sets `ROUND` one higher.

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

### If Codex dies mid-loop (quota, credits, outage) — degrade, don't dead-end

Full protocol: [FALLBACK.md](../../FALLBACK.md). The short form:

- **Before round 1**, check the quota: `python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/codex_usage.py"` reads the remaining 5-hour/weekly windows and reset times from Codex's local session rollouts (no API call). Exit 1 → don't start; tell the user when Codex comes back.
- **Terminal-failure signals** mid-loop: 429/"usage limit"/401 in the stderr file, or an empty verdict file on exit 0 twice in a row (once = stumble, retry one time).
- **No blind retries.** Halt, state cause + reset time, and let the USER pick — never automatically, never silently:
  1. **Wait** — resume the same `$THREAD_ID` after the reset (session memory survives).
  2. **Switch** to a configured fallback reviewer: the **plugin** adapter in its attack-class mode (blocks after this list) — any OpenAI-compatible endpoint (LM Studio/Ollama local, OpenRouter, OpenAI, Gemini, Anthropic; profiles in `~/.claudex/fallback.env`, template `.env.example` — a repo `.env` is no longer read). It sees only plan+log text (read-only by construction), is judged by the same coverage checker as a Codex round (in this mode the complete closing block replaces the old round-1 minimum finding count), and binds the verdict to the plan's SHA256. It writes the round into `LOG_FILE` itself as `## Round <n> — <model> (via <reviewer>, fallback — plan-text only, no repo access)`, invalid attempts included — the approval is weaker than a repo-reading Codex round and the log says so in the heading. **`--append-log` is required**, and `--plan` takes this round's sent copy of the resolved `PLAN_FILE`, never a literal `PLAN.md`; both were once wrong here, which would have failed the escape hatch on its own argument check. A remote reviewer's host must additionally be released in `~/.claudex/allowed_egress.yaml` (`CLAUDEX_EGRESS_ALLOW`, `CLAUDEX_EGRESS_ALLOWLIST` and a repo `config/allowed_egress.yaml` can only narrow that release) — loopback profiles need nothing.
  3. **Skip** — Phase 2 ends without a verdict; log `## Review skipped — Codex quota exhausted (<window>, resets <time>), decided by <user>` and take the plan to sign-off marked **not cross-reviewed**. Same doctrine as `inspect=off`: skipping yes, silent skipping never.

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

Run the block above and then the `claudex-coverage-decision` block (above) in the same Bash call. The adapter checks
the answer itself, writes report **and** `effective decision: <DECISION>` into one log entry
and prints only `DECISION: <value>` on stdout; exit 5 = received but incomplete (`revise`),
exit 2/3 = no review, no switch to the next provider. On `revise` from an incomplete block
the log entry's status line lists **every** coverage reason; each goes into the next round
as a finding, exactly as the `REASON:` lines of a native round do.

### Resolution (you sign off — final gate)
- **APPROVED:** compare the live plan with the approved copy first (see *Before the sign-off* below), then present the final `PLAN_FILE`, a 3-bullet summary of what the loop improved, and the round count. **Optional cold-read before sign-off:** the APPROVED came from the thread that negotiated the plan for N rounds — right for checking prior findings, but it can anchor the closing verdict. Offer one extra pass from a FRESH read-only session (the cold-read prompt below, plan inlined, no access to the argument) as a cheap anchoring control — the same fresh-eyes mechanism Phase 3 already uses. Its verdict is advisory: a fresh REVISE doesn't reopen the loop, it goes to the user as a flagged disagreement — and it is logged like any round (`## Cold-read — fresh session` + critique verbatim + Claude's per-finding disposition), never only mentioned in the chat. Then ask: *"Interrogated + survived N rounds of Codex. Implement it now — Codex builds it (`/build`), Claude builds it, or stop here?"* Code only on a yes.
- **MAX_ROUNDS hit without APPROVED (deadlock):** do NOT fake convergence. List each unresolved point + Claude's counter-position; hand it to the user to break the tie. A flagged disagreement beats a false "approved." **If the user breaks the tie and decides to build, the build takes the same path as after APPROVED** — Phase 3, the post-build cross-inspection and the closing gate. A plan that ended in deadlock needs the gate more, not less.
- **Either outcome — write the gate anchor into `PLAN_FILE`.** Append this section as the plan's last one, verbatim apart from the two paths and the due point:

  ```markdown
  ## Closing gate (after the build)

  <!-- claudex-gate: pending; due-after: <last plan step> -->

  `pending` is the normal state while this plan is being built. The closing gate is due
  **after the step named above** — not before: it compares the finished work with the plan,
  so mid-build it can only answer `INCOMPLETE`. Whoever completes that step — this session
  or a later one — runs it before the work counts as done: the post-build cross-inspection
  and `/claudex-loop:code-review SPEC_FILE=<PLAN_FILE> LOG_FILE=<LOG_FILE> scope=dod,quality,security`.
  Afterwards change the marker's state word to `done` and leave the due point standing. If
  the gate cannot run (Codex quota out and no fallback, or the user declines), log
  `## Closing gate skipped — <reason>` in `LOG_FILE` and set the state word to `skipped`.
  Skipping is allowed; skipping silently is not. An interim review of a finished piece is
  fine, but it is not this gate and does not change the marker.
  ```

  **The due point is the plan's last step**, in the plan's own words and short — `Welle 4`,
  `step 5/5`, `Phase 3 rollout`; a plan without stages gets `due-after: build`. Name it to
  the user together with the sign-off question: it is part of what they approve, because it
  decides when the gate costs quota. Keep it a label — one line, at most six words and 60
  characters; plain ASCII letters (plus `äöüÄÖÜß`), digits, spaces and `._-/#` only — no
  other scripts, no quotes, no punctuation beyond those. The `gate_reminder` hook quotes it
  into the session's context, and since that text comes out of a repo file it refuses to
  echo anything longer or stranger; a due point it will not echo is treated as missing.

  **Why `pending` needed a due point (2026-09-21):** the marker said only *that* a gate was
  open, and the hook filled the gap with "the closing gate is owed … run it now" on the
  first commit of a staged build. In a consumer repo a session building wave 0 of 5 listed
  the gate as still missing — and asked for a DoD verdict on work nobody had started.

  **Why it lives in the plan and not only here:** measured 2026-09-18 across every log in the
  largest user repo — the gate had never run once. Every recent run ended at `MAX_ROUNDS`,
  that branch had no path to the gate, and the build happened days later in a session that
  never loaded this skill. The plan travels to that session; this text does not. The
  plugin's `gate_reminder` hook reads the marker at `git commit` and reminds — it never
  blocks, because the gate costs quota and quota runs out.
- **Either outcome, close with the residual risk: which files no round ever opened.** An `APPROVED` verdict covers the surface that was actually read, and rounds tend to keep re-reading the files the plan names. Diff the set of files opened across all rounds against the files touching the same shared state, and report the remainder as **unreviewed** rather than sound. ([upstream PR #12](https://github.com/chaseai-yt/claudex-loop/pull/12))

#### Before the sign-off: compare, and the optional cold-read

```bash
# The approval holds for the copy that was sent, not for whatever the file says now.
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
python -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$PLAN_RUN_DIR/plan-sent-r$ROUND.md"
cmp -s -- "$PLAN_FILE" "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" || echo "plan changed since the approving round"
```

Show the SHA-256. If it prints "plan changed since the approving round", say so at the
gate: the approval does not carry over automatically.

**Cold-read prompt** (fresh session, no thread to resume):

> You are an adversarial reviewer for an implementation plan and you see it for the first time: no earlier round, no negotiation history. Be skeptical and specific. The plan is inlined below in full; review THAT text, and read any repo files you need for context (you are read-only). For each flaw give a one-line fix.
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
> Do NOT modify any files.
>
> `=== BEGIN PLAN (<PLAN_FILE>, sha256 <hash>) ===` … `=== END PLAN ===`

Write this prompt **yourself** into `$PLAN_RUN_DIR/cold-read-prompt.txt`, and inline the
text of `$PLAN_RUN_DIR/plan-sent-r$ROUND.md` with `ROUND` = the approving round -- the
approving round's sent copy, the same file the check below gets, with the SHA-256 the
compare block printed. Never inline the live `PLAN_FILE`: if it changed after the approval,
the cold-read would review one text and be checked against another. The launch block is a
new shell: start it with `PLAN_RUN_DIR`, `ROUND` and the round-1 `MODEL` and `EFFORT`. It
refuses when any of them is unset or the prompt does not contain that copy:

```bash
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to the number of the approving round}"
: "${MODEL:?set MODEL to the model= value of claudex_roles.py --spec plan-review, as in round 1}"
: "${EFFORT:?set EFFORT to the effort= value of claudex_roles.py --spec plan-review, as in round 1}"
python -I -c 'import sys; r = lambda p: open(p, "rb").read().replace(b"\r\n", b"\n"); s = r(sys.argv[1]); sys.exit(0 if s.strip() and s in r(sys.argv[2]) else 1)' "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" "$PLAN_RUN_DIR/cold-read-prompt.txt" || { echo "cold-read not run: the prompt does not inline plan-sent-r$ROUND.md"; exit 2; }
python tools/codex_ro.py --expect-workdir "$TARGET" --model "$MODEL" --effort "$EFFORT" \
  --prompt-file "$PLAN_RUN_DIR/cold-read-prompt.txt" \
  --out-file "$PLAN_RUN_DIR/cold-read-verdict.txt" \
  --err-file "$PLAN_RUN_DIR/cold-read-stderr.txt"
```

Wrapper exit 3 (blind) or exit 4 (the read-only sandbox was not applied — `#   applied:`
line; check `git status`) is an invalid cold-read, whatever it says. The cold-read has no
fallback reviewer: when Codex cannot run it, report "cold-read not run" (it is optional
and advisory, never an approval). After exit 0 its answer
goes through the same check, against the approved copy, and the
`claudex-coverage-decision` block, in one new Bash call started with `PLAN_RUN_DIR=<path>`,
`ROUND=<n>` of the approving round and `WRAPPER_EXIT=<code>` of the cold-read wrapper call;
the check refuses without any of them and stops before the checker on an exit other than 0:

```bash
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to the number of the approving round}"
: "${WRAPPER_EXIT:?set WRAPPER_EXIT to the exit code the wrapper call of this answer returned}"
if [ "$WRAPPER_EXIT" != 0 ]; then
  echo "wrapper exit $WRAPPER_EXIT: no plan verdict, log the cold-read INVALID" >&2; exit 2
fi
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" check --mode plan \
  --answer "$PLAN_RUN_DIR/cold-read-verdict.txt" --plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" \
  > "$PLAN_RUN_DIR/check-cold-read.txt"
DECISION_EXIT=$?
DECISION_SOURCE=check
DECISION_OUT="$PLAN_RUN_DIR/check-cold-read.txt"
```

Its `DECISION` is advisory: `revise` (an incomplete block included) goes to the user as a
flagged disagreement, `no-review` is logged as an invalid cold-read; neither reopens the loop.

### PHASE 3 (optional) — BUILD (Codex ↔ Claude, roles flipped)

If the user picks Codex: invoke the `build` skill with `SPEC_FILE=PLAN.md` and the same `LOG_FILE` — it appends `## Act 3 — Build` to the log, so one artifact tells the whole story (reconned → interrogated → reviewed → built → verified). Roles flip: Codex writes the code with full access, Claude reviews the diff and runs the proof through `sandbox_run.py`. If the user picks Claude, implement directly as usual — then run the **post-build cross-inspection** (below).

### Post-build cross-inspection (default on every Claude-built path)

The doctrine is *whoever made the thing never checks the thing* — that applies to Claude's code too. After Claude implements and the proof gates pass. **The proof gate for a Claude build runs through the sandbox runner, never on the host** (B1): stage your paths, pin `git write-tree`, then `python -I "${CLAUDE_PLUGIN_ROOT}/scripts/sandbox_run.py" --repo . --scratch "$SCRATCH_DIR" --tree "$INSPECTED_TREE" --image python-test [--deps <hashed requirements file>] -- <the plan's proof command>`. The gate passes only on `COMMAND_STATUS=exited` with `COMMAND_EXIT=0`; log `MANIFEST_SHA256=` with the tree id. **Dependencies (B1.5):** when the repository has a fully hashed requirements file the proof needs (every line `name==version --hash=sha256:...`, no markers, no options), add `--deps <its path in the pinned tree>` (repeatable, at most 4) and use the **same** `--deps` on the gate and on every fix rerun; log `REQUIREMENTS_SHA256=` next to `MANIFEST_SHA256=`. `COMMAND_STATUS=deps_failed` is a failure, never a pass, reported as a dependency problem and not as a test result. Unhashed or marker-bearing requirements are not run: report "dependencies outside the image - the requirements are not hashed (B1.5)" with the hint `uv pip compile --generate-hashes --python-version 3.13 --python-platform x86_64-manylinux_2_28` (output that still carries markers is refused too), never a host run. Honest limit: the closure check proves only what the metadata declares; a test that skips on a missing optional import still passes. Runner exit `2` (refused) or `5` (infrastructure) is not a test result, and there is no host fallback: with Docker or the image missing the gate is refused and the human may run the proof themselves. Re-run it on the new tree after every accepted fix.

0. **Pin what is inspected — the index, not the working tree** (upstream [#18](https://github.com/chaseai-yt/claudex-loop/pull/18)). The commit takes the index; content staged there can differ from the working tree the inspector saw, and then the commit carries bytes nobody inspected. So, before launching:
   - stage **your own** changed paths explicitly (`git add <path> …` — never `-A`, parallel sessions), then `git diff --name-only -- <those paths>` must print nothing: an unstaged edit left over means a divergent index — stage it or revert it, never inspect around it;
   - record the staged tree: `git write-tree` → `INSPECTED_TREE`, in `LOG_FILE` under `## Post-build inspection`;
   - the change the inspector gets is `git diff --cached <base>` — the staged state, exactly what will be committed.

   **Again before the commit** (and after every accepted fix, which re-stages): `git diff --name-only -- <paths>` empty, and `python "${CLAUDE_PLUGIN_ROOT}/scripts/tree_check.py" --tree "$INSPECTED_TREE" --log "$LOG_FILE" --spec "$PLAN_FILE"` exits 0 — the index equals the `INSPECTED_TREE` of the last inspection round except that the log grew and the plan's `claudex-gate:` line changed (the closing gate writes both). Anything else changed after the last inspection: reinspect (within `MAX_INSPECTION_ROUNDS`) or show it at the human gate as uninspected — never commit it as inspected.
1. Launch a **fresh read-only Codex session** through the wrapper (`claudex_roles.py --spec code-review` for model and effort; NEW thread — not the Phase 2 thread; the reviewer should see the code cold, not through its own plan critiques). Give it: `PLAN.md`, the base commit, the builder's identity and the staged diff from step 0, inlined. Its prompt is the inspection prompt below — **not** the plan-review prompt, which judges a plan, not a change (upstream [#39](https://github.com/chaseai-yt/claudex-loop/pull/39)). No verdict line needed; this is advisory review, not a gate loop.

   > You are the independent code inspector; <builder> built these changes and you did not. You are read-only. Compare the implementation in the diff below against the plan's acceptance criteria and its `## Verification` section, item by item, and say which criterion each finding breaks. Open every added or changed file in full, not only the diff hunks. Find correctness, security, edge-case and spec-fidelity defects, behaviour changes the plan did not ask for, and tests whose assertions merely confirm the implementation instead of the requirement — a test that would still pass if the code were wrong is a finding. Trace the callers of every changed function. Verify every guarantee asserted in a new or changed comment against the code beneath it. Findings numbered, each anchored to file:line with a one-line fix; nothing outside the change's scope. Name the files you did not open.
2. Claude arbitrates each finding: accept (fix it, rerun affected tests through `sandbox_run.py` with the same `--deps` on the re-pinned tree) or reject *with a logged reason*. Cap at `MAX_INSPECTION_ROUNDS=2` (initial review + one reinspection after accepted fixes). **When accepting a finding changes what the build must do** (not just how it does it), edit `PLAN.md` to match in the same pass, with the same whole-plan search as a Phase 2 revision — the reinspection and the closing gate judge the build against that file, and a note in the log or in the inspector's prompt does not reach them. Log each such edit as `post-approval plan change` and list it at the human gate as its own line item: the Phase 2 approval covered the old text, not this one.
3. Append to `LOG_FILE` under `## Post-build inspection`: findings verbatim, Claude's dispositions, rounds used. Present the summary alongside the final diff at the human gate — and the summary's content is a contract, not a vibe: **every REJECTED finding from any inspection round appears as its own line item at the gate, with Claude's one-line rationale.** The findings the human most needs to audit are exactly the ones Claude overruled; an aggregate ("23 findings, 19 fixed") hides them at the one moment a human is looking. Accepted-and-fixed findings may be summarized in aggregate.

Opt-out: `inspect=off` at invocation or the user declining at Resolution. Skipping silently is not allowed — the log must show either the inspection or the explicit opt-out. (Cost: one ~2-5 min Codex invocation at the end of the build; forgetting to ask for review is exactly the failure mode this default exists to prevent.)

### Closing gate — acceptance review (`code-review`), default on

After the cross-inspection (whichever model built), run the **`code-review`** skill as the acceptance gate: a fresh read-only Codex session judges the finished work on `dod` (everything implemented, Definition of Done met), `quality` (readability, clean code, documentation) and `security` — each with its own verdict line, findings arbitrated by Claude, appended to the same `LOG_FILE`. Invoke with `SPEC_FILE=<PLAN_FILE>`, the same `LOG_FILE` and `scope=dod,quality,security` (add `docs,tests` when behaviour changed).

**Default on, never a blocker.** It runs unless the user opts out for this run, or it cannot run: check `python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/codex_usage.py"` first; with the quota out, the user picks wait / fallback reviewer / skip ([FALLBACK.md](../../FALLBACK.md)). A skip is logged as `## Closing gate skipped — <reason>` and the plan's marker set to `claudex-gate: skipped`; after a run it is set to `claudex-gate: done`. What is not allowed is ending the build without either. (Until 2026-09-18 this said "offer it, don't force it" — and across every recorded run it was never offered once.)

**One exception: a change that faces the network.** If the built diff touches routes, authentication, sessions, webhooks, `ports:`, proxy/tunnel or DNS config, `code-review` is **required** before the human gate, and its exposure pass runs with it — a separate session on the `exposure-review` role (own model and effort, `python "${CLAUDE_PLUGIN_ROOT}/scripts/claudex_roles.py" --spec exposure-review`) that judges only the exposed components with verdict `EXPOSURE: SAFE/UNSAFE`. `UNSAFE` blocks the commit. Say at the gate whether the pass ran; an exposed change without it is presented as *not reviewed*, not as done.

---

## Hard rules
- Phases run in order: 0 → 1 → 2. Don't write `PLAN.md` until the interrogation has actually resolved the decision map with the user (or they invoked the escape hatch).
- The assumptions ledger is presented ONCE as a batch — never drip assumptions as individual questions.
- Codex is read-only EVERY round — `-s read-only` first call, `-c sandbox_mode="read-only"` on every resume (resume has no `-s`). It never writes.
- The loop ALWAYS terminates at `MAX_ROUNDS`.
- Claude is final arbiter on every REVISE — incorporate good critiques, reject bad ones *with a logged reason*. Don't cave to everything (defeats the cross-model check) and don't ignore it (defeats the point).
- Code only after the user's final sign-off.
- **Every resolved plan carries the gate anchor** (`claudex-gate: pending; due-after: <last plan step>` + the closing-gate section, see Resolution), and a finished build flips its state word to `done` or `skipped` — never leaves it pending. `pending` *before* the due point is the normal state, not a debt: the gate is due after the last step, and running it earlier buys a foregone `INCOMPLETE`.
- `LOG_FILE` is the deliverable — keep the whole argument. **Findings ledger rule:** every reviewer output — Phase 2 rounds, a fallback round (valid or an INVALID attempt, labeled as such), an optional cold-read, the post-build inspection, any recheck, and every `code-review` pass — is appended to `LOG_FILE` **verbatim, at the moment it arrives**, followed by Claude's per-finding disposition (accepted → what changed / rejected → why). Nothing about a review lives only in the chat transcript; if it isn't in the log, it didn't happen. The plugin adapter's `--append-log <LOG_FILE>` does this mechanically for fallback rounds.
- `CONTEXT.md` stays a glossary only — never implementation details.

## What NOT to do
- Don't invoke this skill just to review pre-existing code — that's `/codex:review`. (Code built BY this skill does get reviewed — that's the post-build cross-inspection, and it's on by default.)
- Don't pin a `-codex` model variant on ChatGPT-account auth — it 400s.
- Don't let Codex edit files. Read-only, always.
- Don't skip Phase 1 — the interrogation is half the value.
- Don't ask questions the recon already answered, and don't ask a load-bearing-format question whose "if we guess wrong" is weak — demote it to the cosmetic batch.
- Don't turn Phase 0 into a research project on a medium-stakes task — the research gate exists so the user picks the depth; don't launch the deep-research workflow without an approved prompt.
