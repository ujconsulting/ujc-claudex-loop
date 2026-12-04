# Fallback reviewers — the loop must not dead-end when Codex does

Fixes [#7](https://github.com/chaseai-yt/claudex-loop/issues/7). If Codex hits
its usage limit mid-loop (5-hour or weekly window of the ChatGPT subscription),
runs out of credits, or the service is down, the rounds already spent must not
be wasted and the plan must not sit stranded. This protocol gives the loop
three exits — **wait, switch, or skip** — and hard rules for each.

Two rules hold regardless of which exit is taken (from the discussion in #7):

- **A switch is never automatic, and never silent.** A stumble is not an
  outage: transient failures (network, timeout, unparseable reply) get one
  retry. Only a confirmed terminal failure — real quota exhaustion, or the
  same failure twice in a row — puts the choice to the user, and the user
  chooses.
- **Switching costs something, and the user is told before choosing.** The
  fallback reviewer only sees the plan text (and the log), not the repo. Its
  approval is weaker than one from a reviewer that read the code, and the log
  says so.

## Detecting exhaustion (why stderr must go to a file)

Codex stderr goes to a file, never to `/dev/null`. A quota or auth failure can
present as *exit 0, a valid `thread_id`, and an empty verdict file* — the actual
error (429, "usage limit", 401) appears **only on stderr**. Every Codex call goes
through the read-only wrapper (rule 1 in `CLAUDE.md`), which takes the stderr file
as an argument; its answer then goes through the coverage check:

```bash
# PLAN_RUN_DIR is the folder the plan-review mktemp block printed; ROUND is set only in
# the skill's copy block, never invented here.
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
python tools/codex_ro.py --expect-workdir "$TARGET" --model "$MODEL" --effort "$EFFORT" \
  --prompt-file "$PLAN_RUN_DIR/review-prompt-r$ROUND.txt" \
  --out-file "$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt" \
  --err-file "$PLAN_RUN_DIR/codex-stderr-r$ROUND.txt"
WRAPPER_EXIT=$?
# Only a wrapper exit 0 is an answer to check; 3 (blind) and 4 (sandbox not applied)
# are no review whatever the file says, 1/124 and an empty file are failures.
if [ "$WRAPPER_EXIT" = 0 ]; then
  python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" check --mode plan \
    --answer "$PLAN_RUN_DIR/codex-verdict-r$ROUND.txt" --plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" \
    > "$PLAN_RUN_DIR/check-r$ROUND.txt"
  CHECK_EXIT=$?
else
  CHECK_EXIT=$WRAPPER_EXIT   # 3 / 4 stay visible: no review took place
fi
exit "$CHECK_EXIT"
```

Terminal-failure signals, any one of which triggers the protocol:

- stderr contains `429`, `usage limit`, `quota`, or an auth error (`401`);
- the verdict file is empty on exit 0 **twice in a row** (one empty file is a
  stumble — retry once first);
- `codex_usage.py` (the plugin's copy, below) reports a window at/over its threshold.

## Knowing when Codex comes back (no API call needed)

Codex CLI writes a `rate_limits` snapshot into its local session rollouts
(`~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`) after every turn: 5-hour and
weekly window, each with `used_percent` and `resets_at`, plus credit balance.

```bash
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/codex_usage.py"           # human-readable; exit 1 at >= 95 % used
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/codex_usage.py" --json    # raw snapshot
```

Always the plugin's copy, started isolated (`-I -B`): since 2.10.0 no skill creates or
starts a `tools/codex_usage.py` in the repository under review.

Run it before round 1 (don't start a loop that cannot finish) and after any
suspected exhaustion (tell the user *when* the reviewer returns, not just that
it is gone).

## The three exits (user chooses — present all three with the reset time)

1. **Wait.** The reset time is known. Afterwards the wrapper's `--resume "$THREAD_ID"`
   continues with full session memory. If the thread is gone, start a fresh
   session and inline the review log so far into the prompt.
2. **Switch to a configured fallback reviewer.** See below. Rounds continue
   counting; the log labels every fallback round.
3. **Skip the review.** Phase 2 ends without a verdict. The log gets an
   explicit entry — `## Review skipped — Codex quota exhausted (<window>,
   resets <time>), decided by <user>, <date>` — and the plan goes to the human
   sign-off gate marked **not cross-reviewed**. Same doctrine as `inspect=off`:
   skipping is allowed, silent skipping never.

## The fallback adapter

One script covers every provider, because they all speak the OpenAI
chat-completions dialect: LM Studio, Ollama (both local — nothing leaves the
machine), OpenRouter, OpenAI, Google Gemini and Anthropic (via their
OpenAI-compatibility endpoints). Reviewers are named profiles in
`~/.claudex/fallback.env` (see [Where the configuration lives](#where-the-configuration-lives-210)
and the template [.env.example](./.env.example)).

Every mode except `--list` needs `--review-root "$TARGET"` and must run **in** that
directory (`env -C "$TARGET"`): the adapter refuses with exit 2 when its working directory
is not exactly the named root (same rule as the wrapper's `--expect-workdir`). The review
root decides the read and write roots and where narrowing files are looked for.

```bash
ADAPTER="${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"   # plan and exposure rounds: always this file
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" adapter-check --repo "$TARGET" || ADAPTER=
[ -n "$ADAPTER" ] || { echo "fallback disabled: confirm the adapter switch first"; exit 2; }
python -I -B "$ADAPTER" --list                    # what is configured (no review root needed)
env -C "$TARGET" python -I -B "$ADAPTER" --review-root "$TARGET" --check   # preflight all of it
```

Then run **exactly one** of the two review calls per attempt — both write the same
`--out` and append to the same log, so running both makes two review rounds out of one.
**Either** one profile (the first configured one):

```bash
ADAPTER="${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"   # plan and exposure rounds: always this file
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" adapter-check --repo "$TARGET" || ADAPTER=
[ -n "$ADAPTER" ] || { echo "fallback disabled: confirm the adapter switch first"; exit 2; }
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
: "${LOG_FILE:?set LOG_FILE to the review log the round is appended to}"
: "${SCRATCH_DIR:?set SCRATCH_DIR to the scratchpad PLAN_RUN_DIR was created in}"
env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "$ADAPTER" --attack-classes plan \
    --review-root "$TARGET" --plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" --log "$LOG_FILE" \
    --round "$ROUND" --append-log "$LOG_FILE" \
    --out "$PLAN_RUN_DIR/fallback-verdict-r$ROUND.txt"
```

**or** the whole chain (the next profile takes over when one fails):

```bash
ADAPTER="${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"   # plan and exposure rounds: always this file
python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" adapter-check --repo "$TARGET" || ADAPTER=
[ -n "$ADAPTER" ] || { echo "fallback disabled: confirm the adapter switch first"; exit 2; }
: "${PLAN_RUN_DIR:?set PLAN_RUN_DIR to the path the mktemp block printed}"
: "${ROUND:?set ROUND to this round number: ROUND=1, then one higher per round}"
: "${LOG_FILE:?set LOG_FILE to the review log the round is appended to}"
: "${SCRATCH_DIR:?set SCRATCH_DIR to the scratchpad PLAN_RUN_DIR was created in}"
env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "$ADAPTER" --chain --attack-classes plan \
    --review-root "$TARGET" --plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md" --log "$LOG_FILE" \
    --round "$ROUND" --append-log "$LOG_FILE" \
    --out "$PLAN_RUN_DIR/fallback-verdict-r$ROUND.txt"
```

With `env -C` a relative `LOG_FILE` is read from the review root. `--append-log` must name
the review ledger: a file whose name ends in `log.md`, never `AGENTS.md`, `CLAUDE.md`,
`CHANGELOG.md`, a `README*`, a `SKILL.md` or anything below `skills/`, `agents/`, `hooks/`,
`.claude/`, `.codex/`. `--out` must lie in the scratch (below). `env -C` is GNU `env`
(coreutils 8.28 or later; Git Bash ships it). Stock macOS `env` may not know `-C` — test with
`env -C / true`, and see `docs/betrieb.md` section 5 for the coreutils fix.

**Plan and exposure rounds run only the plugin adapter** (`${CLAUDE_PLUGIN_ROOT}/scripts/
fallback_review.py`, `python -I -B`), never a copy in the repo under review: a
`tools/fallback_review.py` there may be part of the reviewed code, and even a `--list`
would start it on the host. Before the call, `attack_classes.py adapter-check --repo
"$TARGET"` looks at the two former paths (`tools/` and `scripts/fallback_review.py`)
without running them; a copy that is neither the plugin's current adapter nor a released
one (`config/fallback_adapter_releases.txt`, CRLF counted as LF) blocks the fallback until
the user confirms the switch with `fallback_adapter_switch_ok: <repo realpath>` in
`~/.claude/claudex.yaml`. The value must be fully qualified (on Windows with drive or UNC
share; `\bin` is refused) and is compared as written with the path that `adapter-check`
prints in its `REASON: confirm with ...` line: it is not resolved, so a junction or symlink
alias confirms nothing. On a network drive that path can be the UNC form. The DoD, docs
and tests gates of `code-review` and `docs-backfill` call the plugin adapter
(`python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"`) directly; no mode starts
a repo copy any more, and `setup` no longer creates one (2.10.0).

With no profiles configured the script refuses with a clear message — the
loop then only has *wait* and *skip*, exactly today's behavior. Backward
compatible by default. When a `.env` exists in the working directory, the message adds
that it is no longer read.

## Where the configuration lives (2.10)

The threat model since 2.10.0: your user account, its profile and the process environment
are trusted; the repository under review, and every text the agent reads from it, is not.
So nothing in the repository may decide which reviewer gets the plan, or where it goes.

| What | Where | Notes |
|---|---|---|
| Reviewer profiles | `~/.claudex/fallback.env` only | Template: [.env.example](./.env.example). A repo or working-directory `.env` is never opened; `CLAUDEX_REVIEWERS` / `CLAUDEX_REVIEWER_*` in the process environment are ignored with a `NOTE:` |
| API keys | process environment only | Named by `CLAUDEX_REVIEWER_<NAME>_API_KEY_ENV`; an inline `..._API_KEY` **stops the run** |
| Release of a remote host | `~/.claudex/allowed_egress.yaml` only | Without it every remote host is refused; verified loopback needs no entry |
| Narrowing | `CLAUDEX_EGRESS_ALLOW`, `CLAUDEX_EGRESS_ALLOWLIST`, every `config/allowed_egress.yaml` from the review root up to the filesystem root | Can only remove hosts and schemes, never add one |
| Minimum findings (legacy modes) | `CLAUDEX_FALLBACK_MIN_FINDINGS`, `--min-findings` | Floor 3; both can only raise it |

**`fallback.env`.** One `KEY=VALUE` per line, whole-line comments with `#` (a comment after
a value becomes part of the value). Accepted keys: `CLAUDEX_REVIEWERS` and
`CLAUDEX_REVIEWER_<NAME>_<FIELD>` with `BASE_URL`, `MODEL`, `TEMPERATURE`, `MAX_TOKENS`,
`TIMEOUT`, `AUTOLOAD`, `CONTEXT`, `API_KEY_ENV`, `LOCAL_ONLY`; other lines are skipped with a
`NOTE:` naming line and key, never the value. `BASE_URL` must not carry user info
(`user:pass@`), a query or a fragment. `--reviewer <name>` only accepts a name listed in
`CLAUDEX_REVIEWERS`: a profile that is defined but not in the chain cannot be picked.

**`allowed_egress.yaml`.** The adapter reads it with its own strict parser (stdlib only —
**PyYAML is not needed**; under the plugin's `python -I` a user-site PyYAML was never
visible anyway), in exactly this form:

```yaml
version: 1
hosts:
  - host: openrouter.ai
    schemes: [https]
    why: Fallback reviewer. Everything sent there leaves the house.
```

Entries at two spaces under `hosts:`, their keys at four, `schemes` a one-line list of
`http`/`https` (default `[https]`), `why` optional, values plain or in `'...'`/`"..."`
without escapes, blank lines and whole-line comments allowed. Refused with file and line
number (never the content): tabs, any other indentation, a comment after a value, flow
mappings, anchors, aliases, tags, `---`, block scalars, unknown or duplicate keys, a host
listed twice, `version` other than `1`, an empty `hosts`. Host matching is exact — no
wildcards, no suffixes. Plain `http` still reaches verified loopback only, whatever a list
says. `CLAUDEX_EGRESS_ALLOWLIST` names a file in the same format; a narrowing file that is
named or present but unreadable means nothing is sent. Egress is checked again right before
the request, so a host removed between preflight and send ends that reviewer.

**Policy files are read safely.** Both files in `~/.claudex/` and every narrowing file go
through one bounded reader: no link, junction or reparse point on the way, a regular file
(no FIFO, no device), at most 64 KiB, strict UTF-8 (a BOM is tolerated).

**Secret scan before every send.** The adapter scans exactly what the request would carry
(system prompt, plan or package, log) with gitleaks and the plugin's rules
(`config/gitleaks.toml`, findings redacted). No gitleaks on a trusted `PATH` entry, a
timeout, an unreadable report or a finding means **nothing is sent** (single review: exit 2;
`--chain`: that profile is skipped with its reason); the message names rule, input and line,
never the value. The scan applies to loopback too, because a local service can forward. The
one waiver: `CLAUDEX_REVIEWER_<NAME>_LOCAL_ONLY=1` in `fallback.env` **and** a verified
loopback endpoint — your statement that this service forwards nothing. So gitleaks is a
prerequisite for every remote reviewer.

**`lms` for `AUTOLOAD`** is started only by an absolute path from a trusted `PATH` entry
(fully qualified, not `.`, not the working directory or the repo, on Windows only
`lms.exe`).

**Read and write roots.** The adapter reads `--plan`, `--log` and `--system-file` only below
the review root, its `<root>/.claudex-tmp/` or a checked `CLAUDEX_SCRATCH_DIR` (absolute,
existing, inside the review root or strictly below the temp dir, on POSIX also private), with
no link below the root, and refuses a file with more than one hard link. `--out` must lie in
`<root>/.claudex-tmp/` or that scratch dir, never elsewhere in the repo. An input may not be
an output (only `--log` = `--append-log` is allowed), and the names `allowed_egress.yaml` and
`fallback.env` are refused as targets anywhere. All of this is checked before any lock,
delete or write.

**Preflight (`--check`).** Before burning a round, every provider is probed:
local endpoints (LM Studio/Ollama) only need to be reachable; remote
providers get an auth-validity probe, and **OpenRouter — the only listed
provider with a real balance API — reports remaining credits** (`GET
/credits`). OpenAI, Gemini and Anthropic expose no balance endpoint: there,
exhaustion only shows up as HTTP 402/429 on use, which the chain treats as
terminal for that provider.

**Chain (`--chain`).** The order in `CLAUDEX_REVIEWERS` is a fallback chain:
the script preflights each provider in turn, uses the first viable one, and
moves on when one turns out to be dead, out of credits, or quota-limited
mid-call (terminal: 401/402/403/404/429; transient failures get one retry
first). This does not contradict "never automatic": the user configured the
chain order — that IS the consent — and every skip is printed with its
reason, so the log shows exactly which reviewer ran and which were passed
over and why. If the whole chain fails, the remaining options are *wait* and
*skip*, as above.

Properties, deliberately different from the Codex path:

- **Read-only by construction.** The model gets no file or tool access; the
  plan and the log are inlined into the prompt. #7 demonstrated that a
  vendor's documented "read-only mode" can still write into the repo — so the
  fallback does not have a sandbox to escape in the first place. The price:
  the reviewer cannot open repo files, and its approval is weaker (say so in
  the log).
- **No session memory.** The API is stateless; later rounds pass the log via
  `--log`, which replaces the resumed-session memory Codex had.
- **Anti-rubber-stamping.** #7's second finding: a local model returned a bare
  `VERDICT: APPROVED` — 17 bytes, zero findings — on a plan another reviewer
  found 42 problems in, and it passed every naive check. In the **legacy modes**
  (DoD, docs, a plan prompt without the attack-class questions) a reply without a
  valid verdict line, or a round-1 APPROVED with fewer than `--min-findings`
  (default 3) numbered findings, exits 3 = **invalid review**, never recorded as a
  round. Since 2.10.0 the minimum can only be raised: `CLAUDEX_FALLBACK_MIN_FINDINGS`
  (process environment) must be an integer of at least 3, and `--min-findings` below that
  value is a usage error (exit 2). In the **attack-class modes** (`--attack-classes plan|exposure`) the
  complete closing block replaces the minimum count (see below).
- **Plan-hash binding.** The SHA256 of the plan is stamped into the verdict
  header and printed with the verdict. An approval is valid for exactly that
  plan state; any later edit self-demotes it — re-review instead of keeping
  the tick.

**Not a quota failure:** wrapper exit 3 (blind) and exit 4 (sandbox not read-only; the
reviewer may have written files, see the `#   applied:` header line and `git status`) are
INVALID ROUNDS, not auth/quota signatures — do not wait, resume or switch reviewers on
them; fix the cause and rerun. (The adapter's own exit 3 above is a different code.)
The wrapper's rule, in three cases (2.7.1): **accepted** when at least one reviewer command
succeeded, or when none was attempted, nothing refused and the evidence is complete;
**accepted with a warning** when commands were attempted and all failed in an ordinary way
(a search without a hit); **exit 3** when nothing succeeded and a command was refused, could
not start or was denied (stream or a Codex router error record in stderr), a command could not
be classified, or the evidence is incomplete. A success is a heuristic, not proof that the repository was read.

**Output locks (2.8.2).** `fallback_review.py` takes part in the wrapper's lock namespace: before
it deletes `--out`, it creates `<out>.claudex-lock` and `<append-log>.claudex-lock` exclusively
(the same names `codex_ro.py` uses) and holds them until the verdict is published and the round
appended. A lock held by another fallback run or by the wrapper means exit 2 with nothing deleted
or written; a lock left behind by a crash is reported and removed by hand only. The reply is
staged in a unique `<out>.<random>.claudex-part`, fsynced and moved into place. Refused with
exit 2 before anything is touched: `--out` and `--append-log` naming the same file, a name ending
in `.claudex-lock` or `.claudex-part`, an ambiguous Windows spelling of the file name (trailing dot
or space, `:`, an 8.3 alias like `VERDIC~1`, control characters -- on every OS), a symlink or
reparse point, an existing output with more than one hard link, an output whose metadata cannot be
read. The round is appended through a handle that is validated after opening (regular file, one
link, no reparse point), and the append lands only in the file that was checked (identity compared via lstat/fstat). A link or reparse point visible before opening, a file with a different identity, or a non-regular log (e.g. a FIFO) means exit 2 and no append; the existing log is opened non-blocking on POSIX so a swapped-in FIFO cannot hang the run. The holder text of a foreign lock is shown on POSIX only (at most 200 bytes,
regular single-link file, no link followed), never on Windows.

## The answer contract of the attack-class modes (plan T29a)

`--attack-classes plan` uses the built-in plan prompt with the attack-class questions;
`--attack-classes exposure` takes the exposure prompt as `--system-file`. Either way the
reply ends in a closing block, contiguous lines and nothing after them:

```text
F1 [HIGH] <finding head>              (anywhere above; one id per finding)
AC1: <status> — <evidence>            (AC1 .. AC10 in this order; status: finding F<n>,
...                                    checked, n/a, and in plan mode gap)
AC10: <status> — <evidence>
Checked: <items>, n/a: <items>        (exposure only)
EXPOSURE: SAFE|UNSAFE   or   VERDICT: APPROVED|REVISE
```

A plan whose table marks every class `no` may be answered with the single line
`AC1-AC10: n/a — <reason>`. The adapter checks the reply with the same checker and
decision table as `attack_classes.py check`:

- **Complete** → exit 0, `DECISION: accept` or `revise` (exposure: `accept`, or
  `unsafe` when the reply heads a CRITICAL/HIGH finding or says `UNSAFE`).
- **Incomplete** — a class missing, doubled or out of order, a status not allowed, evidence
  under 12 characters, more than one verdict line, `SAFE` with a CRITICAL/HIGH head,
  `APPROVED` with a `gap` or any finding head, a plan table that is missing or malformed, a
  `yes` row without its `[AC<n>]` test in `## Verification` → **exit 5**, logged as an
  INVALID ATTEMPT, the answer file kept. There is **no switch to the next provider**: the
  reply arrived, it is the format that failed. `DECISION:` then says `revise` (plan),
  `rerun` (exposure, first attempt), `no-review` (exposure, `--attempt 2`) or `unsafe`.
- Exit 2 (profile, preflight, transport, a malformed response envelope) and exit 3 keep their
  meaning: no review. A usage error in these modes (unknown option, `--attempt` other than 1
  or 2) also ends in `DECISION: no-review` and exit 2, before any provider is contacted.
- The verdict and the finding heads are also checked on the raw reply, `<think>` spans and a
  separate reasoning field included: a second verdict line, a finding head that only appears
  there, or an UNSAFE signal there against a visible `SAFE` makes the block incomplete
  (exit 5; exposure then logs `RESULT: UNSAFE`).
- Plan and sent copies are read only below an allowed root (see
  [Where the configuration lives](#where-the-configuration-lives-210)), no link below that
  root is followed (a `.claudex-tmp` that is itself a link is refused), and a hard-linked
  input is refused.

In these modes stdout carries **exactly one line**, `DECISION: <value>`, written last;
every diagnostic — provider errors with their HTTP bodies included — goes to stderr. The
log entry of the attempt carries the report **and** `effective decision: <value>`, written
together under the log lock; the skill appends nothing. The decision is metadata written
before the report, and the report follows quoted line by line (`> `), so no line of it can
pose as the decision or as a new round heading. The skills turn that line into
their decision with one shared block (`claudex-coverage-decision`): `accept` only on exit
0, `revise`/`rerun`/`unsafe` on exit 0 or 5, everything else `no-review`.

## Other gates reuse the same machinery

The adapter is not plan-review-specific: `--system-file` swaps in any gate's
own prompt, and `--require-verdicts "NAME:PASSVAL|OTHERVAL,..."` swaps in that
gate's verdict grammar (every named line must appear — missing means invalid,
exit 3; the first value of each entry counts as passing for the rubber-stamp
gate). The `code-review` acceptance gate uses exactly this to run its
DoD/quality/security verdicts over the fallback chain — see its SKILL.md.

## Log labeling (mandatory)

Every fallback round is recorded as:

```markdown
## Round <n> — <model> (via <reviewer>, fallback — plan-text only, no repo access)
```

An exposure round (`--attack-classes exposure`) sends more than plan text, and its heading
says so:

```markdown
## Round <n> — <model> (via <reviewer>, fallback — exposure input only (exposed files, deployment config, diff), no repo access)
```

The plugin adapter's `--append-log <LOG_FILE>` (in the review calls above) writes exactly this entry
(header, status line with the plan hash, full critique) the moment the reply
arrives — including **INVALID attempts**, labeled `INVALID ATTEMPT, does not
count as a round`. **`--append-log` is required for a review run**: the flag was
optional until 2026-08-30, so a rule stated as mandatory here held only for
whoever remembered to pass it, and the heading the code wrote said just
`fallback` — dropping the very limitation this section exists to put in front of
the reader. A rejected reply is still evidence: it shows which model was
tried, why it failed (truncation, missing verdict, rubber stamp), and what the
user decided next. Claude then appends its per-finding dispositions under the
entry, as for any Codex round. Findings never live only in the chat.

and the resolution summary states which rounds ran on which reviewer. A final
APPROVED that includes fallback rounds carries the note that it is weaker than
a full-Codex run; for high-stakes plans, add a confirming Codex round after
the quota resets.
