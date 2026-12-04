# Changelog

## 2.10.0 — 2026-12-04

Wrapper 2.8.0 and a fallback adapter that trusts only the user's own files (tasks T16/CLAUDEX-147,
T28/CLAUDEX-190, T27/CLAUDEX-186; plan `docs/plans/2026-12-02-wrapper-egress-allowlists`, eight Codex rounds,
stopped under the project's round rule with the open points cut down by the client). Threat model: the user
account, its profile and the process environment are trusted; everything in the repository under review, and
every text the agent reads from it, is not.

### Breaking for users of the fallback chain -- read before updating

- Reviewer profiles are read **only** from `~/.claudex/fallback.env`. A repo `.env` and `CLAUDEX_REVIEWER_*`
  variables in the environment are ignored (with a `NOTE:`). Move your profiles there; keys stay in the
  environment and are named by `API_KEY_ENV`, an inline `API_KEY` still stops the run.
- A remote host is released **only** in `~/.claudex/allowed_egress.yaml`. `CLAUDEX_EGRESS_ALLOW`,
  `CLAUDEX_EGRESS_ALLOWLIST` and every `config/allowed_egress.yaml` from the review root up to the filesystem
  root can only narrow that list. The file is read by a strict stdlib parser in exactly the documented form;
  other indentation, end-of-line comments, flow mappings, anchors and the like are refused with file and line.
  PyYAML is no longer needed for it -- under the plugin's `python -I` a user-site PyYAML was never visible.
- Every request is scanned with gitleaks (plugin rules `config/gitleaks.toml`) before it is sent. No gitleaks,
  a finding or an unreadable report means nothing is sent; only a profile with `LOCAL_ONLY=1` **and** a
  verified loopback target skips the scan.
- `--review-root` is mandatory in every adapter mode except `--list` and for `attack_classes.py stage-plan`;
  the adapter must run from that directory (`env -C "$TARGET"`, GNU env). `--out` goes to
  `<root>/.claudex-tmp/` or the scratch dir, `--append-log` must be named `*log.md`, hard-linked inputs are
  refused.
- The wrapper accepts `-c model_verbosity=<low|medium|high>` and nothing else (exit 2, before Codex starts).

### Wrapper `codex_ro.py` 2.8.0

- `-c` by allowlist instead of denylist: only `model_verbosity`, checked for form, value and duplicates and
  passed on in one canonical spelling, on exec and resume alike. `notify`, providers, base URLs, hooks,
  profiles and lookalike keys no longer reach Codex.
- Write targets (`--out-file`, `--err-file`, the event stream) only in `<repo>/.claudex-tmp/` (a real directory
  checked by `lstat`, never a link or junction), the temp dir and, on POSIX, `CLAUDEX_SCRATCH_DIR`. Never
  elsewhere in the repo (checked by identity, not only by path text), never a policy file, never the prompt
  file. `_is_private_dir` requires every ancestor to belong to root or the user.
- `gpt-6.2-sol` needs codex-cli >= 0.172.0 (`MODEL_MIN_CLI`); below that the wrapper refuses before Codex starts,
  like for the other measured models.
- Codex is searched only on trusted PATH entries (never the working directory or the repo, compared by
  identity); on Windows `node.exe`/`codex.exe` must be PE files and `codex.cmd` is only located, never
  started; `codex.js` is checked by its real path.

### Fallback adapter

- Profiles, egress and parser as above; `--reviewer` only from the configured chain; `BASE_URL` without user
  info, query or fragment; egress is re-checked inside `run_review`, a revoked host ends that reviewer.
- `lms` (model autoload) only by an absolute path from the trusted search, with
  `NoDefaultCurrentDirectoryInExePath=1`.
- The minimum number of findings is 3 and can only be raised (`CLAUDEX_FALLBACK_MIN_FINDINGS`,
  `--min-findings`).

### Review packages and skills

- New `scripts/review_package.py`: the diff for the review gates without the repo's drivers (`--no-ext-diff
  --no-textconv`, no hooks, no replace refs, `GIT_*` dropped, blobs classified from a bounded prefix, released
  paths rendered with `--text` so repo attributes cannot withhold a hunk); credential-like names are listed as
  excluded, binaries and submodules as metadata only. `code-review` and `audit` use it; exposure inputs come
  only from `stage-plan` copies in a per-run folder.
- All skills call the adapter, `stage-plan` and the quota reader through `${CLAUDE_PLUGIN_ROOT}` with
  `python -I -B`, from the review root, with `--review-root "$TARGET"`. `setup` no longer creates
  `tools/fallback_review.py` or `tools/codex_usage.py` and describes the two files in `~/.claudex/`.
- CI: the `secrets` job installs a pinned, checksum-verified gitleaks and runs the adapter's scan tests with
  `CLAUDEX_REQUIRE_GITLEAKS=1`. `config/fallback_adapter_releases.txt` lists the adapters of 2.9.0 and 2.9.1.

### After the post-build inspection (Codex, round 1: 22 findings, 21 accepted)

- `review_package.py` pins base and target once as tree ids (listed under `=== TREES ===`) and builds raw diff,
  blob classification and patch from them; `--expect-tree <id>` (with `--staged`) refuses when the index moved after
  the gate recorded it, and `code-review` passes `--expect-tree "$GATE_TREE"`. A kept path no longer pulls in an
  excluded descendant (explicit excludes plus a check of every `diff --git` header). Replace refs are off for every
  git call (`--no-replace-objects`, `core.useReplaceRefs=false`, `GIT_NO_REPLACE_OBJECTS=1`), so `refs/replace` in
  the reviewed repo cannot change what is classified or sent. Blob type and size come from `--batch-check`; each
  blob is classified from a bounded prefix (at most 8000 bytes, its own `cat-file blob` process, killed after the
  prefix or the deadline), so a small patch to a large text file stays in the package; every git call has a
  deadline and a failed, short or timed-out read means `no-review`.
- `code-review`: the DoD/docs/tests fallback sends a pure grading brief as `--system-file` (no spec, no diff); all
  repository content reaches the provider only through the package. Exposure system prompts and scanner reports
  (gitleaks, grype, hadolint) live in the run folder and go into the package as `stage-plan` copies; decision and
  package files are created exclusively (`set -C`), a prepared link is refused.
- Adapter: write targets with a `..` segment are refused and locks, deletes and writes use only the checked path
  (also `stage-plan --to`); the trusted program search for `lms` and gitleaks also excludes the enclosing checkout --
  the OUTERMOST directory with a `.git` entry above the review root, so an inner marker cannot shrink the boundary
  (a versioned home directory therefore hides `lms`/gitleaks installed below it: nothing starts, the reviewer is
  skipped);
  an open failure after a policy file passed its checks is `AllowlistUnreadable`; a set but empty
  `CLAUDEX_EGRESS_ALLOW` narrows to nothing; `LOCAL_ONLY` waives the scan only for exactly `1`; scan hits name the
  input (`--log`, `--plan`, `--system-file`) and its own line.
- Wrapper: the shown key of a refused `-c` stays within 80 characters including the ellipsis.

**Tests:** every closed gap has a test that was red first; existing tests that wrote into the repo, relied on
`shutil.which`, a repo `.env` or an environment release were moved to throwaway homes, `.claudex-tmp/` and
stubbed scanners -- none by loosening a rule. `tests/test_autoload.py` now blocks every real process and HTTP
call, so it can no longer start the real `lms` on a machine with LM Studio installed.

## 2.9.1 — 2026-12-03

Follow-up to a CodeRabbit CLI review of `326aebb..94fcb5c` (19 findings; the edge cases went to T33, the rest are
fixed here, each closed gap with a test that was red first).

- **Fresh-shell guards everywhere a skill launches a review.** The `code-review` exposure launch, rerun and fallback
  blocks and the `audit` exposure blocks refuse to run without `SCRATCH_DIR`/`SCRATCH`, `ROUND`, `ATTEMPT` and `LOG_FILE`
  instead of writing to `/exposure-decision-r-a.txt` at the filesystem root; the plan fallback block
  (`plan-review`, `claudex-loop`, byte-identical) also requires `LOG_FILE`.
- **A recheck after fixes has its own block.** `code-review` gained the marked `claudex-exposure-recheck` block: it
  resumes `EXPOSURE_THREAD_ID` as attempt 1 of a new round with its own prompt file. Before, the only block with
  `--resume` was the format rerun (attempt 2), so a recheck either opened a fresh session or used up the rerun.
- **`audit` names `EXPOSURE: INCOMPLETE`.** Description and instructions now say a component without a valid exposure
  verdict (no rerun, or an invalid one) stands as `INCOMPLETE` and counts as not reviewed.
- **FALLBACK.md:** the two example review calls are separate blocks marked "either / or". The old block ran both, which
  meant two review runs and two log entries.
- **Security hunt: quarantine instead of a leftover.** When redaction fails (no trusted `gitleaks`, a non-UTF-8 file),
  `hunt_snapshot.py` moves the unredacted copy from `<run>/input` into an exclusively created
  `quarantine/<run>/input` (0o700 on POSIX) and names the path in the error. It never deletes anything and never writes
  into an existing target. Other abort paths of the snapshot worker are tracked in T33.
- **Sharper tests:** staging fixtures get their own `.git`; status lines are counted per source; the hunt judge test
  matches `gitleaks exited 2`; the "outside the allowed roots" test uses a sibling directory instead of the home folder.

## 2.9.0 — 2026-11-27

Ten attack classes AC1–AC10 in the exposure pass, the plan review and the plan frame, with a
machine check of the answer's form (task T29, plan `T29a-Kern`, Codex-approved in rounds K1–K16).

- **Catalogue in the prompts.** `code-review` Step 2b and `audit` Step 3b carry the byte-identical
  block `claudex-attack-classes` (one check sentence per class; AC5 corrected against the
  PostgreSQL docs: no `BYPASSRLS`, `FORCE` only for an owner connection, policies per command);
  `plan-review` Step 2, `claudex-loop` Phase 2 and its cold-read carry `claudex-plan-attack-questions`,
  identical to `PLAN_ATTACK_QUESTIONS` in `fallback_review.py`. The CRITICAL rule for an
  unauthenticated reachable route stays. No ASVS/CWE numbers, no Semgrep rule ids.
- **Closing block and checker.** Answers end in `AC1: <status> — <evidence>` … `AC10`
  (exposure: plus `Checked:`), then exactly one verdict line; finding heads are
  `F<n> [CRITICAL|HIGH|MEDIUM|LOW]`. `attack_class_coverage()` (pure function in
  `fallback_review.py`) checks order, status, evidence, verdict position, dangling and duplicate
  ids, `SAFE` with CRITICAL/HIGH, `APPROVED` with a `gap` or any head, and the plan's own table
  (one table, ten rows, `yes`/`no`, a reason, an `[AC<n>]` item of at least 40 characters in
  `## Verification` for every `yes`). Form, not truth.
- **New `scripts/attack_classes.py`.** `check` (ASCII, `COVERAGE:`/`RESULT:`/`DECISION:`, exit
  0/1/2, loaded from its own directory with `python -I -B`), `scan-verdict` and `adapter-check`.
  One decision table (`coverage_decision`) for CLI, skills and adapter; the skills share one bash
  block `claudex-coverage-decision` that takes a `DECISION:` line only when the exit fits it.
  Exposure: one format rerun, an `UNSAFE` signal is never replaced; plan: an incomplete block
  counts as `REVISE`. Plan rounds send a private copy (`plan-sent-r<n>.md` in an exclusive
  `plan-review-*` folder), check against it, and compare it with the live plan at sign-off.
- **Fallback adapter.** `--attack-classes plan|exposure` and `--attempt`: the same checker,
  exit **5** for a received but incomplete answer (no switch to the next provider), report and
  `effective decision:` in one log entry (decision as metadata first, report quoted with `> `),
  stdout exactly one `DECISION:` line, diagnostics on stderr. Verdict and finding heads are also
  checked on the raw reply including `<think>` and a separate reasoning field (a hidden head or
  hidden UNSAFE signal is exit 5, never a complete SAFE status); the response shape is checked
  before field access; `--attempt` is 1 or 2 and usage errors print `DECISION: no-review`
  (exit 2). The confined reader canonicalises only the allowed root and walks below it without following
  any link,
  refuses non-regular files and checks the opened handle against what it checked. The plan is read once (hash and prompt from the same bytes). The minimum finding count
  stays for the legacy modes only. Plan and exposure rounds start only the plugin's adapter;
  `adapter-check` blocks the fallback while `tools/` or `scripts/fallback_review.py` in the target
  repo differs from every released version (`config/fallback_adapter_releases.txt`) until
  `fallback_adapter_switch_ok: <repo>` is set in `~/.claude/claudex.yaml`. The value must be
  fully qualified (Windows: drive or UNC share) and equal the path `adapter-check` prints; it is
  not resolved, so an alias confirms nothing. The absence decision is one reparse-aware walk
  (no Windows pre-walk), and a pinned released adapter fixture must pass `adapter-check`.
  Scanner lookup (`trusted_which`) also accepts fully qualified PATH entries only.
  `hunt_io.read_at(..., allow_absent=True)` reports a missing path as `absent` through an anchored
  walk; every existing caller is unchanged.
- **AC9, secret scans.** `audit` no longer recommends `gitleaks git .` (it runs the repository's
  `textconv`); history scanning moves to T33. Every skill scan goes through `scan-verdict`
  (plugin config and empty ignore file, `--ignore-gitleaks-allow`, `--redact`, `--exit-code 99`,
  report on stdout, `GITLEAKS_CONFIG*` removed, 300 s limit; only exit 0 with `[]` is clean).
  `redact_payload.trusted_which(name, repo_root=…)` (required argument) keeps the reviewed repo
  and the working directory out of the binary lookup and takes on Windows only a PE `gitleaks.exe`;
  all four hunt scan paths pass the target repo. CodeRabbit as third reviewer runs only after a
  clean scan and only on request, and the skill names the unscanned old side of the diff.
- **Checker strictness (closing gate).** Native `check` and the fallback adapter share one coverage
  rule (`checked_coverage`): a `SAFE` closing block next to an UNSAFE signal is now
  `COVERAGE: INCOMPLETE` with `DECISION: unsafe` (native exit 1, fallback exit 5) instead of a
  complete block with exit 0. `<think>`/`</think>` tags count as line breaks, so a finding head or
  verdict right behind a tag is seen. Table body rows follow GFM (a row without pipes is still a
  row and is validated). On Windows the credential-name rule is also applied to the long name of
  the opened handle, so an 8.3 short name cannot slip a credential file past it. The native check
  counts verdict lines over the same reasoning regions as the fallback. Contents of raw HTML
  literal blocks (`<pre>`, `<script>`, `<style>`, `<textarea>`) are hidden like fenced code.
  In attack-class mode a refused or unreadable input ends in exit 2 with `DECISION: no-review`
  (it was exit 1). Raw HTML blocks of CommonMark type 6 (`<div>`, `<table>`, `<details>` ...,
  up to the next blank line) no longer supply plan headings, tables or verification items; an
  HTML line directly below the plan table is still refused as a row. The fallback adapter
  requires the closing verdict to own the last physical line of the answer field as sent, so a
  `<think>` span on that line gives the same `revise` as the native check. `stage-plan` reports
  a failed write or close as `STAGE: refused` and removes only the partial copy it created
  itself (checked by file identity), so a retry at the same path works.
  `CLAUDEX_FALLBACK_MIN_FINDINGS` is read in the legacy modes only; an invalid value there is a
  usage error (exit 2), not a traceback, and it no longer affects the attack-class modes.
  Exposure fallback rounds carry their own log heading (`exposure input only (exposed files,
  deployment config, diff)`). Every plan and exposure launch block demands `MODEL`/`EFFORT`
  (`EXPOSURE_MODEL`/`EXPOSURE_EFFORT`) from the role resolver, since each Bash call is a new
  shell. The READMEs separate the native from the fallback decision and a revision round from
  an invalid attempt, and list what the adapter sends per mode.
- **Upgrade note: native plan reviews are restricted too.** `attack_classes.py stage-plan` applies
  the fallback reader's limits to every plan round, native Codex included: at most 4 MiB, no file
  whose name matches the credential-name filter, no link anywhere below the allowed root. A native
  review can therefore stop at `stage-plan`, before the wrapper starts. Shrink or rename the plan
  or move it below the root without links; there is no switch to turn the limits off.
- **Docs.** `docs/attack-classes.md` (criteria, questions, checks, required test templates,
  sources), the plan frame's `## Network surface and attack classes`, `FALLBACK.md` (answer
  contract; the direct `codex exec` example is gone), `setup`, both READMEs (row, four diagrams,
  upgrade note). Existing plans without the table get a `gap` on their next review, on purpose.
- **After the post-build inspection.** The checker parses one newline convention, requires the
  table's header and delimiter row, ignores fenced code and HTML comments, counts only indented
  continuation lines of a test item, requires both `Checked:` fields, canonical class numbers and
  a capitalised verdict, refuses an extra class row, and stays linear on large malformed input.
  New `attack_classes.py stage-plan` makes each plan round's sent copy through the adapter's
  confined reader (roots, credential names, size) and creates it exclusively; every file of a
  plan round lives in the run folder, and each block refuses to run without `PLAN_RUN_DIR` and
  `ROUND`. The shared decision block reads one snapshot and counts every `DECISION:` line. The
  adapter records non-text content as `no-review`, reads the unsafe signal from the whole reply
  and logs every coverage reason. The adapter switch needs an absolute path; the scanner lookup
  also checks the PATH entry as written and, on Windows, the resolved target's `.exe`.
- Tests: `test_attack_classes.py`, `test_fallback_attack_classes.py`, `test_scan_verdict.py`,
  `test_adapter_switch.py`, `test_attack_class_contracts.py`, `test_attack_classes_hardening.py`;
  hunt and fallback fixtures follow the new required arguments.

## 2.8.4 — 2026-11-14

- Default effort of every Codex role is now `high` (was `medium`); the model stays `gpt-6.1-sol`
  (decision of the client, 2026-11-14: standard for all Codex runs is `gpt-6.1-sol`/`high`).
  Changed in `claudex_roles.py` (actor and the `exposure-review` entry), `.claudex.yaml.example`,
  `ROLES.md`, `README.md`, `README_DE.md`, `docs/betrieb.md` and the skill texts. `high` is not
  measured here: watch the round time against the 600 s timeout (exit 124). Wrapper 2.7.3:
  `DEFAULT_EFFORT` in `codex_ro.py` is `high` too (a test requires resolver and wrapper to agree);
  the copies of `tools/codex_ro.py` in consumer repos need updating (`wrapper_drift.py`).
  Fallback chain (LM Studio, OpenRouter) is untouched.

## 2.8.3 — 2026-11-03

- `sandbox_proxy.py`: `Proxy` and `serve` no longer default to binding every interface; each
  caller names `bind_host`. The container entry (`main`) is the one place that binds `0.0.0.0`,
  as `CONTAINER_BIND_HOST` with its reason. Clears bandit B104, which had kept the CI job
  `python-security` (and the `pip-audit` step behind it) red since 2.8.0.
- `review_mirror.py`: robocopy now leaves out `.git` and `.env*`/`*.env` both as files and as
  directories, the same names `validate_tree` refuses. A submodule's `.git` file inside a listed
  directory used to fail the whole generation; an `.env*` directory was copied before being
  refused (CodeRabbit, 2026-11-03).

## 2.8.2 — 2026-11-02

- Wrapper 2.7.2: the diagnostic for an output another run holds no longer reads the lock with
  `read_text()` (followed symlinks, unbounded, blocked on a FIFO). POSIX: lstat, regular file with
  one link, `O_NOFOLLOW|O_NONBLOCK`, same (dev, ino) via fstat, at most 200 bytes; Windows never
  reads the holder. Lock acquisition, release, order and exit 2 are unchanged.
- `fallback_review.py` (T24): unique exclusive staging file instead of a fixed `.claudex-part`;
  locks `<out>.claudex-lock` and `<append-log>.claudex-lock` from the deletion of `--out` through
  publication and append (exit 2 when held, by another fallback or by the wrapper); refuses
  out == log, reserved suffixes, ambiguous Windows spellings, links, hard-linked outputs and
  unreadable metadata; appends through a handle validated after opening (an absent log is created
  only exclusively, a non-regular log is refused before opening); a failed write or fsync of `--out`
  is `ERROR:` + exit 2 instead of a traceback; same safe lock diagnostic.
- `review_mirror.py` (T26): immutable generations under `%LOCALAPPDATA%\codex-review\<repo>-<hash>`
  instead of `/MIR` into a shared target; one path rule for entries and `!` exclusions (`.git` in any
  spelling, `.env*`/`*.env` except listed templates, cache dirs, Windows aliases, wildcards, links);
  `!` wins over every entry; `?` optional entries; source and destination checked for reparse points;
  robocopy `/XJ` plus a full post-copy validation; receipt (schema 1: file manifest, `entry_types`,
  strictly increasing `created_ns`) written last; `MIRROR=`, `--verify`, `--prune` (keeps the newest
  verified generation by creation order); the repo root itself must not be a link; directory
  exclusions with or without a trailing slash; `--target` and the old source mark removed. Full copy
  per run. Linked generations and a linked `--check` probe are refused; an invalid or duplicate
  `created_ns` stops `--prune`; `--prune` never changes attributes of a hard-linked file; an
  unreadable scope file is exit 2, a missing robocopy or unwritable receipt exit 1, without traceback.
- Tests no longer assume a git checkout of this repo (sandbox runner, T25); `hunt_snapshot` treats a
  Linux zombie as gone and an unreadable `/proc` record as unknown. The full suite passes in the
  sandbox container for the first time.

## 2.8.1 — 2026-11-02

- Wrapper 2.7.1: a review round in which commands were attempted but none succeeded is
  blind (exit 3) when a command failed to start or was denied access (`exit_code -1`,
  `CreateProcessAsUserW failed`, `Access to the path … is denied`, …), when stderr carries a
  Codex router execution-error record, or when the evidence is incomplete. Rounds whose
  commands only failed in an ordinary way stay valid with a warning. Rounds without any
  command keep the 2.7.0 rule, plus one addition: a router record of a start failure or
  denial (`CreateProcessAsUserW`) in stderr now invalidates them too. Measured on a Windows VM: four plan reviews (Store alias of pwsh;
  repository on a network share) had ended with exit 0 and a verdict without reading a file.
- `scripts/review_mirror.py` (from the VM, merged): review from a local copy of the review
  scope when the repository sits on a network share; `docs/betrieb.md` section 2b.
- Fixtures of the three real runs under `tests/fixtures/codex-0.162/blind-failed-commands/`
  (a leaked local path anonymised); `tests/test_codex_ro_blind_denied.py` drives them through
  `blind_run` and `main()`, every new condition with a mutation witness.

## 2.8.0 — 2026-11-02

- Add the B2 container build runner, isolated network probe and per-run TLS token
  proxy. Real credentials stay outside the builder; only the fixed model endpoint
  receives injected credentials, with deadline, volume caps and response scanning.
- Keep generated changes in quarantine until paginated review and digest-bound
  publication. Detect conflicts, preserve permissions and report exact recovery
  commands after partial publication. Deleted entries use null content metadata;
  the publication limit agrees with the policy's 200 MiB cap.
- Run every fix round in fresh containers on the reviewed Git tree. Update the
  build skill, Windows/macOS/Linux contracts, mirrored READMEs and runbook.
- Pin the container test dependency cryptography to 50.0.2 and add the Codex build
  image. Retain the no-PyYAML test lane. Terminate Git for Windows child processes
  when the snapshot deadline expires.
- Documentation: both READMEs gain the table of what this fork adds to upstream and
  one flow diagram per part; a beginner guide in English and German
  (`docs/getting-started.md`, `docs/einstieg.md`) explains the plugin without prior
  knowledge, including how it differs from and works with ujc-security-checker.
  `tests/test_readme_sync.py` holds the guides to each other and to this repository's
  install command.

The package version identifies this release; the independently versioned copied
Codex review wrapper is unchanged by B2.
