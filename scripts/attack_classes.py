#!/usr/bin/env python3
"""Attack-class coverage check, secret-scan verdict and adapter switch check (plan T29a).

Always started by its absolute plugin path, isolated and without bytecode:

    python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" check --mode exposure|plan \
        --answer <file> [--plan <file>] [--attempt 1|2]
    python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" scan-verdict --repo <root> --dir <path>
    python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" adapter-check --repo <root>
    env -C "$TARGET" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py" stage-plan \
        --plan <file> --to <copy> --review-root "$TARGET"

check
    Reads the answer (and in plan mode the plan copy the prompt was built from) ONCE and
    prints, ASCII only:  `COVERAGE: COMPLETE|INCOMPLETE`, `RESULT: SAFE|UNSAFE|APPROVED|
    REVISE|NONE`, `DECISION: accept|revise|rerun|unsafe|no-review`, then one `REASON:` line
    per defect. Exit 0 complete, 1 incomplete, 2 read or format error. The checker and the
    decision table are the ones in fallback_review.py (`checked_coverage`,
    `coverage_decision`), loaded from THIS file's directory -- never from the reviewed repo
    or the working directory, and never the adapter copy a repo carries under tools/.
    It proves form, not truth: every class answered, no contradiction with the verdict.

scan-verdict
    Runs gitleaks itself over `--dir` with the plugin config (`-c config/gitleaks.toml -i
    config/gitleaksignore.empty --ignore-gitleaks-allow`), `--redact`, `--exit-code 99`,
    the report on stdout (`-r -`), GITLEAKS_CONFIG* removed from the environment, a 300 s
    limit, and the binary found by redact_payload.trusted_which(repo_root=--repo). Only
    exit 0 with a valid `[]` is clean (`SCAN: clean`, exit 0); exit 99 with a valid,
    non-empty list is a find (`SCAN: findings <n>` plus `FINDING: <rule> <file>:<line>`,
    never a value; exit 1); everything else is no scan evidence (`SCAN: no-evidence
    <reason>`, exit 2).

adapter-check
    Looks at the two former adapter paths of the target repo (`tools/fallback_review.py`,
    `scripts/fallback_review.py`) WITHOUT running them, through hunt_io.read_at(...,
    allow_absent=True). A file whose CRLF->LF SHA-256 is neither the plugin's current
    adapter nor a released one (config/fallback_adapter_releases.txt) -- or that cannot be
    read safely -- blocks the fallback until `fallback_adapter_switch_ok: <repo realpath>`
    in ~/.claude/claudex.yaml confirms the switch to the plugin adapter. Prints
    `ADAPTER: ok`, `ADAPTER: confirmed` (exit 0) or `ADAPTER: blocked` (exit 1); exit 2 on
    a usage error. The confirming path must be fully qualified (Windows: with drive or
    UNC share) and is compared as written with the repo realpath, never resolved.

stage-plan
    `stage-plan --plan <PLAN_FILE> --to <run dir>/plan-sent-r<n>.md` makes a plan round's
    sent copy through fallback_review.read_confined_bytes (allowed roots, credential
    names, size), creates it exclusively and prints `STAGE: ok` and `SHA256: <hex>`
    (exit 0), else `STAGE: refused` with the reason (exit 1 or 2).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_ROOT = HERE.parent
GITLEAKS_CONFIG = PLUGIN_ROOT / "config" / "gitleaks.toml"
GITLEAKS_IGNORE = PLUGIN_ROOT / "config" / "gitleaksignore.empty"
RELEASES_FILE = PLUGIN_ROOT / "config" / "fallback_adapter_releases.txt"
SCAN_EXIT = 99
SCAN_TIMEOUT = 300
MAX_ANSWER = 16 * 1024 * 1024
ADAPTER_LIMIT = 2 * 1024 * 1024
LEGACY_ADAPTER_PATHS = ("tools/fallback_review.py", "scripts/fallback_review.py")
SWITCH_KEY = "fallback_adapter_switch_ok"


def _load(name: str):
    """Load scripts/<name>.py from THIS directory by absolute path and register it, so
    a module it imports by name (redact_payload -> hunt_io) resolves to the same file."""
    path = HERE / f"{name}.py"
    have = sys.modules.get(name)
    if have is not None and Path(getattr(have, "__file__", "") or "").resolve() == path:
        return have
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _out(lines) -> None:
    text = "".join(_ascii(line) + "\n" for line in lines)
    sys.stdout.write(text)
    sys.stdout.flush()


def _ascii(text) -> str:
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(text))


def _read_once(path: str, limit: int) -> str:
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} is larger than {limit} bytes")
    return data.decode("utf-8-sig")


# --- check ---------------------------------------------------------------------------

def decide(mode: str, answer: str, plan_text: str | None, attempt: int = 1):
    """(coverage, decision, exit) -- the one coverage check and the one table of plan B.6,
    both shared with the adapter (checked_coverage, coverage_decision): an UNSAFE signal
    against a SAFE verdict is incomplete here exactly as there (exit 1, `unsafe`)."""
    fr = _load("fallback_review")
    cov = fr.checked_coverage(answer, mode, plan_text)
    decision, code = fr.coverage_decision(mode, cov, answer, attempt)
    return cov, decision, code


def cmd_check(a) -> int:
    def fail(why):
        _out(["COVERAGE: INCOMPLETE", "RESULT: NONE", "DECISION: no-review", f"REASON: {why}"])
        return 2
    if a.mode == "plan" and not a.plan:
        return fail("plan mode needs --plan (the copy the prompt was built from)")
    if a.attempt not in (1, 2):
        return fail("--attempt is 1 or 2")
    try:
        answer = _read_once(a.answer, MAX_ANSWER)
        plan_text = _read_once(a.plan, MAX_ANSWER) if a.plan else None
    except (OSError, ValueError) as exc:
        return fail(f"cannot read the input: {exc}")
    try:
        cov, decision, code = decide(a.mode, answer, plan_text, a.attempt)
    except Exception as exc:  # the checker must never turn a crash into a pass
        return fail(f"checker failed: {exc}")
    _out([f"COVERAGE: {'COMPLETE' if cov.complete else 'INCOMPLETE'}", f"RESULT: {cov.result}",
          f"DECISION: {decision}"] + [f"REASON: {r}" for r in cov.reasons])
    return code


# --- scan-verdict --------------------------------------------------------------------

def gitleaks_argv(exe: str, directory: str) -> list[str]:
    return [exe, "dir", directory, "-c", str(GITLEAKS_CONFIG), "-i", str(GITLEAKS_IGNORE),
            "--ignore-gitleaks-allow", "--no-banner", "--redact", "-f", "json", "-r", "-",
            "--exit-code", str(SCAN_EXIT)]


def scan_verdict(repo: str, directory: str, timeout: int = SCAN_TIMEOUT):
    """(state, detail): ("clean", []), ("findings", [(rule, file, line)]) or
    ("no-evidence", reason). Exit code and report come from the SAME child process."""
    _load("hunt_io")  # redact_payload imports it by name; -I puts no script dir on sys.path
    rp = _load("redact_payload")
    exe = rp.trusted_which("gitleaks", repo_root=repo)
    if not exe:
        return "no-evidence", "gitleaks not found on a trusted PATH entry"
    try:
        done = subprocess.run(gitleaks_argv(exe, directory), capture_output=True,
                              timeout=timeout, env=rp.scanner_env(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return "no-evidence", f"gitleaks did not finish within {timeout}s"
    except (OSError, subprocess.SubprocessError) as exc:
        return "no-evidence", f"gitleaks did not start: {exc}"
    try:
        data = json.loads(done.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "no-evidence", f"gitleaks exit {done.returncode} with an unreadable report"
    if not isinstance(data, list):
        return "no-evidence", "gitleaks report is not a list"
    rows = []
    for f in data:
        if (not isinstance(f, dict) or not isinstance(f.get("RuleID"), str) or not f["RuleID"]
                or not isinstance(f.get("File"), str) or not f["File"]
                or not isinstance(f.get("StartLine"), int) or isinstance(f["StartLine"], bool)
                or f["StartLine"] < 1):
            return "no-evidence", "gitleaks report entry without rule, file or line"
        rows.append((f["RuleID"], f["File"], f["StartLine"]))
    if done.returncode == 0 and not rows:
        return "clean", []
    if done.returncode == SCAN_EXIT and rows:
        return "findings", rows
    return "no-evidence", f"gitleaks exit {done.returncode} contradicts a report of {len(rows)} finding(s)"


def cmd_scan_verdict(a) -> int:
    state, detail = scan_verdict(a.repo, a.dir)
    if state == "clean":
        _out(["SCAN: clean"])
        return 0
    if state == "findings":
        root = os.path.abspath(a.dir)
        lines = [f"SCAN: findings {len(detail)}"]
        for rule, file, line in detail:
            try:
                shown = os.path.relpath(file, root) if os.path.isabs(file) else file
            except ValueError:
                shown = file
            lines.append(f"FINDING: {rule} {Path(shown).as_posix()}:{line}")
        _out(lines)
        return 1
    _out([f"SCAN: no-evidence {detail}"])
    return 2


# --- adapter-check -------------------------------------------------------------------

def canonical_sha256(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def known_adapter_hashes() -> set[str]:
    known = {canonical_sha256((HERE / "fallback_review.py").read_bytes())}
    try:
        for line in RELEASES_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                known.add(line.split()[0].lower())
    except OSError:
        pass
    return known


def inspect_adapter(root: Path, rel: str, known: set[str]):
    """("absent"|"match"|"differs", detail) for one former adapter path; nothing runs.

    ONE walk decides, on every platform: read_at(allow_absent=True) refuses a reparse
    point or symlink in any component itself, and "absent" only comes from the first
    lookup of a component in that walk. A separate Windows pre-walk used to lstat the
    path first; a copy that vanished between the two walks was then reported "absent"
    although the check had seen it (inspection round 2, R2-15)."""
    hio = _load("hunt_io")
    try:
        status, data = hio.read_at(root, rel, limit=ADAPTER_LIMIT, allow_absent=True)
    except PermissionError:
        return "differs", "permission denied"
    except OSError as exc:
        return "differs", f"cannot be read ({exc.__class__.__name__})"
    if status == "absent":
        return "absent", data
    if status != "ok":
        return "differs", f"refused ({data})"
    if canonical_sha256(data) in known:
        return "match", "released version"
    return "differs", "content is not a released plugin version"


def user_config() -> Path:
    return Path.home() / ".claude" / "claudex.yaml"


def switch_confirmed(repo_real: str, config: Path | None = None) -> bool:
    """`fallback_adapter_switch_ok: <path>` (one per line, or a `- <path>` list under the
    key) in ~/.claude/claudex.yaml names this repo's realpath, fully qualified and
    exactly as adapter-check prints it. Read directly, line based:
    no YAML parser needed, no other key is interpreted."""
    path = config or user_config()
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return False
    values, in_list = [], False
    for raw in lines:
        if raw.startswith(SWITCH_KEY + ":"):
            rest = raw[len(SWITCH_KEY) + 1:].strip()
            in_list = not rest
            if rest:
                values.append(rest)
            continue
        if in_list and raw.strip().startswith("- "):
            values.append(raw.strip()[2:].strip())
            continue
        if raw.strip() and not raw.startswith((" ", "\t")):
            in_list = False
    _load("hunt_io")  # redact_payload imports it by name; -I puts no script dir on sys.path
    fully_qualified = _load("redact_payload").fully_qualified
    want = _as_written(repo_real)
    for value in values:
        value = value.split(" #", 1)[0].strip().strip('"').strip("'")
        # Fully qualified only: a relative value -- or on Windows a drive-less `\x`,
        # which ntpath.isabs() accepts up to Python 3.12 -- would resolve against the
        # current directory or drive and confirm a different repo from a different
        # place. And compared AS WRITTEN with the canonical repo path, never resolved:
        # a confirmed link could be pointed at another repo afterwards (R2-16).
        if value and fully_qualified(value) and _as_written(value) == want:
            return True
    return False


def _as_written(path: str) -> str:
    """normcase (Windows: case and slash direction) and one trailing separator off --
    the only tolerance; no abspath, no realpath, so `..`, `.` and links never match."""
    norm = os.path.normcase(path)
    if len(norm) > 1 and norm.endswith(os.sep) and not norm.endswith(":" + os.sep):
        norm = norm[:-1]
    return norm


def cmd_adapter_check(a) -> int:
    root = Path(os.path.realpath(a.repo))
    if not root.is_dir():
        _out(["ADAPTER: blocked", f"REASON: {a.repo} is not a directory"])
        return 2
    known = known_adapter_hashes()
    problems = []
    for rel in LEGACY_ADAPTER_PATHS:
        state, detail = inspect_adapter(root, rel, known)
        if state == "differs":
            problems.append(f"{rel}: {detail}")
    if not problems:
        _out(["ADAPTER: ok"])
        return 0
    if switch_confirmed(str(root)):
        _out(["ADAPTER: confirmed"] + [f"REASON: {p}" for p in problems])
        return 0
    _out(["ADAPTER: blocked",
          "REASON: local fallback adapter is modified; fallback disabled until you confirm "
          "the switch to the plugin adapter",
          f"REASON: confirm with '{SWITCH_KEY}: {root}' in ~/.claude/claudex.yaml"]
         + [f"REASON: {p}" for p in problems])
    return 1


# --- stage-plan ----------------------------------------------------------------------

def cmd_stage_plan(a) -> int:
    """Make the round's sent copy of the plan through the adapter's confined reader: the
    same roots, credential-name and size rules the fallback applied to the live plan, so
    a copy in the scratch dir cannot launder a file the adapter would have refused. The
    copy is created exclusively and never replaces an existing file (plan T29a, B.7).

    Plan 2026-12-02 H.4/H.1: `--review-root` is required and must be the working
    directory itself; the read roots derive from it, and `--to` must lie in the scratch
    (`<root>/.claudex-tmp/` or an accepted CLAUDEX_SCRATCH_DIR), never elsewhere in the
    review root, never under a policy file name -- checked before anything is read or
    created."""
    fr = _load("fallback_review")
    if not a.review_root:
        _out(["STAGE: refused", "REASON: --review-root is required (run from the review "
              "root: env -C \"$TARGET\" ... --review-root \"$TARGET\")"])
        return 2
    try:
        cwd = os.getcwd()
    except OSError:
        _out(["STAGE: refused", "REASON: the working directory cannot be determined"])
        return 2
    problem = fr.review_root_problem(a.review_root, cwd)
    if problem:
        _out(["STAGE: refused", f"REASON: {problem.splitlines()[0]}"])
        return 2
    fr._REVIEW_ROOT = cwd
    # Only the path the component check confirmed is created, written and removed --
    # never the name as given, which a `..` after a link could move (inspection R1, 4).
    problem, target = fr.checked_write_target("--to", a.to)
    if problem is None and fr._same_path(target, a.plan):
        problem = "--to is the same file as --plan"
    if problem:
        _out(["STAGE: refused", f"REASON: {problem}"])
        return 2
    try:
        data = fr.read_confined_bytes(a.plan, "--plan")
    except SystemExit as exc:
        _out(["STAGE: refused", f"REASON: {exc}"])
        return 1
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags, 0o600)
    except OSError as exc:
        _out(["STAGE: refused", f"REASON: cannot create {target} exclusively: {exc}"])
        return 2
    # A failed write or close must not leave a partial copy behind: it would block the
    # retry at the same round path and could pass for a complete one (gate-2 QUALITY-1).
    own = fh = None
    try:
        own = os.fstat(fd)
        fh = os.fdopen(fd, "wb")
        fh.write(data)
        fh.close()
    except OSError as exc:
        _close_quietly(fh, fd)
        _discard_own(target, own)
        _out(["STAGE: refused", f"REASON: cannot write {target}: {exc}"])
        return 2
    _out(["STAGE: ok", f"SHA256: {hashlib.sha256(data).hexdigest()}"])
    return 0


def _close_quietly(fh, fd: int) -> None:
    """Release the staging handle after a failure; a second failure changes nothing."""
    try:
        if fh is not None:
            fh.close()
        else:
            os.close(fd)
    except OSError:
        pass


def _discard_own(path: str, own) -> None:
    """Remove the copy this run created -- and only that one: the name is unlinked only
    while it still points at the file whose identity was taken from the creating handle
    (no link followed). Without that identity nothing is removed."""
    if own is None:
        return
    try:
        now = os.stat(path, follow_symlinks=False)
        if (now.st_dev, now.st_ino) == (own.st_dev, own.st_ino):
            os.unlink(path)
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(newline="\n")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--mode", required=True, choices=("exposure", "plan"))
    c.add_argument("--answer", required=True)
    c.add_argument("--plan")
    c.add_argument("--attempt", type=int, default=1)
    s = sub.add_parser("scan-verdict")
    s.add_argument("--repo", required=True)
    s.add_argument("--dir", required=True)
    d = sub.add_parser("adapter-check")
    d.add_argument("--repo", required=True)
    g = sub.add_parser("stage-plan")
    g.add_argument("--plan", required=True)
    g.add_argument("--to", required=True)
    g.add_argument("--review-root", help="REQUIRED: the review root, which must be the "
                                         "working directory itself (plan H.4)")
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code in (0, None):
            return 0
        args = sys.argv[1:] if argv is None else argv
        if args[:1] == ["check"]:
            # The same envelope as every other refusal of `check` (plan T29a, B.6).
            _out(["COVERAGE: INCOMPLETE", "RESULT: NONE", "DECISION: no-review",
                  "REASON: invalid arguments"])
        return 2
    if a.cmd == "check":
        return cmd_check(a)
    if a.cmd == "scan-verdict":
        return cmd_scan_verdict(a)
    if a.cmd == "stage-plan":
        return cmd_stage_plan(a)
    return cmd_adapter_check(a)


if __name__ == "__main__":
    sys.exit(main())
