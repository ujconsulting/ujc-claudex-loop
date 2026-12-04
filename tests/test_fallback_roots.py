"""Plan 2026-12-02 C and H (U07): read roots, write targets and the review root of the
fallback adapter and of `attack_classes.py stage-plan`.

- H.4: `--review-root <TARGET>` is required in every mode that sends or writes (single
  review, `--chain`, `--attack-classes`, `--check`) and in `stage-plan`; it must name the
  working directory itself, alias-free. Only `--list` and `--help` go without it.
- H.1: `--out` and `stage-plan --to` live in the scratch (`<root>/.claudex-tmp/` or an
  accepted CLAUDEX_SCRATCH_DIR), never in the review root outside `.claudex-tmp/`;
  `--append-log` is a ledger `*log.md` outside the instruction files; policy file names
  are refused everywhere; inputs and outputs never collide (except --log == --append-log).
  All of it before any lock, unlink or write.
- C.1/C.2: CLAUDEX_SCRATCH_DIR is a read root only when it is absolute, exists and lies in
  the review root or strictly below the temp dir (POSIX: private); a hard-linked input
  is refused.

Nothing here contacts a network. Most runs have no reviewer configured, so a run that
gets past the checks ends at "No fallback reviewer configured". The end-to-end runs
(inspection R1 findings 16 and 17) configure one reviewer: a LoopbackStub on 127.0.0.1
with LOCAL_ONLY=1, which records every request -- a refusal must leave it untouched, an
accepted run must reach it and append its round to the ledger.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SCRIPTS = REPO / "scripts"
ADAPTER = SCRIPTS / "fallback_review.py"
ATTACK = SCRIPTS / "attack_classes.py"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(HERE))

import fallback_review as fr  # noqa: E402
from _fallback_home import FallbackHome, LoopbackStub  # noqa: E402
from test_attack_classes import plan_answer, plan_doc  # noqa: E402

NO_REVIEWER = "No fallback reviewer configured"
CHAT = ("POST", "/one/v1/chat/completions")


def _real(path) -> Path:
    return Path(os.path.realpath(str(path)))


@pytest.fixture
def setup(tmp_path):
    """(home, root, scratch): a throwaway home, a review root and an accepted scratch dir,
    all below the policy-free root FallbackHome chose (inspection R1 finding 19)."""
    home = FallbackHome(tmp_path)
    base = home.root
    root = base / "target"
    (root / ".claudex-tmp").mkdir(parents=True)
    (root / "docs" / "plans").mkdir(parents=True)
    (root / "config").mkdir()
    scratch = base / "scratch"
    scratch.mkdir()
    if os.name != "nt":
        os.chmod(scratch, 0o700)
    (root / ".claudex-tmp" / "plan.md").write_bytes(b"plan\n")
    return home, _real(root), _real(scratch)


def _run(home, cwd, *args, **env):
    return subprocess.run(
        [sys.executable, "-I", "-B", str(ADAPTER), *map(str, args)],
        cwd=str(cwd), env=home.env(**env), capture_output=True, text=True, timeout=60)


def _stage(home, cwd, *args, **env):
    return subprocess.run(
        [sys.executable, "-I", "-B", str(ATTACK), "stage-plan", *map(str, args)],
        cwd=str(cwd), env=home.env(**env), capture_output=True, text=True, timeout=60)


def _text(done):
    return done.stdout + done.stderr


def _review(home, root, out, log=None, plan=None, extra=(), **env):
    plan = plan or root / ".claudex-tmp" / "plan.md"
    log = log or root / "docs" / "plans" / "PLAN-REVIEW-LOG.md"
    return _run(home, root, "--plan", plan, "--append-log", log, "--out", out,
                "--review-root", root, *extra, **env)


# --- H.4: --review-root ------------------------------------------------------------------

def test_review_root_is_required_for_a_single_review(setup):
    home, root, _ = setup
    out = root / ".claudex-tmp" / "verdict.txt"
    out.write_text("old\n", encoding="utf-8")
    done = _run(home, root, "--plan", root / ".claudex-tmp" / "plan.md", "--append-log",
                root / "docs" / "plans" / "PLAN-REVIEW-LOG.md", "--out", out)
    assert done.returncode == 2
    assert "--review-root is required" in _text(done)
    assert out.read_text(encoding="utf-8") == "old\n"


def test_review_root_is_required_in_attack_class_mode(setup):
    home, root, _ = setup
    done = _run(home, root, "--attack-classes", "plan", "--plan", root / ".claudex-tmp" / "plan.md",
                "--append-log", root / "docs" / "plans" / "PLAN-REVIEW-LOG.md",
                "--out", root / ".claudex-tmp" / "v.txt")
    assert done.returncode == 2
    assert done.stdout == "DECISION: no-review\n"
    assert "--review-root is required" in done.stderr


def test_review_root_is_required_for_check(setup):
    home, root, _ = setup
    done = _run(home, root, "--check")
    assert done.returncode == 2
    assert "--review-root is required" in _text(done)


def test_list_needs_no_review_root(setup):
    home, root, _ = setup
    home.write_profiles({"lmstudio": {"BASE_URL": "http://127.0.0.1:9/v1", "MODEL": "m"}})
    done = _run(home, root, "--list")
    assert done.returncode == 0, _text(done)
    assert "lmstudio" in done.stdout


@pytest.mark.parametrize("which", ["other", "parent", "relative"])
def test_review_root_must_be_the_working_directory(setup, tmp_path, which):
    home, root, _ = setup
    other = _real(tmp_path / "other")
    other.mkdir()
    named = {"other": other, "parent": root.parent, "relative": "."}[which]
    out = root / ".claudex-tmp" / "verdict.txt"
    out.write_text("old\n", encoding="utf-8")
    done = _run(home, root, "--plan", root / ".claudex-tmp" / "plan.md", "--append-log",
                root / "docs" / "plans" / "PLAN-REVIEW-LOG.md", "--out", out,
                "--review-root", named)
    assert done.returncode == 2
    assert "--review-root" in _text(done) and "working directory" in _text(done)
    assert out.read_text(encoding="utf-8") == "old\n"


@pytest.fixture
def stub(setup):
    """The `setup` home with one reviewer: a LoopbackStub answering a valid plan review."""
    home = setup[0]
    with LoopbackStub({"one": plan_answer()}) as server:
        home.write_profiles({"one": {"BASE_URL": server.base_url("one"), "MODEL": "m",
                                     "LOCAL_ONLY": "1"}})
        yield server


def _no_proxy_env():
    return {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}


def _alias(link, target):
    """A directory alias: a junction on Windows, a symlink on POSIX."""
    try:
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(target), str(link))
        else:
            os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError, AttributeError) as exc:
        pytest.skip(f"cannot create a directory alias here: {exc}")
    return Path(link)


def _ac_review(home, cwd, root_arg, plan, log, *extra, **env):
    """The attack-class CLI (`--attack-classes plan`) as the skills start it."""
    out = Path(root_arg) / ".claudex-tmp" / "verdict.txt"
    return subprocess.run(
        [sys.executable, "-I", "-B", str(ADAPTER), "--attack-classes", "plan",
         "--plan", str(plan), "--append-log", str(log), "--out", str(out),
         "--review-root", str(root_arg), *map(str, extra)],
        cwd=str(cwd), env=home.env(_no_proxy_env(), **env), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=120)


@pytest.mark.parametrize("via", ["cwd", "review-root", "both"])
@pytest.mark.parametrize("where", ["leaf", "ancestor"])
def test_an_aliased_review_root_is_refused_before_any_contact(setup, stub, where, via):
    """Inspection R1 finding 16: a junction (Windows) or symlink (POSIX) in the path of the
    working directory or of --review-root gets the adapter's own refusal, and the reviewer
    is never contacted.

    Inspection R2 finding 16: exactly ONE place is aliased per case. `cwd` aliases only the
    working directory -- --review-root, --plan, --append-log and --out are the real paths;
    `review-root` aliases only --review-root (and the --out derived from it) and runs in
    the real working directory; `both` keeps the R1 case (same alias on both sides) for
    the adapter's realpath check of the cwd. The counter-probe repeats the identical call
    with the alias replaced by the real path and must reach the reviewer, so the alias
    alone is what the refusal depends on."""
    home, root, _ = setup
    (root / ".claudex-tmp" / "plan.md").write_text(plan_doc(), encoding="utf-8")
    if where == "leaf":
        aliased = _alias(root.parent / "alias-target", root)
    else:
        aliased = _alias(root.parent / "alias-base", root.parent) / root.name
    assert _real(aliased) == root and str(aliased) != str(root)
    plan = root / ".claudex-tmp" / "plan.md"
    log = root / "docs" / "plans" / "PLAN-REVIEW-LOG.md"
    cwd, root_arg = {"cwd": (aliased, root), "review-root": (root, aliased),
                     "both": (aliased, aliased)}[via]
    done = _ac_review(home, cwd, root_arg, plan, log)
    if os.name != "nt" and via == "cwd":
        # POSIX: the kernel resolves a working directory entered through a symlink;
        # getcwd() in the child IS the real directory, so there is no alias left to see
        # and the real review root is reviewed -- correct, not a gap (measured in the
        # pinned Linux sandbox 2026-12-04). Windows keeps the junction spelling, below.
        assert done.returncode == 0, _text(done)
        assert done.stdout == "DECISION: accept\n"
        return
    assert done.returncode == 2, _text(done)
    assert done.stdout == "DECISION: no-review\n"
    assert "--review-root" in done.stderr
    # One alias -> the two spellings differ; the same alias on both sides -> on Windows the
    # cwd's own alias check (realpath) refuses, on POSIX the resolved cwd no longer matches
    # the aliased --review-root.
    want = {"cwd": ("does not match the working directory",),
            "review-root": ("does not match the working directory",),
            "both": ("reached through a link, junction or other alias",)
            if os.name == "nt" else
            ("reached through a link, junction or other alias",
             "does not match the working directory")}[via]
    assert any(w in done.stderr for w in want), done.stderr
    assert stub.requests == [], "an aliased review root must not reach the reviewer"
    assert not log.exists()
    # Counter-probe: the same call with the one alias replaced by the real path.
    done = _ac_review(home, root, root, plan, log)
    assert done.returncode == 0, _text(done)
    assert done.stdout == "DECISION: accept\n"
    assert CHAT in stub.requests
    assert log.read_text(encoding="utf-8").count("effective decision: accept") == 1


def test_the_real_review_root_reaches_the_reviewer(setup, stub):
    """The positive control of the alias cases: same run, real path -> one round."""
    home, root, _ = setup
    (root / ".claudex-tmp" / "plan.md").write_text(plan_doc(), encoding="utf-8")
    log = root / "docs" / "plans" / "PLAN-REVIEW-LOG.md"
    done = _ac_review(home, root, root, root / ".claudex-tmp" / "plan.md", log)
    assert done.returncode == 0, _text(done)
    assert done.stdout == "DECISION: accept\n"
    assert CHAT in stub.requests
    assert log.read_text(encoding="utf-8").count("effective decision: accept") == 1


# --- H.1: write targets -----------------------------------------------------------------

def test_targets_in_the_scratch_pass_the_checks(setup):
    home, root, scratch = setup
    for out in (root / ".claudex-tmp" / "verdict.txt", scratch / "verdict.txt"):
        out.write_text("old\n", encoding="utf-8")
        done = _review(home, root, out, CLAUDEX_SCRATCH_DIR=scratch)
        assert done.returncode == 2
        assert NO_REVIEWER in _text(done), _text(done)
        assert not out.exists(), "a stale verdict is cleared once the checks passed"


@pytest.mark.parametrize("where", ["home", "policy", "readme", "root-file"])
def test_out_outside_the_scratch_is_refused_and_left_alone(setup, where):
    home, root, scratch = setup
    out = {"home": home.home / "victim.txt",
           "policy": root / "config" / "allowed_egress.yaml",
           "readme": root / "README.md",
           "root-file": root / "verdict.txt"}[where]
    out.write_text("keep\n", encoding="utf-8")
    done = _review(home, root, out, CLAUDEX_SCRATCH_DIR=scratch)
    assert done.returncode == 2
    assert out.read_text(encoding="utf-8") == "keep\n"
    assert NO_REVIEWER not in _text(done)
    assert "ERROR: --out" in _text(done)


def test_out_in_the_root_is_refused_even_when_the_scratch_contains_the_root(setup):
    home, root, _ = setup
    out = root / "verdict.txt"
    out.write_text("keep\n", encoding="utf-8")
    done = _review(home, root, out, CLAUDEX_SCRATCH_DIR=root.parent)
    assert done.returncode == 2
    assert out.read_text(encoding="utf-8") == "keep\n"
    assert "ERROR: --out" in _text(done) and NO_REVIEWER not in _text(done)


def test_out_equal_to_plan_is_refused(setup):
    home, root, _ = setup
    plan = root / ".claudex-tmp" / "plan.md"
    done = _review(home, root, plan, plan=plan)
    assert done.returncode == 2
    assert plan.read_text(encoding="utf-8") == "plan\n"
    assert "same file as --plan" in _text(done) and NO_REVIEWER not in _text(done)


def test_out_equal_to_log_is_refused(setup):
    home, root, _ = setup
    log = root / ".claudex-tmp" / "old-log.md"
    log.write_text("history\n", encoding="utf-8")
    done = _review(home, root, log, extra=("--log", log))
    assert done.returncode == 2
    assert log.read_text(encoding="utf-8") == "history\n"
    assert "same file as --log" in _text(done) and NO_REVIEWER not in _text(done)


def test_append_log_equal_to_log_is_allowed_and_the_round_is_appended(setup, stub):
    """Inspection R1 finding 17: the one allowed collision, through the attack-class CLI
    with a configured reviewer -- the round lands in the ledger after its history."""
    home, root, _ = setup
    (root / ".claudex-tmp" / "plan.md").write_text(plan_doc(), encoding="utf-8")
    log = root / "docs" / "plans" / "PLAN-REVIEW-LOG.md"
    log.write_text("history\n", encoding="utf-8")
    done = _ac_review(home, root, root, root / ".claudex-tmp" / "plan.md", log, "--log", log)
    assert done.returncode == 0, _text(done)
    assert done.stdout == "DECISION: accept\n"
    assert CHAT in stub.requests
    text = log.read_text(encoding="utf-8")
    assert text.startswith("history\n")
    assert text.count("effective decision: accept") == 1


PLAN_SKILL = REPO / "skills" / "plan-review" / "SKILL.md"
FALLBACK_BLOCK = ("<!-- claudex-plan-fallback:begin -->", "<!-- claudex-plan-fallback:end -->")


def _bash():
    if os.name == "nt":
        for cand in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            if os.path.exists(cand):
                return cand
        return None
    return shutil.which("bash")


BASH = _bash()


def _posix(path) -> str:
    """Git Bash needs /c/... for a drive path (memory: bash-tests-path-attrappen-windows)."""
    s = Path(path).as_posix()
    if len(s) > 2 and s[1] == ":" and s[2] == "/":
        s = "/" + s[0].lower() + s[2:]
    return s


def _plan_fallback_block() -> str:
    """The plan-review fallback block exactly as the skill carries it, read between its
    markers -- never a copy kept in this file."""
    text = PLAN_SKILL.read_text(encoding="utf-8")
    found = re.findall(re.escape(FALLBACK_BLOCK[0]) + r"\s*```bash\n(.*?)```\s*"
                       + re.escape(FALLBACK_BLOCK[1]), text, re.S)
    assert len(found) == 1, f"plan-review carries {len(found)} claudex-plan-fallback blocks"
    return found[0]


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_append_log_equal_to_log_through_the_unchanged_plan_fallback_block(setup, stub):
    """Inspection R2 finding 17: the ledger equality (--log == --append-log, both
    "$LOG_FILE") through the plan-review fallback shell block itself, unchanged: real
    adapter via CLAUDE_PLUGIN_ROOT = this repo, run with `env -C "$TARGET"`, profile in the
    throwaway home (LoopbackStub, LOCAL_ONLY=1). The round is appended after the history."""
    home, root, scratch = setup
    block = _plan_fallback_block()
    assert '--log "$LOG_FILE"' in block and '--append-log "$LOG_FILE"' in block, block
    run_dir = scratch / "run"
    run_dir.mkdir()
    (run_dir / "plan-sent-r1.md").write_text(plan_doc(), encoding="utf-8")
    log = root / "docs" / "plans" / "PLAN-REVIEW-LOG.md"
    log.write_text("history\n", encoding="utf-8")
    head = (f'export PATH="{_posix(Path(sys.executable).parent)}:$PATH"\n'
            f'CLAUDE_PLUGIN_ROOT="{_posix(REPO)}"\nTARGET="{_posix(root)}"\n'
            f'SCRATCH_DIR="{_posix(scratch)}"\nPLAN_RUN_DIR="{_posix(run_dir)}"\n'
            'ROUND=1\nLOG_FILE=docs/plans/PLAN-REVIEW-LOG.md\n')
    tail = 'echo "EXIT=$DECISION_EXIT"\ncat "$DECISION_OUT"\n'
    script = scratch / "run-plan-fallback.sh"
    script.write_text(head + block + tail, encoding="utf-8", newline="\n")
    done = subprocess.run([BASH, str(script)], cwd=str(scratch),
                          env=home.env(_no_proxy_env()), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, _text(done)
    assert "ADAPTER: ok" in done.stdout, _text(done)
    assert done.stdout.splitlines()[-2:] == ["EXIT=0", "DECISION: accept"], _text(done)
    assert CHAT in stub.requests
    text = log.read_text(encoding="utf-8")
    assert text.startswith("history\n"), text
    assert text.count("effective decision: accept") == 1, text


@pytest.mark.parametrize("rel",["config/allowed_egress.yaml", "README.md", "AGENTS.md",
                                 "skills/x/review-log.md", ".claude/review-log.md",
                                 "docs/plans/notes.md", ".claudex-tmp/fallback.env"])
def test_append_log_must_be_a_ledger(setup, rel):
    home, root, _ = setup
    log = root / rel
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("keep\n", encoding="utf-8")
    done = _review(home, root, root / ".claudex-tmp" / "v.txt", log=log)
    assert done.returncode == 2
    assert log.read_text(encoding="utf-8") == "keep\n"
    assert "ERROR: --append-log" in _text(done) and NO_REVIEWER not in _text(done)


def test_link_below_the_root_is_refused_for_out(setup, tmp_path):
    home, root, _ = setup
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    link = root / ".claudex-tmp" / "via"
    try:
        os.symlink(elsewhere, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create a directory symlink here")
    victim = elsewhere / "v.txt"
    victim.write_text("keep\n", encoding="utf-8")
    done = _review(home, root, link / "v.txt")
    assert done.returncode == 2
    assert victim.read_text(encoding="utf-8") == "keep\n"
    assert "ERROR: --out" in _text(done) and NO_REVIEWER not in _text(done)


# --- C.1/C.2: read roots ----------------------------------------------------------------

@pytest.fixture
def inproc(setup, tmp_path, monkeypatch):
    home, root, scratch = setup
    restore = home.activate()
    systmp = _real(tmp_path / "systmp")
    systmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(systmp))
    monkeypatch.chdir(root)
    monkeypatch.setattr(fr, "_REVIEW_ROOT", str(root), raising=False)
    try:
        yield home, root, systmp
    finally:
        restore()


def _scratch_roots():
    return [os.path.normcase(str(r)) for r in fr._confined_roots()]


@pytest.mark.parametrize("which", ["fsroot", "home", "tempdir", "outside", "relative", "missing"])
def test_scratch_dir_not_accepted(inproc, tmp_path, monkeypatch, capsys, which):
    home, root, systmp = inproc
    outside = _real(tmp_path / "outside")
    outside.mkdir()
    named = {"fsroot": Path(os.path.abspath(os.sep)), "home": home.home, "tempdir": systmp,
             "outside": outside, "relative": Path("rel"), "missing": systmp / "nope"}[which]
    monkeypatch.setenv("CLAUDEX_SCRATCH_DIR", str(named))
    roots = _scratch_roots()
    assert os.path.normcase(str(named)) not in roots
    assert "CLAUDEX_SCRATCH_DIR" in capsys.readouterr().err
    if which == "outside":
        plan = outside / "plan.md"
        plan.write_bytes(b"plan\n")
        with pytest.raises(fr.InputRefused):
            fr.read_confined_bytes(plan, "--plan")


def test_scratch_dir_below_temp_and_in_root_are_accepted(inproc, monkeypatch):
    home, root, systmp = inproc
    below = Path(tempfile.mkdtemp())
    for named in (below, root / ".claudex-tmp" / "x"):
        named.mkdir(exist_ok=True)
        monkeypatch.setenv("CLAUDEX_SCRATCH_DIR", str(named))
        plan = named / "plan.md"
        plan.write_bytes(b"plan\n")
        assert fr.read_confined_bytes(plan, "--plan") == b"plan\n"


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits")
def test_world_writable_scratch_dir_is_refused(inproc, monkeypatch):
    below = Path(tempfile.mkdtemp())
    os.chmod(below, 0o777)
    monkeypatch.setenv("CLAUDEX_SCRATCH_DIR", str(below))
    assert os.path.normcase(str(below)) not in _scratch_roots()


def test_confined_roots_follow_the_review_root_not_the_git_tree(inproc, tmp_path, monkeypatch):
    home, root, _ = inproc
    (root.parent / ".git").mkdir(exist_ok=True)  # a git tree above the review root
    roots = _scratch_roots()
    assert os.path.normcase(str(root)) in roots
    assert os.path.normcase(str(root.parent)) not in roots


def test_hard_linked_input_is_refused(inproc):
    home, root, _ = inproc
    plan = root / ".claudex-tmp" / "plan.md"
    try:
        os.link(plan, root / ".claudex-tmp" / "twin.md")
    except (OSError, NotImplementedError):
        pytest.skip("no hard links on this filesystem")
    with pytest.raises(fr.InputRefused, match="hard-linked"):
        fr.read_confined_bytes(plan, "--plan")


# --- C.1/C.2 through the attack-class CLI (inspection R1 finding 17) ---------------------

@pytest.fixture
def child_tmp(setup):
    """(systmp, env): a temp dir the child process uses as its own gettempdir()."""
    home, root, _ = setup
    systmp = _real(home.root / "systmp")
    systmp.mkdir()
    if os.name != "nt":
        os.chmod(systmp, 0o700)
    return systmp, {"TMPDIR": str(systmp), "TEMP": str(systmp), "TMP": str(systmp)}


def _assert_no_review_and_no_contact(done, stub, log, reason):
    assert done.returncode == 2, _text(done)
    assert done.stdout == "DECISION: no-review\n"
    assert reason in done.stderr, done.stderr
    assert stub.requests == [], "a refused input must not reach the reviewer"
    assert not log.exists()


@pytest.mark.parametrize("which", ["home", "tempdir", "outside", "world-writable"])
def test_cli_plan_in_a_refused_scratch_dir_is_no_review_without_contact(setup, stub, child_tmp, which):
    home, root, _ = setup
    systmp, tmp_env = child_tmp
    if which == "world-writable":
        if os.name == "nt":
            pytest.skip("POSIX mode bits")
        named = systmp / "shared"
        named.mkdir()
        os.chmod(named, 0o777)
    else:
        named = {"home": home.home, "tempdir": systmp,
                 "outside": _real(home.root / "outside")}[which]
        named.mkdir(exist_ok=True)
    plan = named / "plan.md"
    plan.write_text(plan_doc(), encoding="utf-8")
    log = root / "docs" / "plans" / "PLAN-REVIEW-LOG.md"
    done = _ac_review(home, root, root, plan, log, CLAUDEX_SCRATCH_DIR=named, **tmp_env)
    _assert_no_review_and_no_contact(done, stub, log, "outside the allowed roots")
    assert "CLAUDEX_SCRATCH_DIR" in done.stderr


def test_cli_plan_in_an_accepted_scratch_dir_is_reviewed(setup, stub, child_tmp):
    """The positive control: a private dir strictly below the child's temp dir."""
    home, root, _ = setup
    systmp, tmp_env = child_tmp
    named = systmp / "session"
    named.mkdir()
    if os.name != "nt":
        os.chmod(named, 0o700)
    plan = named / "plan.md"
    plan.write_text(plan_doc(), encoding="utf-8")
    log = root / "docs" / "plans" / "PLAN-REVIEW-LOG.md"
    done = _ac_review(home, root, root, plan, log, CLAUDEX_SCRATCH_DIR=named, **tmp_env)
    assert done.returncode == 0, _text(done)
    assert done.stdout == "DECISION: accept\n"
    assert CHAT in stub.requests
    assert log.read_text(encoding="utf-8").count("effective decision: accept") == 1


@pytest.mark.parametrize("label", ["--plan", "--log"])
def test_cli_hard_linked_input_is_no_review_without_contact(setup, stub, label):
    home, root, _ = setup
    plan = root / ".claudex-tmp" / "plan.md"
    plan.write_text(plan_doc(), encoding="utf-8")
    history = root / ".claudex-tmp" / "history.md"
    history.write_text("history\n", encoding="utf-8")
    linked = plan if label == "--plan" else history
    try:
        os.link(linked, root / ".claudex-tmp" / "twin.md")
    except (OSError, NotImplementedError):
        pytest.skip("no hard links on this filesystem")
    log = root / "docs" / "plans" / "PLAN-REVIEW-LOG.md"
    extra = ("--log", history) if label == "--log" else ()
    done = _ac_review(home, root, root, plan, log, *extra)
    _assert_no_review_and_no_contact(done, stub, log, "hard-linked")


# --- stage-plan --------------------------------------------------------------------------

def test_stage_plan_needs_the_review_root(setup):
    home, root, _ = setup
    done = _stage(home, root, "--plan", root / ".claudex-tmp" / "plan.md",
                  "--to", root / ".claudex-tmp" / "sent.md")
    assert done.returncode == 2
    assert not (root / ".claudex-tmp" / "sent.md").exists()


def test_stage_plan_review_root_must_be_the_working_directory(setup, tmp_path):
    home, root, _ = setup
    done = _stage(home, root, "--plan", root / ".claudex-tmp" / "plan.md",
                  "--to", root / ".claudex-tmp" / "sent.md", "--review-root", root.parent)
    assert done.returncode == 2
    assert "STAGE: refused" in done.stdout
    assert not (root / ".claudex-tmp" / "sent.md").exists()


@pytest.mark.parametrize("where", ["root", "home", "policy"])
def test_stage_plan_target_outside_the_scratch_is_refused(setup, where):
    home, root, scratch = setup
    to = {"root": root / "sent.md", "home": home.home / "sent.md",
          "policy": scratch / "allowed_egress.yaml"}[where]
    done = _stage(home, root, "--plan", root / ".claudex-tmp" / "plan.md", "--to", to,
                  "--review-root", root, CLAUDEX_SCRATCH_DIR=scratch)
    assert "STAGE: refused" in done.stdout, _text(done)
    assert done.returncode != 0
    assert not to.exists()


def test_stage_plan_into_the_scratch_works(setup):
    home, root, scratch = setup
    for to in (root / ".claudex-tmp" / "sent.md", scratch / "sent.md"):
        done = _stage(home, root, "--plan", root / ".claudex-tmp" / "plan.md", "--to", to,
                      "--review-root", root, CLAUDEX_SCRATCH_DIR=scratch)
        assert done.returncode == 0, _text(done)
        assert "STAGE: ok" in done.stdout
        assert to.read_bytes() == b"plan\n"
