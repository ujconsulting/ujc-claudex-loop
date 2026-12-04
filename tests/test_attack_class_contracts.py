"""Plan T29a, Verification 5 and 6 on the skill texts: where the checker, the scan
evaluator and the plugin adapter have to be called, and what must be gone.
Skills are executable -- a bash block is an instruction -- so these are contracts."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_attack_classes import BASH, skill_decision  # noqa: E402
SKILLS = {p.parent.name: p.read_text(encoding="utf-8") for p in (REPO / "skills").glob("*/SKILL.md")}
FENCE = re.compile(r"```(?:bash|sh|shell)\n(.*?)```", re.S)
PLUGIN_CALL = 'python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/attack_classes.py"'


def fences(name):
    return FENCE.findall(SKILLS[name])


def test_the_three_scan_sites_use_scan_verdict_by_plugin_path():
    call = PLUGIN_CALL + ' scan-verdict --repo "$TARGET" --dir "$TARGET"'
    assert sum(call in f for f in fences("code-review")) == 2, "Step 1 scan and the CodeRabbit gate"
    assert sum(call in f for f in fences("audit")) == 1


def test_no_skill_runs_gitleaks_directly():
    for name, text in SKILLS.items():
        assert "gitleaks dir" not in text and "gitleaks git" not in text, name
        for block in fences(name):
            assert not re.search(r"^\s*gitleaks\s", block, re.M), name


def test_every_review_skill_checks_its_answers_through_the_plugin_path():
    for name in ("code-review", "audit", "plan-review", "claudex-loop"):
        checks = [f for f in fences(name) if PLUGIN_CALL + " check" in f]
        assert checks, name
        for f in checks:
            assert "--mode" in f and "--answer" in f, name


def test_plan_checks_use_the_sent_copy_from_a_private_folder():
    for name in ("plan-review", "claudex-loop"):
        text = SKILLS[name]
        assert 'PLAN_RUN_DIR=$(mktemp -d "$SCRATCH_DIR/plan-review-XXXXXXXX")' in text, name
        # The copy goes through the adapter's confined reader, never a bare cp (inspection
        # round 1, finding 3). Plan 2026-12-02 H.4: `--review-root "$TARGET"` is mandatory.
        assert re.search(r'stage-plan --review-root "\$TARGET" --plan "\$PLAN_FILE" '
                         r'--to "\$PLAN_RUN_DIR/plan-sent-r\$ROUND\.md"', text), name
        assert 'cp -- "$PLAN_FILE"' not in text, name
        plan_checks = [f for f in fences(name) if PLUGIN_CALL + " check --mode plan" in f]
        assert plan_checks, name
        for f in plan_checks:
            assert '--plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md"' in f, name
        assert 'cmp -s -- "$PLAN_FILE" "$PLAN_RUN_DIR/plan-sent-r$ROUND.md"' in text, name
        assert "plan changed since the approving round" in text, name


def test_plan_rounds_keep_every_file_in_the_run_folder_and_set_the_round_once():
    """Inspection round 1, findings 1 and 2: prompts, answers and stderr of a plan round live
    in the invocation's own folder, and every block that uses ROUND and PLAN_RUN_DIR
    refuses to run without them instead of incrementing or inheriting a stale value."""
    for name in ("plan-review", "claudex-loop"):
        text = SKILLS[name]
        assert "ROUND=$((ROUND + 1))" not in text, name
        plan_fences = [f for f in fences(name)
                       if any(k in f for k in ("-r$ROUND", "cold-read", "plan-sent", "stage-plan"))]
        assert len(plan_fences) >= 5, name
        for f in plan_fences:
            assert ': "${PLAN_RUN_DIR:?' in f, (name, f[:120])
            # The cold-read is no exception (inspection round 2, finding 9): it is built
            # from and checked against the approving round's sent copy.
            assert ': "${ROUND:?' in f, (name, f[:120])
            for flag in ("--prompt-file", "--out-file", "--err-file", "--answer", "--out "):
                for m in re.finditer(re.escape(flag) + r'\s+"([^"]+)"', f):
                    assert m.group(1).startswith("$PLAN_RUN_DIR/"), (name, flag, m.group(1))


def test_cold_read_and_exposure_rechecks_are_checked_too():
    assert '--answer "$PLAN_RUN_DIR/cold-read-verdict.txt"' in SKILLS["claudex-loop"]
    for name in ("code-review", "audit"):
        text = SKILLS[name]
        assert "ATTEMPT=2" in text and '--attempt "$ATTEMPT"' in text, name
        assert "check --mode exposure" in text, name
    assert "EXPOSURE: INCOMPLETE" in SKILLS["audit"]
    assert "exposure pass incomplete" in SKILLS["code-review"]


def test_plan_and_exposure_fallbacks_start_only_the_plugin_adapter():
    for name in ("plan-review", "claudex-loop", "code-review"):
        text = SKILLS[name]
        assert 'ADAPTER="${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"' in text, name
        assert PLUGIN_CALL + ' adapter-check --repo "$TARGET" || ADAPTER=' in text, name
        for line in text.splitlines():
            if '"$ADAPTER"' in line and "python" in line:
                assert 'python -I -B "$ADAPTER"' in line, (name, line)
        # no relative adapter call for a plan or exposure round
        assert not re.search(r"python3?\s+(?:scripts|tools)/fallback_review\.py\s+--plan\s+\"\$PLAN_FILE\"", text), name
        assert "--require-verdicts\n     \"EXPOSURE:SAFE|UNSAFE\"" not in text, name
    for name in ("plan-review", "claudex-loop"):
        assert "scripts/fallback_review.py --plan" not in SKILLS[name], name


def test_the_coderabbit_call_is_gated():
    text = SKILLS["code-review"]
    assert "<!-- claudex-coderabbit-gate:begin -->" in text
    assert "the old side of the diff is not secret-scanned" in text
    loose = [f for f in fences("code-review") if "coderabbit review" in f]
    assert len(loose) == 1 and 'if [ "$SCAN_EXIT" -ne 0 ]' in loose[0]


def test_the_plan_frame_carries_the_network_surface_table():
    for name in ("plan-review", "claudex-loop"):
        text = SKILLS[name]
        assert "## Network surface and attack classes" in text, name
        assert "| class | applies? | where in this plan / why not | required test |" in text, name
        assert "Before installing a public instance the client may run the security-checker; " \
               "this plan does not depend on it." in text, name
        assert "docs/attack-classes.md" in text, name


def test_fallback_md_has_no_direct_codex_exec():
    text = (REPO / "FALLBACK.md").read_text(encoding="utf-8")
    assert "codex exec" not in text
    assert "--attack-classes" in text and "exit 5" in text.lower()


def test_reference_page_carries_the_corrections():
    text = (REPO / "docs" / "attack-classes.md").read_text(encoding="utf-8")
    assert len(re.findall(r"^## AC\d+ ", text, re.M)) == 10
    assert "BYPASSRLS" in text and "table owner" in text
    assert text.count("Never use a key you find against its service") == 2
    assert "never locally on a foreign" in text
    assert not re.search(r"\bV\d+\.\d+|CWE-\d+", text)


# --- inspection round 2 (findings 9-13, 17): the blocks are run, not only read ---------

def _posix(path) -> str:
    """Git Bash needs /c/... for a drive path (memory: bash-tests-path-attrappen-windows)."""
    s = Path(path).as_posix()
    if re.match(r"^[A-Za-z]:/", s):
        s = "/" + s[0].lower() + s[2:]
    return s


def _fake_wrapper(tmp_path, log):
    """tools/codex_ro.py in the run's cwd: logs its argv, writes its --out-file and
    prints a THREAD_ID line, like the real wrapper on a fresh exec.

    Like the real wrapper's argparse (`--effort` has `choices`, scripts/codex_ro.py), it
    refuses an empty `--model` and an `--effort` outside the allowed set with exit 2. It
    logs that refusal as a `REFUSED` line, so a test can tell "the block stopped before
    the wrapper" from "the wrapper was started and refused" (code review 2, TESTS 1)."""
    tools = tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    (tools / "codex_ro.py").write_text(
        "import sys\n"
        "a = sys.argv[1:]\n"
        "def val(f):\n"
        "    return a[a.index(f) + 1] if f in a and a.index(f) + 1 < len(a) else None\n"
        "if ('--model' in a and not val('--model')) or ('--effort' in a and val('--effort')"
        " not in ('low', 'medium', 'high', 'xhigh', 'max')):\n"
        f"    open({str(log)!r}, 'a', encoding='utf-8').write('REFUSED ' + ' '.join(a) + '\\n')\n"
        "    sys.exit(2)\n"
        f"open({str(log)!r}, 'a', encoding='utf-8').write('WRAPPER ' + ' '.join(a) + '\\n')\n"
        "out = a[a.index('--out-file') + 1]\n"
        "open(out, 'w', encoding='utf-8').write('answer\\n')\n"
        "print('THREAD_ID=thr-1')\n", encoding="utf-8")


def _fake_plugin(tmp_path, log):
    """A plugin root whose attack_classes.py only logs its argv and asks for a rerun."""
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True, exist_ok=True)
    (plugin / "scripts" / "attack_classes.py").write_text(
        "import os, sys\n"
        "a = sys.argv[1:]\n"
        "ans = a[a.index('--answer') + 1] if '--answer' in a else ''\n"
        f"open({str(log)!r}, 'a', encoding='utf-8').write("
        "'CHECK ' + ' '.join(a) + ' exists=' + str(os.path.isfile(ans)) + '\\n')\n"
        "print('COVERAGE: INCOMPLETE')\nprint('RESULT: NONE')\nprint('DECISION: rerun')\n"
        "sys.exit(1)\n", encoding="utf-8")
    return plugin


def _run(tmp_path, body):
    script = tmp_path / "run.sh"
    script.write_text(
        f'python() {{ "{_posix(sys.executable)}" "$@"; }}\n' + body,
        encoding="utf-8", newline="\n")
    return subprocess.run([BASH, str(script)], capture_output=True, timeout=60, cwd=tmp_path)


def _fence_with(name, *needles):
    found = [f for f in fences(name) if all(n in f for n in needles)]
    assert len(found) == 1, (name, needles, len(found))
    return found[0]


def test_the_round_cap_counts_the_completed_round():
    """Finding 10: ROUND is set in the copy block, so after the last allowed round it
    still holds that round's number; `>` lets one more round through."""
    for name in ("plan-review", "claudex-loop"):
        text = SKILLS[name]
        assert "If `ROUND >= MAX_ROUNDS`" in text, name
        assert not re.search(r"(?i)round\s*`?\s*>\s*`?MAX_ROUNDS", text), name
        assert "Increment round" not in text and "increment round" not in text, name


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("round_set, inlined, launched", [
    (False, True, False),   # no approving round named
    (True, False, False),   # prompt built from something other than the sent copy
    (True, True, True),
])
def test_cold_read_starts_only_on_the_approving_rounds_sent_copy(tmp_path, round_set, inlined, launched):
    """Finding 9: the cold-read prompt is built from plan-sent-r$ROUND.md, the file the
    check gets, and the launch block refuses otherwise."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    sent = "# Plan\r\nthe approved text\r\n"
    (run_dir / "plan-sent-r3.md").write_bytes(sent.encode())
    other = "# Plan\nthe live text, changed later\n"
    body = sent.replace("\r\n", "\n") if inlined else other
    (run_dir / "cold-read-prompt.txt").write_text(
        "You are an adversarial reviewer.\n=== BEGIN PLAN ===\n" + body + "=== END PLAN ===\n",
        encoding="utf-8", newline="\n")
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    block = _fence_with("claudex-loop", "cold-read-prompt.txt", "codex_ro.py")
    done = _run(tmp_path, f'PLAN_RUN_DIR="{_posix(run_dir)}"\nMODEL=m1\nEFFORT=medium\n'
                + ("ROUND=3\n" if round_set else "") + block)
    ran = log.exists() and "WRAPPER" in log.read_text(encoding="utf-8")
    assert ran == launched, done.stdout.decode() + done.stderr.decode()
    if not launched:
        assert done.returncode != 0
    assert "the approving round's sent copy" in " ".join(SKILLS["claudex-loop"].split())


def _exposure_fences(name):
    # The recheck block (code-review) also starts with ATTEMPT=1, but resumes the session.
    firsts = [f for f in fences(name) if "ATTEMPT=1" in f and "codex_ro.py" in f and "--resume" not in f]
    assert len(firsts) == 1, (name, len(firsts))
    first = firsts[0]
    check = _fence_with(name, "check --mode exposure")
    rerun = _fence_with(name, "ATTEMPT=2", "codex_ro.py")
    # audit's <component> is a placeholder the runner fills in (and `<>` is no Windows name)
    return tuple(f.replace("<component>", "web") for f in (first, check, rerun))


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["code-review", "audit"])
def test_exposure_rerun_refuses_without_the_captured_session(tmp_path, name):
    """Finding 11: an empty EXPOSURE_THREAD_ID makes the wrapper start a FRESH session."""
    _f, _c, rerun = _exposure_fences(name)
    assert ': "${EXPOSURE_THREAD_ID:?' in rerun, name
    assert rerun.index(': "${EXPOSURE_THREAD_ID:?') < rerun.index("codex_ro.py"), name
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    (tmp_path / "s").mkdir()
    done = _run(tmp_path, f'SCRATCH_DIR="{_posix(tmp_path / "s")}"\nSCRATCH="$SCRATCH_DIR"\n'
                'ROUND=1\nEXPOSURE_THREAD_ID=\n' + rerun)
    assert done.returncode != 0
    assert not log.exists(), log.read_text(encoding="utf-8")


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["code-review", "audit"])
def test_exposure_attempts_run_wrapper_then_checker_on_that_answer(tmp_path, name):
    """Finding 11: per attempt the wrapper writes an answer and the check judges exactly
    that file with the same attempt number; attempt 2 resumes the captured session."""
    first, check, rerun = _exposure_fences(name)
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    plugin = _fake_plugin(tmp_path, log)
    (tmp_path / "s").mkdir()
    # EXPOSURE_MODEL/EXPOSURE_EFFORT: the strict stand-in refuses empty values, and these
    # blocks take them from an earlier shell (follow-up reported for code-review/audit).
    head = (f'SCRATCH_DIR="{_posix(tmp_path / "s")}"\nSCRATCH="$SCRATCH_DIR"\nROUND=1\n'
            'REVIEW_RUN_DIR="$SCRATCH_DIR"\nAUDIT_RUN_DIR="$SCRATCH_DIR"\n'
            f'CLAUDE_PLUGIN_ROOT="{_posix(plugin)}"\n'
            'EXPOSURE_MODEL=m-x\nEXPOSURE_EFFORT=high\n')
    # Inspection r3, finding 7: every block is its own Bash call, a fresh shell. Only what
    # the runner hands over by hand survives: attempt number, wrapper exit, thread id.
    w1 = _run(tmp_path, head + first)
    tid = [ln[len("THREAD_ID="):] for ln in w1.stdout.decode().splitlines()
           if ln.startswith("THREAD_ID=")]
    assert tid == ["thr-1"], w1.stdout.decode() + w1.stderr.decode()
    _run(tmp_path, head + f"ATTEMPT=1\nWRAPPER_EXIT={w1.returncode}\n" + check)
    w2 = _run(tmp_path, head + f"EXPOSURE_THREAD_ID={tid[0]}\n" + rerun)
    done = _run(tmp_path, head + f"ATTEMPT=2\nWRAPPER_EXIT={w2.returncode}\n" + check)
    lines = log.read_text(encoding="utf-8").splitlines()
    assert [ln.split()[0] for ln in lines] == ["WRAPPER", "CHECK", "WRAPPER", "CHECK"], \
        lines + [done.stderr.decode()]

    def flag(line, f):
        parts = line.split()
        return parts[parts.index(f) + 1]
    for attempt, (w, c) in enumerate(((lines[0], lines[1]), (lines[2], lines[3])), start=1):
        assert flag(c, "--answer") == flag(w, "--out-file"), (w, c)
        assert flag(c, "--attempt") == str(attempt), c
        assert c.endswith("exists=True"), c
    assert "--resume" not in lines[0].split()
    assert flag(lines[2], "--resume") == "thr-1"


def test_exposure_fallback_never_writes_the_native_answer_path():
    """Finding 12: the adapter clears its --out before preflight; sharing the native
    attempt's path erased that attempt's answer."""
    fallback = _fence_with("code-review", "--attack-classes exposure")
    m = re.search(r'--out\s+"([^"]+)"', fallback)
    assert m and m.group(1) == "$REVIEW_RUN_DIR/exposure-fallback-r$ROUND-a$ATTEMPT.txt", m
    native = {x for f in fences("code-review") if "codex_ro.py" in f
              for x in re.findall(r'--out-file\s+"([^"]+)"', f)}
    assert m.group(1) not in native


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("text, want", [
    ("COVERAGE: COMPLETE\nRESULT: APPROVED\nDECISION: acc\rept\n", "no-review"),
    ("COVERAGE: COMP\rLETE\nRESULT: APPROVED\nDECISION: accept\n", "no-review"),
    ("COVERAGE: INCOMPLETE\nRESULT: APPROVED\nDECISION: accept\n", "no-review"),
    ("RESULT: APPROVED\nDECISION: accept\n", "no-review"),
    ("COVERAGE: COMPLETE\nCOVERAGE: INCOMPLETE\nDECISION: accept\n", "no-review"),
    ("COVERAGE: COMPLETE\r\nRESULT: APPROVED\r\nDECISION: accept\r\n", "accept"),
    ("COVERAGE: COMPLETE\nRESULT: APPROVED\nDECISION: accept\n", "accept"),
])
def test_decision_block_needs_complete_coverage_and_keeps_inner_carriage_returns(tmp_path, text, want):
    """Finding 13: only a line-ending CR is dropped, and a checker accept needs exactly one
    `COVERAGE: COMPLETE` line."""
    assert skill_decision(tmp_path, "check", text, 0) == want


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_coderabbit_uploads_the_directory_that_was_scanned(tmp_path):
    """Finding 17: the scan covers $TARGET; the upload must come from $TARGET too, not
    from whatever checkout the shell happens to stand in."""
    target, elsewhere = tmp_path / "target", tmp_path / "elsewhere"
    target.mkdir()
    elsewhere.mkdir()
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True)
    (plugin / "scripts" / "attack_classes.py").write_text(
        "import sys\nprint('SCAN: clean')\nsys.exit(0)\n", encoding="utf-8")
    # The stand-in is a shell function, not a file on PATH: the hardened sandbox mounts
    # /tmp and /work noexec, so a script under tmp_path cannot be started there (closing
    # gate r0, TESTS-1). Functions reach the gate's ( cd ... ) subshell, and it writes
    # into the directory it was called from, exactly as the file stand-in did. PATH
    # stays exclusive to an empty folder, so the real CLI can never be the one found.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    bin_posix = _posix(bindir)
    m = re.search(r"<!-- claudex-coderabbit-gate:begin -->\s*```bash\n(.*?)```", SKILLS["code-review"], re.S)
    assert m
    script = tmp_path / "run.sh"
    script.write_text(
        f'export PATH="{bin_posix}"\n'
        'coderabbit() { echo "$@" >> ./coderabbit-ran-here; }\n'
        '[ "$(type -t coderabbit)" = function ] || { echo "stand-in not first"; exit 9; }\n'
        f'python() {{ "{_posix(sys.executable)}" "$@"; }}\n'
        f'CLAUDE_PLUGIN_ROOT="{_posix(plugin)}"\nTARGET="{_posix(target)}"\n'
        'CODERABBIT_CONFIRMED=yes\n' + m.group(1), encoding="utf-8", newline="\n")
    done = subprocess.run([BASH, str(script)], capture_output=True, timeout=60, cwd=elsewhere)
    assert done.returncode != 9, "the coderabbit stand-in is not the one on PATH"
    assert not (elsewhere / "coderabbit-ran-here").exists(), "uploaded the cwd checkout"
    assert "review --agent" in (target / "coderabbit-ran-here").read_text(), \
        done.stdout.decode() + done.stderr.decode()


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["plan-review", "claudex-loop"])
def test_plan_resume_refuses_without_the_captured_session(tmp_path, name):
    """Same class as finding 11, on the plan loop: `--resume ""` makes the wrapper start a
    FRESH exec, so rounds 2..MAX would lose every earlier critique without a word."""
    block = _fence_with(name, '--resume "$THREAD_ID"', "codex_ro.py")
    assert block.index(': "${THREAD_ID:?') < block.index("codex_ro.py"), name
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    done = _run(tmp_path, f'PLAN_RUN_DIR="{_posix(run_dir)}"\nROUND=2\nTHREAD_ID=\n'
                'MODEL=m1\nEFFORT=medium\n' + block)
    assert done.returncode != 0
    assert not log.exists(), log.read_text(encoding="utf-8")


# --- inspection round 3 (findings 2 and 7): state handed between separate Bash calls ---

THREAD_LINE = re.compile(r"`THREAD_ID=`\s+line\s+the\s+wrapper\s+prints")


@pytest.mark.parametrize("name", ["plan-review", "claudex-loop", "code-review", "audit"])
def test_skills_take_the_session_from_the_wrappers_thread_id_line(name):
    """Inspection r3, finding 2: the wrapper prints `THREAD_ID=<id>` on stdout and keeps
    the raw `thread.started` JSON in its stream file, which the runner never sees. A skill
    that names thread.started as the source sends the runner after a line that is not
    there -- and the resume guard then refuses round 2."""
    text = " ".join(SKILLS[name].split())
    assert "thread.started" not in text, name
    assert THREAD_LINE.search(text), name


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["plan-review", "claudex-loop"])
def test_plan_round_one_thread_id_reaches_the_resume(tmp_path, name):
    """Inspection r3, finding 2: round 1 and round 2 are separate Bash calls. What round 1
    prints as `THREAD_ID=` is what the runner carries over, and it must arrive as
    --resume in round 2."""
    first = [f for f in fences(name) if "codex_ro.py" in f and "--resume" not in f
             and "codex-verdict-r$ROUND.txt" in f]
    assert len(first) == 1, (name, len(first))
    resume = _fence_with(name, '--resume "$THREAD_ID"', "codex_ro.py")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True)
    (plugin / "scripts" / "claudex_roles.py").write_text(
        "print('role=plan-review model=m1 effort=medium')\n", encoding="utf-8")
    head = (f'PLAN_RUN_DIR="{_posix(run_dir)}"\nCLAUDE_PLUGIN_ROOT="{_posix(plugin)}"\n'
            'TARGET=.\n')
    done = _run(tmp_path, head + "ROUND=1\n" + first[0])
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    # exactly what the skill tells the runner to take: the `THREAD_ID=` line of stdout
    ids = [ln[len("THREAD_ID="):] for ln in done.stdout.decode().splitlines()
           if ln.startswith("THREAD_ID=")]
    assert ids == ["thr-1"], done.stdout.decode()
    # Code review 2, DOD 2: MODEL and EFFORT are handed over like THREAD_ID, from the
    # role spec round 1 resolved -- the new shell has nothing else.
    done = _run(tmp_path, head + f"ROUND=2\nTHREAD_ID={ids[0]}\nMODEL=m1\nEFFORT=medium\n"
                + resume)
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    calls = log.read_text(encoding="utf-8").splitlines()
    assert len(calls) == 2, calls
    assert [c.split()[0] for c in calls] == ["WRAPPER", "WRAPPER"], calls
    argv = calls[1].split()
    assert argv[argv.index("--resume") + 1] == "thr-1", calls
    for line in calls:
        a = line.split()
        assert (a[a.index("--model") + 1], a[a.index("--effort") + 1]) == ("m1", "medium"), calls


# --- code review 2 (DOD 2, TESTS 1): model and effort in every fresh-shell launch -------

def _plan_launch_blocks():
    return [
        ("plan-review", "resume", _fence_with("plan-review", '--resume "$THREAD_ID"', "codex_ro.py")),
        ("claudex-loop", "resume", _fence_with("claudex-loop", '--resume "$THREAD_ID"', "codex_ro.py")),
        ("claudex-loop", "cold-read",
         _fence_with("claudex-loop", "cold-read-prompt.txt", "codex_ro.py")),
    ]


def _launch_case(tmp_path, values):
    """A run folder in which the launch block would get past every other guard: sent copy
    inlined in the cold-read prompt, ROUND and THREAD_ID handed over."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "plan-sent-r2.md").write_text("# Plan\nthe approved text\n", encoding="utf-8",
                                             newline="\n")
    (run_dir / "cold-read-prompt.txt").write_text(
        "=== BEGIN PLAN ===\n# Plan\nthe approved text\n=== END PLAN ===\n",
        encoding="utf-8", newline="\n")
    head = f'PLAN_RUN_DIR="{_posix(run_dir)}"\nTARGET=.\nROUND=2\nTHREAD_ID=thr-1\n'
    # `unset` also drops whatever the test process happened to inherit
    for key in ("MODEL", "EFFORT"):
        head += f"{key}={values[key]}\n" if key in values else f"unset {key}\n"
    return head


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("idx", [0, 1, 2], ids=["plan-review-resume", "claudex-loop-resume",
                                                "claudex-loop-cold-read"])
@pytest.mark.parametrize("missing", ["MODEL", "EFFORT"])
def test_plan_launch_blocks_refuse_without_model_or_effort(tmp_path, idx, missing):
    """Code review 2, DOD 2: every Bash call is a new shell. The resume and cold-read
    blocks used $MODEL/$EFFORT set in round 1's shell; with only THREAD_ID handed over the
    real wrapper got `--effort ""` and refused, so the round never reached the checker.
    The block must stop on its own, before the wrapper, naming what is missing."""
    name, _, block = _plan_launch_blocks()[idx]
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    values = {"MODEL": "gpt-x", "EFFORT": "low"}
    del values[missing]
    done = _run(tmp_path, _launch_case(tmp_path, values) + block)
    assert done.returncode != 0
    assert not log.exists(), log.read_text(encoding="utf-8")
    assert missing in done.stderr.decode(), done.stderr.decode()
    guard = f': "${{{missing}:?'
    assert guard in block and block.index(guard) < block.index("codex_ro.py"), (name, missing)


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("idx", [0, 1, 2], ids=["plan-review-resume", "claudex-loop-resume",
                                                "claudex-loop-cold-read"])
def test_plan_launch_blocks_pass_the_handed_over_model_and_effort(tmp_path, idx):
    """Code review 2, TESTS 1: with the values handed over -- a non-default role override
    here -- exactly those reach the wrapper's argv, not a wrapper default."""
    name, kind, block = _plan_launch_blocks()[idx]
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    done = _run(tmp_path, _launch_case(tmp_path, {"MODEL": "gpt-x", "EFFORT": "low"}) + block)
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    calls = log.read_text(encoding="utf-8").splitlines()
    assert len(calls) == 1 and calls[0].split()[0] == "WRAPPER", calls
    a = calls[0].split()
    assert a[a.index("--model") + 1] == "gpt-x", calls
    assert a[a.index("--effort") + 1] == "low", calls
    if kind == "resume":
        assert a[a.index("--resume") + 1] == "thr-1", calls
    else:
        assert "--resume" not in a, calls


@pytest.mark.parametrize("name", ["plan-review", "claudex-loop"])
def test_skills_say_model_and_effort_are_handed_to_every_new_shell(name):
    """Code review 2, DOD 2: the handover is written down next to the THREAD_ID one, so
    the runner knows to carry MODEL and EFFORT and where they come from."""
    text = " ".join(SKILLS[name].split())
    assert "set `MODEL=<model>` and `EFFORT=<effort>`" in text, name
    assert "claudex_roles.py --spec plan-review" in text, name


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["code-review", "audit"])
@pytest.mark.parametrize("env, ran, attempt", [
    ("", False, None),                          # fresh shell: nothing carried over
    ("WRAPPER_EXIT=0\n", False, None),          # attempt number missing
    ("ATTEMPT=2\n", False, None),               # wrapper exit missing
    ("ATTEMPT=1\nWRAPPER_EXIT=3\n", False, None),  # blind run is no exposure verdict
    ("ATTEMPT=2\nWRAPPER_EXIT=0\n", True, "2"),
])
def test_exposure_check_needs_the_attempt_and_exit_handed_over(tmp_path, name, env, ran, attempt):
    """Inspection r3, finding 7: the check is its own Bash call, a new shell. Without the
    attempt number carried over it ran with --attempt "" against the wrong file name."""
    _first, check, _rerun = _exposure_fences(name)
    log = tmp_path / "calls.log"
    plugin = _fake_plugin(tmp_path, log)
    (tmp_path / "s").mkdir()
    head = (f'SCRATCH_DIR="{_posix(tmp_path / "s")}"\nSCRATCH="$SCRATCH_DIR"\nROUND=1\n'
            'REVIEW_RUN_DIR="$SCRATCH_DIR"\nAUDIT_RUN_DIR="$SCRATCH_DIR"\n'
            f'CLAUDE_PLUGIN_ROOT="{_posix(plugin)}"\n')
    done = _run(tmp_path, head + env + check)
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    assert bool(calls) == ran, calls + [done.stderr.decode()]
    if not ran:
        assert done.returncode != 0
    else:
        parts = calls[0].split()
        assert parts[parts.index("--attempt") + 1] == attempt, calls


# --- closing gate r0 (DOD-2, TESTS-3): every check block refuses each missing handoff ----

# (skill, needles that pick exactly one fence, handoff variables that block needs)
CHECK_BLOCKS = [
    ("code-review", ("check --mode exposure",),
     ("SCRATCH_DIR", "ROUND", "ATTEMPT", "WRAPPER_EXIT", "REVIEW_RUN_DIR")),
    ("audit", ("check --mode exposure",), ("SCRATCH", "ATTEMPT", "WRAPPER_EXIT", "AUDIT_RUN_DIR")),
    ("plan-review", ("check --mode plan", "codex-verdict-r$ROUND.txt"),
     ("PLAN_RUN_DIR", "ROUND", "WRAPPER_EXIT")),
    ("claudex-loop", ("check --mode plan", "codex-verdict-r$ROUND.txt"),
     ("PLAN_RUN_DIR", "ROUND", "WRAPPER_EXIT")),
    ("claudex-loop", ("check --mode plan", "cold-read-verdict.txt"),
     ("PLAN_RUN_DIR", "ROUND", "WRAPPER_EXIT")),
]


def _check_case_head(tmp_path, plugin):
    """Every handoff a check block may need, set to a valid value. The test then takes one
    away with `unset`, which also drops anything the test process happened to inherit."""
    (tmp_path / "s").mkdir(exist_ok=True)
    return (f'SCRATCH_DIR="{_posix(tmp_path / "s")}"\nSCRATCH="$SCRATCH_DIR"\n'
            'PLAN_RUN_DIR="$SCRATCH_DIR"\nREVIEW_RUN_DIR="$SCRATCH_DIR"\n'
            'AUDIT_RUN_DIR="$SCRATCH_DIR"\nROUND=1\nATTEMPT=1\nWRAPPER_EXIT=0\n'
            f'CLAUDE_PLUGIN_ROOT="{_posix(plugin)}"\n')


def _check_block(name, needles):
    return _fence_with(name, *needles).replace("<component>", "web")


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name, needles, needed", CHECK_BLOCKS,
                         ids=[f"{c[0]}-{c[1][-1][:16]}" for c in CHECK_BLOCKS])
def test_each_check_block_refuses_every_missing_handoff(tmp_path, name, needles, needed):
    """Closing gate r0, DOD-2 / TESTS-3: each check is its own Bash call, a new shell. The
    earlier fixtures preset ROUND and the scratch folder, so a block that interpolated an
    unset one ran the checker on `/exposure-r-a1.txt` unnoticed. Without any single
    handoff the block must stop before the checker starts, and name what is missing."""
    block = _check_block(name, needles)
    log = tmp_path / "calls.log"
    plugin = _fake_plugin(tmp_path, log)
    head = _check_case_head(tmp_path, plugin)
    # positive control: with everything handed over the checker does run
    done = _run(tmp_path, head + block)
    assert log.exists() and "CHECK" in log.read_text(encoding="utf-8"), \
        done.stdout.decode() + done.stderr.decode()
    log.unlink()
    for var in needed:
        done = _run(tmp_path, head + f"unset {var}\n" + block)
        err = done.stderr.decode()
        assert not log.exists(), (var, log.read_text(encoding="utf-8"))
        assert done.returncode != 0, (name, var, err)
        assert var in err, (name, var, err)


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name, needles, needed", CHECK_BLOCKS,
                         ids=[f"{c[0]}-{c[1][-1][:16]}" for c in CHECK_BLOCKS])
@pytest.mark.parametrize("wrapper_exit", ["1", "3", "4", "124"])
def test_each_check_block_runs_only_after_wrapper_exit_zero(tmp_path, name, needles, needed, wrapper_exit):
    """Closing gate r0, DOD-2: "only after a wrapper exit 0" was prose in the plan and
    cold-read checks. A blind (3) or unsandboxed (4) answer must not reach the checker."""
    block = _check_block(name, needles)
    assert ': "${WRAPPER_EXIT:?' in block, name
    log = tmp_path / "calls.log"
    plugin = _fake_plugin(tmp_path, log)
    head = _check_case_head(tmp_path, plugin)
    done = _run(tmp_path, head + f"WRAPPER_EXIT={wrapper_exit}\n" + block)
    assert not log.exists(), log.read_text(encoding="utf-8")
    assert done.returncode == 2, (done.returncode, done.stderr.decode())


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["code-review", "audit"])
@pytest.mark.parametrize("which", ["first", "rerun"])
@pytest.mark.parametrize("missing", ["EXPOSURE_MODEL", "EXPOSURE_EFFORT"])
def test_exposure_launch_blocks_refuse_without_model_or_effort(tmp_path, name, which, missing):
    """Gate 2, same class as DOD-2: every Bash call is a new shell, so the exposure launch
    blocks demand the role's model and effort instead of passing empty values on."""
    first, _check, rerun = _exposure_fences(name)
    block = first if which == "first" else rerun
    assert block.index(f': "${{{missing}:?') < block.index("codex_ro.py"), (name, which)
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    (tmp_path / "s").mkdir()
    head = (f'SCRATCH_DIR="{_posix(tmp_path / "s")}"\nSCRATCH="$SCRATCH_DIR"\nROUND=1\n'
            'EXPOSURE_THREAD_ID=thr-1\nEXPOSURE_MODEL=gpt-x\nEXPOSURE_EFFORT=low\n'
            f'unset {missing}\n')
    done = _run(tmp_path, head + block)
    assert done.returncode != 0
    assert not log.exists(), log.read_text(encoding="utf-8")
    assert missing in done.stderr.decode()


# --- CodeRabbit follow-up (2.9.0): recheck block and the missing handoff guards --------

def _recheck_fence():
    return _fence_with("code-review", "exposure-recheck-prompt-r$ROUND.txt", "codex_ro.py")


# Every exposure launch block is a new shell: each value it interpolates is demanded, so a
# missing one stops the block instead of writing to `/exposure-r-a1.txt`.
LAUNCH_BLOCKS = [
    ("code-review", "first", ("EXPOSURE_MODEL", "EXPOSURE_EFFORT", "ROUND", "SCRATCH_DIR")),
    ("code-review", "rerun", ("EXPOSURE_THREAD_ID", "EXPOSURE_MODEL", "EXPOSURE_EFFORT", "ROUND", "SCRATCH_DIR")),
    ("code-review", "recheck", ("EXPOSURE_THREAD_ID", "EXPOSURE_MODEL", "EXPOSURE_EFFORT", "ROUND", "SCRATCH_DIR")),
    ("audit", "first", ("EXPOSURE_MODEL", "EXPOSURE_EFFORT", "SCRATCH")),
    ("audit", "rerun", ("EXPOSURE_THREAD_ID", "EXPOSURE_MODEL", "EXPOSURE_EFFORT", "SCRATCH")),
]


def _launch_block(name, which):
    if which == "recheck":
        return _recheck_fence()
    first, _check, rerun = _exposure_fences(name)
    return first if which == "first" else rerun


def _launch_head(tmp_path):
    (tmp_path / "s").mkdir(exist_ok=True)
    return (f'SCRATCH_DIR="{_posix(tmp_path / "s")}"\nSCRATCH="$SCRATCH_DIR"\nROUND=2\n'
            'EXPOSURE_THREAD_ID=thr-1\nEXPOSURE_MODEL=gpt-x\nEXPOSURE_EFFORT=low\n')


def test_code_review_has_a_marked_recheck_block():
    """CR 13: the prose promised a recheck that resumes the session with ATTEMPT=1, but the
    only resuming block was the format rerun (ATTEMPT=2, exposure-rerun-r$ROUND.txt)."""
    block = _recheck_fence()
    assert "ATTEMPT=1" in block and "ATTEMPT=2" not in block
    assert '--resume "$EXPOSURE_THREAD_ID"' in block
    assert "exposure-rerun-r$ROUND.txt" not in block
    text = SKILLS["code-review"]
    assert "<!-- claudex-exposure-recheck:begin -->" in text
    assert "<!-- claudex-exposure-recheck:end -->" in text


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_recheck_block_resumes_the_session_as_attempt_one_of_a_new_round(tmp_path):
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    done = _run(tmp_path, _launch_head(tmp_path) + _recheck_fence())
    assert done.returncode == 0, done.stderr.decode()
    parts = log.read_text(encoding="utf-8").split()
    assert parts[0] == "WRAPPER"

    def flag(f):
        return parts[parts.index(f) + 1]
    assert flag("--resume") == "thr-1"
    assert flag("--out-file").endswith("/s/exposure-r2-a1.txt")
    assert flag("--prompt-file").endswith("/s/exposure-recheck-prompt-r2.txt")


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name, which, needed", LAUNCH_BLOCKS, ids=[f"{c[0]}-{c[1]}" for c in LAUNCH_BLOCKS])
def test_each_exposure_launch_block_refuses_every_missing_handoff(tmp_path, name, which, needed):
    """CR 14: Step 2b's wrapper block interpolated ROUND and SCRATCH_DIR without a guard."""
    block = _launch_block(name, which).replace("<component>", "web")
    log = tmp_path / "calls.log"
    _fake_wrapper(tmp_path, log)
    head = _launch_head(tmp_path)
    done = _run(tmp_path, head + block)
    assert log.exists() and "WRAPPER" in log.read_text(encoding="utf-8"), done.stderr.decode()
    log.unlink()
    for var in needed:
        assert block.index(f': "${{{var}:?') < block.index("codex_ro.py"), (name, which, var)
        done = _run(tmp_path, head + f"unset {var}\n" + block)
        assert done.returncode != 0, (name, which, var)
        assert not log.exists(), (var, log.read_text(encoding="utf-8"))
        assert var in done.stderr.decode(), (name, which, var)


def _marked_block(name, marker):
    m = re.search(rf"<!-- {marker}:begin -->\s*```bash\n(.*?)```\s*<!-- {marker}:end -->", SKILLS[name], re.S)
    assert m, (name, marker)
    return m.group(1)


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name, marker, needed", [
    ("code-review", "claudex-exposure-fallback",
     ("SCRATCH_DIR", "REVIEW_RUN_DIR", "ROUND", "ATTEMPT", "LOG_FILE")),
    ("plan-review", "claudex-plan-fallback", ("PLAN_RUN_DIR", "ROUND", "LOG_FILE")),
    ("claudex-loop", "claudex-plan-fallback", ("PLAN_RUN_DIR", "ROUND", "LOG_FILE")),
])
def test_fallback_blocks_refuse_every_missing_handoff(tmp_path, name, marker, needed):
    """CR 14: the fallback blocks wrote to `$SCRATCH_DIR/...-r$ROUND-a$ATTEMPT` and appended
    to `$LOG_FILE` without demanding all of them; an unset LOG_FILE handed the adapter an
    empty log path. Without one of them nothing starts, not even adapter-check."""
    block = _marked_block(name, marker)
    log = tmp_path / "calls.log"
    plugin = _fake_plugin(tmp_path, log)
    (tmp_path / "s").mkdir()
    head = (f'SCRATCH_DIR="{_posix(tmp_path / "s")}"\nPLAN_RUN_DIR="$SCRATCH_DIR"\n'
            'REVIEW_RUN_DIR="$SCRATCH_DIR"\nROUND=1\nATTEMPT=1\n'
            f'LOG_FILE="$SCRATCH_DIR/LOG.md"\nTARGET="{_posix(tmp_path)}"\n'
            f'CLAUDE_PLUGIN_ROOT="{_posix(plugin)}"\n')
    done = _run(tmp_path, head + block)
    assert log.exists() and "adapter-check" in log.read_text(encoding="utf-8"), done.stderr.decode()
    log.unlink()
    for var in needed:
        done = _run(tmp_path, head + f"unset {var}\n" + block)
        assert done.returncode != 0, (name, var)
        assert not log.exists(), (var, log.read_text(encoding="utf-8"))
        assert var in done.stderr.decode(), (name, var)


def test_audit_names_the_incomplete_exposure_outcome():
    """CR 8: the description promised only SAFE/UNSAFE, and an invalid answer could be
    "reported" without saying what the component then stands as."""
    head = SKILLS["audit"].split("\n---", 1)[0]
    assert "`EXPOSURE: INCOMPLETE`" in head and "not reviewed" in head
    flat = " ".join(SKILLS["audit"].split())
    assert "rerun or report it" not in flat
    assert ("When the rerun does not happen, or is invalid again, the component stands as "
            "`EXPOSURE: INCOMPLETE`") in flat


# --- plan 2026-12-02 (U10): D, H.3, H.4, F38, F51, F77 for code-review and audit ---------

RUN_DIR_VAR = {"code-review": "REVIEW_RUN_DIR", "audit": "AUDIT_RUN_DIR"}
RUN_DIR_MAKE = {
    "code-review": 'REVIEW_RUN_DIR=$(mktemp -d "$SCRATCH_DIR/code-review-XXXXXXXX")',
    "audit": 'AUDIT_RUN_DIR=$(mktemp -d "$SCRATCH/audit-XXXXXXXX")',
}


def _commands(block):
    """The block's commands with backslash continuations joined into one line."""
    return block.replace("\\\n", " ").splitlines()


def test_quota_preflight_uses_the_isolated_plugin_path():
    """H.3 (F33): a relative `scripts/codex_usage.py` runs whatever the reviewed repo ships."""
    text = SKILLS["code-review"]
    assert 'python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/codex_usage.py"' in text
    assert not re.search(r"python3?\s+(?:scripts|tools)/codex_usage\.py", text)


@pytest.mark.parametrize("name", ["code-review", "audit"])
def test_every_adapter_and_stage_plan_call_runs_from_the_review_root(name):
    """H.4 (F35, F46): the adapter and stage-plan refuse without `--review-root`, and the
    working directory must be that root. Every call in a bash block starts with
    `env -C "$TARGET"` and names the same `"$TARGET"`; the adapter is the plugin file,
    started isolated, never a repo copy."""
    calls = [ln for f in fences(name) for ln in _commands(f)
             if re.search(r"\bpython", ln) and re.search(r'fallback_review\.py|\bstage-plan\b|"\$ADAPTER"', ln)
             and not ln.lstrip().startswith("#")]
    assert calls, name
    for ln in calls:
        assert 'env -C "$TARGET"' in ln, (name, ln)
        assert '--review-root "$TARGET"' in ln, (name, ln)
        assert ln.index('env -C "$TARGET"') < ln.index("python -I -B"), (name, ln)
        assert re.search(r'python -I -B "(?:\$\{CLAUDE_PLUGIN_ROOT\}/scripts/(?:fallback_review|attack_classes)\.py'
                         r'|\$ADAPTER)"', ln), (name, ln)
    for f in fences(name):
        assert not re.search(r"python3?\s+(?:scripts|tools)/fallback_review\.py", f), name


@pytest.mark.parametrize("name", ["code-review", "audit"])
def test_shell_outputs_land_only_in_the_exclusive_run_folder(name):
    """D.3 (F77): a link the repo ships in `.claudex-tmp/` or a fixed scratch name would turn
    `: > "$DECISION_OUT"` into a write elsewhere. Every shell redirection of the two skills
    writes into the run folder the review created itself with mktemp -d."""
    var = RUN_DIR_VAR[name]
    assert RUN_DIR_MAKE[name] in SKILLS[name], name
    for f in fences(name):
        for target in re.findall(r'(?<![0-9&])>>?\s*"([^"]+)"', f):
            if target == "$DECISION_OUT":
                continue
            assert target.startswith(f"${var}/"), (name, target)
        for value in re.findall(r'^\s*DECISION_OUT="([^"]+)"', f, re.M):
            assert value.startswith(f"${var}/"), (name, value)


@pytest.mark.parametrize("name", ["code-review", "audit"])
def test_exposure_input_is_built_only_from_stage_plan_copies(name):
    """D, F38/F51: the text forbids inlining repo files directly, and the input block makes
    the package with review_package.py out of stage-plan copies."""
    flat = " ".join(SKILLS[name].split())
    assert "only from `stage-plan` copies" in flat, name
    assert "never read a repo file directly into" in flat, name
    assert "excluded: <name> (credential-like name, not sent)" in flat, name
    block = _fence_with(name, "review_package.py", "EXPOSURE_FILES")
    assert "stage-plan" in block and "--excluded" in block, name


def test_dod_fallback_has_no_direct_repo_reads():
    """D (F21, F37): the DoD/docs/tests fallback package is no longer `cat "$SPEC_FILE"` plus
    a bare `git diff` (which starts the repo's textconv drivers)."""
    block = _fence_with("code-review", "review_package.py", "--require-verdicts")
    assert 'cat "$SPEC_FILE"' not in block and 'cat "$DOD_FILE"' not in block
    assert not re.search(r"^\s*(?:\{[^}]*)?git\s+diff", block, re.M)
    assert 'CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR"' in block
    flat = " ".join(SKILLS["code-review"].split())
    assert "the other modes (DoD, docs) are unchanged" not in flat


@pytest.mark.parametrize("name", ["code-review"])
def test_fallback_texts_name_the_user_files(name):
    """B.1/B.2 and F: profiles live in ~/.claudex/fallback.env, remote hosts are released
    only in ~/.claudex/allowed_egress.yaml; the repo's .env is no longer read."""
    flat = " ".join(SKILLS[name].split())
    assert "~/.claudex/fallback.env" in flat, name
    assert "~/.claudex/allowed_egress.yaml" in flat, name


# Stand-ins that record what they were started with: argv, working directory and the
# scratch variable. They are started through `env -C`, so PATH must find this interpreter.

def _write_fake_tools(tmp_path, log):
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True, exist_ok=True)
    rec = (
        "import json, os, shutil, sys\n"
        "a = sys.argv[1:]\n"
        "def val(f):\n"
        "    return a[a.index(f) + 1] if f in a and a.index(f) + 1 < len(a) else None\n"
        "def rec(tool):\n"
        f"    with open({str(log)!r}, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps({'tool': tool, 'cwd': os.getcwd(), 'argv': a,\n"
        "            'scratch': os.environ.get('CLAUDEX_SCRATCH_DIR', '')}) + '\\n')\n")
    (plugin / "scripts" / "attack_classes.py").write_text(
        rec + "rec('ac-' + a[0])\n"
        "if a[0] == 'stage-plan':\n"
        "    src = val('--plan')\n"
        "    if os.path.basename(src).startswith('.env'):\n"
        "        print('STAGE: refused')\n"
        "        print('REASON: --plan: refusing to inline ' + os.path.basename(src) + ' - that name '\n"
        "              'reads as a credential file, and this content goes to a remote model.')\n"
        "        sys.exit(1)\n"
        "    if 'outside' in src:\n"
        "        print('STAGE: refused')\n"
        "        print('REASON: --plan: outside the allowed roots')\n"
        "        sys.exit(1)\n"
        "    shutil.copyfile(src, val('--to'))\n"
        "    print('STAGE: ok')\n"
        "    sys.exit(0)\n"
        "print('ADAPTER: ok' if a[0] == 'adapter-check' else 'SCAN: clean')\n", encoding="utf-8")
    (plugin / "scripts" / "review_package.py").write_text(
        rec + "rec('package')\n"
        "out = val('--out-dir')\n"
        "parts = [a[i + 1] for i, x in enumerate(a) if x == '--part']\n"
        "for p in parts:\n"
        "    if os.path.normcase(os.path.dirname(os.path.realpath(p))) != os.path.normcase(os.path.realpath(out)):\n"
        "        print('PACKAGE: refused'); print('DECISION: no-review'); sys.exit(2)\n"
        "data = ''.join(open(p, encoding='utf-8').read() for p in parts)\n"
        "data += ''.join('excluded: ' + a[i + 1] + '\\n' for i, x in enumerate(a) if x == '--excluded')\n"
        "target = os.path.join(out, val('--name'))\n"
        "open(target, 'x', encoding='utf-8').write(data)\n"
        "print('PACKAGE: ok'); print('PATH: ' + target); print('SHA256: 0')\n", encoding="utf-8")
    (plugin / "scripts" / "fallback_review.py").write_text(
        rec + "rec('adapter')\n"
        "open(val('--out'), 'w', encoding='utf-8').write('answer\\n')\n"
        "print('DECISION: accept')\n", encoding="utf-8")
    return plugin


def _run_from(tmp_path, cwd, body, env=None):
    """Like _run, but from `cwd`, with this interpreter first on PATH for `env -C`.
    `env` replaces the inherited environment (a throwaway home for the real adapter)."""
    script = tmp_path / "run-u10.sh"
    script.write_text(
        f'export PATH="{_posix(Path(sys.executable).parent)}:$PATH"\n'
        f'python() {{ "{_posix(sys.executable)}" "$@"; }}\n' + body,
        encoding="utf-8", newline="\n")
    return subprocess.run([BASH, str(script)], capture_output=True, timeout=120, cwd=cwd, env=env)


def _records(log):
    import json
    return [json.loads(ln) for ln in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []


def _same(a, b):
    return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(os.path.realpath(str(b)))


def _flag(argv, f):
    return argv[argv.index(f) + 1]


def _dod_case(tmp_path):
    target, scratch, elsewhere = tmp_path / "target", tmp_path / "s", tmp_path / "elsewhere"
    for d in (target, scratch, elsewhere):
        d.mkdir()
    run_dir = scratch / "code-review-abc"
    run_dir.mkdir()
    (target / "PLAN.md").write_text("# Plan\n", encoding="utf-8")
    (target / "DOD.md").write_text("- [ ] done\n", encoding="utf-8")
    log = tmp_path / "calls.jsonl"
    plugin = _write_fake_tools(tmp_path, log)
    head = (f'TARGET="{_posix(target)}"\nSCRATCH_DIR="{_posix(scratch)}"\n'
            f'REVIEW_RUN_DIR="{_posix(run_dir)}"\nCLAUDE_PLUGIN_ROOT="{_posix(plugin)}"\n'
            'ROUND=0\nLOG_FILE=REVIEW-LOG.md\nSPEC_FILE=PLAN.md\nDOD_FILE=DOD.md\n'
            'BASE_REF=main\nDIFF_MODE=staged\nSCOPE=dod,quality\n'
            f'GATE_TREE={"a" * 40}\n')
    return target, scratch, run_dir, elsewhere, log, head


# GATE_TREE: a staged gate packages exactly the tree Step 1 pinned (inspection R1, finding 3).
DOD_NEEDED = ("TARGET", "SCRATCH_DIR", "REVIEW_RUN_DIR", "ROUND", "LOG_FILE", "SPEC_FILE",
              "BASE_REF", "DIFF_MODE", "SCOPE", "GATE_TREE")


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("missing", DOD_NEEDED)
def test_dod_fallback_block_refuses_every_missing_handoff(tmp_path, missing):
    block = _fence_with("code-review", "review_package.py", "--require-verdicts")
    _t, _s, _r, elsewhere, log, head = _dod_case(tmp_path)
    done = _run_from(tmp_path, elsewhere, head + f"unset {missing}\n" + block)
    assert done.returncode != 0
    assert not log.exists(), _records(log)
    assert missing in done.stderr.decode(), done.stderr.decode()


# --- inspection R1 (findings 1, 12, 14, 17/F77): the skill blocks run with the REAL
# `attack_classes.py stage-plan` and the REAL `review_package.py` in a throwaway git repo.
# Only the adapter is a stand-in -- its network boundary is what a test must not cross --
# and it records what it would have sent: the package (--plan) and the --system-file.

MARK = {"spec": "SPEC-MARK-7Q2", "dod": "DOD-MARK-4H1", "diff": "DIFF-MARK-3K9",
        "env": "ENV-MARK-9Z5"}
SCANNER_MARK = {"scan": "SCAN: clean", "grype": "GRYPE-MARK-5T3", "hadolint": "HADOLINT-MARK-8W6"}
ADAPTER_PATH = '"${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py"'


def _git(repo, *args):
    done = subprocess.run(["git", "-C", str(repo), "-c", "core.autocrlf=false", *args],
                          capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr.decode(errors="replace")


def _write(path, text):
    path.write_text(text, encoding="utf-8", newline="\n")


def _real_repo(tmp_path):
    """Base commit with plan, DoD, an app file, a compose file and `.env.example`; then a
    STAGED change: app.py carries the diff marker, `.env.example` a value that must never
    reach the package. Scratch is the documented `<repo>/.claudex-tmp/`, the run folder a
    fresh folder in it (as `mktemp -d` would make)."""
    target = tmp_path / "target"
    (target / "deploy").mkdir(parents=True)
    _git(target, "init", "-q", "-b", "main")
    _git(target, "config", "user.email", "t@example.invalid")
    _git(target, "config", "user.name", "t")
    _git(target, "config", "commit.gpgsign", "false")
    _write(target / "PLAN.md", f"# Plan {MARK['spec']}\n")
    _write(target / "DOD.md", f"- [ ] {MARK['dod']}\n")
    _write(target / "app.py", "def route():\n    return 1\n")
    _write(target / "deploy" / "compose.yml", "ports:\n  - 8080:80\n")
    _write(target / ".env.example", "TOKEN=\n")
    _git(target, "add", "PLAN.md", "DOD.md", "app.py", "deploy/compose.yml", ".env.example")
    _git(target, "commit", "-q", "-m", "base")
    _write(target / "app.py", f"def route():\n    return '{MARK['diff']}'\n")
    _write(target / ".env.example", f"TOKEN={MARK['env']}\n")
    _git(target, "add", "app.py", ".env.example")
    scratch = target / ".claudex-tmp"
    run_dir = scratch / "run-abc"
    run_dir.mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    return target, scratch, run_dir


def _stub_adapter(tmp_path, log):
    """The adapter stand-in: records cwd, argv and the TEXT of --plan and --system-file
    (what a provider would receive), writes its --out and accepts."""
    stub = tmp_path / "stub" / "fallback_review.py"
    stub.parent.mkdir()
    stub.write_text(
        "import json, os, sys\n"
        "a = sys.argv[1:]\n"
        "def val(f):\n"
        "    return a[a.index(f) + 1] if f in a and a.index(f) + 1 < len(a) else None\n"
        "def body(f):\n"
        "    p = val(f)\n"
        "    return open(p, encoding='utf-8').read() if p and os.path.isfile(p) else None\n"
        "rec = {'cwd': os.getcwd(), 'argv': a, 'plan': body('--plan'), 'system': body('--system-file')}\n"
        f"open({str(log)!r}, 'a', encoding='utf-8').write(json.dumps(rec) + '\\n')\n"
        "open(val('--out'), 'w', encoding='utf-8').write('answer\\n')\n"
        "print('DECISION: accept')\n", encoding="utf-8")
    return stub


def _with_stub(block, stub):
    assert block.count(ADAPTER_PATH) == 1, block
    return block.replace(ADAPTER_PATH, f'"{_posix(stub)}"')


def _scanner_reports(run_dir, names):
    for key, fname in names.items():
        _write(run_dir / fname, f"{SCANNER_MARK[key]}\n")


def _no_repo_content(text):
    return [m for m in MARK.values() if m in text]


def _dod_head(tmp_path, scope):
    """Real repo, scanner reports in the run folder and the handoffs of the DoD fallback
    block; the block itself unchanged (plugin adapter included)."""
    target, scratch, run_dir = _real_repo(tmp_path)
    _scanner_reports(run_dir, {"scan": "scan-verdict.txt", "grype": "grype.txt",
                               "hadolint": "hadolint.txt"})
    tree = subprocess.run(["git", "-C", str(target), "write-tree"], capture_output=True,
                          timeout=60, check=True).stdout.decode().strip()
    head = (f'GATE_TREE={tree}\nTARGET="{_posix(target)}"\nSCRATCH_DIR="{_posix(scratch)}"\n'
            f'REVIEW_RUN_DIR="{_posix(run_dir)}"\nCLAUDE_PLUGIN_ROOT="{_posix(REPO)}"\n'
            'ROUND=0\nLOG_FILE=REVIEW-LOG.md\nSPEC_FILE=PLAN.md\nDOD_FILE=DOD.md\n'
            f'BASE_REF=main\nDIFF_MODE=staged\nSCOPE={scope}\n')
    return target, run_dir, head, _fence_with("code-review", "review_package.py", "--require-verdicts")


def _dod_real(tmp_path, scope="dod,quality,security"):
    target, scratch, run_dir = _real_repo(tmp_path)
    log = tmp_path / "adapter.jsonl"
    stub = _stub_adapter(tmp_path, log)
    # What Step 2 assembles for the NATIVE round: spec and diff inlined. The fallback must
    # not hand this file -- or anything else carrying repo content -- to the adapter as
    # its system prompt (finding 1).
    _write(scratch / "verify-prompt-r0.txt",
           f"verify prompt\n# Plan {MARK['spec']}\n+    return '{MARK['diff']}'\n")
    _scanner_reports(run_dir, {"scan": "scan-verdict.txt", "grype": "grype.txt",
                               "hadolint": "hadolint.txt"})
    tree = subprocess.run(["git", "-C", str(target), "write-tree"], capture_output=True,
                          timeout=60, check=True).stdout.decode().strip()
    head = (f'GATE_TREE={tree}\nTARGET="{_posix(target)}"\nSCRATCH_DIR="{_posix(scratch)}"\n'
            f'REVIEW_RUN_DIR="{_posix(run_dir)}"\nCLAUDE_PLUGIN_ROOT="{_posix(REPO)}"\n'
            'ROUND=0\nLOG_FILE=REVIEW-LOG.md\nSPEC_FILE=PLAN.md\nDOD_FILE=DOD.md\n'
            f'BASE_REF=main\nDIFF_MODE=staged\nSCOPE={scope}\n')
    block = _with_stub(_fence_with("code-review", "review_package.py", "--require-verdicts"), stub)
    return target, run_dir, log, head, block


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_dod_fallback_sends_repo_content_only_in_the_package(tmp_path):
    """Findings 1 and 14: real stage-plan, real review_package.py, staged diff. The package
    carries spec, DoD, scanner reports and the staged diff, `.env.example` only as
    `excluded:`; the --system-file is a pure grading brief made in the run folder and
    carries no spec, DoD or diff text."""
    target, run_dir, log, head, block = _dod_real(tmp_path)
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + block)
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    recs = _records(log)
    assert len(recs) == 1, recs
    rec, a = recs[0], recs[0]["argv"]
    assert _same(rec["cwd"], target) and _same(_flag(a, "--review-root"), target), rec
    assert _same(_flag(a, "--plan"), run_dir / "verify-input-r0.md"), a
    assert _same(os.path.dirname(_flag(a, "--system-file")), run_dir), a
    assert _same(os.path.dirname(_flag(a, "--out")), run_dir), a
    assert _flag(a, "--require-verdicts") == \
        "DOD:COMPLETE|INCOMPLETE,QUALITY:ACCEPTABLE|REVISE,SECURITY:PASS|FAIL", a
    system = rec["system"]
    assert system is not None, a
    assert _no_repo_content(system) == [], system
    for line in ("DOD: COMPLETE", "QUALITY: ACCEPTABLE", "SECURITY: PASS"):
        assert line in system, (line, system)
    assert "TESTS: ADEQUATE" not in system and "DOCS: COMPLETE" not in system, system
    package = rec["plan"]
    for m in (MARK["spec"], MARK["dod"], MARK["diff"], *SCANNER_MARK.values()):
        assert m in package, (m, package)
    assert "excluded: .env.example" in package and MARK["env"] not in package, package


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_dod_fallback_stops_when_the_real_stage_plan_refuses_the_spec(tmp_path):
    """F21 with the real stage-plan: a spec outside the review root is never sent -- no
    package, no adapter call, and the block fails."""
    _t, run_dir, log, head, block = _dod_real(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    _write(outside / "PLAN.md", f"# {MARK['spec']}\n")
    done = _run_from(tmp_path, tmp_path / "elsewhere",
                     head + f'SPEC_FILE="{_posix(outside / "PLAN.md")}"\n' + block)
    assert done.returncode != 0
    assert _records(log) == []
    assert not (run_dir / "verify-input-r0.md").exists()


def test_staged_dod_fallback_binds_the_package_to_the_gate_tree():
    """Inspection R1, finding 3 in the gate flow: the staged package is built with
    `--expect-tree "$GATE_TREE"`, and the block demands GATE_TREE before anything runs."""
    block = _fence_with("code-review", "review_package.py", "--require-verdicts")
    assert re.search(r'--staged --expect-tree "\$GATE_TREE"', block), block
    assert block.index('"${GATE_TREE:?') < block.index('attack_classes.py" stage-plan'), block


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_staged_dod_fallback_refuses_when_the_index_moved_since_the_gate(tmp_path):
    """The real review_package.py refuses a GATE_TREE that is no longer the index: no
    package, no adapter call."""
    target, run_dir, log, head, block = _dod_real(tmp_path)
    _write(target / "app.py", "def route():\n    return 'later'\n")
    _git(target, "add", "app.py")
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + block)
    assert done.returncode != 0
    assert _records(log) == []
    assert not (run_dir / "verify-input-r0.md").exists()


# --- inspection R2, finding 27: the fallback grades docs like the native path does --
# the configured DOCSTRING_MIN is in the brief, a BASELINE_FILE goes in as a stage-plan
# copy and the brief carries the rule that keeps its findings out of this change.

BASELINE_MARK = "BASELINE-MARK-2P8"
BASELINE_RULE = "NOT this change's fault"


def _with_baseline(target, name="docs/audit/2026-01-01-baseline.md"):
    (target / "docs" / "audit").mkdir(parents=True, exist_ok=True)
    _write(target / name, f"# Baseline\n1. {BASELINE_MARK} known debt in app.py\n")
    return name


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_dod_fallback_brief_carries_the_docstring_threshold_and_the_baseline_rule(tmp_path):
    target, run_dir, log, head, block = _dod_real(tmp_path, scope="dod,docs")
    name = _with_baseline(target)
    done = _run_from(tmp_path, tmp_path / "elsewhere",
                     head + f"DOCSTRING_MIN=65\nBASELINE_FILE={name}\n" + block)
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    rec = _records(log)[0]
    system, package = rec["system"], rec["plan"]
    assert "below 65%" in system and "below 80%" not in system, system
    assert BASELINE_RULE in system and BASELINE_MARK not in system, system
    assert _no_repo_content(system) == [], system
    assert BASELINE_MARK in package, package
    assert (run_dir / "baseline-r0.md").read_text(encoding="utf-8").count(BASELINE_MARK) == 1


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_dod_fallback_brief_defaults_to_80_and_has_no_baseline_rule_without_one(tmp_path):
    _t, run_dir, log, head, block = _dod_real(tmp_path, scope="dod,docs")
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + block)
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    system = _records(log)[0]["system"]
    assert "below 80%" in system, system
    assert BASELINE_RULE not in system, system
    assert not (run_dir / "baseline-r0.md").exists()


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("value", ["abc", "101", "-5", "8 0", "6%"])
def test_dod_fallback_refuses_an_invalid_docstring_threshold(tmp_path, value):
    _t, run_dir, log, head, block = _dod_real(tmp_path, scope="dod,docs")
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + f'DOCSTRING_MIN="{value}"\n' + block)
    assert done.returncode != 0
    assert _records(log) == []
    assert "DOCSTRING_MIN" in done.stderr.decode(), done.stderr.decode()


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_dod_fallback_stops_when_the_baseline_is_refused(tmp_path):
    """A baseline outside the review root is never sent: no package, no adapter call."""
    _t, run_dir, log, head, block = _dod_real(tmp_path, scope="dod,docs")
    outside = tmp_path / "outside-baseline.md"
    _write(outside, f"{BASELINE_MARK}\n")
    done = _run_from(tmp_path, tmp_path / "elsewhere",
                     head + f'BASELINE_FILE="{_posix(outside)}"\n' + block)
    assert done.returncode != 0
    assert _records(log) == []
    assert not (run_dir / "verify-input-r0.md").exists()


# --- inspection R2, table row 14: the DoD block with the REAL adapter of the plugin path
# against a loopback reviewer, profile in a throwaway ~/.claudex/fallback.env.

LOOPBACK_REPLY = (
    "Section DOD\n1. app.py:2 returns a marker string instead of the planned value; fix it.\n"
    "Section QUALITY\n2. app.py:1 route has no docstring; add one.\n"
    "Section SECURITY\n3. app.py:2 nothing reachable from outside; checked, nothing.\n"
    "DOD: INCOMPLETE\nQUALITY: REVISE\nSECURITY: PASS\n")


def _loopback_env(home, stub):
    home.write_profiles({"local": {"BASE_URL": stub.base_url("local"), "MODEL": "m",
                                   "LOCAL_ONLY": "1"}})
    env = home.env()
    for key in list(env):
        if key.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
            del env[key]
    return env


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_dod_fallback_reaches_a_loopback_reviewer_through_the_real_adapter(tmp_path):
    from _fallback_home import FallbackHome, LoopbackStub
    home = FallbackHome(tmp_path / "fh")
    base = home.root / "case"
    base.mkdir()
    target, run_dir, head, block = _dod_head(base, "dod,quality,security")
    assert block.count(ADAPTER_PATH) == 1, block
    with LoopbackStub({"local": LOOPBACK_REPLY}) as stub:
        done = _run_from(base, base / "elsewhere", head + block, env=_loopback_env(home, stub))
        requests = list(stub.requests)
    text = done.stdout.decode(errors="replace") + done.stderr.decode(errors="replace")
    assert done.returncode == 0, text
    assert ("POST", "/local/v1/chat/completions") in requests, (requests, text)
    verdict = (run_dir / "code-review-r0.txt").read_text(encoding="utf-8")
    for line in ("DOD: INCOMPLETE", "QUALITY: REVISE", "SECURITY: PASS"):
        assert line in verdict, verdict
    assert "via local" in (target / "REVIEW-LOG.md").read_text(encoding="utf-8")


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_dod_fallback_with_the_real_adapter_refuses_a_spec_link_in_the_repo(tmp_path, kind):
    """Negative case of row 14: the spec is a link INSIDE the repo leading to a file
    outside it (not a directly named outside path). Nothing reaches the reviewer."""
    from _fallback_home import FallbackHome, LoopbackStub
    home = FallbackHome(tmp_path / "fh")
    base = home.root / "case"
    base.mkdir()
    target, run_dir, head, block = _dod_head(base, "dod,quality,security")
    outside = base / "outside-plan.md"
    _write(outside, f"# {MARK['spec']} outside\n")
    _plant_link(kind, target / "PLAN-link.md", outside)
    with LoopbackStub({"local": LOOPBACK_REPLY}) as stub:
        done = _run_from(base, base / "elsewhere", head + "SPEC_FILE=PLAN-link.md\n" + block,
                         env=_loopback_env(home, stub))
        requests = list(stub.requests)
    assert done.returncode != 0
    assert requests == [], requests
    assert not (run_dir / "verify-input-r0.md").exists()
    assert not (run_dir / "code-review-r0.txt").exists()


EXPOSURE_INPUT = {
    # skill: (scratch variable, run dir variable, package name, extra handoffs, scanner files)
    "code-review": ("SCRATCH_DIR", "REVIEW_RUN_DIR", "exposure-input-r1-a1.md",
                    "ROUND=1\nATTEMPT=1\nDIFF_MODE=staged\nBASE_REF=main\n",
                    {"scan": "scan-verdict.txt", "grype": "grype.txt", "hadolint": "hadolint.txt"}),
    "audit": ("SCRATCH", "AUDIT_RUN_DIR", "exposure-web-a1-input.md", "ATTEMPT=1\n",
              {"scan": "scan-verdict-web.txt", "grype": "grype-web.txt",
               "hadolint": "hadolint-web.txt"}),
}
PACKAGE_REPORT = {"code-review": "exposure-package-r1-a1.txt", "audit": "exposure-web-a1-package.txt"}


def _exposure_real(tmp_path, name, files):
    scratch_var, run_var, _pkg, extra, reports = EXPOSURE_INPUT[name]
    target, scratch, run_dir = _real_repo(tmp_path)
    _scanner_reports(run_dir, reports)
    head = (f'TARGET="{_posix(target)}"\n{scratch_var}="{_posix(scratch)}"\n'
            f'{run_var}="{_posix(run_dir)}"\nCLAUDE_PLUGIN_ROOT="{_posix(REPO)}"\n'
            f'EXPOSURE_FILES="{files}"\n' + extra)
    block = _fence_with(name, "review_package.py", "EXPOSURE_FILES").replace("<component>", "web")
    return target, scratch, run_dir, head, block


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["code-review", "audit"])
def test_exposure_input_block_with_the_real_tools(tmp_path, name):
    """F38/F51 and finding 12/14: the real stage-plan copies each exposed file and refuses
    `.env.example` for its name (listed as excluded, its value never sent); the real
    review_package.py packs numbered copies, the secret-scan, grype and hadolint reports
    the prompt says are inlined, and -- for code-review -- the staged diff."""
    target, _s, run_dir, head, block = _exposure_real(tmp_path, name, "app.py,deploy/compose.yml,.env.example")
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + block)
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    body = (run_dir / EXPOSURE_INPUT[name][2]).read_text(encoding="utf-8")
    assert "file: app.py" in body and "file: deploy/compose.yml" in body, body
    assert re.search(r"^\s*1\| def route\(\):$", body, re.M), body
    assert "excluded: .env.example" in body and MARK["env"] not in body, body
    for m in SCANNER_MARK.values():
        assert m in body, (m, body)
    if name == "code-review":
        assert "=== DIFF ===" in body and MARK["diff"] in body, body


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["code-review", "audit"])
def test_exposure_input_block_stops_on_any_other_real_refusal(tmp_path, name):
    """D: only a credential-name refusal is listed; a file outside the review root ends the
    pass as no-review before a package exists."""
    outside = tmp_path / "outside.py"
    _write(outside, "x = 1\n")
    _t, _s, run_dir, head, block = _exposure_real(tmp_path, name, f"app.py,{_posix(outside)}")
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + block)
    assert done.returncode != 0
    assert not (run_dir / EXPOSURE_INPUT[name][2]).exists()


EXPOSURE_BRIEF = "You are the exposure reviewer. The component below faces the network.\n"


def _exposure_fallback_case(tmp_path):
    """Input block (real tools) for round 1 / attempt 1, then the system prompt written as
    the skill says -- a new file in the run folder holding the prompt text only."""
    target, scratch, run_dir, head, block = _exposure_real(
        tmp_path, "code-review", "app.py,deploy/compose.yml,.env.example")
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + block)
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    _write(run_dir / "exposure-system-r1.txt", EXPOSURE_BRIEF)
    log = tmp_path / "adapter.jsonl"
    stub = _stub_adapter(tmp_path, log)
    fb_head = (f'TARGET="{_posix(target)}"\nSCRATCH_DIR="{_posix(scratch)}"\n'
               f'REVIEW_RUN_DIR="{_posix(run_dir)}"\nCLAUDE_PLUGIN_ROOT="{_posix(REPO)}"\n'
               'ROUND=1\nATTEMPT=1\nLOG_FILE=REVIEW-LOG.md\n')
    fb = _with_stub(_marked_block("code-review", "claudex-exposure-fallback"), stub)
    return run_dir, log, fb_head + fb + _marked_block("code-review", "claudex-coverage-decision")


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_exposure_fallback_sends_the_package_and_a_run_folder_brief(tmp_path):
    """Findings 1 and 12 for the exposure pass: --plan is the package from the input block,
    --system-file the prompt text from the run folder (no fixed name in $SCRATCH_DIR), and
    neither the brief nor anything but the package carries repo content."""
    run_dir, log, body = _exposure_fallback_case(tmp_path)
    done = _run_from(tmp_path, tmp_path / "elsewhere", body)
    assert done.returncode == 0, done.stdout.decode() + done.stderr.decode()
    assert "DECISION=accept" in done.stdout.decode(), done.stdout.decode()
    recs = _records(log)
    assert len(recs) == 1, recs
    a = recs[0]["argv"]
    assert _same(_flag(a, "--plan"), run_dir / "exposure-input-r1-a1.md"), a
    assert _same(_flag(a, "--system-file"), run_dir / "exposure-system-r1.txt"), a
    assert recs[0]["system"] == EXPOSURE_BRIEF
    assert MARK["diff"] in recs[0]["plan"] and MARK["env"] not in recs[0]["plan"]


def _plant_link(kind, link, victim):
    """F77: a name in the run folder that already leads to a file outside it."""
    if kind == "symlink":
        try:
            os.symlink(victim, link)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"no symlink privilege: {exc}")
    else:
        os.link(victim, link)


# The planted file's own text: it must neither change nor show up in what the block prints
# (inspection R2, finding 25: a refused redirection was followed by `cat` on the same name).
VICTIM = "VICTIM-MARK-6R4 foreign content\n"


def _plant_victim(tmp_path, kind, link):
    victim = tmp_path / "victim.txt"
    _write(victim, VICTIM)
    _plant_link(kind, link, victim)
    return victim, (os.readlink(link) if kind == "symlink" else None)


def _link_untouched(kind, link, victim, before):
    """Inspection R2, row 17: the prepared link itself is unchanged -- still a link (or
    still the same hard-linked file), still leading to the same target -- and so is the
    target's content."""
    assert victim.read_text(encoding="utf-8") == VICTIM
    if kind == "symlink":
        assert os.path.islink(link), link
        assert os.readlink(link) == before, (os.readlink(link), before)
    else:
        assert not os.path.islink(link), link
        assert os.path.samefile(link, victim), link
        assert os.stat(victim).st_nlink == 2, os.stat(victim).st_nlink


def _no_victim_text(done):
    shown = done.stdout.decode(errors="replace") + done.stderr.decode(errors="replace")
    assert "VICTIM-MARK-6R4" not in shown, shown


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_exposure_fallback_refuses_a_planted_decision_link(tmp_path, kind):
    """Finding 17 (F77): a link or hard link prepared at the decision output's name is
    refused -- no adapter call, no-review -- and the file it leads to stays unchanged."""
    run_dir, log, body = _exposure_fallback_case(tmp_path)
    link = run_dir / "exposure-decision-r1-a1.txt"
    victim, before = _plant_victim(tmp_path, kind, link)
    done = _run_from(tmp_path, tmp_path / "elsewhere", body)
    assert done.returncode != 0 or "DECISION=no-review" in done.stdout.decode()
    assert "DECISION=accept" not in done.stdout.decode()
    _link_untouched(kind, link, victim, before)
    _no_victim_text(done)
    assert _records(log) == []


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("name", ["code-review", "audit"])
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_exposure_input_block_refuses_a_planted_report_link(tmp_path, name, kind):
    """Finding 17 (F77) for the input blocks: the package report's name already leads out
    of the run folder; the block refuses, the link and its target stay unchanged, and the
    target's content is never read into the tool output (inspection R2, finding 25)."""
    _t, _s, run_dir, head, block = _exposure_real(tmp_path, name, "app.py")
    link = run_dir / PACKAGE_REPORT[name]
    victim, before = _plant_victim(tmp_path, kind, link)
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + block)
    assert done.returncode != 0
    _link_untouched(kind, link, victim, before)
    _no_victim_text(done)
    assert not (run_dir / EXPOSURE_INPUT[name][2]).exists()


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_dod_fallback_refuses_a_planted_package_report_link(tmp_path, kind):
    """Finding 25 for the DoD fallback: `verify-package-r$ROUND.txt` prepared as a link is
    refused before anything is sent, and its target is neither changed nor printed."""
    _t, run_dir, log, head, block = _dod_real(tmp_path)
    link = run_dir / "verify-package-r0.txt"
    victim, before = _plant_victim(tmp_path, kind, link)
    done = _run_from(tmp_path, tmp_path / "elsewhere", head + block)
    assert done.returncode != 0
    assert _records(log) == []
    _link_untouched(kind, link, victim, before)
    _no_victim_text(done)
