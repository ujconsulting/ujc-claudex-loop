"""Plan T29a, Verification 5 and 6 on the skill texts: where the checker, the scan
evaluator and the plugin adapter have to be called, and what must be gone.
Skills are executable -- a bash block is an instruction -- so these are contracts."""
from __future__ import annotations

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
        # round 1, finding 3).
        assert ('stage-plan --plan "$PLAN_FILE" --to "$PLAN_RUN_DIR/plan-sent-r$ROUND.md"'
                in text), name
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
    assert m and m.group(1) == "$SCRATCH_DIR/exposure-fallback-r$ROUND-a$ATTEMPT.txt", m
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
    ("code-review", ("check --mode exposure",), ("SCRATCH_DIR", "ROUND", "ATTEMPT", "WRAPPER_EXIT")),
    ("audit", ("check --mode exposure",), ("SCRATCH", "ATTEMPT", "WRAPPER_EXIT")),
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
            'PLAN_RUN_DIR="$SCRATCH_DIR"\nROUND=1\nATTEMPT=1\nWRAPPER_EXIT=0\n'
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
    ("code-review", "claudex-exposure-fallback", ("SCRATCH_DIR", "ROUND", "ATTEMPT", "LOG_FILE")),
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
    head = (f'SCRATCH_DIR="{_posix(tmp_path / "s")}"\nPLAN_RUN_DIR="$SCRATCH_DIR"\nROUND=1\nATTEMPT=1\n'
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
