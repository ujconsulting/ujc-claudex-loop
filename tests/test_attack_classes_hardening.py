"""Plan T29a, post-build inspection round 1: the gaps the inspector found in the checker,
the adapter's attack-class mode, the adapter switch and the scanner lookup.

[AC6] Every input here is hostile model output or a hostile file; each test was red
against the first build (findings 4, 5, 8-11, 13-16 of the inspection log).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import attack_classes  # noqa: E402
import fallback_review as fr  # noqa: E402
import redact_payload as rp  # noqa: E402
from test_attack_classes import BASH, EV, assert_incomplete, cov, exposure, plan_answer, plan_doc  # noqa: E402
import test_fallback_attack_classes as _fallback_tests  # noqa: E402

adapter = _fallback_tests.adapter  # the fixture, shared


# --- finding 4: one newline convention for heads and verdict ------------------------

def test_bare_cr_answer_still_sees_the_high_head():
    answer = exposure(pre="Report.\rF1 [HIGH] the upload route has no login\r").replace("\n", "\r")
    c = cov(answer)
    assert [h[1] for h in c.heads] == ["HIGH"]
    assert not c.complete
    decision, _ = fr.coverage_decision("exposure", c, answer)
    assert decision == "unsafe"


# --- finding 5: the table and the test item are real Markdown -----------------------

def test_table_without_header_or_delimiter_is_refused():
    plan = plan_doc().replace(
        "| class | applies? | where in this plan / why not | required test |\n|---|---|---|---|\n", "")
    assert_incomplete(cov(plan_answer(), "plan", plan), "header")


def test_table_with_wrong_header_is_refused():
    plan = plan_doc().replace("| class | applies? |", "| klass | wanted |")
    assert_incomplete(cov(plan_answer(), "plan", plan), "header")


def test_heading_and_table_inside_a_fence_do_not_count():
    real = plan_doc()
    fenced = real.replace("## Network surface and attack classes", "## Example")
    start = fenced.index("## Example")
    end = fenced.index("## Verification")
    fenced = fenced[:start] + "```\n" + real[real.index("## Network surface"):real.index("## Verification")] \
        + "```\n" + fenced[end:]
    assert_incomplete(cov(plan_answer(), "plan", fenced), "Network surface")


def test_short_test_item_does_not_borrow_the_following_prose():
    plan = plan_doc(rows={8: "yes"}, verification="1. [AC8] two-user test\n"
                    "This paragraph is not part of the item but is long enough to pass.\n")
    c = cov(plan_answer(lines=[f"AC{n}: checked — section Approach step 1" for n in range(1, 11)]),
            "plan", plan)
    assert_incomplete(c, "[AC8]")


def test_indented_continuation_still_counts():
    plan = plan_doc(rows={8: "yes"}, verification="1. [AC8] two-user test\n"
                    "   that proves the lockout keeps the right code out of the account\n")
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


# --- finding 8: the closing grammar is the prescribed one ---------------------------

def test_checked_line_without_n_a_field_is_refused():
    assert_incomplete(cov(exposure(checked="Checked: 1-12")), "Checked")


def test_padded_class_number_is_refused():
    lines = [f"AC{n}: checked — {EV}" for n in range(1, 11)]
    lines[0] = f"AC01: checked — {EV}"
    assert not cov(exposure(lines)).complete


def test_lowercase_verdict_value_is_refused():
    assert not cov(exposure(verdict="EXPOSURE: safe")).complete
    assert not cov(exposure(verdict="exposure: SAFE")).complete


def test_extra_class_row_above_the_ten_is_refused():
    lines = [f"AC3: checked — {EV}"] + [f"AC{n}: checked — {EV}" for n in range(1, 11)]
    assert_incomplete(cov(exposure(lines)), "AC")


# --- finding 9: size-bounded input is also time-bounded -----------------------------

@pytest.mark.parametrize("make", [
    lambda: exposure([f"AC1: checked{' ' * 300_000}x"] + [f"AC{n}: checked — {EV}" for n in range(2, 11)]),
    lambda: "".join(f"## Verification\n- [AC{n % 10 + 1}] x\n" for n in range(40_000)) + "VERDICT: REVISE\n",
])
def test_malformed_large_input_finishes_quickly(make):
    text = make()
    t0 = time.monotonic()
    fr.attack_class_coverage(text, "exposure")
    fr.attack_class_coverage(plan_answer(), "plan", text)
    assert time.monotonic() - t0 < 10


# --- finding 10: argument errors keep the three-line envelope -----------------------

def test_cli_argument_error_prints_the_full_envelope(tmp_path):
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), "check",
                           "--mode", "bogus", "--answer", "x"], cwd=tmp_path, capture_output=True,
                          timeout=60)
    out = done.stdout.decode("ascii").splitlines()
    assert done.returncode == 2
    assert out[:3] == ["COVERAGE: INCOMPLETE", "RESULT: NONE", "DECISION: no-review"]


_COMPLETE_HEAD = "COVERAGE: COMPLETE\nRESULT: APPROVED\n"


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("text", [
    "DECISION: accept\nDECISION:accept\n",
    "DECISION: accept\nDECISION: ACCEPT\n",
    "DECISION:  accept\n",
    "DECISION: accept\nDECISION: accept\n",
])
def test_skill_block_treats_a_malformed_decision_line_as_ambiguous(tmp_path, text):
    """Gate TESTS-2: inside an otherwise complete envelope, so only the decision-line
    rule can turn the accept away (the coverage rule alone would let it pass)."""
    from test_attack_classes import skill_decision
    assert skill_decision(tmp_path, "check", _COMPLETE_HEAD + text, 0) == "no-review"


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_skill_block_accepts_the_single_well_formed_decision_control(tmp_path):
    """Control for the case above: the same envelope with one clean line is accepted."""
    from test_attack_classes import skill_decision
    assert skill_decision(tmp_path, "check", _COMPLETE_HEAD + "DECISION: accept\n", 0) == "accept"


# --- finding 17: the CRITICAL rule stands inside the quoted exposure prompt --------

def test_the_critical_rule_is_a_quoted_prompt_line_right_after_the_catalogue():
    from test_attack_classes import CATALOG, CRITICAL_RULE, SKILL
    for name in ("code-review", "audit"):
        text = SKILL[name].read_text(encoding="utf-8")
        tail = text[text.index(CATALOG[1]):].splitlines()[1:6]
        quoted = [ln for ln in tail if ln.startswith(">")]
        joined = " ".join(ln[1:].strip() for ln in quoted)
        assert CRITICAL_RULE in joined, (name, tail)


# --- finding 11: a received answer is never lost, its unsafe signal never hidden ----

def test_non_text_content_is_logged_as_no_review(adapter):
    adapter.replies["one"] = None
    fr_resp = sys.modules["test_fallback_attack_classes"]._Resp

    class Odd(fr_resp):
        def read(self):
            return json.dumps({"choices": [{"message": {"content": [{"type": "text", "text": "x"}]},
                                            "finish_reason": "stop"}]}).encode()

    orig = fr._opener

    class Opener:
        def open(self, req, timeout=None):
            return Odd("")

    fr._opener = lambda url: Opener()
    try:
        code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    finally:
        fr._opener = orig
    assert out == "DECISION: no-review\n"
    assert code == fr.EXIT_AC_INCOMPLETE  # received but uncheckable -- exactly 5 (R2 finding 6)
    assert [ln for ln in adapter.log().splitlines() if ln.startswith("effective decision:")] == \
        ["effective decision: no-review"]


def test_unsafe_signal_inside_a_think_segment_is_not_stripped_away(adapter):
    adapter.replies["one"] = "<think>\nF1 [HIGH] the upload route has no login\n</think>\n" + exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert out.strip() == "DECISION: unsafe"


# --- finding 13: every coverage reason reaches the log ------------------------------

def test_all_coverage_reasons_are_logged(adapter):
    adapter.replies["one"] = "nothing useful at all\n"
    plan = plan_doc(rows={n: "yes" for n in range(1, 11)}, verification="nothing\n")
    adapter.run("--attack-classes", "plan", plan_text=plan)
    log = adapter.log()
    for n in range(1, 11):
        assert f"AC{n} is yes" in log, n


# --- finding 14: the switch is confirmed for an absolute path only ------------------

def test_relative_switch_value_confirms_nothing(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "claudex.yaml").write_text("fallback_adapter_switch_ok: repo\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(tmp_path)
    assert attack_classes.switch_confirmed(os.path.realpath(repo)) is False
    (home / ".claude" / "claudex.yaml").write_text(
        f"fallback_adapter_switch_ok: {os.path.realpath(repo)}\n", encoding="utf-8")
    assert attack_classes.switch_confirmed(os.path.realpath(repo)) is True


# --- finding 15: the PATH entry as written may not lie in the repo either -----------

def _fake_exe(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    exe = directory / name
    exe.write_bytes(b"MZ" + b"\0" * 64)
    exe.chmod(0o755)
    return exe


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX symlink without privileges")
def test_repo_path_entry_redirecting_outside_is_refused(tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    _fake_exe(outside, "gitleaks")
    repo.mkdir()
    (repo / "bin").symlink_to(outside, target_is_directory=True)
    found = rp.trusted_which("gitleaks", repo_root=repo, _windows=False,
                             _path=str(repo / "bin"), _cwd=str(tmp_path / "elsewhere"))
    assert found is None


def test_windows_target_must_be_an_exe(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    exe = _fake_exe(outside, "gitleaks.exe")
    real = os.path.realpath
    target = tmp_path / "other" / "gitleaks.bat"
    target.parent.mkdir()
    target.write_bytes(b"MZ" + b"\0" * 64)
    assert exe.exists()
    monkeypatch.setattr(rp, "_real", lambda p: str(target) if os.path.basename(str(p)).lower() == "gitleaks.exe"
                        else real(os.path.abspath(str(p))))
    found = rp.trusted_which("gitleaks", repo_root=tmp_path / "repo", _windows=True,
                             _path=str(outside), _cwd=str(tmp_path / "elsewhere"))
    assert found is None


# --- finding 16: report rows are validated, decoder failures stay no-evidence -------

def _scan_with_report(monkeypatch, tmp_path, stdout: bytes, code: int):
    exe = _fake_exe(tmp_path / "bin", "gitleaks.exe" if os.name == "nt" else "gitleaks")
    monkeypatch.setattr(rp, "trusted_which", lambda name, *, repo_root: str(exe))

    class Done:
        returncode = code

    Done.stdout = stdout
    monkeypatch.setattr(attack_classes.subprocess, "run", lambda *a, **k: Done)
    monkeypatch.setattr(attack_classes, "_load", lambda name: rp if name == "redact_payload" else None)
    return attack_classes.scan_verdict(str(tmp_path), str(tmp_path))


@pytest.mark.parametrize("line", [True, 0, -3])
def test_non_positive_or_boolean_line_is_no_evidence(monkeypatch, tmp_path, line):
    report = json.dumps([{"RuleID": "r", "File": "f", "StartLine": line}]).encode()
    state, _ = _scan_with_report(monkeypatch, tmp_path, report, attack_classes.SCAN_EXIT)
    assert state == "no-evidence"


def test_deeply_nested_report_is_no_evidence(monkeypatch, tmp_path):
    report = b"[" * 200_000 + b"]" * 200_000
    state, _ = _scan_with_report(monkeypatch, tmp_path, report, 0)
    assert state == "no-evidence"


# --- finding 3: the sent copy is made through the adapter's confined reader ---------

def _stage(tmp_path, src, dst, scratch):
    # Plan H.4: stage-plan runs in its review root (the repo, real path) and names it.
    env = dict(os.environ, CLAUDEX_SCRATCH_DIR=str(scratch))
    root = os.path.realpath(tmp_path / "repo")
    return subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), "stage-plan",
                           "--plan", str(src), "--to", str(dst), "--review-root", root], cwd=root,
                          capture_output=True, timeout=60, env=env)


@pytest.fixture
def staging(tmp_path):
    (tmp_path / "repo").mkdir()
    # a real repo root: stage-plan resolves the repo from cwd, and without the marker a
    # parent checkout (or none) would decide which roots are allowed
    (tmp_path / "repo" / ".git").mkdir()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    if os.name != "nt":
        os.chmod(scratch, 0o700)  # an accepted scratch is private (plan C.1)
    return scratch


def test_stage_plan_copies_a_plan_in_the_repo_and_prints_its_hash(tmp_path, staging):
    import hashlib
    body = b"# Plan\r\nbody\n"
    src = tmp_path / "repo" / "PLAN.md"
    src.write_bytes(body)
    dst = staging / "plan-sent-r1.md"
    done = _stage(tmp_path, src, dst, staging)
    assert done.returncode == 0, done.stdout + done.stderr
    assert dst.read_bytes() == body
    assert f"SHA256: {hashlib.sha256(body).hexdigest()}" in done.stdout.decode("ascii")


def test_stage_plan_refuses_a_source_outside_the_allowed_roots(tmp_path, staging):
    src = tmp_path / "elsewhere.md"
    src.write_text("secret plan\n", encoding="utf-8")
    dst = staging / "plan-sent-r1.md"
    done = _stage(tmp_path, src, dst, staging)
    assert done.returncode != 0
    assert not dst.exists()
    assert b"STAGE: refused" in done.stdout


def test_stage_plan_refuses_a_credential_named_source(tmp_path, staging):
    src = tmp_path / "repo" / ("." + "env")
    src.write_text("X=1\n", encoding="utf-8")
    done = _stage(tmp_path, src, staging / "plan-sent-r1.md", staging)
    assert done.returncode != 0
    assert not (staging / "plan-sent-r1.md").exists()


def test_stage_plan_never_overwrites_an_existing_copy(tmp_path, staging):
    src = tmp_path / "repo" / "PLAN.md"
    src.write_text("new\n", encoding="utf-8")
    dst = staging / "plan-sent-r1.md"
    dst.write_text("old\n", encoding="utf-8")
    done = _stage(tmp_path, src, dst, staging)
    assert done.returncode != 0
    assert dst.read_text(encoding="utf-8") == "old\n"


# --- R2 finding 1: fence length, indented code and the `+` list marker ---------------

_SECTION_START = "## Network surface and attack classes"


def _plan_with_hidden_section(opener, inner_close, inner_open, closer):
    """The plan's only network-surface section stands inside an outer fence that
    contains shorter (or info-string) fence lines -- none of which closes it."""
    real = plan_doc()
    section = real[real.index(_SECTION_START):real.index("## Verification")]
    shown = real.replace(_SECTION_START, "## Example")
    start, end = shown.index("## Example"), shown.index("## Verification")
    return (shown[:start] + "## Example\n" + opener + "\n" + inner_close + "\n" + section
            + inner_open + "\n" + closer + "\n" + shown[end:])


@pytest.mark.parametrize("opener,inner_close,inner_open,closer", [
    ("````", "```", "```", "````"),
    ("~~~~", "~~~", "~~~", "~~~~"),
    ("```", "```python", "```python", "```"),
    ("~~~", "```", "```", "~~~"),
])
def test_a_shorter_or_foreign_fence_line_does_not_close_the_fence(opener, inner_close, inner_open, closer):
    plan = _plan_with_hidden_section(opener, inner_close, inner_open, closer)
    assert_incomplete(cov(plan_answer(), "plan", plan), "Network surface")


def test_indented_code_does_not_supply_a_required_test():
    plan = plan_doc(rows={8: "yes"}, verification="Example of the form:\n\n"
                    "    - [AC8] a two-user pytest that proves the lockout keeps the right code out\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "[AC8]")


def test_indented_code_after_a_paragraph_does_not_supply_a_required_test():
    plan = plan_doc(rows={8: "yes"}, verification="Example of the form:\n"
                    "\t- [AC8] a two-user pytest that proves the lockout keeps the right code out\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "[AC8]")


def test_plus_list_item_supplies_a_required_test():
    plan = plan_doc(rows={8: "yes"}, verification=
                    "+ [AC8] a two-user pytest that proves the lockout keeps the right code out\n")
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


def test_nested_list_item_still_supplies_a_required_test():
    plan = plan_doc(rows={8: "yes"}, verification="1. Security tests\n"
                    "    - [AC8] a two-user pytest that proves the lockout keeps the right code out\n")
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


def test_indented_table_is_code_not_the_plan_table():
    real = plan_doc()
    head, rest = real.split("| class | applies?", 1)
    table, tail = ("| class | applies?" + rest).split("\n\n## Verification", 1)
    indented = "\n".join("    " + ln for ln in table.split("\n"))
    plan = head + indented + "\n\n## Verification" + tail
    assert_incomplete(cov(plan_answer(), "plan", plan), "table")


# --- R2 finding 2: every table form counts, rows have exactly four cells -------------

def test_second_table_without_leading_pipes_is_counted():
    plan = plan_doc(rows={}, extra_table="\nclass | applies? | where | test\n---|---|---|---\n"
                    "AC1 | yes | login route | x\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "exactly one table")


def test_five_cell_row_is_refused():
    plan = plan_doc().replace("| AC1 | no | nothing of that kind | x |",
                              "| AC1 | no | nothing of that kind | x | extra |")
    assert_incomplete(cov(plan_answer(), "plan", plan), "AC1 row has 5 columns")


def test_escaped_pipe_stays_inside_its_cell():
    plan = plan_doc().replace("| AC1 | no | nothing of that kind | x |",
                              "| AC1 | no | nothing of that kind \\| really | x |")
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


def test_zero_padded_verification_tag_is_not_canonical():
    plan = plan_doc(rows={8: "yes"}, verification=
                    "1. [AC08] a two-user pytest that proves the lockout keeps the right code out\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "[AC8]")


# --- R2 finding 3: a malformed Checked: line is linear, also through the CLI ---------

def test_checked_line_without_delimiter_finishes_quickly_through_the_cli(tmp_path):
    answer = exposure(checked="Checked:" + " " * 30_000 + "x")
    path = tmp_path / "answer.txt"
    path.write_text(answer, encoding="utf-8")
    t0 = time.monotonic()
    try:
        done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), "check",
                               "--mode", "exposure", "--answer", str(path)], cwd=tmp_path,
                              capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        pytest.fail("the checker did not finish within the 10 s deadline")
    assert time.monotonic() - t0 < 10
    out = done.stdout.decode("ascii").splitlines()
    assert done.returncode == 1, out
    assert out[:3] == ["COVERAGE: INCOMPLETE", "RESULT: SAFE", "DECISION: rerun"]


def test_checked_line_keeps_its_grammar():
    for line in ("Checked: 1-12, n/a: 10", "Checked:1-12,n/a: 10", "Checked: a, b,  n/a: c, d"):
        assert cov(exposure(checked=line)).complete, line
    for line in ("Checked: 1-12", "Checked: 1-12 n/a: 10", "Checked 1-12, n/a: 10"):
        assert not cov(exposure(checked=line)).complete, line


# --- R2 finding 4: prose above the block, non-Latin evidence -------------------------

@pytest.mark.parametrize("mode", ["exposure", "plan"])
def test_prose_starting_with_a_class_name_above_the_block_is_not_a_row(mode):
    pre = "Report.\nAC3 is covered by the route list below.\n"
    if mode == "exposure":
        c = cov(exposure(pre=pre))
    else:
        c = cov(plan_answer(pre=pre), "plan", plan_doc())
    assert c.complete, c.reasons


def test_prose_above_the_short_form_is_not_a_row():
    answer = plan_answer(lines=["AC1-AC10: n/a — no network surface in this plan"],
                         pre="Fine.\nAC3 would only matter with a login.\n")
    c = cov(answer, "plan", plan_doc())
    assert c.complete, c.reasons


@pytest.mark.parametrize("extra", ["AC3: checked", "AC03: checked — " + EV, "AC1-AC10: n/a — nothing at all here"])
def test_a_row_shaped_line_above_the_block_is_still_refused(extra):
    lines = [extra] + [f"AC{n}: checked — {EV}" for n in range(1, 11)]
    assert_incomplete(cov(exposure(lines)), "extra class line")


@pytest.mark.parametrize("evidence", [
    "Маршруты и обработчики проверены",
    "已检查所有路由和处理程序以及登录",
])
def test_non_latin_evidence_is_accepted_and_diagnostics_stay_ascii(tmp_path, evidence):
    answer = exposure(lines=[f"AC{n}: checked — {evidence}" for n in range(1, 11)],
                      checked="Checked: " + evidence + ", n/a: 10")
    assert cov(answer).complete, cov(answer).reasons
    short = answer.replace(f"AC1: checked — {evidence}", "AC1: checked — " + evidence[:3])
    path = tmp_path / "answer.txt"
    path.write_text(short, encoding="utf-8")
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), "check",
                           "--mode", "exposure", "--answer", str(path)], cwd=tmp_path,
                          capture_output=True, timeout=60)
    out = done.stdout.decode("ascii").splitlines()
    assert "REASON: AC1: evidence too short or empty" in out, out


def test_punctuation_only_evidence_is_still_refused():
    lines = [f"AC{n}: checked — {EV}" for n in range(1, 11)]
    lines[0] = "AC1: checked — ………… ---- !!!! ···"
    assert_incomplete(cov(exposure(lines)), "AC1: evidence")


def _reply_with(monkeypatch, body):
    """Make the adapter's transport return exactly `body` (any JSON value)."""
    class Resp:
        def read(self):
            return json.dumps(body).encode()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class Opener:
        def open(self, req, timeout=None):
            return Resp()

    monkeypatch.setattr(fr, "_opener", lambda url: Opener())


def _message(**fields):
    return {"choices": [{"message": fields, "finish_reason": "stop"}]}


def _decision_lines(log):
    """The log's real decision lines: those that START a line, under every line break
    str.splitlines() knows (a bare CR included)."""
    return [ln for ln in log.splitlines() if ln.startswith("effective decision:")]


# --- R2 finding 5: the verdict is checked on what the provider actually sent --------

def test_early_revise_inside_a_think_span_blocks_accept(adapter):
    adapter.replies["one"] = "<think>\nVERDICT: REVISE\n</think>\n" + plan_answer()
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")
    assert _decision_lines(adapter.log()) == ["effective decision: revise"]


def test_verdict_in_the_separate_reasoning_field_blocks_accept(adapter, monkeypatch):
    _reply_with(monkeypatch, _message(content=plan_answer(),
                                      reasoning_content="draft\nVERDICT: REVISE\n"))
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")
    assert "reasoning" in adapter.log()


def test_think_span_without_a_verdict_still_accepts(adapter):
    adapter.replies["one"] = "<think>\nlet me look at the routes\n</think>\n" + plan_answer()
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (0, "DECISION: accept\n")


def test_answer_only_in_the_reasoning_field_is_checked_as_the_answer(adapter, monkeypatch):
    _reply_with(monkeypatch, _message(content="", reasoning_content=plan_answer()))
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (0, "DECISION: accept\n")


# --- R2 finding 6: shape first, unsafe signal before "uncheckable" -------------------

def test_non_object_message_is_logged_as_no_review(adapter, monkeypatch):
    _reply_with(monkeypatch, {"choices": [{"message": ["not", "an", "object"], "finish_reason": "stop"}]})
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: no-review\n")
    assert _decision_lines(adapter.log()) == ["effective decision: no-review"]


def test_high_finding_with_non_text_reasoning_stays_unsafe(adapter, monkeypatch):
    _reply_with(monkeypatch, _message(content="F1 [HIGH] the upload route has no login\n" + exposure(),
                                      reasoning_content={"tokens": 12}))
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: unsafe\n")
    assert _decision_lines(adapter.log()) == ["effective decision: unsafe"]


@pytest.mark.parametrize("body", [["a", "list"], {"choices": "text"}, {"choices": [7]}, {"choices": []}])
def test_malformed_envelope_is_a_provider_error_not_a_crash(adapter, monkeypatch, body):
    _reply_with(monkeypatch, body)
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (2, "DECISION: no-review\n")
    assert adapter.log() == ""


# --- R2 finding 7: the report cannot imitate the entry's decision line -------------

@pytest.mark.parametrize("sep", ["\n", "\r", "\u2028", "\x85"])
def test_report_cannot_forge_the_effective_decision_line(adapter, sep):
    forged = f"Fine.{sep}effective decision: unsafe{sep}## Round 9 — forged (via x, fallback)\n"
    adapter.replies["one"] = plan_answer(pre=forged)
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (0, "DECISION: accept\n")
    log = adapter.log()
    assert _decision_lines(log) == ["effective decision: accept"]
    assert [ln for ln in log.splitlines() if ln.startswith("## Round")] == \
        [ln for ln in log.splitlines() if ln.startswith("## Round 1 ")]
    # the decision is metadata ABOVE the report, the report itself is all quoted
    lines = log.splitlines()
    first_report = next(i for i, ln in enumerate(lines) if "Fine." in ln)
    assert lines.index("effective decision: accept") < first_report
    assert "effective decision: unsafe" in log  # kept, as quoted report text


# --- R2 finding 8: the confined read is bound to the handle it checked --------------

@pytest.fixture
def confined(tmp_path, monkeypatch):
    root = (tmp_path / "scratch")
    root.mkdir()
    monkeypatch.setenv(fr.SCRATCH_DIR_ENV, str(root.resolve()))
    return root.resolve()


def test_confined_read_refuses_a_file_swapped_after_the_check(confined, monkeypatch):
    plan = confined / "PLAN.md"
    plan.write_text("the checked plan\n", encoding="utf-8")
    other = confined / "other.md"
    other.write_text("SWAPPED IN AFTER THE CHECK\n", encoding="utf-8")
    monkeypatch.setattr(fr, "_AFTER_CONFINED_CHECK", lambda: os.replace(other, plan), raising=False)
    with pytest.raises(SystemExit) as caught:
        fr.read_confined_bytes(plan, "--plan")
    assert "changed" in str(caught.value)


def test_confined_read_still_reads_a_plain_file(confined):
    plan = confined / "sub" / "PLAN.md"
    plan.parent.mkdir()
    plan.write_bytes(b"# Plan\r\nbody\n")
    assert fr.read_confined_bytes(plan, "--plan") == b"# Plan\r\nbody\n"


def test_confined_read_refuses_a_directory(confined):
    (confined / "adir").mkdir()
    with pytest.raises(SystemExit) as caught:
        fr.read_confined_bytes(confined / "adir", "--plan")
    assert "regular file" in str(caught.value)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO")
def test_stage_plan_refuses_a_fifo_without_blocking(tmp_path, staging):
    fifo = tmp_path / "repo" / "PLAN.md"
    os.mkfifo(fifo)
    done = _stage(tmp_path, fifo, staging / "plan-sent-r1.md", staging)  # timeout=60 inside
    assert done.returncode != 0
    assert b"STAGE: refused" in done.stdout
    assert not (staging / "plan-sent-r1.md").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks; Windows is the documented R5-1 residual")
def test_confined_read_refuses_a_directory_swapped_for_a_link_after_the_check(confined, tmp_path, monkeypatch):
    sub = confined / "sub"
    sub.mkdir()
    (sub / "PLAN.md").write_text("inside\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "PLAN.md").write_text("OUTSIDE THE ROOTS\n", encoding="utf-8")

    def swap():
        sub.rename(confined / "sub-old")
        os.symlink(outside, sub)
    monkeypatch.setattr(fr, "_AFTER_CONFINED_CHECK", swap, raising=False)
    # The anchored handle stays on the directory that was checked: the read returns its
    # file, never the one the link now points at.
    assert fr.read_confined_bytes(sub / "PLAN.md", "--plan") == b"inside\n"


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_confined_read_refuses_a_leaf_swapped_for_a_link_after_the_check(confined, tmp_path, monkeypatch):
    leaf = confined / "PLAN.md"
    leaf.write_text("checked\n", encoding="utf-8")
    outside = tmp_path / "outside.md"
    outside.write_text("OUTSIDE THE ROOTS\n", encoding="utf-8")

    def swap():
        leaf.unlink()
        os.symlink(outside, leaf)
    monkeypatch.setattr(fr, "_AFTER_CONFINED_CHECK", swap, raising=False)
    with pytest.raises(SystemExit):
        fr.read_confined_bytes(leaf, "--plan")


# --- R2 finding 14: invalid invocation is a no-review before any provider contact ---

def test_attempt_outside_one_and_two_contacts_no_provider(adapter, monkeypatch):
    seen = []
    monkeypatch.setattr(fr, "preflight", lambda p: seen.append(p) or (True, "ok"))
    adapter.replies["one"] = plan_answer()
    for attempt in ("0", "3"):
        code, out, _err = adapter.run("--attack-classes", "plan", "--attempt", attempt)
        assert (code, out) == (2, "DECISION: no-review\n"), attempt
    assert seen == [] and adapter.calls == []
    assert adapter.log() == ""


@pytest.mark.parametrize("extra", [
    ["--attack-classes", "bogus"],
    ["--attack-classes", "plan", "--attempt", "x"],
    ["--attack-classes", "plan", "--attempt", "3"],
    ["--attack-classes=plan", "--require-verdicts", "DOD:COMPLETE|INCOMPLETE"],
    ["--attack-classes", "exposure"],
    ["--attack-classes", "plan", "--check"],
])
def test_attack_class_usage_errors_print_the_decision_line(tmp_path, extra):
    plan = tmp_path / "PLAN.md"
    plan.write_text("# Plan\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDEX_")}
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "fallback_review.py"),
                           "--plan", str(plan), "--append-log", str(tmp_path / "LOG.md"), *extra],
                          cwd=tmp_path, capture_output=True, timeout=60, env=env)
    assert (done.returncode, done.stdout) == (2, b"DECISION: no-review\n"), done.stderr
    assert b"error" in done.stderr
    assert not (tmp_path / "LOG.md").exists()


def test_legacy_usage_error_keeps_argparse_behaviour(tmp_path):
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "fallback_review.py"),
                           "--round", "x"], cwd=tmp_path, capture_output=True, timeout=60)
    assert done.returncode == 2 and done.stdout == b"" and b"error" in done.stderr


# --- R3 finding 11: only a header with its delimiter row opens a table ---------------

def test_pipe_prefixed_prose_beside_the_table_is_not_a_second_table():
    plan = plan_doc(extra_table="\n| this prose line only starts with a pipe, it is no table\n")
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


def test_a_genuine_second_table_with_leading_pipes_is_counted():
    plan = plan_doc(extra_table="\n| a | b |\n|---|---|\n| 1 | 2 |\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "exactly one table")


def test_header_with_a_mismatched_delimiter_is_no_second_table():
    plan = plan_doc(extra_table="\n| a | b | c |\n|---|---|\n")
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


def test_the_plan_table_without_its_delimiter_row_is_still_refused():
    plan = plan_doc().replace("| required test |\n|---|---|---|---|\n", "| required test |\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "delimiter row")


def test_the_plan_table_with_a_short_delimiter_row_is_still_refused():
    plan = plan_doc().replace("|---|---|---|---|\n", "|---|---|---|\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "delimiter row")


# --- R3 finding 6: a link already present below the root is never followed ----------

def _dir_link(target, link):
    """A directory link: a symlink on POSIX, a junction on Windows (no privilege needed)."""
    if os.name == "nt":
        import _winapi
        try:
            _winapi.CreateJunction(str(target), str(link))
        except OSError as exc:
            pytest.skip(f"cannot create a junction here: {exc}")
    else:
        os.symlink(target, link, target_is_directory=True)


def _file_link(target, link):
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create a file symlink here: {exc}")


def test_confined_read_refuses_an_existing_directory_link_below_the_root(confined):
    real = confined / "real"
    real.mkdir()
    (real / "PLAN.md").write_text("reached through a link\n", encoding="utf-8")
    _dir_link(real, confined / "link")  # its target is inside the same allowed root
    with pytest.raises(SystemExit):  # POSIX: ENOTDIR under O_NOFOLLOW; Windows: reparse point
        fr.read_confined_bytes(confined / "link" / "PLAN.md", "--plan")


def test_confined_read_refuses_a_link_below_the_root_that_points_at_the_root(confined):
    (confined / "PLAN.md").write_text("the root's own plan\n", encoding="utf-8")
    _dir_link(confined, confined / "self")
    with pytest.raises(SystemExit):
        fr.read_confined_bytes(confined / "self" / "PLAN.md", "--plan")


def test_confined_read_refuses_an_existing_leaf_link_below_the_root(confined):
    (confined / "PLAN.md").write_text("the real plan\n", encoding="utf-8")
    _file_link(confined / "PLAN.md", confined / "alias.md")
    with pytest.raises(SystemExit) as caught:
        fr.read_confined_bytes(confined / "alias.md", "--plan")
    assert "link" in str(caught.value)


def test_confined_read_still_accepts_a_root_reached_through_a_link_above_it(confined, tmp_path):
    # The root itself may sit behind a link (macOS /tmp -> /private/tmp, a mapped drive,
    # a junctioned checkout): only the root is canonicalized, not what lies below it.
    (confined / "PLAN.md").write_bytes(b"via an alias of the root\n")
    alias = tmp_path / "alias-of-scratch"
    _dir_link(confined, alias)
    assert fr.read_confined_bytes(alias / "PLAN.md", "--plan") == b"via an alias of the root\n"


def test_confined_read_relative_path_from_the_root(confined, monkeypatch):
    (confined / "sub").mkdir()
    (confined / "sub" / "PLAN.md").write_bytes(b"relative\n")
    monkeypatch.chdir(confined / "sub")
    assert fr.read_confined_bytes("PLAN.md", "--plan") == b"relative\n"


def test_confined_read_matches_the_root_regardless_of_case_on_windows(confined):
    if os.name != "nt":
        pytest.skip("Windows: case-insensitive paths")
    (confined / "PLAN.md").write_bytes(b"case\n")
    assert fr.read_confined_bytes(str(confined / "PLAN.md").swapcase(), "--plan") == b"case\n"


# --- R3 finding 1: heads and verdicts are checked on what the provider sent ----------

def _status_lines(adapter):
    """The status of the log entry and of the review file's header: exactly one per source,
    so two lines in one file and none in the other cannot pass as "two status lines", and an
    empty result cannot make an `all(...)` check pass vacuously."""
    log = [ln for ln in adapter.log().splitlines() if ln.startswith("_Status:")]
    out = adapter.out.read_text(encoding="utf-8").splitlines()
    head = [ln for ln in out if ln.startswith("# Status:")]
    assert len(log) == 1, ("log", log)
    assert len(head) == 1, ("out", head)
    return log + head


def _assert_status_matches(adapter, decision):
    lines = _status_lines(adapter)
    for ln in lines:
        assert "INVALID" in ln and "COVERAGE: COMPLETE" not in ln, ln
        if decision == "unsafe":
            assert "RESULT: UNSAFE" in ln and "SAFE |" not in ln.replace("UNSAFE |", ""), ln


def test_plan_head_only_inside_a_think_span_blocks_accept(adapter):
    adapter.replies["one"] = "<think>\nF1 [HIGH] the login route has no rate limit\n</think>\n" + plan_answer()
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")
    assert _decision_lines(adapter.log()) == ["effective decision: revise"]
    _assert_status_matches(adapter, "revise")
    assert "finding head" in adapter.log()


def test_plan_head_only_in_the_reasoning_field_blocks_accept(adapter, monkeypatch):
    _reply_with(monkeypatch, _message(content=plan_answer(),
                                      reasoning_content="F1 [CRITICAL] the token is logged\n"))
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")
    assert _decision_lines(adapter.log()) == ["effective decision: revise"]
    _assert_status_matches(adapter, "revise")


def test_exposure_head_only_inside_a_think_span_logs_unsafe_not_safe(adapter):
    adapter.replies["one"] = "<think>\nF1 [HIGH] the upload route has no login\n</think>\n" + exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: unsafe\n")
    assert _decision_lines(adapter.log()) == ["effective decision: unsafe"]
    _assert_status_matches(adapter, "unsafe")


def test_exposure_unsafe_phrase_inside_a_think_span_logs_unsafe_not_safe(adapter):
    adapter.replies["one"] = "<think>\nI lean to EXPOSURE: UNSAFE for the admin port\n</think>\n" + exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: unsafe\n")
    assert _decision_lines(adapter.log()) == ["effective decision: unsafe"]
    _assert_status_matches(adapter, "unsafe")


def test_low_head_only_inside_a_think_span_blocks_a_clean_exposure_accept(adapter):
    adapter.replies["one"] = "<think>\nF1 [LOW] a header is verbose\n</think>\n" + exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert code == fr.EXIT_AC_INCOMPLETE and out != "DECISION: accept\n"


def test_a_visible_head_is_not_reported_as_hidden(adapter):
    # Raw text includes the visible answer: its own heads must not count as hidden.
    pre = "F1 [MEDIUM] the comment field renders raw\n"
    lines = [f"AC{n}: checked — section Approach step 1" for n in range(1, 11)]
    lines[0] = "AC1: finding F1 — section Approach renders raw"
    adapter.replies["one"] = plan_answer(lines, verdict="VERDICT: REVISE", pre=pre)
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (0, "DECISION: revise\n")
    lines_ = _status_lines(adapter)
    assert all("VERDICT: REVISE | COVERAGE: COMPLETE" in ln for ln in lines_), lines_


def test_clean_think_span_still_accepts_with_a_complete_status(adapter):
    adapter.replies["one"] = "<think>\nlet me look at the routes\n</think>\n" + exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (0, "DECISION: accept\n")
    assert all("EXPOSURE: SAFE | COVERAGE: COMPLETE" in ln for ln in _status_lines(adapter))


# --- Gate finding SECURITY-1: a head on the same line as the reasoning tag -----------

@pytest.mark.parametrize("closed", [True, False])
def test_plan_head_on_the_think_tag_line_blocks_accept(adapter, closed):
    span = "<think>F1 [HIGH] the login route has no rate limit" + ("</think>\n" if closed else "\n")
    adapter.replies["one"] = span + plan_answer()
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")
    assert _decision_lines(adapter.log()) == ["effective decision: revise"]


@pytest.mark.parametrize("closed", [True, False])
def test_exposure_head_on_the_think_tag_line_logs_unsafe(adapter, closed):
    span = "<think>F1 [HIGH] the upload route has no login" + ("</think>\n" if closed else "\n")
    adapter.replies["one"] = span + exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: unsafe\n")
    assert _decision_lines(adapter.log()) == ["effective decision: unsafe"]


def test_verdict_on_the_think_tag_line_blocks_accept(adapter):
    adapter.replies["one"] = "<think>VERDICT: REVISE</think>\n" + plan_answer()
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")


def test_head_right_after_a_closing_tag_in_the_reasoning_field_blocks_accept(adapter, monkeypatch):
    _reply_with(monkeypatch, _message(content=plan_answer(),
                                      reasoning_content="draft</think>F1 [CRITICAL] the token is logged\n"))
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")


def test_think_tag_line_without_a_head_still_accepts(adapter):
    adapter.replies["one"] = "<think>let me look at the routes</think>\n" + exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (0, "DECISION: accept\n")


# --- Gate finding SECURITY-2: a Windows short name cannot hide a credential name -----

def _short_name_alias(directory: Path, long_name: str):
    """(file, its 8.3 alias) in `directory`, or None when the volume makes no short names."""
    import ctypes
    target = directory / long_name
    target.write_bytes(b"token=placeholder-not-a-secret\n")
    buf = ctypes.create_unicode_buffer(1024)
    n = ctypes.windll.kernel32.GetShortPathNameW(str(target), buf, 1024)
    short = Path(buf.value) if 0 < n < 1024 else None
    if short is None or short.name.lower() == long_name.lower():
        return None
    return target, short


@pytest.mark.skipif(os.name != "nt", reason="Windows 8.3 short names")
@pytest.mark.parametrize("long_name", ["creden" + "tials.json", "my-secr" + "ets-store.yaml"])
def test_confined_read_refuses_a_credential_file_through_its_short_name(tmp_path, monkeypatch, long_name):
    import shutil
    import tempfile
    bases = [tmp_path, Path(os.environ.get("LOCALAPPDATA", str(tmp_path))) / "Temp"]
    for base in bases:
        if not base.is_dir():
            continue
        root = Path(tempfile.mkdtemp(prefix="claudex-8dot3-", dir=str(base))).resolve()
        try:
            found = _short_name_alias(root, long_name)
            if found is None:
                continue
            _target, short = found
            assert not any(fr.SECRET_NAME_RE.search(p) for p in (short.name, short.stem)), short
            monkeypatch.setenv(fr.SCRATCH_DIR_ENV, str(root))
            # Plan C.1: a scratch dir is a root only strictly below the temp dir; the
            # volume with 8.3 names may not be the one gettempdir() points at.
            monkeypatch.setattr(tempfile, "tempdir", str(Path(os.path.realpath(base))))
            with pytest.raises(SystemExit) as caught:
                fr.read_confined_bytes(root / short.name, "--plan")
            assert "credential" in str(caught.value)
            return
        finally:
            shutil.rmtree(root, ignore_errors=True)
    pytest.skip("no volume here creates 8.3 short names")


def test_confined_read_still_reads_a_plain_file_after_the_handle_name_check(confined):
    (confined / "PLAN.md").write_bytes(b"plain\n")
    assert fr.read_confined_bytes(confined / "PLAN.md", "--plan") == b"plain\n"


# --- Gate finding SECURITY-3: a GFM body row without a pipe is still a row -----------

def test_body_row_without_a_pipe_is_an_eleventh_row():
    plan = plan_doc(extra_table="AC11 yes the eleventh class nobody checks\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "unexpected table row")


def test_body_row_without_a_pipe_naming_a_class_is_a_duplicate():
    plan = plan_doc(extra_table="AC3\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "AC3 appears twice")


@pytest.mark.parametrize("after", ["\nprose after a blank line ends the table\n",
                                   "### Notes\nprose under a heading\n",
                                   "> a block quote ends the table\n"])
def test_blank_line_or_another_block_still_ends_the_table(after):
    plan = plan_doc(extra_table=after)
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


# --- Gate finding DOD-1: native check and fallback agree on a contradiction ----------

CONTRADICTED_SAFE = exposure(pre="Report. My view: **EXPOSURE: UNSAFE** for the admin port.\n")


def test_native_check_and_fallback_judge_the_contradiction_alike(adapter, tmp_path):
    c, decision, code = attack_classes.decide("exposure", CONTRADICTED_SAFE, None, 1)
    assert (c.complete, decision, code) == (False, "unsafe", 1), c
    assert any("contradicts" in r for r in c.reasons), c.reasons
    fcode, _status, fdecision = fr.validate_attack_classes(CONTRADICTED_SAFE, "exposure", None, 1,
                                                           raw=CONTRADICTED_SAFE)
    assert (fcode, fdecision) == (fr.EXIT_AC_INCOMPLETE, "unsafe")
    adapter.replies["one"] = CONTRADICTED_SAFE
    acode, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (acode, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: unsafe\n")


def test_native_cli_reports_the_contradiction_as_incomplete_unsafe(tmp_path):
    answer = tmp_path / "answer.txt"
    answer.write_text(CONTRADICTED_SAFE, encoding="utf-8")
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), "check",
                           "--mode", "exposure", "--answer", str(answer)], cwd=tmp_path,
                          capture_output=True, timeout=60)
    out = done.stdout.decode("ascii")
    assert done.returncode == 1, out
    assert out.splitlines()[:3] == ["COVERAGE: INCOMPLETE", "RESULT: SAFE", "DECISION: unsafe"]
    from test_attack_classes import BASH, skill_decision
    if BASH:
        assert skill_decision(tmp_path, "check", out, done.returncode) == "unsafe"


def test_a_consistent_unsafe_answer_stays_complete_in_both_paths():
    lines = ["AC1: finding F1 — " + EV] + [f"AC{n}: checked — {EV}" for n in range(2, 11)]
    answer = exposure(lines, verdict="EXPOSURE: UNSAFE", pre="F1 [CRITICAL] open admin\n")
    c, decision, code = attack_classes.decide("exposure", answer, None, 1)
    assert (c.complete, decision, code) == (True, "unsafe", 0), c.reasons
    assert fr.validate_attack_classes(answer, "exposure", None, 1, raw=answer)[0] == 0


# --- Gate finding QUALITY-1: the raw-head comparison is linear ----------------------

def test_many_hidden_heads_are_compared_in_linear_time():
    n = 20_000
    visible = "".join(f"F{i} [LOW] a visible remark number {i}\n" for i in range(n)) + exposure()
    hidden = "".join(f"F{i} [LOW] a hidden remark number {i}\n" for i in range(n, 2 * n))
    t0 = time.monotonic()
    # hidden heads first: each one is compared against every still-unmatched visible head
    code, status, _decision = fr.validate_attack_classes(visible, "exposure", None, 1,
                                                         raw=hidden + "\n" + visible)
    assert time.monotonic() - t0 < 3
    assert code == fr.EXIT_AC_INCOMPLETE and "finding head(s)" in status


def test_a_raw_copy_of_each_visible_head_is_not_hidden_but_a_second_copy_is():
    visible = "F1 [LOW] a visible remark\n" + exposure()
    assert fr.validate_attack_classes(visible, "exposure", None, 1, raw=visible)[0] == 0
    code, status, _d = fr.validate_attack_classes(
        visible, "exposure", None, 1, raw=visible + "\nF1 [LOW] a visible remark\n")
    assert code == fr.EXIT_AC_INCOMPLETE and "finding head" in status


# --- Gate finding QUALITY-2: one plan-text path, no dead readers --------------------

def test_dead_readers_are_gone():
    for name in ("sha256_file", "_read_bytes", "read_text", "_is_within"):
        assert not hasattr(fr, name), name


def test_the_plan_text_reaches_the_check_only_as_a_parameter(adapter, monkeypatch):
    seen = []
    real = fr.validate_attack_classes

    def spy(critique, mode, plan_text, attempt=1, raw=None, field=None):
        seen.append(plan_text)
        return real(critique, mode, plan_text, attempt, raw=raw, field=field)
    monkeypatch.setattr(fr, "validate_attack_classes", spy)
    adapter.replies["one"] = plan_answer()
    adapter.run("--attack-classes", "plan")
    assert seen == [plan_doc()]
    code, _status = fr.validate(plan_answer(), _fallback_tests._args(attack_classes="plan"), {},
                                plan_text=plan_doc())
    assert code == 0


# --- Gate finding DOCS-1: the published adapter contract names the current modes ----

def test_module_usage_names_the_attack_class_modes_and_every_exit():
    doc = fr.__doc__
    for needle in ("--attack-classes plan|exposure", "--attempt", "DECISION:", "5 ="):
        assert needle in doc, needle
    vdoc = fr.validate.__doc__
    assert "EXIT_AC_INCOMPLETE" in vdoc or "5" in vdoc


# --- Gate recheck-1 SECURITY-1: one verdict count on both paths ---------------------
# A verdict directly after a reasoning tag is a verdict line on the native path too: the
# native checker counted physical lines only and accepted the closing APPROVED.

EARLY_VERDICT_AFTER_A_TAG = [
    "<think>VERDICT: REVISE</think>\n",
    "<think>draft\n</think>VERDICT: REVISE\n",
    "notes<think>VERDICT: REVISE\n</think>\n",
]


def _native_cli(tmp_path, answer_text, plan_text=None):
    answer = tmp_path / "answer.txt"
    answer.write_bytes(answer_text.encode("utf-8"))
    argv = ["check", "--mode", "plan" if plan_text is not None else "exposure", "--answer", str(answer)]
    if plan_text is not None:
        plan = tmp_path / "plan-sent.md"
        plan.write_bytes(plan_text.encode("utf-8"))
        argv += ["--plan", str(plan)]
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), *argv],
                          cwd=tmp_path, capture_output=True, timeout=60)
    return done.returncode, done.stdout.decode("ascii").splitlines()


@pytest.mark.parametrize("early", EARLY_VERDICT_AFTER_A_TAG)
def test_early_verdict_after_a_tag_blocks_accept_on_both_clis(adapter, tmp_path, early):
    answer = early + plan_answer()
    c, decision, code = attack_classes.decide("plan", answer, plan_doc(), 1)
    assert (c.complete, decision, code) == (False, "revise", 1), c
    ncode, nout = _native_cli(tmp_path, answer, plan_doc())
    assert ncode == 1 and nout[:3] == ["COVERAGE: INCOMPLETE", "RESULT: NONE", "DECISION: revise"], nout
    adapter.replies["one"] = answer
    acode, out, _err = adapter.run("--attack-classes", "plan")
    assert (acode, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")
    # The same answer, the same decision on both CLIs.
    assert nout[2] == out.strip()


def test_early_exposure_verdict_after_a_tag_is_counted_natively(tmp_path):
    answer = "<think>EXPOSURE: UNSAFE</think>\n" + exposure()
    ncode, nout = _native_cli(tmp_path, answer)
    assert ncode == 1 and nout[0] == "COVERAGE: INCOMPLETE" and nout[2] == "DECISION: unsafe", nout


def test_closing_verdict_behind_a_tag_on_the_last_line_is_not_the_closing_line():
    # The region count is 1 here, but the closing verdict must still own the last physical line.
    answer = plan_answer(verdict="</think>VERDICT: APPROVED")
    c, _decision, code = attack_classes.decide("plan", answer, plan_doc(), 1)
    assert not c.complete and code == 1, c


def test_a_think_span_without_a_verdict_still_accepts_natively(tmp_path):
    answer = "<think>let me look at the routes</think>\n" + plan_answer()
    ncode, nout = _native_cli(tmp_path, answer, plan_doc())
    assert (ncode, nout[:3]) == (0, ["COVERAGE: COMPLETE", "RESULT: APPROVED", "DECISION: accept"])


# --- Gate recheck-1 SECURITY-2: raw HTML literal blocks are examples, not the plan ----

def _section_text(plan):
    start = plan.index("## Network surface")
    return start, plan.index("## Verification")


@pytest.mark.parametrize("tag", ["pre", "PRE", "script", "style", "textarea"])
def test_heading_and_table_inside_an_html_literal_block_do_not_count(tag):
    real = plan_doc()
    start, end = _section_text(real)
    plan = real[:start] + f"<{tag}>\n" + real[start:end] + f"</{tag}>\n\n" + real[end:]
    assert_incomplete(cov(plan_answer(), "plan", plan), "Network surface")


@pytest.mark.parametrize("tag", ["pre", "script", "style", "textarea"])
def test_the_only_table_inside_an_html_literal_block_does_not_count(tag):
    real = plan_doc()
    head = "## Network surface and attack classes\n\n"
    start = real.index(head) + len(head)
    end = real.index("\n## Verification")
    plan = real[:start] + f"<{tag} class=\"x\">\n" + real[start:end] + f"\n</{tag}>\n" + real[end:]
    assert_incomplete(cov(plan_answer(), "plan", plan), "exactly one table")


def test_a_verification_item_inside_pre_does_not_count():
    plan = plan_doc(rows={8: "yes"}, verification=(
        "<pre>\n1. [AC8] a two-user pytest that proves the lockout keeps the right code out\n</pre>\n"))
    c = cov(plan_answer(), "plan", plan)
    assert_incomplete(c, "[AC8]")


def test_an_unclosed_pre_hides_everything_below_it():
    real = plan_doc()
    start, _end = _section_text(real)
    plan = real[:start] + "<pre>\n" + real[start:]
    assert_incomplete(cov(plan_answer(), "plan", plan), "Network surface")


def test_a_one_line_pre_and_a_pre_after_the_table_leave_the_real_table_alone():
    real = plan_doc(extra_table="<pre>\n| AC11 | yes | hidden example | x |\n</pre>\n")
    start, _end = _section_text(real)
    plan = real[:start] + "<pre>an inline example</pre>\n\n" + real[start:]
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


# --- Gate recheck-2 QUALITY-1: an indented <pre> is code, not an HTML block -----------

@pytest.mark.parametrize("indent", ["    ", "\t"])
def test_an_indented_pre_example_does_not_hide_the_plan_below_it(indent):
    """CommonMark: an HTML block starts with at most 3 spaces of indentation; at 4 or more
    the line is indented code and the heading below it stays visible."""
    real = plan_doc()
    start, _end = _section_text(real)
    plan = real[:start] + f"Example:\n\n{indent}<pre>\n{indent}not closed here\n\n" + real[start:]
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


def test_attempt_help_states_the_unsafe_precedence():
    """Gate recheck-2 DOCS-1: --help says the same as the module usage."""
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "fallback_review.py"), "--help"],
                          capture_output=True, timeout=60)
    text = " ".join(done.stdout.decode("utf-8", "replace").split())
    assert "an UNSAFE signal is unsafe on every attempt; only without one" in text


def test_a_pre_indented_up_to_three_spaces_still_opens_the_literal_block():
    real = plan_doc()
    start, end = _section_text(real)
    plan = real[:start] + "   <pre>\n" + real[start:end] + "</pre>\n\n" + real[end:]
    assert_incomplete(cov(plan_answer(), "plan", plan), "Network surface")


# --- Gate recheck-1 DOCS-1: the retry rule names the UNSAFE precedence ----------------

def test_usage_and_decision_table_state_the_unsafe_precedence():
    doc = " ".join(fr.__doc__.split())
    assert "is `unsafe` on EVERY attempt and takes precedence" in doc
    assert "only without one is an incomplete exposure block `rerun` on attempt 1" in doc
    tdoc = " ".join(fr.coverage_decision.__doc__.split())
    assert "unsafe on every attempt, ahead of every other rule" in tdoc
    assert "WITHOUT an UNSAFE signal -> rerun on attempt 1, no-review on attempt 2" in tdoc
    for attempt in (1, 2):
        answer = exposure(pre="F1 [HIGH] open admin\n")[:-30]
        c = fr.checked_coverage(answer, "exposure")
        assert fr.coverage_decision("exposure", c, answer, attempt)[0] == "unsafe"


def test_pre_inside_a_fence_opens_no_html_block():
    real = plan_doc()
    start, _end = _section_text(real)
    plan = real[:start] + "```\n<pre>\n```\n\n" + real[start:]
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


# --- Gate-N2 SECURITY-1: an HTML block of type 6 (<div> etc.) is raw HTML, not the plan --
# CommonMark type 6 opens on `<tag` or `</tag` (block tag names) followed by whitespace,
# `>`, `/>` or the line end and runs to the next blank line.

@pytest.mark.parametrize("opener", ["<div>", "<DIV class=\"x\">", "</table>", "<details>", "<p/>", "   <section"])
def test_the_required_heading_inside_a_div_block_does_not_count(opener):
    real = plan_doc()
    start, _end = _section_text(real)
    head = "## Network surface and attack classes\n"
    plan = real[:start] + opener + "\n" + head + real[start + len(head):]
    assert_incomplete(cov(plan_answer(), "plan", plan), "Network surface")


def test_the_only_table_inside_a_div_block_does_not_count():
    real = plan_doc()
    head = "## Network surface and attack classes\n\n"
    start = real.index(head) + len(head)
    plan = real[:start] + "<div>\n" + real[start:]
    assert_incomplete(cov(plan_answer(), "plan", plan), "exactly one table")


def test_a_verification_item_inside_a_div_block_does_not_count():
    plan = plan_doc(rows={8: "yes"}, verification=(
        "<div>\n1. [AC8] a two-user pytest that proves the lockout keeps the right code out\n"))
    assert_incomplete(cov(plan_answer(), "plan", plan), "[AC8]")


def test_a_div_block_ends_at_the_blank_line_and_leaves_the_real_plan_alone():
    real = plan_doc()
    start, _end = _section_text(real)
    plan = (real[:start] + "<div>\n## Example\n| a | b |\n|---|---|\n</div>\n\n" + real[start:])
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


@pytest.mark.parametrize("indent", ["    ", "\t"])
def test_an_indented_div_is_code_and_hides_nothing(indent):
    real = plan_doc()
    start, _end = _section_text(real)
    plan = real[:start] + f"{indent}<div>\n" + real[start:]
    c = cov(plan_answer(), "plan", plan)
    assert c.complete, c.reasons


def test_a_div_directly_below_the_table_is_still_a_refused_body_row():
    """Fail closed as before the fix: an HTML line right after the table, without a blank
    line, is checked as a table row and refused -- it does not silently end the table."""
    plan = plan_doc(extra_table="<div>\n| AC11 | yes | hidden | x |\n")
    assert_incomplete(cov(plan_answer(), "plan", plan), "unexpected table row")


def test_a_div_block_inside_a_fence_or_a_non_block_tag_hides_nothing():
    real = plan_doc()
    start, _end = _section_text(real)
    for prefix in ("```\n<div>\n```\n", "<divx>\n\n", "<span>\n\n"):
        c = cov(plan_answer(), "plan", real[:start] + prefix + real[start:])
        assert c.complete, (prefix, c.reasons)


# --- Gate-N2 DOD-1: the closing verdict owns its physical line in the field as sent ----
# A paired reasoning span on the verdict line: the native checker sees one physical line
# `<think>..</think>VERDICT: APPROVED` (no closing line), the fallback used to strip the
# span first and accept.

SPAN_ON_THE_VERDICT_LINE = [
    "<think>looks fine</think>VERDICT: APPROVED",
    "VERDICT: APPROVED<think>looks fine</think>",
    "VERDICT: APPROVED\n<think>looks fine</think>",
]


@pytest.mark.parametrize("verdict", SPAN_ON_THE_VERDICT_LINE)
def test_a_paired_span_on_the_verdict_line_is_refused_on_both_paths(adapter, tmp_path, verdict):
    answer = plan_answer(verdict=verdict)
    ncode, nout = _native_cli(tmp_path, answer, plan_doc())
    assert ncode == 1 and nout[2] == "DECISION: revise", nout
    adapter.replies["one"] = answer
    acode, out, _err = adapter.run("--attack-classes", "plan")
    assert (acode, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")
    assert nout[2] == out.strip()


def test_a_paired_span_on_the_verdict_line_in_the_reasoning_field_is_refused(adapter, monkeypatch):
    _reply_with(monkeypatch, _message(
        content="", reasoning_content=plan_answer(verdict="<think>ok</think>VERDICT: APPROVED")))
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: revise\n")


def test_a_span_on_its_own_line_before_the_block_accepts_on_both_paths(adapter, tmp_path):
    answer = plan_answer(pre="Fine.\n<think>looks fine</think>\n")
    ncode, nout = _native_cli(tmp_path, answer, plan_doc())
    assert (ncode, nout[:3]) == (0, ["COVERAGE: COMPLETE", "RESULT: APPROVED", "DECISION: accept"]), nout
    adapter.replies["one"] = answer
    acode, out, _err = adapter.run("--attack-classes", "plan")
    assert (acode, out) == (0, "DECISION: accept\n")


# --- Gate-2 QUALITY-1: a failed write or close leaves no partial sent copy -----------

class _BrokenWriter:
    """Stands in for the file object of the staged copy: writes `keep` bytes to the real
    descriptor (a partial copy on disk), then fails on write or on close."""

    def __init__(self, fd, fail_on):
        self.fd, self.fail_on, self.closed = fd, fail_on, False

    def write(self, data):
        os.write(self.fd, data[:3])
        if self.fail_on == "write":
            raise OSError(28, "No space left on device")
        os.write(self.fd, data[3:])
        return len(data)

    def close(self):
        if self.closed:
            return
        self.closed = True
        os.close(self.fd)
        if self.fail_on == "close":
            raise OSError(5, "Input/output error")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _stage_args(tmp_path, monkeypatch, fr_mod):
    """In-process stage-plan arguments (plan H.4/H.1): run in the review root tmp_path
    (real path), name it, stage into <root>/.claudex-tmp/. cmd_stage_plan sets the
    module's _REVIEW_ROOT; restored after the test."""
    from types import SimpleNamespace
    monkeypatch.setattr(fr_mod, "_REVIEW_ROOT", None)
    root = os.path.realpath(tmp_path)
    monkeypatch.chdir(root)
    (tmp_path / ".claudex-tmp").mkdir(exist_ok=True)
    dst = tmp_path / ".claudex-tmp" / "plan-sent-r1.md"
    return SimpleNamespace(plan="PLAN.md", to=str(dst), review_root=root), dst


@pytest.mark.parametrize("fail_on", ["write", "close"])
def test_stage_plan_failure_after_creation_refuses_and_leaves_nothing(tmp_path, monkeypatch, capsys, fail_on):
    from types import SimpleNamespace
    fr_mod = attack_classes._load("fallback_review")
    monkeypatch.setattr(fr_mod, "read_confined_bytes", lambda path, label: b"# Plan\nbody\n")
    args, dst = _stage_args(tmp_path, monkeypatch, fr_mod)
    real_fdopen = os.fdopen
    monkeypatch.setattr(os, "fdopen", lambda fd, *a, **k: _BrokenWriter(fd, fail_on))
    code = attack_classes.cmd_stage_plan(args)
    out = capsys.readouterr().out
    assert code != 0
    assert "STAGE: refused" in out and "STAGE: ok" not in out, out
    assert "cannot write" in out, out  # the write failure, not a target refusal
    assert not dst.exists()
    monkeypatch.setattr(os, "fdopen", real_fdopen)
    assert attack_classes.cmd_stage_plan(args) == 0
    assert dst.read_bytes() == b"# Plan\nbody\n"


def test_stage_plan_cleanup_never_removes_a_file_it_did_not_create(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    fr_mod = attack_classes._load("fallback_review")
    monkeypatch.setattr(fr_mod, "read_confined_bytes", lambda path, label: b"# Plan\n")
    args, dst = _stage_args(tmp_path, monkeypatch, fr_mod)

    def swap_then_fail(fd, *a, **k):
        # Someone replaces the freshly created name before the failure is handled.
        os.close(fd)
        os.replace(tmp_path / "other.md", dst)
        raise OSError(5, "Input/output error")

    (tmp_path / "other.md").write_bytes(b"not ours\n")
    monkeypatch.setattr(os, "fdopen", swap_then_fail)
    code = attack_classes.cmd_stage_plan(args)
    out = capsys.readouterr().out
    assert code != 0 and "STAGE: refused" in out and "cannot write" in out, out
    assert dst.read_bytes() == b"not ours\n"


# --- Gate-2 QUALITY-2: the legacy minimum is read in the legacy mode only ------------

def test_invalid_min_findings_env_does_not_break_an_attack_class_run(adapter, monkeypatch):
    monkeypatch.setenv("CLAUDEX_FALLBACK_MIN_FINDINGS", "three")
    adapter.replies["one"] = plan_answer()
    code, out, err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (0, "DECISION: accept\n"), err
    assert "Traceback" not in err


def test_invalid_min_findings_env_is_a_clean_usage_error_in_legacy_mode(adapter, monkeypatch):
    monkeypatch.setenv("CLAUDEX_FALLBACK_MIN_FINDINGS", "three")
    adapter.replies["one"] = "Fine.\nVERDICT: APPROVED\n"
    with pytest.raises(SystemExit) as exc:
        adapter.run()
    assert exc.value.code == 2
    assert adapter.calls == [] and adapter.log() == ""


def test_invalid_min_findings_env_through_the_cli_has_no_traceback(tmp_path):
    plan = tmp_path / "PLAN.md"
    plan.write_text("# Plan\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDEX_")}
    env["CLAUDEX_FALLBACK_MIN_FINDINGS"] = "three"
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "fallback_review.py"),
                           "--plan", str(plan), "--append-log", str(tmp_path / "LOG.md")],
                          cwd=tmp_path, capture_output=True, timeout=60, env=env)
    assert done.returncode == 2 and done.stdout == b"", done.stderr
    assert b"Traceback" not in done.stderr and b"CLAUDEX_FALLBACK_MIN_FINDINGS" in done.stderr
    assert not (tmp_path / "LOG.md").exists()


def _approved_with(n):
    return "".join(f"{i}. finding number {i}: section B.{i} misses the failure path and "
                   f"needs a test\n" for i in range(1, n + 1)) + "VERDICT: APPROVED\n"


def test_min_findings_env_still_applies_in_legacy_mode(adapter, monkeypatch):
    monkeypatch.setenv("CLAUDEX_FALLBACK_MIN_FINDINGS", "4")
    adapter.replies["one"] = _approved_with(4)
    code, _out, _err = adapter.run()
    assert code == 0
    adapter.replies["one"] = _approved_with(3)
    code, _out, _err = adapter.run()
    assert code == 3


def test_min_findings_env_below_three_is_a_usage_error_in_legacy_mode(adapter, monkeypatch):
    """Plan B.8: the variable may only raise the floor of 3; 0 used to switch it off."""
    monkeypatch.setenv("CLAUDEX_FALLBACK_MIN_FINDINGS", "0")
    adapter.replies["one"] = "Fine.\nVERDICT: APPROVED\n"
    with pytest.raises(SystemExit) as caught:
        adapter.run()
    assert caught.value.code == 2
    assert adapter.calls == [] and adapter.log() == ""


# --- Gate-2 DOCS-2: the exposure log heading names what was sent ---------------------

def _round_headings(log):
    return [ln for ln in log.splitlines() if ln.startswith("## Round")]


def test_exposure_round_heading_does_not_claim_plan_text_only(adapter):
    adapter.replies["one"] = exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (0, "DECISION: accept\n")
    heads = _round_headings(adapter.log())
    assert len(heads) == 1 and "plan-text only" not in heads[0], heads
    assert fr.EXPOSURE_FALLBACK_LABEL in heads[0]


def test_plan_round_heading_keeps_the_plan_label(adapter):
    adapter.replies["one"] = plan_answer()
    adapter.run("--attack-classes", "plan")
    heads = _round_headings(adapter.log())
    assert len(heads) == 1 and fr.FALLBACK_LABEL in heads[0], heads
