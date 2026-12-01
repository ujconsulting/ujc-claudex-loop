"""Plan T29a (docs/plans/2026-11-26-angriffsklassen/PLAN.md), Verification 1-3.

[AC6] The reviewer's answer is untrusted model output that the checker parses: every
hostile shape below must come back INCOMPLETE with a named reason, never as a pass, and
never crash. Plus the byte-identical prompt blocks (A.3), the CLI as a real child process
(V2) and the decision table together with the skills' shared bash block (V3).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import attack_classes  # noqa: E402
import fallback_review as fr  # noqa: E402

SKILL = {n: REPO / "skills" / n / "SKILL.md" for n in ("code-review", "audit", "plan-review", "claudex-loop")}
CATALOG = ("<!-- claudex-attack-classes:begin -->", "<!-- claudex-attack-classes:end -->")
QUESTIONS = ("<!-- claudex-plan-attack-questions:begin -->", "<!-- claudex-plan-attack-questions:end -->")
DECISION = ("<!-- claudex-coverage-decision:begin -->", "<!-- claudex-coverage-decision:end -->")
CRITICAL_RULE = ("Any route reachable from outside without authentication that is not explicitly "
                 "public-by-design is CRITICAL.")


def _unquote(line: str) -> str:
    if line.startswith("> "):
        return line[2:]
    if line == ">":
        return ""
    return line


def blocks(path: Path, markers, quoted: bool = True) -> list[str]:
    """Every block between the markers, `> ` quote prefix removed per line.

    quoted=True (default): the catalogs live inside a quoted prompt, so both marker lines and
    EVERY line between them must carry the `>` quote prefix. A marker or content line outside
    the quote means the block moved out of the prompt the reviewer is given (R2-20a)."""
    lines = path.read_text(encoding="utf-8").splitlines()
    out, current = [], None
    for raw in lines:
        line = _unquote(raw)
        is_marker = line.strip() in markers
        if quoted and (is_marker or current is not None) and not raw.startswith(">"):
            raise AssertionError(f"{path.name}: line outside the quoted prompt inside/at a catalog block: {raw!r}")
        if line.strip() == markers[0]:
            current = []
        elif line.strip() == markers[1]:
            if current is not None:
                out.append("\n".join(current))
            current = None
        elif current is not None:
            current.append(line)
    return out


# --- A.3: one catalog, several byte-identical copies --------------------------------

def test_exposure_catalog_is_byte_identical_in_code_review_and_audit():
    a, b = blocks(SKILL["code-review"], CATALOG), blocks(SKILL["audit"], CATALOG)
    assert len(a) == 1 and len(b) == 1, (len(a), len(b))
    assert a[0] == b[0]


def test_plan_questions_are_byte_identical_everywhere():
    pr, cl = blocks(SKILL["plan-review"], QUESTIONS), blocks(SKILL["claudex-loop"], QUESTIONS)
    assert len(pr) == 1, "plan-review carries the block once (Step 2 prompt)"
    assert len(cl) == 2, "claudex-loop carries it in the Phase 2 prompt and in the cold-read"
    assert pr[0] == cl[0] == cl[1] == fr.PLAN_ATTACK_QUESTIONS


@pytest.mark.parametrize("markers", [CATALOG, QUESTIONS])
def test_ten_classes_in_fixed_order_and_no_unverified_ids(markers):
    text = blocks(SKILL["code-review" if markers is CATALOG else "plan-review"], markers)[0]
    classes = re.findall(r"^- AC(\d+) ", text, re.MULTILINE)
    assert classes == [str(n) for n in range(1, 11)]
    assert not re.search(r"\bV\d+\.\d+|CWE-\d+", text), "no ASVS/CWE numbers (HANDOVER 6)"
    assert not re.search(r"\b[a-z]+\.[a-z]+\.security\.", text), "no Semgrep rule ids"


def test_the_critical_rule_survives_in_both_exposure_prompts():
    for name in ("code-review", "audit"):
        text = " ".join(_unquote(l) for l in SKILL[name].read_text(encoding="utf-8").splitlines())
        assert CRITICAL_RULE in re.sub(r"\s+", " ", text), name


def test_the_ac9_boundary_is_named_in_the_catalog():
    text = blocks(SKILL["code-review"], CATALOG)[0]
    assert "history not scanned by this gate" in text


# --- V1 [AC6]: the checker against hostile answers ----------------------------------

EV = "examined the routes and the handlers"


def exposure(lines=None, checked="Checked: 1-12, n/a: 10", verdict="EXPOSURE: SAFE", pre="Report.\n"):
    if lines is None:
        lines = [f"AC{n}: checked — {EV}" for n in range(1, 11)]
    return pre + "\n".join(lines + [checked, verdict]) + "\n"


def plan_doc(rows=None, verification="1. [AC8] a two-user pytest that proves the lockout keeps the right code out\n",
             extra_table=""):
    rows = rows or {}
    body = "\n".join(f"| AC{n} | {rows.get(n, 'no')} | {'login route' if rows.get(n) == 'yes' else 'nothing of that kind'} | x |"
                     for n in range(1, 11))
    return ("# Plan\n\n## Approach\n1. do it\n\n## Network surface and attack classes\n\n"
            "| class | applies? | where in this plan / why not | required test |\n|---|---|---|---|\n"
            + body + "\n" + extra_table + "\n## Verification\n" + verification + "\n## Risks\nnone\n")


def plan_answer(lines=None, verdict="VERDICT: APPROVED", pre="Fine.\n"):
    if lines is None:
        lines = [f"AC{n}: checked — section Approach step 1" for n in range(1, 11)]
    return pre + "\n".join(lines + [verdict]) + "\n"


def cov(answer, mode="exposure", plan=None):
    return fr.attack_class_coverage(answer, mode, plan)


def assert_incomplete(c, fragment):
    assert not c.complete, c
    assert any(fragment in r for r in c.reasons), c.reasons


def test_complete_exposure_block_is_complete_and_safe():
    c = cov(exposure())
    assert c.complete and c.result == "SAFE", c.reasons


@pytest.mark.parametrize("mutate, fragment", [
    (lambda ls: ls[:9], "block"),                                          # missing class
    (lambda ls: ls[:4] + [ls[3]] + ls[5:], "position 5"),                  # doubled class
    (lambda ls: [ls[1], ls[0]] + ls[2:], "position 1"),                    # swapped
    (lambda ls: ["AC1: gap — " + EV] + ls[1:], "not allowed"),             # gap in exposure
    (lambda ls: ["AC1: checked — none"] + ls[1:], "evidence"),             # evidence 'none'
    (lambda ls: ["AC1: checked — ......................"] + ls[1:], "evidence"),
    (lambda ls: ["AC1: finding F3 — " + EV] + ls[1:], "no head"),          # dangling id
])
def test_hostile_exposure_blocks_are_incomplete(mutate, fragment):
    lines = [f"AC{n}: checked — {EV}" for n in range(1, 11)]
    assert_incomplete(cov(exposure(mutate(lines))), fragment)


def test_block_not_at_the_end():
    ans = exposure().replace("EXPOSURE: SAFE\n", "") + "Some closing prose.\nEXPOSURE: SAFE\n"
    assert_incomplete(cov(ans), "Checked")


def test_two_verdict_lines_early_unsafe_late_safe():
    c = cov(exposure(pre="EXPOSURE: UNSAFE\n"))
    assert_incomplete(c, "exactly one EXPOSURE")
    assert c.result == "NONE"
    assert fr.coverage_decision("exposure", c, exposure(pre="EXPOSURE: UNSAFE\n"))[0] == "unsafe"


def test_safe_with_a_high_head_is_incomplete():
    assert_incomplete(cov(exposure(pre="F1 [HIGH] login without limit\n")), "CRITICAL/HIGH")


def test_safe_with_a_finding_pointing_at_a_high_head():
    lines = [f"AC{n}: checked — {EV}" for n in range(1, 11)]
    lines[7] = "AC8: finding F1 — the login route has no attempt limit"
    assert_incomplete(cov(exposure(lines, pre="F1 [HIGH] no limit\n")), "SAFE with a HIGH")


def test_safe_without_findings_and_empty_checked_list():
    assert_incomplete(cov(exposure(checked="Checked: , n/a: 1-12")), "empty Checked")


def test_duplicate_finding_ids():
    lines = [f"AC{n}: checked — {EV}" for n in range(1, 11)]
    lines[0] = "AC1: finding F1 — the comment field renders raw"
    ans = exposure(lines, verdict="EXPOSURE: UNSAFE", pre="F1 [LOW] a\nF1 [MEDIUM] b\n")
    assert_incomplete(cov(ans), "duplicate")


def test_plan_complete_short_form_with_ten_no():
    c = cov(plan_answer(["AC1-AC10: n/a — the plan has no network surface at all"]), "plan", plan_doc())
    assert c.complete and c.result == "APPROVED", c.reasons


def test_plan_approved_with_nit_lines_is_complete():
    c = cov(plan_answer(pre="Nit: a typo in step 2.\nNit: wording.\n"), "plan", plan_doc())
    assert c.complete, c.reasons


@pytest.mark.parametrize("answer_lines, pre, plan, fragment", [
    (None, "", None, "requires the plan text"),
    (["AC1: gap — the table is missing a reason"] + [f"AC{n}: checked — section Approach step 1" for n in range(2, 11)],
     "", "default", "APPROVED together with a gap"),
    (["AC1: finding F2 — section Approach renders raw"] + [f"AC{n}: checked — section Approach step 1" for n in range(2, 11)],
     "F2 [MEDIUM] raw output\n", "default", "finding head"),
    (None, "F1 [HIGH] standalone\n", "default", "finding head"),
    (None, "F2 [LOW] small\n", "default", "finding head"),
])
def test_hostile_plan_answers(answer_lines, pre, plan, fragment):
    plan_text = plan_doc() if plan == "default" else plan
    assert_incomplete(cov(plan_answer(answer_lines, pre=pre), "plan", plan_text), fragment)


@pytest.mark.parametrize("plan_text, fragment", [
    ("# Plan\n\n## Verification\n1. x\n", "exactly one '## Network surface"),
    (plan_doc(extra_table="\n| class | applies? | where | test |\n|---|---|---|---|\n| AC1 | no | x | y |\n"),
     "exactly one table"),
    (plan_doc().replace("| AC10 | no | nothing of that kind | x |\n", ""), "missing for AC10"),
    (plan_doc().replace("| AC3 | no |", "| AC3 | maybe |"), "expected yes or no"),
    (plan_doc().replace("| AC4 | no | nothing of that kind |", "| AC4 | no |  |"), "where / why not"),
])
def test_hostile_plan_tables(plan_text, fragment):
    assert_incomplete(cov(plan_answer(), "plan", plan_text), fragment)


def test_two_network_headings_count_as_two_tables():
    doc = plan_doc() + "\n## Network surface and attack classes\n\n| AC1 | no | x | y |\n"
    assert_incomplete(cov(plan_answer(), "plan", doc), "exactly one '## Network surface")


def test_yes_row_needs_its_own_long_enough_verification_item():
    short = plan_doc({8: "yes"}, verification="1. [AC8] too short\n")
    assert_incomplete(cov(plan_answer(), "plan", short), "AC8 is yes")
    none = plan_doc({8: "yes"}, verification="1. a test that is long enough but carries no tag at all\n")
    assert_incomplete(cov(plan_answer(), "plan", none), "AC8 is yes")
    ok = plan_doc({8: "yes"})
    assert cov(plan_answer(), "plan", ok).complete


def test_yes_row_forbids_short_form_and_n_a():
    doc = plan_doc({8: "yes"})
    assert_incomplete(cov(plan_answer(["AC1-AC10: n/a — the plan has no network surface"]), "plan", doc),
                      "marks AC8 as yes")
    lines = [f"AC{n}: checked — section Approach step 1" for n in range(1, 11)]
    lines[7] = "AC8: n/a — no login anywhere in this plan"
    assert_incomplete(cov(plan_answer(lines), "plan", doc), "AC8: n/a although")


def test_huge_and_control_character_input_neither_crashes_nor_leaks_non_ascii():
    huge = "x" * (10 * 1024 * 1024) + "\x00\x1b[31m\u202e" + exposure()
    c = cov(huge)
    assert c.complete
    weird = "\x00\x01\u202eAC1: checked \u2014 \u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\n" * 3
    c = cov(weird, "plan", "\x00")
    assert not c.complete
    assert all(r.isascii() for r in c.reasons)


# --- V2: the CLI as a real child process from a hostile working directory -----------

def _run_cli(args, cwd, env=None):
    return subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), *args],
                          cwd=cwd, capture_output=True, timeout=60, env=env)


def test_cli_loads_the_plugin_checker_not_a_planted_one(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    marker = tmp_path / "planted-ran"
    (work / "fallback_review.py").write_text(
        f"open({str(marker)!r}, 'w').write('x')\n"
        "def attack_class_coverage(*a, **k):\n    raise SystemExit(0)\n", encoding="utf-8")
    (work / "hunt_io.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n", encoding="utf-8")
    answer = work / "answer.txt"
    answer.write_text(exposure(), encoding="utf-8")
    done = _run_cli(["check", "--mode", "exposure", "--answer", str(answer)], work)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.decode("ascii").splitlines()[:3] == [
        "COVERAGE: COMPLETE", "RESULT: SAFE", "DECISION: accept"]
    assert not marker.exists()
    assert not (work / "__pycache__").exists()

    answer.write_text(exposure()[:-40], encoding="utf-8")
    done = _run_cli(["check", "--mode", "exposure", "--answer", str(answer)], work)
    assert done.returncode == 1
    assert done.stdout.isascii()

    done = _run_cli(["check", "--mode", "plan", "--answer", str(answer)], work)
    assert done.returncode == 2 and b"DECISION: no-review" in done.stdout
    done = _run_cli(["check", "--mode", "exposure", "--answer", str(work / "missing.txt")], work)
    assert done.returncode == 2 and b"DECISION: no-review" in done.stdout


def _fresh_plugin_copy(tmp_path: Path) -> Path:
    """A plugin tree with only the files the CLI needs and no bytecode cache at all."""
    root = tmp_path / "plugin"
    (root / "scripts").mkdir(parents=True)
    for name in ("attack_classes.py", "fallback_review.py", "hunt_io.py", "redact_payload.py"):
        shutil.copy2(SCRIPTS / name, root / "scripts" / name)
    return root


def _bytecode(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*")
                  if p.name == "__pycache__" or p.suffix in (".pyc", ".pyo"))


def _run_copy_cli(root: Path, answer: Path, flags=("-I", "-B")):
    return subprocess.run([sys.executable, *flags, str(root / "scripts" / "attack_classes.py"),
                           "check", "--mode", "exposure", "--answer", str(answer)],
                          cwd=root.parent, capture_output=True, timeout=60)


def test_cli_creates_no_bytecode_cache(tmp_path):
    """R2-20b: run from a fresh copy (no cache), so a cache that already exists and is
    rewritten cannot hide a write."""
    root = _fresh_plugin_copy(tmp_path)
    assert _bytecode(root) == []
    answer = tmp_path / "a.txt"
    answer.write_text(exposure(), encoding="utf-8")
    done = _run_copy_cli(root, answer)
    assert done.stdout.decode("ascii").splitlines()[:3] == [
        "COVERAGE: COMPLETE", "RESULT: SAFE", "DECISION: accept"], done.stdout + done.stderr
    assert _bytecode(root) == []


def test_bytecode_check_would_see_a_cache_write(tmp_path):
    """The same fresh-copy probe WITHOUT -B must find a cache: proves the check can fail."""
    root = _fresh_plugin_copy(tmp_path)
    answer = tmp_path / "a.txt"
    answer.write_text(exposure(), encoding="utf-8")
    _run_copy_cli(root, answer, flags=("-I",))
    assert _bytecode(root), "probe is blind: a run without -B left no bytecode"


def test_catalog_block_outside_the_quoted_prompt_is_rejected(tmp_path):
    """R2-20a: marker and content must sit inside the quoted prompt."""
    good = "> <!-- b -->\n> - AC1 x\n> <!-- e -->\n"
    f = tmp_path / "s.md"
    f.write_text(good, encoding="utf-8")
    assert blocks(f, ("<!-- b -->", "<!-- e -->")) == ["- AC1 x"]
    for bad in ("<!-- b -->\n> - AC1 x\n> <!-- e -->\n",      # begin marker outside the quote
                "> <!-- b -->\n- AC1 x\n> <!-- e -->\n",      # content outside the quote
                "> <!-- b -->\n> - AC1 x\n<!-- e -->\n"):     # end marker outside the quote
        f.write_text(bad, encoding="utf-8")
        with pytest.raises(AssertionError):
            blocks(f, ("<!-- b -->", "<!-- e -->"))
        assert blocks(f, ("<!-- b -->", "<!-- e -->"), quoted=False)  # old behaviour let it pass


def test_ac2_criterion_and_test_template_agree_on_404():
    """R2-19: the criterion says a foreign object answers 404, so the test template must not
    accept 403 as an alternative."""
    text = (REPO / "docs" / "attack-classes.md").read_text(encoding="utf-8")
    m = re.search(r"^## AC2\b.*?(?=^## AC3\b)", text, re.S | re.M)
    assert m, "AC2 section not found"
    flat = re.sub(r"\s+", " ", m.group(0))
    assert "answers 404, not 403" in flat
    req = re.search(r"\*\*Required test:\*\*(.*)", flat)
    assert req, "AC2 has no Required test"
    assert "404" in req.group(1)
    assert not re.search(r"404 \(or 403\)|\b403\b", req.group(1)), req.group(1)


def test_cli_output_is_ascii_for_non_ascii_reasons(tmp_path):
    answer = tmp_path / "a.txt"
    answer.write_text("AC\u00e91: \u202e\nEXPOSURE: \u00e9\n", encoding="utf-8")
    done = _run_cli(["check", "--mode", "exposure", "--answer", str(answer)], tmp_path)
    assert done.returncode == 1
    assert done.stdout.isascii()


# --- V3: the decision table and the skills' shared bash block ------------------------

TABLE = [
    # (mode, answer, plan, attempt, decision, exit)
    ("exposure", exposure(pre="F1 [HIGH] x\n")[:-30], None, 1, "unsafe", 1),
    ("exposure", exposure(verdict="EXPOSURE: UNSAFE", pre="F1 [CRITICAL] open admin\n",
                          lines=["AC1: finding F1 — " + EV] + [f"AC{n}: checked — {EV}" for n in range(2, 11)]),
     None, 1, "unsafe", 0),
    ("exposure", exposure(), None, 1, "accept", 0),
    ("exposure", exposure()[:-40], None, 1, "rerun", 1),
    ("exposure", exposure()[:-40], None, 2, "no-review", 1),
    ("exposure", exposure(pre="EXPOSURE: UNSAFE\n"), None, 1, "unsafe", 1),
    ("plan", plan_answer(), plan_doc(), 1, "accept", 0),
    ("plan", plan_answer(verdict="VERDICT: REVISE", pre="F1 [HIGH] broken\n"), plan_doc(), 1, "revise", 0),
    ("plan", plan_answer(pre="F1 [HIGH] broken\n"), plan_doc(), 1, "revise", 1),
    ("plan", "no block at all\nVERDICT: APPROVED", plan_doc(), 1, "revise", 1),
]


@pytest.mark.parametrize("mode, answer, plan, attempt, decision, code", TABLE)
def test_decision_table(mode, answer, plan, attempt, decision, code):
    _cov, got, got_code = attack_classes.decide(mode, answer, plan, attempt)
    assert (got, got_code) == (decision, code)


def _bash():
    if os.name == "nt":
        for cand in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            if os.path.exists(cand):
                return cand
        return None
    return shutil.which("bash")


BASH = _bash()


def decision_block() -> str:
    found = {}
    for name, path in SKILL.items():
        text = path.read_text(encoding="utf-8")
        m = re.search(re.escape(DECISION[0]) + r"\s*```bash\n(.*?)```\s*" + re.escape(DECISION[1]), text, re.S)
        assert m, f"{name} has no claudex-coverage-decision block"
        found[name] = m.group(1)
    assert len(set(found.values())) == 1, "the decision block differs between skills"
    return next(iter(found.values()))


def skill_decision(tmp_path, source, stdout_text, exit_code):
    out = tmp_path / "decision-in.txt"
    out.write_bytes(stdout_text.encode("utf-8"))
    script = tmp_path / "run.sh"
    script.write_text(
        f'DECISION_SOURCE={source}\nDECISION_EXIT={exit_code}\nDECISION_OUT="{out.as_posix()}"\n'
        + decision_block(), encoding="utf-8", newline="\n")
    done = subprocess.run([BASH, str(script)], capture_output=True, timeout=60)
    lines = [l for l in done.stdout.decode().splitlines() if l.startswith("DECISION=")]
    assert len(lines) == 1, done.stdout + done.stderr
    return lines[0].split("=", 1)[1]


def test_every_skill_carries_the_same_decision_block():
    decision_block()


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("source, text, code, want", [
    ("check", "COVERAGE: COMPLETE\nRESULT: REVISE\nDECISION: revise\n", 0, "revise"),
    ("check", "COVERAGE: INCOMPLETE\nRESULT: NONE\nDECISION: rerun\n", 1, "rerun"),
    ("check", "COVERAGE: INCOMPLETE\nRESULT: NONE\nDECISION: no-review\n", 2, "no-review"),
    ("check", "COVERAGE: COMPLETE\nRESULT: APPROVED\nDECISION: accept\n", 1, "no-review"),
    ("check", "COVERAGE: COMPLETE\nRESULT: APPROVED\nDECISION: accept\n", 0, "accept"),
    ("check", "COVERAGE: COMPLETE\r\nRESULT: SAFE\r\nDECISION: accept\r\n", 0, "accept"),
    ("check", "", 0, "no-review"),
    ("check", "DECISION: accept\nDECISION: accept\n", 0, "no-review"),
    ("check", "DECISION: unsafe\n", 3, "no-review"),
    ("adapter", "DECISION: unsafe\n", 5, "unsafe"),
    ("adapter", "DECISION: rerun\n", 5, "rerun"),
    ("adapter", "DECISION: accept\n", 5, "no-review"),
    ("adapter", "DECISION: accept\n", 0, "accept"),
    ("adapter", "DECISION: revise\n", 2, "no-review"),
    ("adapter", "DECISION: revise\n", 1, "no-review"),
])
def test_skill_block_maps_source_output_and_exit(tmp_path, source, text, code, want):
    assert skill_decision(tmp_path, source, text, code) == want


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_skill_block_on_real_checker_output(tmp_path):
    """Plan with a HIGH finding -> revise (never unsafe); incomplete exposure with HIGH ->
    unsafe without a rerun; incomplete without -> rerun, then no-review."""
    cases = [
        ("plan", plan_answer(pre="F1 [HIGH] x\n"), plan_doc(), 1, "revise"),
        ("exposure", exposure(pre="F1 [HIGH] x\n")[:-30], None, 1, "unsafe"),
        ("exposure", exposure()[:-40], None, 1, "rerun"),
        ("exposure", exposure()[:-40], None, 2, "no-review"),
        ("exposure", exposure(pre="EXPOSURE: UNSAFE\n"), None, 1, "unsafe"),
        ("exposure", exposure(), None, 1, "accept"),
    ]
    for i, (mode, answer, plan, attempt, want) in enumerate(cases):
        a = tmp_path / f"a{i}.txt"
        a.write_text(answer, encoding="utf-8")
        args = ["check", "--mode", mode, "--answer", str(a), "--attempt", str(attempt)]
        if plan:
            p = tmp_path / f"p{i}.md"
            p.write_text(plan, encoding="utf-8")
            args += ["--plan", str(p)]
        done = _run_cli(args, tmp_path)
        got = skill_decision(tmp_path, "check", done.stdout.decode("ascii"), done.returncode)
        assert got == want, (i, done.stdout)
