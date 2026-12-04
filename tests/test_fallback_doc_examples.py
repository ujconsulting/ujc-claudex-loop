"""R2-18: the FALLBACK.md examples use the plan run directory throughout, like the skills."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_attack_classes import BASH  # noqa: E402
from test_attack_class_contracts import _posix  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
TEXT = (REPO / "FALLBACK.md").read_text(encoding="utf-8")
FENCES = re.findall(r"```bash\n(.*?)```", TEXT, re.S)


def _fence(needle: str) -> str:
    hits = [f for f in FENCES if needle in f]
    assert len(hits) == 1, (needle, len(hits))
    return hits[0]


def _commands(block: str) -> list[str]:
    """Shell commands with backslash continuations joined."""
    return [c for c in re.sub(r"\\\n\s*", " ", block).splitlines() if c.strip() and not c.lstrip().startswith("#")]


def test_wrapper_example_keeps_every_file_in_the_plan_run_dir():
    block = _fence("tools/codex_ro.py")
    assert "$SCRATCH_DIR/" not in block, "prompt, answer, stderr and check live in $PLAN_RUN_DIR"
    for name in ("review-prompt-r$ROUND.txt", "codex-verdict-r$ROUND.txt", "codex-stderr-r$ROUND.txt"):
        assert f'"$PLAN_RUN_DIR/{name}"' in block, name
    assert '--plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md"' in block
    assert "${PLAN_RUN_DIR:?" in block and "${ROUND:?" in block, "ROUND/PLAN_RUN_DIR are required, not set here"
    assert not re.search(r"^\s*(ROUND|PLAN_RUN_DIR)=", block, re.M), "ROUND is set only in the skill copy block"


def test_wrapper_example_preserves_the_refusal_status():
    block = _fence("tools/codex_ro.py")
    assert "WRAPPER_EXIT=$?" in block
    assert re.search(r"3 \(blind\) and 4", block)
    assert 'CHECK_EXIT=$WRAPPER_EXIT' in block, "exit 3/4 must stay visible after the check step"


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("wrapper_exit, want", [(3, 3), (4, 4), (124, 124), (0, 0)])
def test_wrapper_example_returns_the_refusal_status(tmp_path, wrapper_exit, want):
    """R3-15: saving the status is not enough, the block must end with it."""
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "codex_ro.py").write_text(f"import sys\nsys.exit({wrapper_exit})\n", encoding="utf-8")
    plugin = tmp_path / "plugin" / "scripts"
    plugin.mkdir(parents=True)
    (plugin / "attack_classes.py").write_text("print('DECISION: accept')\n", encoding="utf-8")
    run = tmp_path / "run"
    run.mkdir()
    script = tmp_path / "block.sh"
    script.write_text(
        f'python() {{ "{_posix(sys.executable)}" "$@"; }}\n'
        f'PLAN_RUN_DIR="{_posix(run)}"\nROUND=1\nCLAUDE_PLUGIN_ROOT="{_posix(tmp_path / "plugin")}"\n'
        + _fence("tools/codex_ro.py"), encoding="utf-8", newline="\n")
    done = subprocess.run([BASH, str(script)], capture_output=True, timeout=60, cwd=tmp_path)
    assert done.returncode == want, done.stdout.decode() + done.stderr.decode()


def _adapter_fences() -> list[str]:
    return [f for f in FENCES if "--attack-classes plan" in f]


def test_adapter_examples_are_alternatives_with_one_review_call_each():
    """CR 1: one block held both calls (single profile, then --chain) with the same --out
    and --append-log; running it as written made two review rounds out of one attempt."""
    blocks = _adapter_fences()
    assert len(blocks) == 2, len(blocks)
    calls = []
    for block in blocks:
        mine = [c for c in _commands(block) if "--attack-classes" in c]
        assert len(mine) == 1, mine
        calls.append(mine[0])
        # each alternative runs on its own: adapter gate and handoff guards included
        assert 'adapter-check --repo "$TARGET" || ADAPTER=' in block
        assert "${PLAN_RUN_DIR:?" in block and "${ROUND:?" in block
        assert block.index("adapter-check") < block.index("--attack-classes")
    assert ["--chain" in c for c in calls] == [False, True]
    between = TEXT[TEXT.index(blocks[0]) + len(blocks[0]):TEXT.index(blocks[1])]
    before = TEXT[:TEXT.index(blocks[0])]
    lead_in = before[before.rindex("```\n"):]   # the prose since the previous fence
    assert "**or**" in between
    assert "exactly one" in " ".join(lead_in.split()) and "**Either**" in lead_in


def test_adapter_examples_carry_scratch_allowance_round_and_run_dir():
    calls = [c for block in _adapter_fences() for c in _commands(block) if "--attack-classes plan" in c]
    assert len(calls) == 2 and any("--chain" in c for c in calls)
    for call in calls:
        # 2.10.0 (plan H.4): run from the review root and name it.
        assert call.startswith('env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" python -I -B "$ADAPTER"'), call
        assert '--review-root "$TARGET"' in call, call
        assert '--round "$ROUND"' in call, call
        assert '--plan "$PLAN_RUN_DIR/plan-sent-r$ROUND.md"' in call, call
        assert '--out "$PLAN_RUN_DIR/fallback-verdict-r$ROUND.txt"' in call, call
        assert "$SCRATCH_DIR/" not in call, call
