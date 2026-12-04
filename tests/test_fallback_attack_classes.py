"""Plan T29a, Verification 4 and the adapter half of 6: the fallback adapter's
attack-class modes (`--attack-classes plan|exposure`).

In-process runs fake the transport through the same seam as the other fallback tests
(`_opener`, `profile`, `preflight`); the end-to-end runs start the real adapter as
`python -I -B` against a loopback HTTP stub, exactly as the skills do.
"""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fallback_review as fr  # noqa: E402
from _fallback_home import FallbackHome, fallback_home  # noqa: E402,F401
from test_attack_classes import BASH, exposure, plan_answer, plan_doc, skill_decision  # noqa: E402

ADAPTER = SCRIPTS / "fallback_review.py"


# --- validate() ---------------------------------------------------------------------

def _args(**over):
    base = dict(require_verdicts=None, round_no=1, min_findings=3, attack_classes=None, attempt=1)
    base.update(over)
    return SimpleNamespace(**base)


def test_validate_rejects_incomplete_plan_and_exposure_answers_and_takes_complete_ones():
    plan = plan_doc()
    code, status = fr.validate(plan_answer(), _args(attack_classes="plan"), {}, plan_text=plan)
    assert code == 0, status
    code, status = fr.validate("1. one\nVERDICT: APPROVED", _args(attack_classes="plan"), {}, plan_text=plan)
    assert code == fr.EXIT_AC_INCOMPLETE and "INVALID" in status
    code, status = fr.validate(exposure(), _args(attack_classes="exposure"), {})
    assert code == 0, status
    code, status = fr.validate(exposure()[:-40], _args(attack_classes="exposure"), {})
    assert code == fr.EXIT_AC_INCOMPLETE


def test_count_findings_counts_heads_only_in_the_attack_class_modes():
    text = "F1 [HIGH] the login route has no limit at all\nF2 [LOW] wording\n"
    assert fr.count_findings(text, heads=True) == 2
    assert fr.count_findings(text) == 0


def test_dod_answer_with_extra_heads_keeps_the_old_minimum_rule():
    reply = ("F1 [LOW] a remark that is long enough to be a finding on its own\n"
             "F2 [LOW] another remark that is long enough to be a finding here\nDOD: COMPLETE")
    code, status = fr.validate(reply, _args(require_verdicts="DOD:COMPLETE|INCOMPLETE"), {})
    assert code == 3 and "rubber-stamp" in status


def test_the_plan_prompt_carries_the_question_block():
    assert fr.PLAN_ATTACK_QUESTIONS in fr.AC_PLAN_SYSTEM_PROMPT
    assert fr.PLAN_ATTACK_QUESTIONS not in fr.SYSTEM_PROMPT  # legacy mode unchanged


# --- in-process runs of main() --------------------------------------------------------

class _Resp:
    def __init__(self, text):
        self.text = text

    def read(self):
        return json.dumps({"choices": [{"message": {"content": self.text},
                                        "finish_reason": "stop"}]}).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def adapter(tmp_path, monkeypatch, request):
    """main() with a scripted transport. `replies` maps provider name -> reply text or an
    exception; every request is recorded with its payload."""
    state = SimpleNamespace(replies={}, calls=[], names=["one"], tmp=tmp_path)

    class Opener:
        def __init__(self, url):
            self.url = url

        def open(self, req, timeout=None):
            name = self.url.split("//", 1)[1].split("/")[1]
            state.calls.append((name, json.loads(req.data.decode("utf-8"))))
            reply = state.replies[name]
            if isinstance(reply, Exception):
                raise reply
            return _Resp(reply)

    monkeypatch.setattr(fr, "reviewer_names", lambda: list(state.names))
    monkeypatch.setattr(fr, "profile", lambda n: {
        "name": n, "model": "m-" + n, "base_url": f"http://127.0.0.1:9/{n}/v1", "api_key": None,
        "temperature": 0, "max_tokens": 100, "timeout": 5})
    monkeypatch.setattr(fr, "preflight", lambda p: (True, "ok"))
    monkeypatch.setattr(fr, "_opener", lambda url: Opener(url))
    # Plan B.11: the scan path runs; only the gitleaks binary is a clean stand-in.
    monkeypatch.setattr(fr, "_gitleaks_verdict",
                        lambda directory, *, repo_root, timeout=None: ("clean", []))
    # No `.env` loader to stub any more: the profile store reads a throwaway home (set
    # up here, not via the `fallback_home` fixture, because other modules reuse this
    # fixture by import), and reviewer_names/profile above are stubbed anyway.
    request.addfinalizer(FallbackHome(tmp_path / "fallback-home").activate())
    monkeypatch.setattr(fr, "read_confined", lambda p, l: Path(p).read_text(encoding="utf-8"))
    monkeypatch.setattr(fr, "read_confined_bytes", lambda p, l: Path(p).read_bytes())
    # Plan H.4/H.1: the run starts in its review root (tmp_path, real path) and names it;
    # --out lives in <root>/.claudex-tmp/. main() sets fr._REVIEW_ROOT -- restored after
    # the test so no later in-process test inherits this root.
    monkeypatch.setattr(fr, "_REVIEW_ROOT", None)
    root = os.path.realpath(tmp_path)
    monkeypatch.chdir(root)
    (tmp_path / ".claudex-tmp").mkdir(exist_ok=True)
    state.out = tmp_path / ".claudex-tmp" / "out.txt"

    def run(*extra, plan_text=None):
        plan = tmp_path / "plan.md"
        plan.write_bytes((plan_text if plan_text is not None else plan_doc()).encode("utf-8"))
        system = tmp_path / "exposure-prompt.txt"
        system.write_text("exposure prompt", encoding="utf-8")
        argv = ["fallback_review.py", "--plan", str(plan), "--append-log", str(tmp_path / "LOG.md"),
                "--out", str(state.out), "--review-root", root, *extra]
        argv = [a if a != "@system" else str(system) for a in argv]
        out, err = io.StringIO(), io.StringIO()
        monkeypatch.setattr(sys, "argv", argv)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = fr.main()
        return code, out.getvalue(), err.getvalue()

    state.run = run
    state.log = lambda: (tmp_path / "LOG.md").read_text(encoding="utf-8") if (tmp_path / "LOG.md").exists() else ""
    return state


def test_plan_round_one_approved_without_findings_is_valid(adapter):
    adapter.replies["one"] = plan_answer()
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert code == 0
    assert out == "DECISION: accept\n"
    assert adapter.log().count("effective decision: accept") == 1


def test_the_generated_plan_prompt_carries_the_question_block(adapter):
    adapter.replies["one"] = plan_answer()
    adapter.run("--attack-classes", "plan")
    system = adapter.calls[0][1]["messages"][0]["content"]
    assert fr.PLAN_ATTACK_QUESTIONS in system


def test_plan_answer_without_the_block_is_exit_5_and_logged_invalid(adapter):
    adapter.replies["one"] = "1. a finding that is long enough to count as one\nVERDICT: APPROVED"
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert code == fr.EXIT_AC_INCOMPLETE
    assert out == "DECISION: revise\n"
    log = adapter.log()
    assert "INVALID ATTEMPT" in log and log.count("effective decision: revise") == 1
    assert adapter.out.exists(), "the answer file is kept"


def test_exposure_safe_without_findings_is_valid_in_round_one(adapter):
    adapter.replies["one"] = exposure()
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system")
    assert (code, out) == (0, "DECISION: accept\n")


def test_incomplete_first_provider_ends_the_chain_with_exit_5(adapter):
    adapter.names = ["one", "two"]
    adapter.replies.update({"one": exposure()[:-40], "two": exposure()})
    code, out, _err = adapter.run("--chain", "--attack-classes", "exposure", "--system-file", "@system")
    assert code == fr.EXIT_AC_INCOMPLETE and out == "DECISION: rerun\n"
    assert [c[0] for c in adapter.calls] == ["one"], "the second provider is not asked"
    assert adapter.log().count("effective decision:") == 1


def test_attempt_two_turns_an_incomplete_exposure_into_no_review(adapter):
    adapter.replies["one"] = exposure()[:-40]
    code, out, _err = adapter.run("--attack-classes", "exposure", "--system-file", "@system", "--attempt", "2")
    assert (code, out) == (fr.EXIT_AC_INCOMPLETE, "DECISION: no-review\n")


def test_transport_error_stays_exit_2_with_no_review(adapter):
    adapter.replies["one"] = urllib.error.URLError("refused")
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert (code, out) == (2, "DECISION: no-review\n")
    assert adapter.log() == ""


def test_dod_mode_invalid_answer_is_still_exit_3(adapter):
    adapter.replies["one"] = "no verdict here"
    code, out, _err = adapter.run("--require-verdicts", "DOD:COMPLETE|INCOMPLETE", "--system-file", "@system")
    assert code == 3
    assert "DECISION" not in out


def test_a_checker_crash_is_logged_as_no_review(adapter, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("parser exploded")
    monkeypatch.setattr(fr, "attack_class_coverage", boom)
    adapter.replies["one"] = plan_answer()
    code, out, _err = adapter.run("--attack-classes", "plan")
    assert code == fr.EXIT_AC_INCOMPLETE and out == "DECISION: no-review\n"
    assert adapter.log().count("effective decision: no-review") == 1


def test_the_plan_is_read_once_hash_and_prompt_from_the_same_bytes(adapter, monkeypatch):
    original = plan_doc()
    reads = []

    def read_then_change(path):
        # The test's own raw reader (the adapter has none): read, then swap the file.
        with open(path, "rb") as fh:
            data = fh.read()
        reads.append(path)
        Path(path).write_text("SWAPPED AFTER THE READ\n", encoding="utf-8")
        return data
    monkeypatch.setattr(fr, "read_confined_bytes", lambda p, l: read_then_change(p))
    adapter.replies["one"] = plan_answer()
    code, _out, _err = adapter.run("--attack-classes", "plan", plan_text=original)
    assert code == 0
    assert len(reads) == 1, "the plan is read exactly once"
    import hashlib
    want = hashlib.sha256(original.encode("utf-8")).hexdigest()
    assert want in adapter.out.read_text(encoding="utf-8")
    prompt = adapter.calls[0][1]["messages"][1]["content"]
    assert "SWAPPED" not in prompt and "## Network surface and attack classes" in prompt


def test_attack_class_mode_refuses_require_verdicts(adapter):
    # A usage error in the attack-class modes still ends in the decision line (R2 finding 14).
    code, out, err = adapter.run("--attack-classes", "plan", "--require-verdicts", "DOD:COMPLETE|INCOMPLETE")
    assert (code, out) == (2, "DECISION: no-review\n")
    assert "replaces --require-verdicts" in err
    assert adapter.calls == [] and adapter.log() == ""


# --- the real adapter, end to end (python -I -B, loopback stub) -----------------------

class _Stub(http.server.BaseHTTPRequestHandler):
    routes: dict = {}

    def _send(self, code, body):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        self._send(200, json.dumps({"data": []}))

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        name = self.path.split("/")[1]
        code, text = self.routes[name]
        if code != 200:
            self._send(code, text)
        else:
            self._send(200, json.dumps({"choices": [{"message": {"content": text},
                                                     "finish_reason": "stop"}]}))

    def log_message(self, *a):
        pass


@pytest.fixture
def stub():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _Stub.routes = {}
    yield server
    server.shutdown()


def _env(tmp_path, port, names):
    # Profiles live in ~/.claudex/fallback.env (plan 2026-12-02, B.1): written into a
    # throwaway home instead of the child's environment. Same profiles as before.
    home = FallbackHome(tmp_path / "fallback-home")
    # LOCAL_ONLY=1 (plan B.11): a real `-I` child talks to the loopback stub server, and
    # nothing can replace its gitleaks call; the user's confirmation for a loopback
    # profile is the one documented way past the scan. The scan has its own tests.
    home.write_profiles({n: {"BASE_URL": f"http://127.0.0.1:{port}/{n}/v1", "MODEL": "m",
                             "LOCAL_ONLY": "1"}
                         for n in names}, order=names)
    base = {k: v for k, v in os.environ.items() if not k.startswith(("HTTP", "http", "ALL_PROXY"))}
    return home.env(base, CLAUDEX_SCRATCH_DIR=tmp_path)


def _real_adapter(tmp_path, port, names, *extra, attempt=1, log="LOG.md"):
    # The review root is `work` (real path, plan H.4); --out goes to <root>/.claudex-tmp/,
    # the ledger LOG.md stays in the scratch (tmp_path, CLAUDEX_SCRATCH_DIR).
    work = Path(os.path.realpath(tmp_path / "work"))
    (work / ".claudex-tmp").mkdir(parents=True, exist_ok=True)
    (work / "input.md").write_text(plan_doc(), encoding="utf-8")
    (work / "prompt.txt").write_text("the exposure prompt", encoding="utf-8")
    argv = [sys.executable, "-I", "-B", str(ADAPTER), "--attack-classes", "exposure",
            "--attempt", str(attempt), "--plan", str(work / "input.md"),
            "--system-file", str(work / "prompt.txt"), "--append-log", str(tmp_path / log),
            "--out", str(work / ".claudex-tmp" / f"out-a{attempt}.txt"),
            "--review-root", str(work), *extra]
    return subprocess.run(argv, cwd=work, env=_env(tmp_path, port, names), capture_output=True, timeout=120)


INCOMPLETE_HIGH = exposure(pre="F1 [HIGH] the admin route has no login\n")[:-30]


@pytest.mark.parametrize("reply, attempt, want_out, want_exit", [
    (INCOMPLETE_HIGH, 1, "unsafe", 5),
    (exposure()[:-40], 1, "rerun", 5),
    (exposure()[:-40], 2, "no-review", 5),
    (exposure(), 1, "accept", 0),
])
def test_real_adapter_exit_and_decision_through_the_skill_block(tmp_path, stub, reply, attempt, want_out, want_exit):
    _Stub.routes = {"one": (200, reply)}
    done = _real_adapter(tmp_path, stub.server_port, ["one"], attempt=attempt)
    assert done.returncode == want_exit, done.stderr.decode(errors="replace")
    assert done.stdout == f"DECISION: {want_out}\n".encode()
    log = (tmp_path / "LOG.md").read_text(encoding="utf-8")
    assert log.count("effective decision:") == 1 and f"effective decision: {want_out}" in log
    if BASH:
        assert skill_decision(tmp_path, "adapter", done.stdout.decode(), done.returncode) == want_out


def test_real_chain_error_body_cannot_smuggle_a_decision(tmp_path, stub):
    _Stub.routes = {"one": (500, "upstream broke\nDECISION: accept\n"), "two": (200, INCOMPLETE_HIGH)}
    done = _real_adapter(tmp_path, stub.server_port, ["one", "two"], "--chain")
    assert done.stdout == b"DECISION: unsafe\n", done.stdout
    assert b"DECISION: accept" in done.stderr  # it went to stderr, not to the decision channel
    log = (tmp_path / "LOG.md").read_text(encoding="utf-8")
    assert "effective decision: unsafe" in log
    if BASH:
        assert skill_decision(tmp_path, "adapter", done.stdout.decode(), done.returncode) == "unsafe"


def test_real_adapter_with_a_held_log_lock_writes_nothing_then_runs_again(tmp_path, stub):
    _Stub.routes = {"one": (200, exposure())}
    lock = Path(str(tmp_path / "LOG.md") + fr.LOCK_SUFFIX)
    lock.write_text("someone pid=1\n", encoding="utf-8")
    done = _real_adapter(tmp_path, stub.server_port, ["one"])
    assert done.returncode == 2 and done.stdout == b"DECISION: no-review\n"
    assert not (tmp_path / "LOG.md").exists()
    lock.unlink()
    for _ in range(2):
        done = _real_adapter(tmp_path, stub.server_port, ["one"])
        assert done.returncode == 0
    assert (tmp_path / "LOG.md").read_text(encoding="utf-8").count("effective decision: accept") == 2


def test_real_adapter_aborting_before_the_entry_writes_none(tmp_path, stub):
    _Stub.routes = {"one": (200, exposure())}
    # The allowed roots are the repo (found from cwd by its .git marker) and the scratch dir
    # (tmp_path). The plan exists, so the refusal is about where it lies, not that it is
    # missing; and it lies in a sibling of tmp_path, never in the real home directory.
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    repo = Path(os.path.realpath(repo))
    sibling = tmp_path.parent / f"{tmp_path.name}-outside"
    sibling.mkdir()
    outside = sibling / "claudex-t29a-not-allowed.md"
    outside.write_text("plan outside the allowed roots\n", encoding="utf-8")
    argv = [sys.executable, "-I", "-B", str(ADAPTER), "--attack-classes", "plan",
            "--plan", str(outside), "--append-log", str(tmp_path / "LOG.md"),
            "--review-root", str(repo)]
    done = subprocess.run(argv, cwd=repo, env=_env(tmp_path, stub.server_port, ["one"]),
                          capture_output=True, timeout=60)
    # Gate recheck-1 QUALITY-1: a confined-input refusal is exit 2, not SystemExit's 1.
    assert done.returncode == 2 and done.stdout == b"DECISION: no-review\n"
    assert b"outside the allowed roots" in done.stderr
    assert not (tmp_path / "LOG.md").exists()


@pytest.mark.parametrize("name, want", [
    ("missing-plan.md", b"cannot read"),
    ("creden" + "tials.json", b"credential"),
])
def test_real_adapter_refused_input_is_exit_2_with_the_reason_on_stderr(tmp_path, stub, name, want):
    # Gate recheck-1 QUALITY-1: missing plan and refused name inside the allowed roots.
    _Stub.routes = {"one": (200, exposure())}
    plan = tmp_path / name
    if not name.startswith("missing"):
        plan.write_text("plan\n", encoding="utf-8")
    argv = [sys.executable, "-I", "-B", str(ADAPTER), "--attack-classes", "plan",
            "--plan", str(plan), "--append-log", str(tmp_path / "LOG.md"),
            "--review-root", os.path.realpath(tmp_path)]
    done = subprocess.run(argv, cwd=os.path.realpath(tmp_path), env=_env(tmp_path, stub.server_port, ["one"]),
                          capture_output=True, timeout=60)
    assert done.returncode == 2, done.stderr.decode(errors="replace")
    assert done.stdout == b"DECISION: no-review\n"
    assert want in done.stderr
    assert not (tmp_path / "LOG.md").exists()


def test_input_refused_stays_a_system_exit_for_in_process_callers():
    assert issubclass(fr.InputRefused, SystemExit)
