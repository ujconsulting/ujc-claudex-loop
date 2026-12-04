"""Plan 2026-12-02, B.7, B.8, B.11 (Verification 5a, 5b, 5c "Scan im Adapter").

- 5a `lms` (F17): AUTOLOAD starts `lms` only by an absolute path that _trusted_lms() found
  on a trusted PATH entry -- never a decoy the working directory or the review root
  planted (`lms.bat`/`lms.cmd`/`lms.exe` on Windows, an executable `lms` with `.` in PATH
  on POSIX). _trusted_lms() uses a verbatim copy of redact_payload.trusted_which.
- 5b minimum findings (F22, F39): CLAUDEX_FALLBACK_MIN_FINDINGS, when set, is an integer
  >= 3; --min-findings may only raise the trusted minimum. Anything else is a usage error
  (exit 2) before any provider contact.
- 5c secret scan (F59, F65, F66, F74, F75): before the first provider contact the adapter
  scans exactly what the request carries (system prompt, plan, log). A finding or no scan
  evidence (no gitleaks, timeout, bad report) means no-review with ZERO provider contacts,
  for remote AND loopback profiles; only a loopback profile with LOCAL_ONLY=1 in the
  user's file runs without the scan.

The transport tests replace the scanner with a deterministic stand-in; the real gitleaks
has its own integration tests, skipped without it (an error with CLAUDEX_REQUIRE_GITLEAKS=1).
Nothing here starts a real `lms` or touches the network.

    python -m pytest -q tests/test_fallback_scan.py
"""
from __future__ import annotations

import contextlib
import inspect
import io
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fallback_review as fr  # noqa: E402
import redact_payload as rp  # noqa: E402
from _fallback_home import FallbackHome  # noqa: E402
from _noexec import noexec_reason  # noqa: E402
from test_scan_verdict import TOKEN  # noqa: E402  (built there, never spelled out here)

IS_WIN = os.name == "nt"
PE_STUB = b"MZ" + b"\0" * 62
MARK = "SCANMARK-7f3a-not-a-secret"
REQUIRE_GITLEAKS = os.environ.get("CLAUDEX_REQUIRE_GITLEAKS") == "1"
REMOTE = "https://192.0.2.10/v1"     # TEST-NET-1 literal: no DNS, not loopback
LOOPBACK = "http://127.0.0.1:9/v1"   # discard port; the transport is stubbed anyway
REPLY = "1. a\n2. b\n3. c\nVERDICT: REVISE\n"
# The adapter's own scanner call, kept before any test replaces it (None before B.11).
_REAL_VERDICT = getattr(fr, "_gitleaks_verdict", None)


def _real(p) -> str:
    return os.path.normcase(os.path.realpath(str(p)))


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


def _fake_scanner(state):
    """Stand-in for the gitleaks child: reads the files the adapter wrote, reports a
    finding on the line that carries MARK."""
    def scan(directory, *, repo_root, timeout=None):
        rows = []
        for entry in sorted(os.listdir(directory)):
            text = Path(directory, entry).read_bytes().decode("utf-8")  # bytes as written
            state.scanned.append(text)
            for number, line in enumerate(text.splitlines(), 1):
                if MARK in line:
                    rows.append(("test-rule", os.path.join(directory, entry), number))
        return ("findings", rows) if rows else ("clean", [])
    return scan


@pytest.fixture
def adapter(tmp_path, monkeypatch, request):
    """main() in-process: stubbed profiles, preflight and transport; every provider
    contact (preflight or request) is counted. The scanner is the stand-in unless a test
    sets `state.real_scanner = True` before the first run."""
    state = SimpleNamespace(names=["one"], profiles={}, calls=[], preflights=[], scanned=[],
                            reply=REPLY, tmp=tmp_path)
    request.addfinalizer(FallbackHome(tmp_path / "fallback-home").activate())

    def profile(name):
        p = {"name": name, "model": "m-" + name, "base_url": REMOTE, "api_key": None,
             "temperature": 0, "max_tokens": 100, "timeout": 5}
        p.update(state.profiles.get(name, {}))
        return p

    class Opener:
        def __init__(self, url):
            self.url = url

        def open(self, req, timeout=None):
            state.calls.append((self.url, req.data.decode("utf-8")))
            return _Resp(state.reply)

    def preflight(p):
        state.preflights.append(p["name"])
        return True, "ok"

    monkeypatch.setattr(fr, "reviewer_names", lambda: list(state.names))
    monkeypatch.setattr(fr, "profile", profile)
    monkeypatch.setattr(fr, "preflight", preflight)
    monkeypatch.setattr(fr, "check_egress", lambda url, review_root=None: None)
    monkeypatch.setattr(fr, "_opener", lambda url: Opener(url))
    monkeypatch.setattr(fr, "read_confined", lambda p, l: Path(p).read_text(encoding="utf-8"))
    monkeypatch.setattr(fr, "read_confined_bytes", lambda p, l: Path(p).read_bytes())
    monkeypatch.setattr(fr, "_REVIEW_ROOT", None)
    monkeypatch.setattr(fr, "_gitleaks_verdict", _fake_scanner(state), raising=False)
    root = os.path.realpath(tmp_path)
    monkeypatch.chdir(root)
    (tmp_path / ".claudex-tmp").mkdir(exist_ok=True)
    state.out = tmp_path / ".claudex-tmp" / "out.txt"

    def run(*extra, plan="the plan\n", log=None, system=None):
        (tmp_path / "plan.md").write_text(plan, encoding="utf-8")
        argv = ["fallback_review.py", "--plan", str(tmp_path / "plan.md"),
                "--append-log", str(tmp_path / "LOG.md"), "--out", str(state.out),
                "--review-root", root]
        if log is not None:
            (tmp_path / "history-log.md").write_text(log, encoding="utf-8")
            argv += ["--log", str(tmp_path / "history-log.md")]
        if system is not None:
            (tmp_path / "system.txt").write_text(system, encoding="utf-8")
            argv += ["--system-file", str(tmp_path / "system.txt")]
        argv += list(extra)
        out, err = io.StringIO(), io.StringIO()
        monkeypatch.setattr(sys, "argv", argv)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = fr.main()
            except SystemExit as exc:  # argparse usage errors
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    state.run = run
    state.contacts = lambda: len(state.calls) + len(state.preflights)
    return state


def _restore_real_scanner(monkeypatch):
    if _REAL_VERDICT is None:
        monkeypatch.delattr(fr, "_gitleaks_verdict", raising=False)
    else:
        monkeypatch.setattr(fr, "_gitleaks_verdict", _REAL_VERDICT)


def _no_scanner_on_path(adapter, monkeypatch):
    """The real scanner code, with a PATH that holds no gitleaks at all."""
    empty = adapter.tmp / "empty-bin"
    empty.mkdir(exist_ok=True)
    monkeypatch.setenv("PATH", str(empty))
    _restore_real_scanner(monkeypatch)


# --- 5c: the scan in the adapter, with the stand-in scanner ------------------------------

@pytest.mark.parametrize("where", ["log", "system", "plan"])
def test_a_token_in_any_sent_input_is_no_review_without_contact(adapter, where):
    kwargs = {"log": "earlier rounds\n", "system": "review this\n", "plan": "the plan\n"}
    kwargs[where] = f"line one\nleaked {MARK}\n"
    code, out, err = adapter.run(**kwargs)
    assert code == 2, out + err
    assert adapter.contacts() == 0, "nothing may reach a provider, not even a preflight"
    assert "test-rule" in out + err
    assert not adapter.out.exists()


def test_the_scan_sees_exactly_the_request_text(adapter):
    code, out, err = adapter.run(log="history text\n", system="system text\n",
                                 plan="plan text\n")
    assert code == 0, out + err
    assert len(adapter.calls) == 1
    sent = json.loads(adapter.calls[0][1])
    sent_texts = sorted(m["content"] for m in sent["messages"])
    assert sorted(adapter.scanned) == sent_texts


def test_a_clean_scan_sends(adapter):
    code, out, err = adapter.run()
    assert code == 0, out + err
    assert len(adapter.calls) == 1


def test_attack_class_mode_ends_in_no_review(adapter):
    code, out, err = adapter.run("--attack-classes", "exposure",
                                 system=f"exposure prompt {MARK}\n")
    assert code == 2
    assert out == "DECISION: no-review\n", out
    assert adapter.contacts() == 0


def test_without_a_scanner_a_remote_profile_gets_nothing(adapter, monkeypatch):
    _no_scanner_on_path(adapter, monkeypatch)
    code, out, err = adapter.run()
    assert code == 2, out + err
    assert adapter.contacts() == 0
    assert "gitleaks" in out + err


def test_without_a_scanner_a_loopback_profile_gets_nothing(adapter, monkeypatch):
    """F75: a local service can forward; loopback alone does not waive the scan."""
    adapter.profiles["one"] = {"base_url": LOOPBACK}
    _no_scanner_on_path(adapter, monkeypatch)
    code, out, err = adapter.run()
    assert code == 2, out + err
    assert adapter.contacts() == 0


def test_local_only_on_loopback_runs_without_the_scan(adapter, monkeypatch):
    adapter.profiles["one"] = {"base_url": LOOPBACK, "local_only": True}
    _no_scanner_on_path(adapter, monkeypatch)
    code, out, err = adapter.run()
    assert code == 0, out + err
    assert len(adapter.calls) == 1


def test_local_only_on_a_remote_host_does_not_waive_the_scan(adapter, monkeypatch):
    adapter.profiles["one"] = {"base_url": REMOTE, "local_only": True}
    _no_scanner_on_path(adapter, monkeypatch)
    code, out, err = adapter.run()
    assert code == 2, out + err
    assert adapter.contacts() == 0


def test_local_only_on_loopback_still_sends_a_marked_plan_only_there(adapter):
    """The scan is waived for the confirmed local profile only; the chain skips the
    remote one before any contact and uses the local one."""
    adapter.names = ["remote", "local"]
    adapter.profiles = {"remote": {"base_url": REMOTE},
                        "local": {"base_url": LOOPBACK, "local_only": True}}
    code, out, err = adapter.run("--chain", plan=f"plan {MARK}\n")
    assert code == 0, out + err
    assert adapter.preflights == ["local"]
    assert [url for url, _ in adapter.calls] == [LOOPBACK + "/chat/completions"]


# --- 5c: the real gitleaks ---------------------------------------------------------------

def _have_gitleaks():
    try:
        return rp.trusted_which("gitleaks", repo_root=SCRIPTS.parent / "tests" / "fixtures")
    except TypeError:
        return None


_SKIP_REAL = not _have_gitleaks() and not REQUIRE_GITLEAKS
_REAL_REASON = "gitleaks not on a trusted PATH entry (set CLAUDEX_REQUIRE_GITLEAKS=1 to fail instead)"


def _use_real_scanner(monkeypatch):
    assert _have_gitleaks(), "CLAUDEX_REQUIRE_GITLEAKS=1, but gitleaks is not installed"
    _restore_real_scanner(monkeypatch)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")


@pytest.mark.skipif(_SKIP_REAL, reason=_REAL_REASON)
def test_real_gitleaks_refuses_a_token_and_never_prints_it(adapter, monkeypatch):
    _use_real_scanner(monkeypatch)
    code, out, err = adapter.run(log=f'deploy:\n  token: "{TOKEN}"\n')
    assert code == 2, out + err
    assert adapter.contacts() == 0
    assert TOKEN not in out + err
    assert TOKEN[8:] not in out + err
    assert "github-pat" in out + err


@pytest.mark.skipif(_SKIP_REAL, reason=_REAL_REASON)
def test_real_gitleaks_lets_a_clean_request_through(adapter, monkeypatch):
    _use_real_scanner(monkeypatch)
    code, out, err = adapter.run(log="nothing secret here\n")
    assert code == 0, out + err
    assert len(adapter.calls) == 1


# --- 5b: the minimum findings can only be raised -----------------------------------------

@pytest.mark.parametrize("raw", ["0", "-1", "2"])
def test_a_low_env_minimum_is_a_usage_error(adapter, monkeypatch, raw):
    monkeypatch.setenv("CLAUDEX_FALLBACK_MIN_FINDINGS", raw)
    code, out, err = adapter.run()
    assert code == 2
    assert "CLAUDEX_FALLBACK_MIN_FINDINGS" in err
    assert adapter.contacts() == 0


@pytest.mark.parametrize("arg", ["0", "-1", "2"])
def test_a_low_argument_is_a_usage_error(adapter, arg):
    code, out, err = adapter.run("--min-findings", arg)
    assert code == 2
    assert "--min-findings" in err
    assert adapter.contacts() == 0


def test_the_argument_cannot_lower_the_env_minimum(adapter, monkeypatch):
    monkeypatch.setenv("CLAUDEX_FALLBACK_MIN_FINDINGS", "5")
    code, out, err = adapter.run("--min-findings", "3")
    assert code == 2
    assert adapter.contacts() == 0


def _approved(n):
    return "".join(f"{i}. finding number {i}: section B.{i} misses the failure path and "
                   f"needs a test\n" for i in range(1, n + 1)) + "VERDICT: APPROVED\n"


def test_an_env_minimum_of_five_applies(adapter, monkeypatch):
    monkeypatch.setenv("CLAUDEX_FALLBACK_MIN_FINDINGS", "5")
    adapter.reply = _approved(4)
    assert adapter.run()[0] == 3
    adapter.reply = _approved(5)
    assert adapter.run()[0] == 0


def test_an_argument_of_five_applies(adapter):
    adapter.reply = _approved(4)
    assert adapter.run("--min-findings", "5")[0] == 3


def test_a_higher_argument_raises_the_env_minimum(adapter, monkeypatch):
    monkeypatch.setenv("CLAUDEX_FALLBACK_MIN_FINDINGS", "5")
    adapter.reply = _approved(5)
    assert adapter.run("--min-findings", "6")[0] == 3


def test_the_default_minimum_is_three(adapter):
    adapter.reply = _approved(2)
    assert adapter.run()[0] == 3
    adapter.reply = _approved(3)
    assert adapter.run()[0] == 0


# --- 5a: lms only by an absolute, trusted path -------------------------------------------

def _plant_decoys(directory: Path):
    if IS_WIN:
        (directory / "lms.bat").write_text("@echo off\r\n", encoding="ascii")
        (directory / "lms.cmd").write_text("@echo off\r\n", encoding="ascii")
        (directory / "lms.exe").write_bytes(PE_STUB)
    else:
        _posix_exe(directory / "lms")


def _posix_exe(path: Path):
    path.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def lms_layout(tmp_path, monkeypatch):
    """cwd = review root with decoys in it; a throwaway trusted bin; nothing is started:
    subprocess.run is a recorder, the status endpoint answers 'not here'."""
    root = Path(os.path.realpath(tmp_path)) / "root"
    root.mkdir()
    _plant_decoys(root)
    trusted = Path(os.path.realpath(tmp_path)) / "bin"
    trusted.mkdir()
    monkeypatch.chdir(root)
    monkeypatch.setattr(fr, "_REVIEW_ROOT", str(root))
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.delenv("NODEFAULTCURRENTDIRECTORYINEXEPATH", raising=False)
    started = []

    class Done:
        returncode = 0
        stdout = stderr = ""

    def recorder(argv, **kwargs):
        started.append((list(argv), kwargs.get("env")))
        return Done()

    def not_here(*_a, **_k):
        raise OSError("no status endpoint")

    monkeypatch.setattr(subprocess, "run", recorder)
    monkeypatch.setattr(fr, "http_get_json", not_here)
    profile = {"name": "lmstudio", "base_url": "http://127.0.0.1:1234/v1",
               "model": "some/model", "api_key": None, "autoload": True, "context": 4096}
    return SimpleNamespace(root=root, bin=trusted, started=started, profile=profile)


def test_a_decoy_in_the_working_directory_never_starts(lms_layout, monkeypatch):
    root = lms_layout.root
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(root), str(root).upper()]))
    ok, detail = fr.ensure_model_loaded(lms_layout.profile)
    assert lms_layout.started == [], "a planted lms was started"
    assert not ok and "not on PATH" in detail


def test_the_trusted_lms_is_started_by_its_absolute_path(lms_layout, monkeypatch):
    real = lms_layout.bin / ("lms.exe" if IS_WIN else "lms")
    if IS_WIN:
        real.write_bytes(PE_STUB)
    else:
        _posix_exe(real)
        if noexec_reason(real.parent):
            pytest.skip(noexec_reason(real.parent))
    root = lms_layout.root
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(root), str(lms_layout.bin)]))
    ok, _detail = fr.ensure_model_loaded(lms_layout.profile)
    assert ok
    assert lms_layout.started, "the trusted lms was not called"
    for argv, env in lms_layout.started:
        assert os.path.isabs(argv[0]) and _real(argv[0]) == _real(real), argv
        assert env is not None and env.get("NoDefaultCurrentDirectoryInExePath") == "1"


@pytest.fixture
def checkout_layout(tmp_path, monkeypatch):
    """Inspection R1 finding 5: the review root is a SUBDIRECTORY of a checkout; a PATH
    entry elsewhere in that checkout holds `lms`/`gitleaks`. cwd = review root."""
    top = Path(os.path.realpath(tmp_path)) / "checkout"
    root = top / "pkg"
    planted = top / "bin"
    root.mkdir(parents=True)
    planted.mkdir()
    for name in ("lms", "gitleaks"):
        if IS_WIN:
            (planted / f"{name}.exe").write_bytes(PE_STUB)
        else:
            _posix_exe(planted / name)
    monkeypatch.chdir(root)
    monkeypatch.setattr(fr, "_REVIEW_ROOT", str(root))
    monkeypatch.setenv("PATH", str(planted))
    if not IS_WIN and noexec_reason(planted):
        pytest.skip(noexec_reason(planted))
    return SimpleNamespace(top=top, root=root, bin=planted)


@pytest.mark.parametrize("marker", ["dir", "file"])
def test_lms_in_the_surrounding_checkout_is_not_chosen(checkout_layout, marker):
    git = checkout_layout.top / ".git"
    git.mkdir() if marker == "dir" else git.write_text("gitdir: elsewhere\n", encoding="ascii")
    assert fr._trusted_lms() is None


def test_lms_gegenprobe_without_a_surrounding_checkout(checkout_layout):
    """No `.git` above the review root: only the review root itself is excluded."""
    found = fr._trusted_lms()
    assert found is not None and _real(os.path.dirname(found)) == _real(checkout_layout.bin)


def test_gitleaks_in_the_surrounding_checkout_never_starts(checkout_layout, monkeypatch):
    (checkout_layout.top / ".git").mkdir()
    started = []

    def recorder(argv, **kwargs):
        started.append(list(argv))
        raise AssertionError("a gitleaks from the surrounding checkout was started")

    monkeypatch.setattr(subprocess, "run", recorder)
    _restore_real_scanner(monkeypatch)
    state, detail = fr.scan_request([("--plan", "text\n")])
    assert started == []
    assert state == "no-evidence" and "gitleaks" in detail


def _nest_markers(layout, monkeypatch, inner: str):
    """Inspection R2 finding 24: the surrounding checkout has a `.git`, and a second
    `.git` entry sits nearer the review root -- in the review root itself ("root"), in a
    directory between it and the checkout ("middle"), or in a review root one level
    further down ("own"). The nearest marker must not shrink the exclusion back to the
    inner directory."""
    (layout.top / ".git").mkdir()
    if inner == "root":
        here = layout.root
    else:
        here = layout.root / "sub"
        here.mkdir()
        monkeypatch.chdir(here)
        monkeypatch.setattr(fr, "_REVIEW_ROOT", str(here))
    if inner == "middle":
        # Review root two levels down, marker one level down: between root and checkout.
        (layout.root / ".git").write_text("gitdir: elsewhere\n", encoding="ascii")
    else:
        (here / ".git").mkdir()
    return here


@pytest.mark.parametrize("inner", ["root", "middle", "own"])
def test_lms_nested_marker_does_not_free_the_surrounding_checkout(checkout_layout,
                                                                   monkeypatch, inner):
    _nest_markers(checkout_layout, monkeypatch, inner)
    assert _real(fr._program_search_root()) == _real(checkout_layout.top)
    assert fr._trusted_lms() is None


@pytest.mark.parametrize("inner", ["root", "middle", "own"])
def test_gitleaks_nested_marker_does_not_free_the_surrounding_checkout(checkout_layout,
                                                                        monkeypatch, inner):
    _nest_markers(checkout_layout, monkeypatch, inner)
    started = []

    def recorder(argv, **kwargs):
        started.append(list(argv))
        raise AssertionError("a gitleaks from the surrounding checkout was started")

    monkeypatch.setattr(subprocess, "run", recorder)
    _restore_real_scanner(monkeypatch)
    state, detail = fr.scan_request([("--plan", "text\n")])
    assert started == []
    assert state == "no-evidence" and "gitleaks" in detail


def test_nested_markers_gegenprobe_outside_the_outermost_checkout(checkout_layout,
                                                                  tmp_path, monkeypatch):
    """Nested markers widen the exclusion to the outermost checkout and no further: an
    `lms` in a directory beside that checkout is still found."""
    _nest_markers(checkout_layout, monkeypatch, "root")
    beside = Path(os.path.realpath(tmp_path)) / "beside"
    beside.mkdir()
    if IS_WIN:
        (beside / "lms.exe").write_bytes(PE_STUB)
    else:
        _posix_exe(beside / "lms")
    monkeypatch.setenv("PATH", os.pathsep.join([str(checkout_layout.bin), str(beside)]))
    found = fr._trusted_lms()
    assert found is not None and _real(os.path.dirname(found)) == _real(beside)


# --- B.11: LOCAL_ONLY is exactly "1" ------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [("1", True), ("true", False), ("yes", False),
                                          ("on", False), ("TRUE", False), ("0", False)])
def test_local_only_waives_the_scan_only_for_exactly_one(tmp_path, monkeypatch, raw, expected):
    home = FallbackHome(tmp_path / "fh")
    restore = home.activate()
    try:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(fr, "_REVIEW_ROOT", None)
        home.write_profiles({"local": {"BASE_URL": "http://127.0.0.1:9/v1", "MODEL": "m",
                                       "LOCAL_ONLY": raw}})
        p = fr.profile("local")
        assert p["local_only"] is expected
        refusal = fr.scan_refusal(p, lambda: ("no-evidence", "no scanner in this test"))
        assert (refusal is None) is expected, refusal
    finally:
        restore()


# --- B.11: a finding names the input and its own line -------------------------------------

@pytest.mark.parametrize("where,label", [("log", "--log"), ("plan", "--plan"),
                                         ("system", "--system-file")])
def test_a_finding_names_the_input_file_and_its_line(adapter, where, label):
    kwargs = {"log": "earlier rounds\nmore\n", "system": "review this\n",
              "plan": "the plan\nsecond\n"}
    kwargs[where] = f"line one\nline two\nleaked {MARK}\n"
    code, out, err = adapter.run(**kwargs)
    assert code == 2, out + err
    assert adapter.contacts() == 0
    assert f"test-rule in {label} line 3" in out + err, out + err
    assert "user message" not in out + err
    assert MARK not in out + err


def test_the_search_copy_is_verbatim():
    """`_real`, `fully_qualified` and `_trusted_which` are redact_payload's (plan B.7)."""
    for source, copy in (("_real", "_real"), ("fully_qualified", "fully_qualified"),
                         ("trusted_which", "_trusted_which")):
        src = inspect.getsource(getattr(rp, source))
        dst = inspect.getsource(getattr(fr, copy))
        assert dst.replace(f"def {copy}(", f"def {source}(", 1) == src, source
