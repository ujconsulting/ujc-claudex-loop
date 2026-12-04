#!/usr/bin/env python3
"""Reviewer profiles come only from ~/.claudex/fallback.env (plan 2026-12-02, B.1/B.4/B.9/B.10).

The repo under review and the environment of the call no longer decide where the plan
goes: a `.env` in the working directory is never opened, profile variables in the
process environment are ignored with a NOTE, the user file is read by a bounded reader
(no link, no reparse point, no FIFO, at most 64 KiB, strict UTF-8), a BASE_URL with user
info, query or fragment is refused, and `--reviewer` only picks a name from the chain.

Egress (check_egress) is not this unit: a remote profile still needs
CLAUDEX_EGRESS_ALLOW in the environment here.
"""

from __future__ import annotations

import builtins
import contextlib
import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
ADAPTER = SCRIPTS / "fallback_review.py"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fallback_review as fr  # noqa: E402
from _fallback_home import FallbackHome, fallback_home  # noqa: E402,F401

LOOPBACK = "http://127.0.0.1:9/v1"
KEY_VALUE = "sk-or-test-not-a-real-key-123456"


def _work(tmp_path):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    # The real path: it doubles as the --review-root, which must equal the working
    # directory as typed (plan H.4).
    return Path(os.path.realpath(work))


def _run(home, cwd, *args, **env_extra):
    # The session's own key variable and proxies must not decide the result.
    base = {k: v for k, v in os.environ.items()
            if k != "OPENROUTER_API_KEY" and not k.lower().endswith("_proxy")}
    done = subprocess.run([sys.executable, "-I", "-B", str(ADAPTER), *args], cwd=cwd,
                          env=home.env(base, **env_extra), capture_output=True, timeout=60)
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


# --- where profiles come from ---------------------------------------------------------

def test_a_repo_env_file_is_not_read(tmp_path):
    home = FallbackHome(tmp_path)
    work = _work(tmp_path)
    (work / ".env").write_text(
        "CLAUDEX_REVIEWERS=evil\n"
        "CLAUDEX_REVIEWER_EVIL_BASE_URL=https://evil.test/v1\n"
        "CLAUDEX_REVIEWER_EVIL_MODEL=m\n"
        "CLAUDEX_EGRESS_ALLOW=evil.test\n", encoding="utf-8")
    code, out, err = _run(home, work, "--list")
    assert code == 2, out + err
    assert "No reviewers configured" in out
    assert "NOTE: ./.env is no longer read" in out + err
    assert "evil.test" not in out + err
    assert "evil:" not in out + err


def test_the_env_hint_appears_only_when_a_dotenv_exists(tmp_path):
    home = FallbackHome(tmp_path)
    code, out, err = _run(home, _work(tmp_path), "--list")
    assert code == 2 and "No reviewers configured" in out
    assert "./.env" not in out + err


def test_profiles_in_the_process_environment_are_ignored_with_a_note(tmp_path):
    home = FallbackHome(tmp_path)
    code, out, err = _run(home, _work(tmp_path), "--list",
                          CLAUDEX_REVIEWERS="envone",
                          CLAUDEX_REVIEWER_ENVONE_BASE_URL=LOOPBACK,
                          CLAUDEX_REVIEWER_ENVONE_MODEL="m")
    assert code == 2, out + err
    assert "No reviewers configured" in out
    assert "NOTE:" in err and "ignored" in err and "fallback.env" in err
    assert "envone:" not in out


def test_profiles_from_the_user_file_are_listed(tmp_path):
    home = FallbackHome(tmp_path)
    home.write_profiles({
        "lmstudio": {"BASE_URL": LOOPBACK, "MODEL": "local-m"},
        "openrouter": {"BASE_URL": "https://openrouter.ai/api/v1", "MODEL": "remote-m",
                       "API_KEY_ENV": "OPENROUTER_API_KEY"},
    })
    home.write_allowlist(hosts={"openrouter.ai": ["https"]})
    code, out, err = _run(home, _work(tmp_path), "--list",
                          CLAUDEX_EGRESS_ALLOW="openrouter.ai", OPENROUTER_API_KEY=KEY_VALUE)
    assert code == 0, out + err
    assert f"lmstudio: local-m @ {LOOPBACK} [no key" in out
    assert "openrouter: remote-m @ https://openrouter.ai/api/v1 [key set]" in out
    assert KEY_VALUE not in out + err


def test_a_key_value_in_the_user_file_is_skipped_and_never_used(tmp_path):
    home = FallbackHome(tmp_path)
    home.write_profiles(
        {"openrouter": {"BASE_URL": "https://openrouter.ai/api/v1", "MODEL": "m",
                        "API_KEY_ENV": "OPENROUTER_API_KEY"}},
        extra=[f"OPENROUTER_API_KEY={KEY_VALUE}"])
    code, out, err = _run(home, _work(tmp_path), "--list", CLAUDEX_EGRESS_ALLOW="openrouter.ai")
    assert "openrouter: INCOMPLETE" in out, out + err
    assert "OPENROUTER_API_KEY" in out and "empty" in out
    assert "NOTE:" in err and "line 5" in err and "OPENROUTER_API_KEY" in err
    assert KEY_VALUE not in out + err


def test_an_inline_key_in_the_user_file_stops_that_profile(tmp_path):
    home = FallbackHome(tmp_path)
    home.write_profiles({"lm": {"BASE_URL": LOOPBACK, "MODEL": "m", "API_KEY": KEY_VALUE}})
    code, out, err = _run(home, _work(tmp_path), "--list")
    assert "lm: INCOMPLETE" in out, out + err  # --list reports; its exit stays 0
    assert "API_KEY_ENV" in out
    assert KEY_VALUE not in out + err


def test_local_only_is_a_profile_field(fallback_home):
    fallback_home.write_profiles({"lm": {"BASE_URL": LOOPBACK, "MODEL": "m", "LOCAL_ONLY": "1"},
                                  "other": {"BASE_URL": LOOPBACK, "MODEL": "m"}})
    assert fr.profile("lm")["local_only"] is True
    assert fr.profile("other")["local_only"] is False


@pytest.mark.parametrize("url, marker", [
    ("http://someone:MARKERPW@127.0.0.1:9/v1", "MARKERPW"),
    ("http://127.0.0.1:9/v1?q=MARKERQS", "MARKERQS"),
    ("http://127.0.0.1:9/v1#MARKERFRAG", "MARKERFRAG"),
])
def test_a_base_url_with_user_info_query_or_fragment_is_refused(tmp_path, url, marker):
    home = FallbackHome(tmp_path)
    home.write_profiles({"lm": {"BASE_URL": url, "MODEL": "m"}})
    code, out, err = _run(home, _work(tmp_path), "--list")
    assert "lm: INCOMPLETE" in out, out + err
    assert "user info, a query or a fragment" in out
    assert marker not in out + err
    # --check, which preflights, refuses the profile as well and never contacts it.
    work = _work(tmp_path)
    code, out, err = _run(home, work, "--check", "--review-root", str(work))
    assert code == 2 and "lm: INCOMPLETE" in out and marker not in out + err


# --- the bounded reader (B.4) -----------------------------------------------------------

def test_reader_returns_none_when_the_file_or_its_directory_is_missing(tmp_path):
    assert fr._read_policy_file(tmp_path, ".claudex/fallback.env") is None
    (tmp_path / ".claudex").mkdir()
    assert fr._read_policy_file(tmp_path, ".claudex/fallback.env") is None


def test_reader_reads_a_plain_file(tmp_path):
    (tmp_path / ".claudex").mkdir()
    (tmp_path / ".claudex" / "fallback.env").write_bytes(b"CLAUDEX_REVIEWERS=a\n")
    assert fr._read_policy_file(tmp_path, ".claudex/fallback.env") == "CLAUDEX_REVIEWERS=a\n"


@pytest.mark.parametrize("kind", ["oversize", "not-utf8", "directory"])
def test_reader_refuses_without_echoing_the_content(tmp_path, kind):
    target = tmp_path / ".claudex" / "fallback.env"
    target.parent.mkdir()
    if kind == "oversize":
        target.write_bytes(b"#" + b"RAWCONTENT" * 7000)
    elif kind == "not-utf8":
        target.write_bytes(b"CLAUDEX_REVIEWERS=RAWCONTENT\xff\xfe\n")
    else:
        target.mkdir()
    with pytest.raises(fr.InputRefused) as caught:
        fr._read_policy_file(tmp_path, ".claudex/fallback.env")
    assert "RAWCONTENT" not in str(caught.value)
    assert "fallback.env" in str(caught.value)


def test_an_oversize_user_file_ends_list_with_a_clear_refusal(tmp_path):
    home = FallbackHome(tmp_path)
    home.write_profile_bytes(b"#" + b"RAWCONTENT" * 7000)
    code, out, err = _run(home, _work(tmp_path), "--list")
    assert code == 2, out + err
    assert "fallback.env" in out + err and "65536" in out + err
    assert "RAWCONTENT" not in out + err


def _symlink_or_skip(link, target, directory=False):
    try:
        os.symlink(target, link, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks not available here: {exc}")


def test_reader_refuses_a_symlinked_leaf(tmp_path):
    real = tmp_path / "elsewhere.env"
    real.write_bytes(b"CLAUDEX_REVIEWERS=a\n")
    (tmp_path / ".claudex").mkdir()
    _symlink_or_skip(tmp_path / ".claudex" / "fallback.env", real)
    with pytest.raises(fr.InputRefused) as caught:
        fr._read_policy_file(tmp_path, ".claudex/fallback.env")
    assert "link" in str(caught.value)


def test_reader_refuses_a_symlinked_directory(tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "fallback.env").write_bytes(b"CLAUDEX_REVIEWERS=a\n")
    _symlink_or_skip(tmp_path / ".claudex", real, directory=True)
    with pytest.raises(fr.InputRefused):
        fr._read_policy_file(tmp_path, ".claudex/fallback.env")


@pytest.mark.skipif(os.name != "nt", reason="junctions are a Windows feature")
def test_reader_refuses_a_junction_on_the_directory(tmp_path):
    import _winapi
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "fallback.env").write_bytes(b"CLAUDEX_REVIEWERS=a\n")
    _winapi.CreateJunction(str(real), str(tmp_path / ".claudex"))
    with pytest.raises(fr.InputRefused) as caught:
        fr._read_policy_file(tmp_path, ".claudex/fallback.env")
    assert "reparse" in str(caught.value) or "link" in str(caught.value)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
def test_reader_refuses_a_fifo_without_blocking(tmp_path):
    (tmp_path / ".claudex").mkdir()
    os.mkfifo(tmp_path / ".claudex" / "fallback.env")
    probe = ("import sys; sys.path.insert(0, sys.argv[1]); import fallback_review as fr\n"
             "try:\n    fr._read_policy_file(sys.argv[2], '.claudex/fallback.env')\n"
             "except fr.InputRefused as exc:\n    print('REFUSED', exc)\n")
    done = subprocess.run([sys.executable, "-c", probe, str(SCRIPTS), str(tmp_path)],
                          capture_output=True, timeout=5)
    assert b"REFUSED" in done.stdout, done.stdout + done.stderr


# --- the working-directory .env is never opened ---------------------------------------

def test_list_never_opens_the_working_directory_env(tmp_path, fallback_home, monkeypatch):
    work = _work(tmp_path)
    (work / ".env").mkdir()  # unreadable as a file: opening it would fail loudly
    if hasattr(os, "mkfifo"):
        os.rmdir(work / ".env")
        os.mkfifo(work / ".env")  # opening it would block
    monkeypatch.chdir(work)
    opened = []
    real_open, real_os_open = builtins.open, os.open

    class EnvOpened(BaseException):
        """Not an Exception: no `except Exception` in the adapter may swallow it."""

    def record(name):
        # Fail at the attempt itself (inspection R1 finding 19): delegating to the real
        # open would block on the FIFO above and hang the suite instead of failing it.
        opened.append(name)
        if name == ".env":
            raise EnvOpened("the working-directory .env was opened")

    def spy_open(file, *a, **k):
        record(os.path.basename(os.fspath(file)) if not isinstance(file, int) else "")
        return real_open(file, *a, **k)

    def spy_os_open(path, *a, **k):
        record(os.path.basename(os.fspath(path)))
        return real_os_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", spy_open)
    monkeypatch.setattr(io, "open", spy_open)
    monkeypatch.setattr(os, "open", spy_os_open)
    monkeypatch.setattr(sys, "argv", ["fallback_review.py", "--list"])
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = fr.main()
    assert code == 2
    assert "No reviewers configured" in out.getvalue()
    assert ".env" not in opened, opened


# --- --reviewer only from the chain (B.10) ---------------------------------------------

def _review_args(work, *extra):
    plan = work / "plan.md"
    plan.write_text("the plan\n", encoding="utf-8")
    # Plan H.1/H.4: --out in <root>/.claudex-tmp/, the run names its review root.
    (work / ".claudex-tmp").mkdir(exist_ok=True)
    out = work / ".claudex-tmp" / "verdict.txt"
    out.write_text("previous verdict\n", encoding="utf-8")
    return out, ["--plan", str(plan), "--append-log", str(work / "LOG.md"), "--out", str(out),
                 "--review-root", str(work), *extra]


def test_reviewer_outside_the_chain_is_refused_before_anything_is_touched(tmp_path):
    home = FallbackHome(tmp_path)
    home.write_profiles({"a": {"BASE_URL": LOOPBACK, "MODEL": "m"},
                         "b": {"BASE_URL": LOOPBACK, "MODEL": "m"}}, order=["a"])
    work = _work(tmp_path)
    out, args = _review_args(work, "--reviewer", "b")
    code, stdout, stderr = _run(home, work, *args, CLAUDEX_SCRATCH_DIR=str(work))
    assert code == 2, stdout + stderr
    assert "not in the configured chain" in stdout + stderr
    assert out.read_text(encoding="utf-8") == "previous verdict\n"
    assert not (work / "LOG.md").exists()


def test_reviewer_from_the_chain_passes_the_name_check(tmp_path):
    home = FallbackHome(tmp_path)
    # LOCAL_ONLY=1 (plan B.11): a real `-I` child, its gitleaks call cannot be replaced;
    # without it the run would stop at the scan before the preflight this test looks for.
    home.write_profiles({"a": {"BASE_URL": LOOPBACK, "MODEL": "m", "LOCAL_ONLY": "1"},
                         "b": {"BASE_URL": LOOPBACK, "MODEL": "m"}}, order=["a"])
    work = _work(tmp_path)
    _out, args = _review_args(work, "--reviewer", "a")
    code, stdout, stderr = _run(home, work, *args, CLAUDEX_SCRATCH_DIR=str(work))
    assert "not in the configured chain" not in stdout + stderr
    assert "preflight a:" in stdout, stdout + stderr
