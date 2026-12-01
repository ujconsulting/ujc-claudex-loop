"""Plan T29a, Verification 5 [AC9]: the secret scan of the working tree.

`attack_classes.py scan-verdict` starts gitleaks itself with the plugin rules and judges
exit code and report of the same child process; `redact_payload.trusted_which` keeps the
reviewed repo and the working directory out of the binary lookup, for scan-verdict and for
all four hunt scan paths. The exit-code, timeout and CodeRabbit cases run with stand-ins and
need no gitleaks; only the integration part with the real gitleaks is skipped without it.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import attack_classes as ac  # noqa: E402
import redact_payload as rp  # noqa: E402
from test_attack_classes import BASH  # noqa: E402

TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
POSIX = os.name != "nt"


def _real_gitleaks():
    try:
        return rp.trusted_which("gitleaks", repo_root=REPO / "tests" / "fixtures")
    except TypeError:
        return None


HAVE_GITLEAKS = _real_gitleaks() is not None


# --- the child process: arguments and environment ------------------------------------

class _Done:
    def __init__(self, code, out):
        self.returncode, self.stdout, self.stderr = code, out, b""


@pytest.fixture
def captured(monkeypatch, tmp_path):
    seen = {}

    def run(argv, **kw):
        seen["argv"], seen["env"], seen["timeout"] = argv, kw.get("env"), kw.get("timeout")
        return _Done(*seen.get("reply", (0, b"[]")))
    monkeypatch.setattr(ac.subprocess, "run", run)
    monkeypatch.setattr(rp, "trusted_which", lambda name, *, repo_root: str(tmp_path / "bin" / "gitleaks"))
    return seen


def test_scan_verdict_passes_the_plugin_rules_and_a_clean_environment(captured, monkeypatch, tmp_path):
    monkeypatch.setenv("GITLEAKS_CONFIG", str(tmp_path / "evil.toml"))
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "[allowlist]\npaths=['.*']")
    assert ac.scan_verdict(str(tmp_path), str(tmp_path)) == ("clean", [])
    argv = " ".join(captured["argv"])
    for part in (f"-c {ac.GITLEAKS_CONFIG}", f"-i {ac.GITLEAKS_IGNORE}", "--ignore-gitleaks-allow",
                 "--exit-code 99", "-r -", "--redact"):
        assert part in argv, part
    assert captured["argv"][1] == "dir"
    env = captured["env"]
    assert "GITLEAKS_CONFIG" not in env and "GITLEAKS_CONFIG_TOML" not in env
    assert env["NoDefaultCurrentDirectoryInExePath"] == "1"
    assert captured["timeout"] == ac.SCAN_TIMEOUT


GOOD = [{"RuleID": "github-pat", "File": "a.py", "StartLine": 3, "Secret": "REDACTED"}]


@pytest.mark.parametrize("reply, state", [
    ((0, b"[]"), "clean"),
    ((99, json.dumps(GOOD).encode()), "findings"),
    ((1, b"[]"), "no-evidence"),
    ((0, b"{not json"), "no-evidence"),
    ((99, b"[]"), "no-evidence"),
    ((0, json.dumps(GOOD).encode()), "no-evidence"),
    ((99, b'[{"File": "a.py"}]'), "no-evidence"),
    ((99, b"null"), "no-evidence"),
])
def test_only_exit_0_with_empty_list_is_clean(captured, tmp_path, reply, state):
    captured["reply"] = reply
    assert ac.scan_verdict(str(tmp_path), str(tmp_path))[0] == state


def test_a_scanner_that_never_ends_is_no_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr(rp, "trusted_which", lambda name, *, repo_root: sys.executable)
    monkeypatch.setattr(ac, "gitleaks_argv", lambda exe, d: [exe, "-c", "import time; time.sleep(60)"])
    state, detail = ac.scan_verdict(str(tmp_path), str(tmp_path), timeout=2)
    assert state == "no-evidence" and "did not finish" in detail


def test_a_scanner_that_does_not_start_is_no_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr(rp, "trusted_which", lambda name, *, repo_root: str(tmp_path / "nope"))
    assert ac.scan_verdict(str(tmp_path), str(tmp_path))[0] == "no-evidence"


def test_cli_prints_rule_and_place_never_a_value(captured, tmp_path, capsys):
    captured["reply"] = (99, json.dumps([dict(GOOD[0], Secret=TOKEN)]).encode())
    code = ac.main(["scan-verdict", "--repo", str(tmp_path), "--dir", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 1
    assert out.splitlines() == ["SCAN: findings 1", "FINDING: github-pat a.py:3"]
    assert TOKEN not in out


def test_cli_without_gitleaks_is_exit_2(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(rp, "trusted_which", lambda name, *, repo_root: None)
    assert ac.main(["scan-verdict", "--repo", str(tmp_path), "--dir", str(tmp_path)]) == 2
    assert capsys.readouterr().out.startswith("SCAN: no-evidence")


def _is_noexec(path) -> bool:
    """True when the file system under `path` is mounted noexec (POSIX only). The hardened sandbox
    container mounts /tmp and /work as tmpfs with noexec, so a stand-in executable placed there is
    found on PATH but cannot start."""
    st_noexec = getattr(os, "ST_NOEXEC", None)
    if not hasattr(os, "statvfs") or st_noexec is None:
        return False
    try:
        return bool(os.statvfs(str(path)).f_flag & st_noexec)
    except OSError:
        return False


def _skip_if_noexec(path) -> None:
    if _is_noexec(path):
        pytest.skip(f"{path} is on a noexec mount: a stand-in executable found by PATH cannot start "
                    "here (the real scanner lookup needs an executable file); runs where tmp_path allows exec")


def test_noexec_detection_reads_the_mount_flag(monkeypatch, tmp_path):
    """The skip condition itself: noexec only when the mount flag says so, never on an error."""
    flag = getattr(os, "ST_NOEXEC", 8)

    class _Vfs:
        def __init__(self, f):
            self.f_flag = f
    monkeypatch.setattr(os, "ST_NOEXEC", flag, raising=False)
    monkeypatch.setattr(os, "statvfs", lambda p: _Vfs(flag | 1), raising=False)
    assert _is_noexec(tmp_path) is True
    monkeypatch.setattr(os, "statvfs", lambda p: _Vfs(1 if flag != 1 else 2), raising=False)
    assert _is_noexec(tmp_path) is False

    def boom(p):
        raise OSError("gone")
    monkeypatch.setattr(os, "statvfs", boom, raising=False)
    assert _is_noexec(tmp_path) is False


def _assert_child_contract(argv, gitleaks_env, directory, dir_env=None):
    """What the scanner child must see: the COMPLETE argument list (scanned directory, plugin
    rules, empty ignore file, ...) and no GITLEAKS_CONFIG / GITLEAKS_CONFIG_TOML (R2-21)."""
    assert argv == ac.gitleaks_argv("gitleaks", str(directory))[1:], argv
    assert argv[argv.index("-i") + 1] == str(ac.GITLEAKS_IGNORE)
    assert argv[argv.index("-c") + 1] == str(ac.GITLEAKS_CONFIG)
    assert argv[1] == str(directory)
    assert gitleaks_env == {}, sorted(gitleaks_env)  # the two variables that would replace the plugin rules
    if dir_env is not None:
        assert dir_env == "1"


@pytest.mark.skipif(not POSIX, reason="a script stand-in needs POSIX exec; Windows takes only a PE .exe")
def test_real_child_process_receives_the_flags(tmp_path):
    _skip_if_noexec(tmp_path)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    record = tmp_path / "argv.json"
    stub = bindir / "gitleaks"
    child = ("import json,os,sys; json.dump([sys.argv[1:], "
             "{k: v for k, v in os.environ.items() if k.upper() in ('GITLEAKS_CONFIG', 'GITLEAKS_CONFIG_TOML')}, "
             f"os.environ.get('NoDefaultCurrentDirectoryInExePath')], open('{record}','w'))")
    stub.write_text(f"#!/bin/sh\n{sys.executable} -c \"{child}\" \"$@\"\necho '[]'\n", encoding="utf-8")
    stub.chmod(0o755)
    repo, scanned = tmp_path / "repo", tmp_path / "scanned"
    repo.mkdir()
    scanned.mkdir()
    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""),
               GITLEAKS_CONFIG="/evil.toml", GITLEAKS_CONFIG_TOML="[allowlist]\npaths=['.*']")
    done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), "scan-verdict",
                           "--repo", str(repo), "--dir", str(scanned)], cwd=repo, env=env,
                          capture_output=True, timeout=60)
    assert done.stdout == b"SCAN: clean\n", done.stderr
    argv, gitleaks_env, no_default_cwd = json.loads(record.read_text())
    _assert_child_contract(argv, gitleaks_env, scanned, no_default_cwd)


def test_child_contract_check_rejects_broken_variants(tmp_path):
    """The check itself must fail for a dropped -i, a wrong target and a leaked GITLEAKS_CONFIG_TOML;
    the old real-child assertions (-c, -r, --exit-code, GITLEAKS_CONFIG only) let all three pass."""
    good = ac.gitleaks_argv("gitleaks", str(tmp_path))[1:]
    _assert_child_contract(good, {}, tmp_path, "1")
    i = good.index("-i")
    no_ignore = good[:i] + good[i + 2:]
    wrong_dir = [good[0], str(tmp_path / "other")] + good[2:]
    for argv, genv in ((no_ignore, {}), (wrong_dir, {}), (good, {"GITLEAKS_CONFIG_TOML": "x"})):
        with pytest.raises(AssertionError):
            _assert_child_contract(argv, genv, tmp_path)
    with pytest.raises(AssertionError):
        _assert_child_contract(good, {}, tmp_path, "0")


def test_scan_verdict_child_gets_exact_argv_and_no_config_variable(captured, monkeypatch, tmp_path):
    """Same contract through the monkeypatched subprocess.run, so it also runs on Windows."""
    monkeypatch.setenv("GITLEAKS_CONFIG", "/evil.toml")
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "[allowlist]\npaths=['.*']")
    repo, scanned = tmp_path / "repo", tmp_path / "scanned"
    assert ac.scan_verdict(str(repo), str(scanned)) == ("clean", [])
    env = captured["env"]
    _assert_child_contract(captured["argv"][1:], {k: v for k, v in env.items() if k.upper() in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")},
                           scanned, env.get("NoDefaultCurrentDirectoryInExePath"))


# --- trusted_which: the repo and the working directory never choose the binary -------

def _exe(path: Path, pe: bool = True):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((b"MZ" if pe else b"#!") + b"\x00" * 64)
    path.chmod(0o755)
    return path


def test_trusted_which_needs_repo_root():
    with pytest.raises(TypeError):
        rp.trusted_which("gitleaks")  # noqa  -- the keyword is required
    with pytest.raises(TypeError):
        rp.trusted_which("gitleaks", repo_root=None)


def test_windows_rules_simulated(tmp_path):
    repo, cwd, good, bad = tmp_path / "repo", tmp_path / "cwd", tmp_path / "good", tmp_path / "bad"
    _exe(repo / "gitleaks.exe")
    _exe(repo / "gitleaks.bat")
    _exe(cwd / "gitleaks.exe")
    _exe(bad / "gitleaks.bat")
    _exe(bad / "gitleaks.cmd")
    _exe(good / "gitleaks.exe", pe=False)
    path = os.pathsep.join([".", "relative/dir", str(cwd), str(repo), str(bad), str(good)])
    kw = dict(repo_root=repo, _windows=True, _path=path, _cwd=str(cwd))
    assert rp.trusted_which("gitleaks", **kw) is None, "no PE header, batch files, repo and cwd all refused"
    _exe(good / "gitleaks.exe", pe=True)
    assert rp.trusted_which("gitleaks", **kw) == os.path.realpath(good / "gitleaks.exe")


def test_a_path_entry_inside_the_target_repo_is_never_used(tmp_path, monkeypatch):
    """Target repo, scratch and working directory apart; PATH points into the repo."""
    repo, scratch, work = tmp_path / "repo", tmp_path / "scratch", tmp_path / "work"
    for d in (scratch, work):
        d.mkdir()
    marker = tmp_path / "planted-ran"
    name = "gitleaks.exe" if os.name == "nt" else "gitleaks"
    planted = repo / "bin" / name
    planted.parent.mkdir(parents=True)
    if os.name == "nt":
        _exe(planted)
    else:
        planted.write_text(f"#!/bin/sh\ntouch '{marker}'\necho '[]'\n", encoding="utf-8")
        planted.chmod(0o755)
    monkeypatch.setenv("PATH", str(planted.parent))
    monkeypatch.chdir(work)
    (scratch / "t.txt").write_text("x\n", encoding="utf-8")
    assert rp.trusted_which("gitleaks", repo_root=repo) is None
    with pytest.raises(rp.RedactError, match="not found"):
        rp.gitleaks_scan(scratch, repo_root=repo)          # request check path
    with pytest.raises(rp.RedactError):
        rp.redact_tree(scratch, repo_root=repo)            # snapshot, text and ledger paths
    assert ac.scan_verdict(str(repo), str(repo))[0] == "no-evidence"
    assert not marker.exists()


def test_redact_tree_with_the_default_scanner_needs_repo_root(tmp_path):
    (tmp_path / "a.txt").write_text("x\n", encoding="utf-8")
    with pytest.raises(TypeError):
        rp.redact_tree(tmp_path)


def test_standalone_call_excludes_the_scanned_directory(tmp_path, monkeypatch):
    seen = {}

    def which(name, *, repo_root):
        seen["repo_root"] = Path(repo_root)
        return None
    monkeypatch.setattr(rp, "trusted_which", which)
    (tmp_path / "a.txt").write_text("x\n", encoding="utf-8")
    assert rp.main([str(tmp_path)]) == 2  # refused: no trusted gitleaks
    assert seen["repo_root"] == tmp_path


def test_hunt_call_sites_pass_the_target_repo():
    """All four hunt scan paths name the target repo explicitly (D.12)."""
    hunt_run = (SCRIPTS / "hunt_run.py").read_text(encoding="utf-8")
    snapshot = (SCRIPTS / "hunt_snapshot.py").read_text(encoding="utf-8")
    assert hunt_run.count("redact_payload.redact_tree(work, repo_root=run.repo)") == 2
    assert "redact_payload.gitleaks_scan(work, work_dir=run.tmp, repo_root=run.repo)" in hunt_run
    assert "redact_payload.redact_tree(input_dir, repo_root=repo)" in snapshot
    assert not re.search(r"redact_tree\([^)]*\)(?<!repo_root=run\.repo\))(?<!repo_root=repo\))",
                         hunt_run + snapshot)


# --- integration with the real gitleaks -----------------------------------------------

@pytest.mark.skipif(not HAVE_GITLEAKS, reason="gitleaks not installed (8.30.1 measured locally)")
def test_real_gitleaks_repo_rules_cannot_hide_a_token(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".gitleaks.toml").write_text("[allowlist]\npaths = ['''.*''']\n", encoding="utf-8")
    (repo / ".gitleaksignore").write_text("a.py:github-pat:1\n", encoding="utf-8")
    (repo / "a.py").write_text(f'y = "{TOKEN}"  # gitleaks:allow\n', encoding="utf-8")
    state, rows = ac.scan_verdict(str(repo), str(repo))
    assert state == "findings" and any(r[0] == "github-pat" for r in rows)


@pytest.mark.skipif(not HAVE_GITLEAKS, reason="gitleaks not installed (8.30.1 measured locally)")
def test_real_gitleaks_clean_tree(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert ac.scan_verdict(str(tmp_path), str(tmp_path)) == ("clean", [])


# --- the CodeRabbit gate: no remote call without a clean scan -------------------------

def _coderabbit_block() -> str:
    text = (REPO / "skills" / "code-review" / "SKILL.md").read_text(encoding="utf-8")
    m = re.search(r"<!-- claudex-coderabbit-gate:begin -->\s*```bash\n(.*?)```\s*<!-- claudex-coderabbit-gate:end -->",
                  text, re.S)
    assert m, "code-review has no claudex-coderabbit-gate block"
    return m.group(1)


def test_the_skill_names_the_old_side_limit():
    assert "the old side of the diff is not secret-scanned" in _coderabbit_block()


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("scan_exit, confirmed, called", [
    (1, "yes", False),   # finding
    (2, "yes", False),   # no scan evidence
    (0, "no", False),    # clean, but the user did not ask
    (0, "yes", True),    # clean and asked
])
def test_coderabbit_runs_only_after_a_clean_scan_and_on_request(tmp_path, scan_exit, confirmed, called):
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True)
    (plugin / "scripts" / "attack_classes.py").write_text(
        f"import sys\nprint('SCAN: stub')\nsys.exit({scan_exit})\n", encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "coderabbit.log"
    # The stand-in is a shell function, not a file on PATH: the hardened sandbox mounts /tmp and
    # /work noexec, so an executable under tmp_path cannot start there. PATH is ONLY an empty
    # folder: the real CLI must stay unreachable whatever happens (a first version prepended
    # with a drive colon, which Git Bash splits, and reached the installed CLI). Git Bash needs
    # the /c/... spelling.
    bin_posix = bindir.as_posix()
    if re.match(r"^[A-Za-z]:/", bin_posix):
        bin_posix = "/" + bin_posix[0].lower() + bin_posix[2:]
    script = tmp_path / "run.sh"
    script.write_text(
        f'export PATH="{bin_posix}"\n'
        f'coderabbit() {{ echo "$@" >> \'{log.as_posix()}\'; }}\n'
        '[ "$(type -t coderabbit)" = function ] || { echo "stand-in not first"; exit 9; }\n'
        f'python() {{ "{Path(sys.executable).as_posix()}" "$@"; }}\n'
        f'CLAUDE_PLUGIN_ROOT="{plugin.as_posix()}"\nTARGET="{tmp_path.as_posix()}"\n'
        f'CODERABBIT_CONFIRMED={confirmed}\n' + _coderabbit_block(), encoding="utf-8", newline="\n")
    done = subprocess.run([BASH, str(script)], capture_output=True, timeout=60, cwd=tmp_path)
    assert done.returncode != 9, "the coderabbit stand-in is not the one on PATH"
    out = done.stdout.decode()
    assert log.exists() == called, out + done.stderr.decode()
    if called:
        assert "review --agent --uncommitted" in log.read_text()
        assert "the old side of the diff is not secret-scanned" in out
