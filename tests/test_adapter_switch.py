"""Plan T29a, Verification 6: the switch to the plugin adapter.

Plan and exposure rounds never start a repo copy of the fallback adapter. `adapter-check`
looks at the two former paths without running them (hunt_io.read_at in the allow_absent
mode); a modified copy blocks the fallback until the user confirms the switch.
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
sys.path.insert(0, str(Path(__file__).resolve().parent))

import attack_classes as ac  # noqa: E402
import hunt_io  # noqa: E402
from test_attack_classes import BASH  # noqa: E402

POSIX = os.name != "nt"
CANONICAL = (SCRIPTS / "fallback_review.py").read_bytes()


def _known():
    return ac.known_adapter_hashes()


def _repo(tmp_path, tools=None, scripts=None):
    root = tmp_path / "target"
    root.mkdir()
    for rel, data in (("tools/fallback_review.py", tools), ("scripts/fallback_review.py", scripts)):
        if data is not None:
            (root / rel).parent.mkdir(exist_ok=True)
            (root / rel).write_bytes(data)
    return Path(os.path.realpath(root))


# --- read_at(..., allow_absent=True) ---------------------------------------------------

def test_missing_folder_and_missing_file_are_absent_not_refused(tmp_path):
    root = _repo(tmp_path)
    assert hunt_io.read_at(root, "tools/fallback_review.py", allow_absent=True) == ("absent", "tools")
    (root / "tools").mkdir()
    assert hunt_io.read_at(root, "tools/fallback_review.py", allow_absent=True) == ("absent", "fallback_review.py")
    # the default mode keeps its contract for the hunt
    assert hunt_io.read_at(root, "scripts/fallback_review.py")[0] == "refused"


def test_present_file_is_read(tmp_path):
    root = _repo(tmp_path, tools=b"x\n")
    assert hunt_io.read_at(root, "tools/fallback_review.py", allow_absent=True) == ("ok", b"x\n")


def test_oversized_file_is_refused(tmp_path):
    root = _repo(tmp_path, tools=b"x" * (3 * 1024 * 1024))
    assert hunt_io.read_at(root, "tools/fallback_review.py", limit=ac.ADAPTER_LIMIT,
                           allow_absent=True) == ("refused", "size")


def _link(link: Path, target: Path, is_dir=False):
    try:
        link.symlink_to(target, target_is_directory=is_dir)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"no symlink privilege here: {exc}")


def test_symlinked_adapter_pointing_outside_is_refused(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_bytes(CANONICAL)
    root = _repo(tmp_path)
    (root / "tools").mkdir()
    _link(root / "tools" / "fallback_review.py", outside)
    status, why = hunt_io.read_at(root, "tools/fallback_review.py", allow_absent=True)
    assert (status, why) == ("refused", "link")
    assert ac.inspect_adapter(root, "tools/fallback_review.py", _known())[0] == "differs"


@pytest.mark.skipif(not POSIX, reason="FIFOs are POSIX")
def test_fifo_is_refused_without_blocking(tmp_path):
    """Inspection round 2, R2-22: through the CLI under a deadline. A direct read_at call
    that blocked on the FIFO would hang the suite instead of failing it."""
    root = _repo(tmp_path)
    (root / "tools").mkdir()
    os.mkfifo(root / "tools" / "fallback_review.py")
    home = tmp_path / "home"
    home.mkdir()
    done = _check(root, home)  # subprocess.run(timeout=60): a block is a TimeoutExpired
    assert done.returncode == 1, done.stdout + done.stderr
    assert b"REASON: tools/fallback_review.py: refused (special)" in done.stdout


def test_leaf_vanishing_inside_the_check_is_never_absent(tmp_path, monkeypatch):
    """Inspection round 2, R2-15: the check saw the copy at one lookup and lost it at the
    next. That is a change during the check, never 'absent' -- on every platform."""
    root = _repo(tmp_path, tools=CANONICAL)
    leaf = root / "tools" / "fallback_review.py"
    seen = []
    real_lstat, real_stat = os.lstat, os.stat

    def after(result, p, kw):
        hit = str(p) == str(leaf) or (kw.get("dir_fd") is not None and str(p) == leaf.name)
        if hit and not seen:
            seen.append(str(p))
            os.unlink(leaf)
        return result

    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: after(real_lstat(p, *a, **k), p, k))
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: after(real_stat(p, *a, **k), p, k))
    state, detail = ac.inspect_adapter(root, "tools/fallback_review.py", _known())
    assert seen, "the leaf was never looked up"
    assert (state, detail) == ("differs", "refused (changed)")


@pytest.mark.skipif(not POSIX or not hasattr(os, "O_DIRECTORY"), reason="anchored walk is POSIX")
def test_directory_swap_after_the_root_handle_is_not_seen(tmp_path):
    root = _repo(tmp_path, tools=CANONICAL)

    def swap():
        os.rename(root, str(root) + "-old")
        (root / "tools").mkdir(parents=True)
        (root / "tools" / "fallback_review.py").write_bytes(b"planted\n")
    status, data = hunt_io.read_at(root, "tools/fallback_review.py", allow_absent=True, _after_check=swap)
    assert (status, data) == ("ok", CANONICAL)


@pytest.mark.skipif(not POSIX or not hasattr(os, "O_DIRECTORY"), reason="anchored walk is POSIX")
def test_file_vanishing_between_stat_and_open_is_changed(tmp_path):
    root = _repo(tmp_path, tools=CANONICAL)
    status = hunt_io.read_at(root, "tools/fallback_review.py", allow_absent=True,
                             _after_stat=lambda: os.unlink(root / "tools" / "fallback_review.py"))
    assert status == ("refused", "changed")


def test_windows_branch_absent_and_permission(tmp_path, monkeypatch):
    root = _repo(tmp_path, tools=b"x\n")
    assert hunt_io._read_at_absent_ok_windows(root, ["tools", "nope.py"], 100, None, None) == ("absent", "nope.py")
    real = os.lstat

    def lstat(p, *a, **k):
        if str(p).endswith("fallback_review.py"):
            raise PermissionError("denied")
        return real(p, *a, **k)
    monkeypatch.setattr(hunt_io.os, "lstat", lstat)
    assert hunt_io._read_at_absent_ok_windows(root, ["tools", "fallback_review.py"], 100, None, None) == \
        ("refused", "changed")


def test_windows_branch_vanished_file_is_changed(tmp_path):
    root = _repo(tmp_path, tools=b"x\n")
    got = hunt_io._read_at_absent_ok_windows(
        root, ["tools", "fallback_review.py"], 100, None,
        lambda: os.unlink(root / "tools" / "fallback_review.py"))
    assert got == ("refused", "changed")


# --- inspect_adapter / adapter-check ---------------------------------------------------

def test_canonical_copy_with_crlf_matches(tmp_path):
    root = _repo(tmp_path, tools=CANONICAL.replace(b"\n", b"\r\n"))
    assert ac.inspect_adapter(root, "tools/fallback_review.py", _known())[0] == "match"


def test_every_released_version_is_known():
    lines = [l for l in ac.RELEASES_FILE.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
    assert len(lines) >= 11 and all(re.match(r"^[0-9a-f]{64} ", l) for l in lines)


def test_the_current_adapter_is_in_the_release_list():
    """Inspection 2026-12-04, finding 13: adapter-check adds the running adapter on the fly,
    so a missing entry only bites at the NEXT release -- when copies of this version count as
    modified. The release gate is here: change the adapter, append its hash. No git needed."""
    digest = ac.canonical_sha256(CANONICAL)
    listed = {line.split()[0] for line in ac.RELEASES_FILE.read_text(encoding="utf-8").splitlines()
              if line and not line.startswith("#")}
    assert digest in listed, f"append '{digest} <version> <date>' to {ac.RELEASES_FILE.name}"


# A released adapter, checked in byte for byte (`git show 3f41552:scripts/fallback_review.py`),
# so a shallow CI clone still has it. `.txt`: never collected, linted or imported.
RELEASE_FIXTURE = REPO / "tests" / "fixtures" / "fallback_review-3f41552.py.txt"


def test_a_pinned_released_adapter_passes_adapter_check(tmp_path):
    """Inspection round 2, R2-22: syntax and count of the release list prove nothing --
    a list of wrong hashes passed. A real former release must pass the real CLI."""
    data = RELEASE_FIXTURE.read_bytes()
    digest = ac.canonical_sha256(data)
    assert digest != ac.canonical_sha256(CANONICAL), "the fixture must be a FORMER release"
    listed = {}
    for line in ac.RELEASES_FILE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            listed.setdefault(line.split()[0], line.split()[1])
    assert listed.get(digest) == "3f41552"
    home = tmp_path / "home"
    home.mkdir()
    root = _repo(tmp_path, tools=data, scripts=data.replace(b"\n", b"\r\n"))
    done = _check(root, home)
    assert (done.returncode, done.stdout) == (0, b"ADAPTER: ok\n"), done.stdout + done.stderr


def test_modified_copy_differs_and_permission_error_differs(tmp_path, monkeypatch):
    root = _repo(tmp_path, scripts=CANONICAL + b"# local hardening\n")
    assert ac.inspect_adapter(root, "scripts/fallback_review.py", _known())[0] == "differs"

    def denied(*a, **k):
        raise PermissionError("denied")
    monkeypatch.setattr(hunt_io, "read_at", denied)
    assert ac.inspect_adapter(root, "tools/fallback_review.py", _known()) == ("differs", "permission denied")


def _check(root, home, cwd=None):
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
    return subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "attack_classes.py"), "adapter-check",
                           "--repo", str(root)], cwd=cwd or root, env=env, capture_output=True, timeout=60)


@pytest.mark.parametrize("tools, scripts, exit_code, first", [
    (None, None, 0, "ADAPTER: ok"),
    (CANONICAL, None, 0, "ADAPTER: ok"),
    (CANONICAL + b"# hardened\n", None, 1, "ADAPTER: blocked"),
    (None, b"print('mine')\n", 1, "ADAPTER: blocked"),
], ids=["none", "canonical", "hardened", "own"])  # the adapter as an id overflows PYTEST_CURRENT_TEST on Windows
def test_adapter_check_cli(tmp_path, tools, scripts, exit_code, first):
    home = tmp_path / "home"
    home.mkdir()
    root = _repo(tmp_path, tools=tools, scripts=scripts)
    done = _check(root, home)
    assert done.returncode == exit_code, done.stdout + done.stderr
    out = done.stdout.decode("ascii")
    assert out.splitlines()[0] == first
    if exit_code:
        assert "local fallback adapter is modified; fallback disabled until you confirm the switch" in out


def test_confirmation_in_the_user_config_lifts_the_block(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    root = _repo(tmp_path, tools=b"print('mine')\n")
    (home / ".claude" / "claudex.yaml").write_text(
        f"roles:\n  build: claude\nfallback_adapter_switch_ok: {root}\n", encoding="utf-8")
    done = _check(root, home)
    assert done.returncode == 0 and done.stdout.startswith(b"ADAPTER: confirmed")
    (home / ".claude" / "claudex.yaml").write_text(
        f"fallback_adapter_switch_ok:\n  - {tmp_path / 'other'}\n  - '{root}'\n", encoding="utf-8")
    assert _check(root, home).returncode == 0
    (home / ".claude" / "claudex.yaml").write_text(
        f"fallback_adapter_switch_ok: {tmp_path / 'other'}\n", encoding="utf-8")
    assert _check(root, home).returncode == 1


def _confirm(tmp_path, value) -> Path:
    config = tmp_path / "claudex.yaml"
    config.write_text(f"fallback_adapter_switch_ok: {value}\n", encoding="utf-8")
    return config


@pytest.mark.skipif(POSIX, reason="drive-less rooted paths exist on Windows only")
def test_drive_less_switch_value_confirms_nothing(tmp_path, monkeypatch):
    """Inspection round 2, R2-16: `\\Users\\...` passes ntpath.isabs() on Python <= 3.12
    and then resolves against the current drive."""
    root = _repo(tmp_path)
    monkeypatch.chdir(tmp_path)  # the same drive, so the old rule really resolved it
    assert ac.switch_confirmed(str(root), _confirm(tmp_path, os.path.splitdrive(str(root))[1])) is False
    assert ac.switch_confirmed(str(root), _confirm(tmp_path, str(root))) is True


def _dir_alias(alias: Path, target: Path):
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(alias))
    else:
        alias.symlink_to(target, target_is_directory=True)


def test_an_alias_in_the_switch_value_confirms_nothing(tmp_path):
    """Inspection round 2, R2-16: the confirmed value is compared AS WRITTEN with the
    canonical repo path. Resolving it at check time let a link that the user confirmed
    be pointed at another repo afterwards."""
    root = _repo(tmp_path)
    alias = tmp_path / "alias"
    _dir_alias(alias, root)
    assert os.path.realpath(alias) == str(root)
    assert ac.switch_confirmed(str(root), _confirm(tmp_path, str(alias))) is False
    assert ac.switch_confirmed(str(root), _confirm(tmp_path, str(root) + os.sep)) is True


def test_adapter_check_never_runs_the_repo_copy(tmp_path):
    marker = tmp_path / "planted-ran"
    root = _repo(tmp_path, tools=f"open({str(marker)!r}, 'w').write('x')\n".encode())
    home = tmp_path / "home"
    home.mkdir()
    assert _check(root, home).returncode == 1
    assert not marker.exists()


# --- the executable gate in the skills' plan fallback block ---------------------------

def _plan_fallback_block():
    blocks = {}
    for name in ("plan-review", "claudex-loop"):
        text = (REPO / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
        m = re.search(r"<!-- claudex-plan-fallback:begin -->\s*```bash\n(.*?)```\s*<!-- claudex-plan-fallback:end -->",
                      text, re.S)
        assert m, name
        blocks[name] = m.group(1)
    assert blocks["plan-review"] == blocks["claudex-loop"]
    return blocks["plan-review"]


def _posix(p: Path) -> str:
    s = p.as_posix()
    return "/" + s[0].lower() + s[2:] if re.match(r"^[A-Za-z]:/", s) else s


def _fake_plugin(tmp_path, marker):
    """A plugin root whose adapter is a stand-in that leaves a marker when started."""
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True)
    (plugin / "config").mkdir()
    for name in ("attack_classes.py", "hunt_io.py", "redact_payload.py"):
        shutil.copy(SCRIPTS / name, plugin / "scripts" / name)
    shutil.copy(ac.RELEASES_FILE, plugin / "config" / ac.RELEASES_FILE.name)
    (plugin / "scripts" / "fallback_review.py").write_text(
        f"open({str(marker)!r}, 'w').write('x')\nprint('DECISION: revise')\n", encoding="utf-8")
    return plugin


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("tools, confirm, started, decision", [
    (b"print('local')\n", False, False, "no-review"),
    (b"print('local')\n", True, True, "revise"),
    (None, False, True, "revise"),
])
def test_plan_fallback_block_starts_the_adapter_only_when_allowed(tmp_path, tools, confirm, started, decision):
    marker = tmp_path / "adapter-started"
    plugin = _fake_plugin(tmp_path, marker)
    root = _repo(tmp_path, tools=tools)
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    if confirm:
        (home / ".claude" / "claudex.yaml").write_text(f"fallback_adapter_switch_ok: {root}\n", encoding="utf-8")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "plan-sent-r1.md").write_text("plan\n", encoding="utf-8")
    empty = tmp_path / "emptybin"
    empty.mkdir()
    decide = re.search(r"<!-- claudex-coverage-decision:begin -->\s*```bash\n(.*?)```",
                       (REPO / "skills" / "plan-review" / "SKILL.md").read_text(encoding="utf-8"), re.S).group(1)
    script = tmp_path / "run.sh"
    script.write_text(
        f'export HOME="{home.as_posix()}" USERPROFILE="{home}"\n'
        f'python() {{ "{Path(sys.executable).as_posix()}" "$@"; }}\n'
        f'CLAUDE_PLUGIN_ROOT="{plugin.as_posix()}"\nTARGET="{root.as_posix()}"\nROUND=1\n'
        f'PLAN_RUN_DIR="{run_dir.as_posix()}"\nSCRATCH_DIR="{tmp_path.as_posix()}"\n'
        f'LOG_FILE="{(tmp_path / "LOG.md").as_posix()}"\n'
        + _plan_fallback_block()
        + f'export PATH="{_posix(Path(shutil.which("tr")).parent) if shutil.which("tr") else _posix(empty)}"\n'
        + decide, encoding="utf-8", newline="\n")
    # The block runs in the review root, like `env -C "$TARGET"` (plan H.4): the adapter
    # refuses any other working directory than its --review-root.
    done = subprocess.run([BASH, str(script)], capture_output=True, timeout=120, cwd=root)
    out = done.stdout.decode()
    assert marker.exists() == started, out + done.stderr.decode()
    assert f"DECISION={decision}" in out, out + done.stderr.decode()
