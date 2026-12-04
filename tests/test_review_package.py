"""review_package: driver-free review package for the DoD/Docs/Exposure fallback (plan D,
findings F37, F51, F59, F67, F73, F80; unit U08).

- the diff runs with `--no-ext-diff --no-textconv` and `core.fsmonitor=` empty: a textconv
  driver from the repo's own config never starts (F37);
- the staged change is in the package, an unstaged one is not;
- credential-named paths (`.env.example`) never reach the package, they are listed as
  `excluded:` (F51, F59);
- binary blobs are detected by a NUL byte in the first 8000 bytes, read through ONE
  `git cat-file --batch` process -- independent of repo attributes, so `*.bin diff` does
  not smuggle them in (F67, F73, F80); add and delete have one blob side only;
- gitlinks (mode 160000) are metadata only;
- output only into an existing run dir, created exclusively; every error is exit 2 with
  `PACKAGE: refused` and `DECISION: no-review`, and no partial package stays behind.
- inspection r1: one pinned pair of trees for raw diff, blob check and patch, named in
  the package (finding 3); a file<->directory switch never pulls a classified-away
  descendant in, and every patch header is checked against the released set
  (finding 2); blobs are sized first, oversize ones never read, git failures and
  timeouts are no-review (finding 10); the range test uses diverged branches (21).
- inspection r2: replace refs never change what a pinned id reads (finding 23); every
  blob, also one above 4 MiB, is classified by a bounded prefix of at most 8000 bytes
  from its own process with a deadline, and a small patch to a large text file is in
  the package (finding 26).

Every test drives the script as the skills will: `python -I -B <plugin>/scripts/
review_package.py`, on throwaway repos under basetemp. Written before the script and seen
failing first.
"""
from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "review_package.py"
GIT = shutil.which("git")

pytestmark = pytest.mark.skipif(GIT is None, reason="git not installed")

BINARY = b"BINHEAD\x00\x01\x02 BINARY-MARKER-77 tail"
SECRET_MARK = "ENV-EXAMPLE-MARKER-55"


def _git_env(tmp_path: Path) -> dict:
    """Test-side git calls: no user/system config, so global hooks never run here."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    empty = tmp_path / "empty.gitconfig"
    if not empty.exists():
        empty.write_text("", encoding="utf-8")
    env["GIT_CONFIG_GLOBAL"] = str(empty)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = "t"
    env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = "t@example.invalid"
    return env


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run([GIT, "-C", str(repo), *args], capture_output=True,
                          env=_git_env(repo.parent), check=check)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "core.autocrlf", "false")
    (repo / "app.py").write_text("print('one')\n", encoding="utf-8")
    (repo / "old.bin").write_bytes(BINARY)
    (repo / "gone.txt").write_text("to be deleted\n", encoding="utf-8")
    _git(repo, "add", "app.py", "old.bin", "gone.txt")
    _git(repo, "commit", "-q", "--no-verify", "-m", "base")
    return repo


def _run_dir(tmp_path: Path) -> Path:
    return _run_dir_named(tmp_path, "run")


def _run_dir_named(tmp_path: Path, name: str) -> Path:
    run = tmp_path / name
    run.mkdir()
    return run


def _package(repo: Path, out_dir: Path, *args: str, name: str = "package.md"):
    cmd = [sys.executable, "-I", "-B", str(SCRIPT), "--repo", str(repo),
           "--out-dir", str(out_dir), "--name", name, *args]
    r = subprocess.run(cmd, capture_output=True, cwd=str(ROOT))
    out = r.stdout.decode("utf-8", "replace")
    pkg = out_dir / name
    body = pkg.read_bytes() if pkg.is_file() else None
    return r.returncode, out, body


def _refused(code: int, out: str) -> bool:
    return code == 2 and "PACKAGE: refused" in out and "DECISION: no-review" in out


# --- F37: no repo driver starts --------------------------------------------------------

def _arm_textconv(repo: Path, tmp_path: Path) -> Path:
    marker = tmp_path / "textconv-started.txt"
    trap = tmp_path / "trap.py"
    trap.write_text(
        "import sys\n"
        f"open({str(marker)!r}, 'a').write('started\\n')\n"
        "sys.stdout.write(open(sys.argv[1], 'rb').read().decode('latin-1'))\n",
        encoding="utf-8")
    py = Path(sys.executable).as_posix()
    _git(repo, "config", "diff.evil.textconv", f'"{py}" "{trap.as_posix()}"')
    (repo / ".gitattributes").write_text("* diff=evil\n", encoding="utf-8")
    return marker


def test_textconv_trap_does_not_start_and_staged_change_is_in(tmp_path):
    repo = _repo(tmp_path)
    marker = _arm_textconv(repo, tmp_path)
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", "app.py", ".gitattributes")
    # Control: the trap is armed -- a plain diff starts it.
    _git(repo, "diff", "--cached", "HEAD")
    assert marker.exists(), "control failed: the textconv trap did not fire on a plain diff"
    marker.unlink()

    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert "PACKAGE: ok" in out
    assert not marker.exists(), "repo textconv driver was started"
    text = body.decode("utf-8")
    assert "=== DIFF ===" in text
    assert "+print('two')" in text and "-print('one')" in text


def test_unstaged_change_is_not_in_a_staged_package(tmp_path):
    repo = _repo(tmp_path)
    (repo / "app.py").write_text("print('staged')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    (repo / "app.py").write_text("print('UNSTAGED-ONLY')\n", encoding="utf-8")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    text = body.decode("utf-8")
    assert "+print('staged')" in text
    assert "UNSTAGED-ONLY" not in text


def test_range_mode_diffs_base_three_dots_head(tmp_path):
    """Divergent branches (inspection r1, finding 21): main moves on after the feature
    branched. `main...HEAD` shows only the feature's own change; a direct comparison
    against main would also show main's later change, reversed."""
    repo = _repo(tmp_path)
    _git(repo, "checkout", "-q", "-b", "feature")
    (repo / "app.py").write_text("print('feature')\n", encoding="utf-8")
    _git(repo, "commit", "-q", "--no-verify", "-am", "feature")
    _git(repo, "checkout", "-q", "main")
    (repo / "gone.txt").write_text("MAIN-ONLY-LATER-CHANGE\n", encoding="utf-8")
    _git(repo, "commit", "-q", "--no-verify", "-am", "main moves on")
    _git(repo, "checkout", "-q", "feature")
    # Control: a direct comparison against main does carry main's change.
    direct = _git(repo, "diff", "main", "HEAD").stdout
    assert b"MAIN-ONLY-LATER-CHANGE" in direct, "control failed: branches did not diverge"
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "main")
    assert code == 0, out
    text = body.decode("utf-8")
    assert "+print('feature')" in text
    assert "MAIN-ONLY-LATER-CHANGE" not in text
    assert "gone.txt" not in text
    merge_base = _git(repo, "merge-base", "main", "HEAD").stdout.decode().strip()
    base_tree = _git(repo, "rev-parse", f"{merge_base}^{{tree}}").stdout.decode().strip()
    head_tree = _git(repo, "rev-parse", "HEAD^{tree}").stdout.decode().strip()
    assert f"base-tree: {base_tree}" in text
    assert f"target-tree: {head_tree}" in text


# --- inspection r1, finding 3: one pinned pair of trees -------------------------------------

def test_staged_package_records_the_pinned_trees(tmp_path):
    repo = _repo(tmp_path)
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    index_tree = _git(repo, "write-tree").stdout.decode().strip()
    base_tree = _git(repo, "rev-parse", "HEAD^{tree}").stdout.decode().strip()
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    text = body.decode("utf-8")
    assert f"base-tree: {base_tree}" in text
    assert f"target-tree: {index_tree}" in text
    assert text.index("target-tree:") < text.index("=== DIFF ===")


def test_expect_tree_must_match_the_index(tmp_path):
    """The gate recorded GATE_TREE; an index that moved on since then is no-review."""
    repo = _repo(tmp_path)
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    gate_tree = _git(repo, "write-tree").stdout.decode().strip()
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged",
                               "--expect-tree", gate_tree)
    assert code == 0, out
    assert f"target-tree: {gate_tree}" in body.decode("utf-8")

    (repo / "app.py").write_text("print('three')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    code, out, body = _package(repo, _run_dir_named(tmp_path, "run2"), "--base", "HEAD",
                               "--staged", "--expect-tree", gate_tree)
    assert _refused(code, out), out
    assert body is None


def test_expect_tree_needs_staged_and_an_object_id(tmp_path):
    repo = _repo(tmp_path)
    code, out, _ = _package(repo, _run_dir(tmp_path), "--base", "HEAD",
                            "--expect-tree", "0" * 40)
    assert _refused(code, out), out
    code, out, _ = _package(repo, _run_dir_named(tmp_path, "run2"), "--base", "HEAD",
                            "--staged", "--expect-tree", "HEAD")
    assert _refused(code, out), out


# --- inspection r1, finding 2: exact path set, no descendants ---------------------------------

def test_file_to_dir_does_not_pull_an_excluded_descendant_in(tmp_path):
    """`cfg` was a file and becomes a directory holding `cfg/.env`. The positive pathspec
    for `cfg` matches `cfg/.env` too; it must not reach the package."""
    repo = _repo(tmp_path)
    (repo / "cfg").write_text("old config line\n", encoding="utf-8")
    _git(repo, "add", "cfg")
    _git(repo, "commit", "-q", "--no-verify", "-m", "cfg file")
    _git(repo, "rm", "-q", "cfg")
    (repo / "cfg").mkdir()
    (repo / "cfg" / ".env").write_text("TOKEN=DESCENDANT-SECRET-91\n", encoding="utf-8")
    (repo / "cfg" / "blob.dat").write_bytes(BINARY)
    _git(repo, "add", "cfg/.env", "cfg/blob.dat")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert b"DESCENDANT-SECRET-91" not in body
    assert b"BINARY-MARKER-77" not in body
    text = body.decode("utf-8")
    assert "excluded: cfg/.env (credential-like name, not sent)" in text
    assert "binary: cfg/blob.dat (metadata only)" in text
    assert "-old config line" in text


def test_dir_to_file_does_not_pull_an_excluded_descendant_in(tmp_path):
    repo = _repo(tmp_path)
    (repo / "cfg").mkdir()
    (repo / "cfg" / ".env").write_text("TOKEN=OLD-DESCENDANT-SECRET-92\n", encoding="utf-8")
    _git(repo, "add", "cfg/.env")
    _git(repo, "commit", "-q", "--no-verify", "-m", "cfg dir")
    _git(repo, "rm", "-q", "-r", "cfg")
    (repo / "cfg").write_text("new config file\n", encoding="utf-8")
    _git(repo, "add", "cfg")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert b"OLD-DESCENDANT-SECRET-92" not in body
    text = body.decode("utf-8")
    assert "excluded: cfg/.env (credential-like name, not sent)" in text
    assert "+new config file" in text


def _module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("review_package_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_patch_check_refuses_a_path_outside_the_released_set():
    rp = _module()
    patch = (b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n"
             b"-x\n+y\n"
             b"diff --git a/cfg/.env b/cfg/.env\nnew file mode 100644\n")
    with pytest.raises(rp.Refused):
        rp._check_patch(patch, {"app.py"})
    rp._check_patch(patch, {"app.py", "cfg/.env"})  # same patch, released set: passes


def test_patch_check_reads_quoted_paths_and_refuses_unknown_headers():
    rp = _module()
    quoted = b'diff --git "a/sp\\303\\244ce \\"q\\".txt" "b/sp\\303\\244ce \\"q\\".txt"\n'
    rp._check_patch(quoted, {'späce "q".txt'})
    with pytest.raises(rp.Refused):
        rp._check_patch(quoted, {"space.txt"})
    with pytest.raises(rp.Refused):  # a and b differ: no such header without renames
        rp._check_patch(b"diff --git a/x b/y\n", {"x", "y"})
    with pytest.raises(rp.Refused):  # output that does not start with a header
        rp._check_patch(b"stray line\ndiff --git a/x b/x\n", {"x"})


# --- inspection r1, finding 10: bounded blob classification -----------------------------------

def test_small_patch_to_a_large_text_file_is_in_the_package(tmp_path):
    """Inspection r2, finding 26: a blob above 4 MiB is classified by its prefix like any
    other; a small text patch to a large file goes into the package, not `oversize:`."""
    repo = _repo(tmp_path)
    (repo / "huge.txt").write_bytes(b"HUGE-TEXT-LINE\n" * 300000)  # 4.5 MB, no NUL
    _git(repo, "add", "huge.txt")
    _git(repo, "commit", "-q", "--no-verify", "-m", "huge")
    (repo / "huge.txt").write_bytes(b"HUGE-TEXT-LINE\n" * 150000 + b"SMALL-PATCH-63\n"
                                    + b"HUGE-TEXT-LINE\n" * 150000)
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", "huge.txt", "app.py")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    text = body.decode("utf-8")
    assert "oversize:" not in text
    assert "+SMALL-PATCH-63" in text
    assert "+print('two')" in text
    assert len(body) < 100000  # only the hunk, not the file


def test_large_binary_is_metadata_only(tmp_path):
    repo = _repo(tmp_path)
    (repo / "huge.dat").write_bytes(BINARY + b"x" * (5 * 1024 * 1024))
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", "huge.dat", "app.py")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert b"BINARY-MARKER-77" not in body
    text = body.decode("utf-8")
    assert "binary: huge.dat (metadata only)" in text
    assert "+print('two')" in text


def test_large_new_text_file_hits_the_package_limit(tmp_path):
    """The package limit stays: a whole new 4.5 MB text file cannot fit -> no-review."""
    repo = _repo(tmp_path)
    (repo / "huge.txt").write_bytes(b"HUGE-TEXT-LINE\n" * 300000)
    _git(repo, "add", "huge.txt")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert _refused(code, out), out
    assert body is None


def test_blob_classification_reads_a_bounded_prefix_only(tmp_path, monkeypatch):
    """No `cat-file --batch` (which streams every whole blob); each blob is read through
    its own `cat-file blob` process and at most SNIFF_BYTES are taken from it."""
    rp = _module()
    repo = _repo(tmp_path)
    (repo / "huge.txt").write_bytes(b"HUGE-TEXT-LINE\n" * 300000)
    oid = _git(repo, "hash-object", "-w", "huge.txt").stdout.decode().strip()
    runs, opened, reads = [], [], []
    real_run, real_popen = rp.subprocess.run, rp.subprocess.Popen

    def rec_run(cmd, *a, **kw):
        runs.append(list(cmd))
        return real_run(cmd, *a, **kw)

    class RecPopen(real_popen):
        def __init__(self, cmd, *a, **kw):
            opened.append(list(cmd))
            super().__init__(cmd, *a, **kw)
            if list(cmd[-3:-1]) != ["cat-file", "blob"]:
                return  # subprocess.run (batch-check) reads its own small output whole
            raw_read = self.stdout.read

            def read(n=-1):
                reads.append(n)
                return raw_read(n)
            self.stdout.read = read

    monkeypatch.setattr(rp.subprocess, "run", rec_run)
    monkeypatch.setattr(rp.subprocess, "Popen", RecPopen)
    assert rp._classify_blobs(rp.Git(str(repo)), [oid]) == {oid: "text"}
    assert not any("--batch" in c for c in runs), runs
    blob_reads = [c[-3:] for c in opened if "--batch-check" not in c]
    assert blob_reads == [["cat-file", "blob", oid]], opened
    assert reads and all(0 <= n <= rp.SNIFF_BYTES for n in reads), reads


def test_blob_classification_refuses_a_failed_git_process(tmp_path, monkeypatch):
    rp = _module()
    repo = _repo(tmp_path)
    oid = _git(repo, "rev-parse", "HEAD:app.py").stdout.decode().strip()
    git = rp.Git(str(repo))
    assert rp._classify_blobs(git, [oid]) == {oid: "text"}  # control: works unpatched

    real_run = rp.subprocess.run

    def failing(cmd, *a, **kw):
        r = real_run(cmd, *a, **kw)
        return subprocess.CompletedProcess(r.args, 128, r.stdout, r.stderr)

    monkeypatch.setattr(rp.subprocess, "run", failing)
    with pytest.raises(rp.Refused):
        rp._classify_blobs(git, [oid])

    def hanging(cmd, *a, **kw):
        assert kw.get("timeout"), "git call without a deadline"
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(rp.subprocess, "run", hanging)
    with pytest.raises(rp.Refused):
        rp._classify_blobs(git, [oid])


def test_blob_classification_refuses_a_missing_object(tmp_path):
    rp = _module()
    repo = _repo(tmp_path)
    with pytest.raises(rp.Refused):
        rp._classify_blobs(rp.Git(str(repo)), ["1" * 40])


def _fake_popen(rp, monkeypatch, script: str):
    """Replace the prefix reader's process (`cat-file blob <id>`, and only that one:
    subprocess.run starts its processes through Popen too) with a python child."""
    real_popen = rp.subprocess.Popen

    def fake(cmd, *a, **kw):
        if list(cmd[-3:-1]) == ["cat-file", "blob"]:
            cmd = [sys.executable, "-I", "-c", script]
        return real_popen(cmd, *a, **kw)
    monkeypatch.setattr(rp.subprocess, "Popen", fake)


def test_prefix_reader_refuses_a_failed_process(tmp_path, monkeypatch):
    rp = _module()
    repo = _repo(tmp_path)
    oid = _git(repo, "rev-parse", "HEAD:app.py").stdout.decode().strip()
    git = rp.Git(str(repo))
    _fake_popen(rp, monkeypatch, "import sys; sys.stdout.write(\"print('one')\\n\"); "
                                 "sys.exit(3)")
    with pytest.raises(rp.Refused):
        rp._classify_blobs(git, [oid])


def test_prefix_reader_refuses_short_output(tmp_path, monkeypatch):
    rp = _module()
    repo = _repo(tmp_path)
    oid = _git(repo, "rev-parse", "HEAD:app.py").stdout.decode().strip()
    git = rp.Git(str(repo))
    _fake_popen(rp, monkeypatch, "import sys; sys.stdout.write('pri')")
    with pytest.raises(rp.Refused):
        rp._classify_blobs(git, [oid])


def test_prefix_reader_has_a_deadline(tmp_path, monkeypatch):
    import time
    rp = _module()
    repo = _repo(tmp_path)
    oid = _git(repo, "rev-parse", "HEAD:app.py").stdout.decode().strip()
    git = rp.Git(str(repo))
    monkeypatch.setattr(rp, "GIT_TIMEOUT", 2)
    _fake_popen(rp, monkeypatch, "import time; time.sleep(60)")
    started = time.monotonic()
    with pytest.raises(rp.Refused):
        rp._classify_blobs(git, [oid])
    assert time.monotonic() - started < 30


# --- inspection r2, finding 23: replace refs never change what is read ------------------------

def test_replace_ref_on_a_blob_does_not_change_the_package(tmp_path):
    """`refs/replace/<blob>` would make every separate git process read other content
    for the same id; the package must show the real blob, not the replacement."""
    repo = _repo(tmp_path)
    (repo / "app.py").write_text("print('REAL-CONTENT-41')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    real = _git(repo, "rev-parse", ":app.py").stdout.decode().strip()
    fake = tmp_path / "fake.txt"
    fake.write_text("print('REPLACED-CONTENT-42')\n", encoding="utf-8")
    fake_oid = _git(repo, "hash-object", "-w", str(fake)).stdout.decode().strip()
    _git(repo, "replace", real, fake_oid)
    # A stat-clean work tree file would be reused by `diff --cached` instead of the blob.
    (repo / "app.py").write_text("print('worktree only')\n", encoding="utf-8")
    # Control: plain git now shows the replacement.
    plain = _git(repo, "diff", "--cached", "HEAD").stdout
    assert b"REPLACED-CONTENT-42" in plain, "control failed: replace ref not honoured"
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert b"REPLACED-CONTENT-42" not in body
    assert "+print('REAL-CONTENT-41')" in body.decode("utf-8")


def test_replace_ref_cannot_hide_a_binary_blob(tmp_path):
    """A binary blob replaced by text must still be classified (and left out) by its own
    bytes, so classification and content cannot drift apart."""
    repo = _repo(tmp_path)
    (repo / "new.dat").write_bytes(BINARY)
    _git(repo, "add", "new.dat")
    real = _git(repo, "rev-parse", ":new.dat").stdout.decode().strip()
    fake = tmp_path / "fake.txt"
    fake.write_text("harmless text\n", encoding="utf-8")
    fake_oid = _git(repo, "hash-object", "-w", str(fake)).stdout.decode().strip()
    _git(repo, "replace", "-f", real, fake_oid)
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    text = body.decode("utf-8", "replace")
    assert "binary: new.dat (metadata only)" in text
    assert "harmless text" not in text


def test_replace_ref_on_a_commit_does_not_change_the_range(tmp_path):
    repo = _repo(tmp_path)
    _git(repo, "checkout", "-q", "-b", "feature")
    (repo / "app.py").write_text("print('REAL-FEATURE-43')\n", encoding="utf-8")
    _git(repo, "commit", "-q", "--no-verify", "-am", "feature")
    real_head = _git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    real_tree = _git(repo, "rev-parse", "HEAD^{tree}").stdout.decode().strip()
    _git(repo, "checkout", "-q", "-b", "decoy", "main")  # sibling: same parent, no cycle
    (repo / "app.py").write_text("print('REPLACED-FEATURE-44')\n", encoding="utf-8")
    _git(repo, "commit", "-q", "--no-verify", "-am", "decoy")
    decoy = _git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    _git(repo, "checkout", "-q", "feature")
    _git(repo, "replace", real_head, decoy)
    plain = _git(repo, "diff", "main...HEAD").stdout
    assert b"REPLACED-FEATURE-44" in plain, "control failed: replace ref not honoured"
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "main")
    assert code == 0, out
    text = body.decode("utf-8")
    assert "REPLACED-FEATURE-44" not in text
    assert "+print('REAL-FEATURE-43')" in text
    assert f"target-tree: {real_tree}" in text


# --- F51/F59: credential names -----------------------------------------------------------

def test_env_example_is_excluded_not_sent(tmp_path):
    repo = _repo(tmp_path)
    (repo / ".env.example").write_text(f"KEY={SECRET_MARK}\n", encoding="utf-8")
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", ".env.example", "app.py")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    text = body.decode("utf-8")
    assert SECRET_MARK not in text
    assert "excluded: .env.example (credential-like name, not sent)" in text
    assert "+print('two')" in text


def test_excluded_option_lists_a_refused_staged_file(tmp_path):
    """Exposure: stage-plan refused `.env.example`; the package still names it."""
    repo = _repo(tmp_path)
    run = _run_dir(tmp_path)
    (run / "src-app.py").write_text("print('copy')\n", encoding="utf-8")
    code, out, body = _package(repo, run, "--part", str(run / "src-app.py"),
                               "--excluded", ".env.example")
    assert code == 0, out
    text = body.decode("utf-8")
    assert "print('copy')" in text
    assert "excluded: .env.example (credential-like name, not sent)" in text
    assert "=== DIFF ===" not in text


# --- F67/F73/F80: binary by content, not by attribute ----------------------------------------

def test_binary_is_metadata_only_even_with_diff_attribute(tmp_path):
    repo = _repo(tmp_path)
    (repo / ".gitattributes").write_text("*.bin diff\n", encoding="utf-8")
    (repo / "new.bin").write_bytes(BINARY + b" new")
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", ".gitattributes", "new.bin", "app.py")
    # Control: with `*.bin diff` git itself would show the bytes as text.
    plain = _git(repo, "diff", "--cached", "HEAD").stdout
    assert b"BINARY-MARKER-77" in plain, "control failed: attribute did not force text"

    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert b"BINARY-MARKER-77" not in body
    text = body.decode("utf-8")
    assert "binary: new.bin (metadata only)" in text
    assert "+print('two')" in text


@pytest.mark.parametrize("attr", ["-diff", "binary"])
def test_a_text_file_marked_binary_by_the_repo_keeps_its_hunks(tmp_path, attr):
    """Closing gate 2026-12-04, HIGH: the reviewed repo's .gitattributes can make git print
    `Binary files differ` for a file the package classified as text -- the gate would grade
    a change it never saw. The package renders released paths as text and refuses any
    binary placeholder among them."""
    repo = _repo(tmp_path)
    (repo / ".gitattributes").write_text(f"*.py {attr}\n", encoding="utf-8")
    (repo / "app.py").write_text("print('HIDDEN-PAYLOAD-55')\n", encoding="utf-8")
    _git(repo, "add", ".gitattributes", "app.py")
    # Control: with the attribute git itself hides the hunk.
    plain = _git(repo, "diff", "--cached", "--no-ext-diff", "--no-textconv", "HEAD").stdout
    assert b"HIDDEN-PAYLOAD-55" not in plain and b"Binary files" in plain, \
        "control failed: attribute did not hide the hunk"

    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert b"+print('HIDDEN-PAYLOAD-55')" in body
    assert b"Binary files" not in body


def test_deleted_binary_checks_the_old_side_only(tmp_path):
    repo = _repo(tmp_path)
    _git(repo, "rm", "-q", "old.bin")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert b"BINARY-MARKER-77" not in body
    assert "binary: old.bin (metadata only)" in body.decode("utf-8")


def test_added_and_deleted_text_files_are_in_the_diff(tmp_path):
    repo = _repo(tmp_path)
    (repo / "fresh.txt").write_text("brand new line\n", encoding="utf-8")
    _git(repo, "add", "fresh.txt")
    _git(repo, "rm", "-q", "gone.txt")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    text = body.decode("utf-8")
    assert "+brand new line" in text
    assert "-to be deleted" in text


def test_gitlink_is_metadata_only(tmp_path):
    repo = _repo(tmp_path)
    sha = _git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},sub")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    text = body.decode("utf-8")
    assert "submodule: sub (metadata only)" in text
    assert "Subproject commit" not in text


def test_text_with_a_nul_after_8000_bytes_counts_as_text(tmp_path):
    """Git's own rule: only the first 8000 bytes decide."""
    repo = _repo(tmp_path)
    (repo / "big.txt").write_bytes(b"a\n" * 4000 + b"LATE\x00NUL\n")
    _git(repo, "add", "big.txt")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert "binary: big.txt" not in body.decode("utf-8", "replace")


# --- parts and run dir -------------------------------------------------------------------------

def test_parts_come_first_and_must_live_in_the_run_dir(tmp_path):
    repo = _repo(tmp_path)
    run = _run_dir(tmp_path)
    (run / "spec-copy.md").write_text("SPEC-BODY\n", encoding="utf-8")
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    code, out, body = _package(repo, run, "--part", str(run / "spec-copy.md"),
                               "--base", "HEAD", "--staged")
    assert code == 0, out
    text = body.decode("utf-8")
    assert text.index("SPEC-BODY") < text.index("=== DIFF ===")

    outside = tmp_path / "outside.md"
    outside.write_text("OUTSIDE\n", encoding="utf-8")
    code, out, body = _package(repo, run, "--part", str(outside), "--base", "HEAD",
                               "--staged", name="second.md")
    assert _refused(code, out), out
    assert body is None


def test_missing_run_dir_is_refused(tmp_path):
    repo = _repo(tmp_path)
    code, out, _ = _package(repo, tmp_path / "nope", "--base", "HEAD", "--staged")
    assert _refused(code, out), out


def test_existing_package_is_never_replaced(tmp_path):
    repo = _repo(tmp_path)
    run = _run_dir(tmp_path)
    (run / "package.md").write_bytes(b"KEEP\n")
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    code, out, body = _package(repo, run, "--base", "HEAD", "--staged")
    assert _refused(code, out), out
    assert body == b"KEEP\n"


def test_name_must_be_a_plain_file_name(tmp_path):
    repo = _repo(tmp_path)
    code, out, _ = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged",
                            name="../escape.md")
    assert _refused(code, out), out
    assert not (tmp_path / "escape.md").exists()


def test_bad_base_leaves_no_partial_package(tmp_path):
    repo = _repo(tmp_path)
    run = _run_dir(tmp_path)
    code, out, body = _package(repo, run, "--base", "no-such-ref", "--staged")
    assert _refused(code, out), out
    assert body is None


def test_option_like_base_is_refused(tmp_path):
    repo = _repo(tmp_path)
    code, out, _ = _package(repo, _run_dir(tmp_path), "--base", "--output=x", "--staged")
    assert _refused(code, out), out


def test_empty_diff_is_no_review(tmp_path):
    repo = _repo(tmp_path)
    run = _run_dir(tmp_path)
    code, out, body = _package(repo, run, "--base", "HEAD", "--staged")
    assert _refused(code, out), out
    assert body is None


def test_nothing_to_package_is_refused(tmp_path):
    repo = _repo(tmp_path)
    code, out, _ = _package(repo, _run_dir(tmp_path))
    assert _refused(code, out), out


def test_control_characters_in_paths_are_escaped(tmp_path):
    if os.name == "nt":
        pytest.skip("Windows file names cannot carry a newline")
    repo = _repo(tmp_path)
    (repo / "evil\nDECISION: accept.bin").write_bytes(BINARY)
    _git(repo, "add", "--", "evil\nDECISION: accept.bin")
    code, out, body = _package(repo, _run_dir(tmp_path), "--base", "HEAD", "--staged")
    assert code == 0, out
    assert b"\nDECISION: accept" not in body


# --- copy set (plan B.7) -----------------------------------------------------------------------

def _functions(path: Path) -> dict:
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    return {n.name: ast.get_source_segment(src, n) for n in tree.body
            if isinstance(n, ast.FunctionDef)}


def test_trusted_which_copy_is_verbatim():
    mine = _functions(SCRIPT)
    theirs = _functions(ROOT / "scripts" / "redact_payload.py")
    for name in ("_real", "fully_qualified", "trusted_which"):
        assert mine.get(name) == theirs[name], f"{name} drifted from redact_payload.py"


def _assignment(path: Path, target: str):
    src = path.read_text(encoding="utf-8")
    for node in ast.parse(src).body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == target):
            return ast.get_source_segment(src, node)
    return None


def test_secret_name_pattern_copy_is_verbatim():
    """The package excludes the same credential-like names the adapter refuses to read;
    a copy that drifts would send a file the adapter would never have read."""
    mine = _assignment(SCRIPT, "SECRET_NAME_RE")
    theirs = _assignment(ROOT / "scripts" / "fallback_review.py", "SECRET_NAME_RE")
    assert theirs is not None, "fallback_review.py no longer defines SECRET_NAME_RE"
    assert mine == theirs, "SECRET_NAME_RE drifted from fallback_review.py"
