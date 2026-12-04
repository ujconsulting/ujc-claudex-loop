#!/usr/bin/env python3
"""Write targets of the read-only wrapper (2.8.0, plan 2026-12-02 A.5 and A.7).

The wrapper deletes --out-file and truncates --err-file and the event stream. Until
2.8.0 the repo itself was a write root, so an allowlisted, unattended call could
delete any file in the repo -- a policy file such as `config/allowed_egress.yaml`
included (F44, F55). These tests hold the narrower rule:

- write targets live only in `<repo>/.claudex-tmp/`, the OS temp dir or a verified
  CLAUDEX_SCRATCH_DIR; a target inside the repo but outside `.claudex-tmp/` is
  refused even when the repo itself sits under the temp dir;
- `.claudex-tmp` counts only as a real directory (lstat: no link, no junction) whose
  identity differs from the repo root (F70);
- the comparison is by identity (st_dev, st_ino), not by path text (F68);
- the names `allowed_egress.yaml` and `fallback.env` are refused everywhere, and a
  target equal to a policy file or to --prompt-file is refused (F69);
- `_is_private_dir`: every ancestor belongs to root or to us, and a group- or
  world-writable ancestor passes only when it is sticky (A.5).

main() is driven with `find_codex` replaced by a sentinel: a refusal must happen
before the wrapper looks for Codex, and nothing here can ever start a real one.
"""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import codex_ro  # noqa: E402


class _ReachedCodex(Exception):
    """Raised by the stubbed find_codex(): every check before it let the call through."""


def _make_dir_link(link: Path, target: Path) -> bool:
    """A directory link at `link` pointing to `target`: a junction on Windows (needs no
    privilege), a symlink elsewhere. False when the platform refuses."""
    try:
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
        else:
            os.symlink(str(target), str(link), target_is_directory=True)
    except (OSError, ImportError, AttributeError):
        return False
    return True


class _Isolated(unittest.TestCase):
    """Throwaway HOME, no CLAUDEX_* variables, cwd in a fresh private checkout under temp."""

    def setUp(self):
        env = unittest.mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for key in list(os.environ):
            if key.startswith("CLAUDEX_"):
                del os.environ[key]

        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name).resolve()
        os.environ["HOME"] = str(self.home)
        os.environ["USERPROFILE"] = str(self.home)
        os.environ["CODEX_HOME"] = str(self.home / ".codex")

        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name).resolve()
        # On POSIX the temp dir itself is usually not private (/tmp is 1777, owned
        # by root), so the scratch dir is the write root there. On Windows the
        # variable is ignored with a warning and the temp dir is the root.
        os.environ[codex_ro.SCRATCH_DIR_ENV] = str(self.scratch)

        repo = tempfile.TemporaryDirectory()
        self.addCleanup(repo.cleanup)
        self.repo = Path(repo.name).resolve()
        (self.repo / ".git").mkdir()
        (self.repo / "README.md").write_text("readme\n", encoding="utf-8")
        (self.repo / "config").mkdir()
        self.policy = self.repo / "config" / "allowed_egress.yaml"
        self.policy.write_text("version: 1\nhosts: []\n", encoding="utf-8")

        previous = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, previous)

    def run_main(self, *argv: str):
        """(code, stderr): code is the SystemExit code, or 'reached' when the call got
        as far as find_codex()."""
        err = io.StringIO()
        with unittest.mock.patch.object(codex_ro, "find_codex", side_effect=_ReachedCodex), \
                contextlib.redirect_stderr(err):
            try:
                codex_ro.main(list(argv))
            except SystemExit as exc:
                return exc.code, err.getvalue()
            except _ReachedCodex:
                return "reached", err.getvalue()
        return "returned", err.getvalue()

    def assert_refused_unchanged(self, target: Path, *argv: str) -> str:
        before = target.read_bytes() if target.exists() else None
        code, err = self.run_main(*argv)
        self.assertEqual(code, codex_ro.EXIT_REFUSED, f"not refused before Codex: {err}")
        err.encode("ascii")  # the refusal is plain ASCII
        after = target.read_bytes() if target.exists() else None
        self.assertEqual(before, after, "the target was touched")
        return err


class RepoIsNoWriteRootTests(_Isolated):
    """F44, F55: the repo is no longer a write root, not even under the temp dir."""

    def test_allowed_roots_for_write_no_longer_contain_the_repo(self):
        roots = codex_ro.allowed_roots([], for_write=True, cwd=self.repo)
        self.assertNotIn(self.repo, roots)

    def test_a_real_claudex_tmp_is_a_write_root(self):
        (self.repo / ".claudex-tmp").mkdir()
        roots = codex_ro.allowed_roots([], for_write=True, cwd=self.repo)
        self.assertIn(self.repo / ".claudex-tmp", roots)

    def test_out_file_on_the_repo_policy_file_is_refused_and_left_alone(self):
        self.assert_refused_unchanged(
            self.policy, "--prompt", "x", "--out-file", str(self.policy))

    def test_out_file_on_a_repo_file_under_temp_is_refused(self):
        target = self.repo / "README.md"
        self.assert_refused_unchanged(target, "--prompt", "x", "--out-file", str(target))

    def test_err_file_on_a_repo_file_is_refused(self):
        (self.repo / ".claudex-tmp").mkdir()
        target = self.repo / "README.md"
        self.assert_refused_unchanged(
            target, "--prompt", "x",
            "--out-file", str(self.repo / ".claudex-tmp" / "v.txt"),
            "--err-file", str(target))

    def test_a_scratch_dir_naming_the_repo_does_not_reopen_it(self):
        os.environ[codex_ro.SCRATCH_DIR_ENV] = str(self.repo)
        target = self.repo / "README.md"
        self.assert_refused_unchanged(target, "--prompt", "x", "--out-file", str(target))

    def test_a_differently_cased_repo_path_is_refused_by_identity(self):
        """F68: on a case-insensitive volume the same file has many spellings."""
        target = self.repo / "README.md"
        variant = Path(str(target).swapcase())
        if str(variant) == str(target) or not variant.exists():
            self.skipTest("case-sensitive volume: no second spelling of the same file")
        self.assert_refused_unchanged(target, "--prompt", "x", "--out-file", str(variant))

    def test_gegenprobe_a_target_in_a_real_claudex_tmp_passes(self):
        (self.repo / ".claudex-tmp").mkdir()
        code, err = self.run_main(
            "--prompt", "x", "--out-file", str(self.repo / ".claudex-tmp" / "v.txt"))
        self.assertEqual(code, "reached", err)

    def test_gegenprobe_a_target_in_the_scratch_dir_passes(self):
        code, err = self.run_main("--prompt", "x", "--out-file", str(self.scratch / "v.txt"))
        self.assertEqual(code, "reached", err)


class ClaudexTmpLinkTests(_Isolated):
    """F70: `.claudex-tmp` as a link or junction onto the repo root is no exception."""

    def setUp(self):
        super().setUp()
        if not _make_dir_link(self.repo / ".claudex-tmp", self.repo):
            self.skipTest("cannot create a directory link here")
        self.addCleanup(self._unlink)

    def _unlink(self):
        link = self.repo / ".claudex-tmp"
        try:
            os.rmdir(link) if os.name == "nt" else os.unlink(link)
        except OSError:
            pass

    def test_a_linked_claudex_tmp_is_not_a_write_root(self):
        roots = codex_ro.allowed_roots([], for_write=True, cwd=self.repo)
        self.assertNotIn(self.repo / ".claudex-tmp", roots)
        self.assertNotIn(self.repo, roots)

    def test_out_file_on_the_repo_readme_is_refused(self):
        target = self.repo / "README.md"
        self.assert_refused_unchanged(target, "--prompt", "x", "--out-file", str(target))

    def test_out_file_through_the_link_is_refused(self):
        target = self.repo / "README.md"
        self.assert_refused_unchanged(
            target, "--prompt", "x", "--out-file", str(self.repo / ".claudex-tmp" / "README.md"))


class PolicyAndPromptTargetTests(_Isolated):
    """F69: policy files and the prompt file are never a write target."""

    def test_the_egress_allowlist_named_by_the_environment_is_refused(self):
        policy = self.scratch / "policy-any-name.txt"
        policy.write_text("version: 1\nhosts: []\n", encoding="utf-8")
        os.environ["CLAUDEX_EGRESS_ALLOWLIST"] = str(policy)
        self.assert_refused_unchanged(policy, "--prompt", "x", "--out-file", str(policy))

    def test_the_user_fallback_env_is_refused(self):
        claudex = self.home / ".claudex"
        claudex.mkdir()
        target = claudex / "fallback.env"
        target.write_text("CLAUDEX_REVIEWERS=\n", encoding="utf-8")
        self.assert_refused_unchanged(target, "--prompt", "x", "--out-file", str(target))

    def test_the_policy_names_are_refused_anywhere(self):
        for name in ("allowed_egress.yaml", "fallback.env", "Allowed_Egress.YAML"):
            with self.subTest(name=name):
                target = self.scratch / name
                self.assert_refused_unchanged(
                    target, "--prompt", "x",
                    "--out-file", str(self.scratch / "v.txt"), "--err-file", str(target))

    def test_out_file_equal_to_the_prompt_file_is_refused(self):
        prompt = self.scratch / "prompt.txt"
        prompt.write_text("review this\n", encoding="utf-8")
        self.assert_refused_unchanged(
            prompt, "--prompt-file", str(prompt), "--out-file", str(prompt))

    def test_err_file_equal_to_the_prompt_file_is_refused(self):
        prompt = self.scratch / "prompt.txt"
        prompt.write_text("review this\n", encoding="utf-8")
        self.assert_refused_unchanged(
            prompt, "--prompt-file", str(prompt),
            "--out-file", str(self.scratch / "v.txt"), "--err-file", str(prompt))

    def test_gegenprobe_a_prompt_file_and_a_separate_out_file_pass(self):
        prompt = self.scratch / "prompt.txt"
        prompt.write_text("review this\n", encoding="utf-8")
        code, err = self.run_main(
            "--prompt-file", str(prompt), "--out-file", str(self.scratch / "v.txt"))
        self.assertEqual(code, "reached", err)


class PrivateDirOwnerRuleTests(unittest.TestCase):
    """A.5: every ancestor belongs to root or to us; a group- or world-writable one
    passes only when sticky. os.stat is stubbed so the POSIX rule runs on any host."""

    ME = 4242
    ROOT = 0
    OTHER = 1337

    def _run(self, layout):
        real_stat, real_name = os.stat, os.name
        real_geteuid = getattr(os, "geteuid", None)

        class _St:
            def __init__(self, mode, uid):
                self.st_mode, self.st_uid = mode, uid

        os.name = "posix"
        os.geteuid = lambda: self.ME
        os.stat = lambda p, *a, **k: _St(*layout[str(p)])
        try:
            return codex_ro._is_private_dir(PurePosixPath(next(iter(layout))))
        finally:
            os.stat, os.name = real_stat, real_name
            if real_geteuid is None:
                del os.geteuid
            else:
                os.geteuid = real_geteuid

    def test_a_group_writable_ancestor_is_refused(self):
        self.assertFalse(self._run({
            "/srv/team/scratch": (0o040700, self.ME),
            "/srv/team": (0o040770, self.ME),
            "/srv": (0o040755, self.ROOT),
            "/": (0o040755, self.ROOT),
        }))

    def test_an_ancestor_owned_by_someone_else_is_refused(self):
        """0755 keeps others out, but its owner can rename it or change its mode."""
        self.assertFalse(self._run({
            "/home/other/scratch": (0o040700, self.ME),
            "/home/other": (0o040755, self.OTHER),
            "/home": (0o040755, self.ROOT),
            "/": (0o040755, self.ROOT),
        }))

    def test_closed_ancestors_owned_by_root_or_me_are_accepted(self):
        self.assertTrue(self._run({
            "/home/me/scratch": (0o040700, self.ME),
            "/home/me": (0o040755, self.ME),
            "/home": (0o040755, self.ROOT),
            "/": (0o040755, self.ROOT),
        }))

    def test_a_sticky_world_writable_ancestor_owned_by_root_is_accepted(self):
        self.assertTrue(self._run({
            "/tmp/scratch": (0o040700, self.ME),
            "/tmp": (0o041777, self.ROOT),
            "/": (0o040755, self.ROOT),
        }))

    def test_a_sticky_world_writable_ancestor_owned_by_me_is_accepted(self):
        self.assertTrue(self._run({
            "/data/mine/scratch": (0o040700, self.ME),
            "/data/mine": (0o041777, self.ME),
            "/data": (0o040755, self.ROOT),
            "/": (0o040755, self.ROOT),
        }))

    def test_a_sticky_group_writable_ancestor_owned_by_root_is_accepted(self):
        self.assertTrue(self._run({
            "/srv/team/scratch": (0o040700, self.ME),
            "/srv/team": (0o041770, self.ROOT),
            "/srv": (0o040755, self.ROOT),
            "/": (0o040755, self.ROOT),
        }))


if __name__ == "__main__":
    unittest.main()
