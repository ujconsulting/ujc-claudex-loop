#!/usr/bin/env python3
"""Wrapper 2.6.0, package Z: Codex is started without a batch file in between.

On Windows a `.cmd` always runs through cmd.exe, which re-reads its arguments. The
npm starter `codex.cmd` only calls `node.exe` with the package's `bin/codex.js`, so
the wrapper does exactly that itself, as a list, and never launches a batch file.
These tests check WHAT gets started; they were written before the change.

    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import codex_ro  # noqa: E402
from _noexec import noexec_reason  # noqa: E402


# These tests replay codex-cli 0.156.0 recordings (tests/fixtures/codex-0.156/). The default
# model gpt-6.1-sol needs codex-cli >= 0.162.1 (MODEL_MIN_CLI) and would be refused before
# the run, so the classes that drive main() pin the model those recordings belong to.
PIN_RECORDED_MODEL = unittest.mock.patch.object(codex_ro, "DEFAULT_MODEL", "gpt-6-sol")


PE_STUB = b"MZ" + b"\0" * 62  # enough of a PE header for the trusted search


def _key(path) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


class _NpmLayout:
    """A real throwaway npm global prefix: the starter, the package, optionally node.exe
    beside it. Since 2.8.0 (plan H.2) find_codex() searches trusted PATH entries
    itself, so the tests set PATH for real instead of replacing shutil.which, and run
    from a working directory OUTSIDE the layout (the cwd is excluded from the search)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.prefix = base / "npm"
        self.prefix.mkdir()
        self.work = base / "work"
        self.work.mkdir()
        previous = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, previous)
        self.starter = self.prefix / "codex.cmd"
        self.starter.write_text("@echo off\r\n", encoding="ascii")
        self.js = self.prefix / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
        self.js.parent.mkdir(parents=True)
        self.js.write_text("// launcher\n", encoding="utf-8")

    def folder_with(self, name: str, filename: str, content: bytes = PE_STUB) -> Path:
        """A further PATH folder holding one file; returns the file."""
        folder = self.prefix.parent / name
        folder.mkdir(exist_ok=True)
        target = folder / filename
        target.write_bytes(content)
        return target


@unittest.skipUnless(os.name == "nt", "the batch-file starter only exists on Windows")
class WindowsLaunchTests(_NpmLayout, unittest.TestCase):
    def _find(self, path_entries, bundled=None):
        env = {k: v for k, v in os.environ.items()
               if k.upper() not in ("PATH", "NODEFAULTCURRENTDIRECTORYINEXEPATH")}
        env["PATH"] = os.pathsep.join(str(p) for p in path_entries)
        with unittest.mock.patch.dict(os.environ, env, clear=True), \
                unittest.mock.patch.object(codex_ro, "bundled_codex", return_value=bundled):
            return codex_ro.find_codex()

    def assertLaunch(self, launch, expected):  # noqa: N802 - unittest style
        self.assertEqual([_key(p) for p in launch], [_key(p) for p in expected])

    def test_the_starter_is_replaced_by_node_and_the_package_script(self):
        node = self.folder_with("elsewhere", "node.exe")
        launch = self._find([self.prefix, node.parent])
        self.assertLaunch(launch, [node, self.js])

    def test_a_node_beside_the_starter_wins_over_path(self):
        beside = self.prefix / "node.exe"
        beside.write_bytes(PE_STUB)
        other = self.folder_with("other", "node.exe")
        # `other` FIRST on PATH: a PATH search alone would pick it, so only the
        # beside-the-starter rule can produce the expected launch.
        launch = self._find([other.parent, self.prefix])
        self.assertLaunch(launch, [beside, self.js])

    def test_a_real_executable_on_path_is_used_as_is(self):
        exe = self.folder_with("bin", "codex.exe")
        launch = self._find([exe.parent])
        self.assertLaunch(launch, [exe])

    def test_the_app_copy_is_the_fallback(self):
        launch = self._find([], bundled="C:\\app\\codex.exe")
        self.assertEqual(launch, ["C:\\app\\codex.exe"])

    def test_a_starter_without_its_package_script_is_refused(self):
        self.js.unlink()
        node = self.folder_with("n", "node.exe")
        with self.assertRaises(SystemExit) as caught:
            self._find([self.prefix, node.parent])
        self.assertEqual(caught.exception.code, codex_ro.EXIT_NO_CODEX)

    def test_a_starter_without_node_is_refused(self):
        with self.assertRaises(SystemExit) as caught:
            self._find([self.prefix])
        self.assertEqual(caught.exception.code, codex_ro.EXIT_NO_CODEX)

    def test_no_resolution_ever_starts_a_batch_file(self):
        for bundled in ("C:\\app\\codex.cmd", "C:\\app\\codex.BAT"):
            with self.subTest(bundled=bundled):
                with self.assertRaises(SystemExit) as caught:
                    self._find([], bundled=bundled)
                self.assertEqual(caught.exception.code, codex_ro.EXIT_NO_CODEX)


@PIN_RECORDED_MODEL
class LaunchListTests(unittest.TestCase):
    """Every platform: the resolved launch is a list, and main() starts that list."""

    def test_posix_starts_codex_from_path(self):
        if os.name == "nt":
            return
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            (base / "bin").mkdir()
            (base / "work").mkdir()
            # The `.git` marker makes `work` the repo root. Without it find_codex()
            # walks upward for one, and a stray `.git` above the temp dir (measured
            # under WSL: /tmp/.git) makes the temp dir the repo -- `bin` then lies
            # inside it and the trusted search rightly skips it ("not found on PATH").
            (base / "work" / ".git").mkdir()
            exe = base / "bin" / "codex"
            exe.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            exe.chmod(0o755)
            if noexec_reason(exe.parent):
                self.skipTest(noexec_reason(exe.parent))
            previous = os.getcwd()
            os.chdir(base / "work")
            try:
                with unittest.mock.patch.dict(os.environ, {"PATH": str(base / "bin")}), \
                        unittest.mock.patch.object(codex_ro, "bundled_codex", return_value=None):
                    launch = codex_ro.find_codex()
            finally:
                os.chdir(previous)
        self.assertEqual(launch, [os.path.realpath(str(exe))])

    def test_the_version_probe_and_the_run_use_the_same_launch(self):
        launch = ["C:\\node\\node.exe", "C:\\npm\\codex.js"]
        seen = []

        class _Child:
            returncode = 0
            pid = 1

            def __init__(self, cmd, **kw):
                seen.append(cmd)
                self.kw = kw

            def communicate(self, input=None, timeout=None):  # noqa: A002
                self.kw["stdout"].write(
                    b'{"type":"thread.started","thread_id":"t1"}\n{"type":"turn.started"}\n'
                    b'{"type":"item.completed","item":{"type":"command_execution","exit_code":0,'
                    b'"status":"completed"}}\n{"type":"turn.completed"}\n')
                Path(cmd_out(self)).write_text("ok\n", encoding="utf-8")
                return (b"", b"")

        def cmd_out(child):
            args = seen[-1]
            return args[args.index("-o") + 1]

        probed = []
        with tempfile.TemporaryDirectory() as tmp:
            previous = os.getcwd()
            os.chdir(tmp)
            # 2.8.0: the cwd (repo) is no write root; the answer goes to a real .claudex-tmp/.
            # The `.git` marker pins the repo root here, so a stray `.git` above the
            # temp dir cannot make the temp dir the repo (whose .claudex-tmp is missing).
            os.mkdir(os.path.join(tmp, ".git"))
            os.mkdir(os.path.join(tmp, ".claudex-tmp"))
            try:
                with unittest.mock.patch.object(codex_ro, "find_codex", return_value=launch), \
                        unittest.mock.patch.object(codex_ro, "probe_cli_version",
                                                   side_effect=lambda l, **k: probed.append(l) or "0.156.0"), \
                        unittest.mock.patch.object(codex_ro.subprocess, "Popen", _Child):
                    self.assertEqual(codex_ro.main(["--prompt", "x", "--out-file", ".claudex-tmp/o.txt"]), 0)
            finally:
                os.chdir(previous)
        self.assertEqual(probed, [launch])
        self.assertEqual(seen[0][:2], launch)


if __name__ == "__main__":
    unittest.main(verbosity=2)
