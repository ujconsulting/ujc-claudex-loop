#!/usr/bin/env python3
"""Plan H.2 (F32, F52, F72): the wrapper never starts a `codex`, `node` or `codex.js`
that the working directory or the reviewed repo chose.

`shutil.which` searches the current directory first on Windows (Python 3.10-3.13 with
the default mode, unless NoDefaultCurrentDirectoryInExePath is set) and follows `.` in
PATH on POSIX. A `codex.cmd`/`codex.exe` planted in the checkout therefore ran on the
host, the version probe included. find_codex() now uses a verbatim copy of
redact_payload.trusted_which (directory identity, fully qualified PATH entries), and
the npm entry point `codex.js` is checked by its realpath as well.

Nothing is ever started: the version probe is replaced by a sentinel that records
the launch list and stops main() right there.

    python -m pytest -q tests/test_codex_ro_trusted_search.py
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import codex_ro  # noqa: E402
from _noexec import noexec_reason  # noqa: E402

IS_WIN = os.name == "nt"
PE_STUB = b"MZ" + b"\0" * 62


class _ReachedProbe(Exception):
    """Raised by the stubbed version probe: carries the launch it was handed."""

    def __init__(self, launch):
        super().__init__(launch)
        self.launch = list(launch)


def _env(path_entries):
    """PATH replaced entirely, and the Windows switch that hides the current
    directory from shutil.which removed: the test models the default host."""
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("PATH", "NODEFAULTCURRENTDIRECTORYINEXEPATH")}
    env["PATH"] = os.pathsep.join(str(p) for p in path_entries)
    return unittest.mock.patch.dict(os.environ, env, clear=True)


def _real(p) -> str:
    return os.path.normcase(os.path.realpath(str(p)))


class _Layout(unittest.TestCase):
    """tmp/repo (a git checkout, also the cwd) and tmp/bin (a trusted install)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.repo = base / "repo"
        (self.repo / ".git").mkdir(parents=True)
        (self.repo / ".claudex-tmp").mkdir()
        self.bin = base / "bin"
        self.bin.mkdir()
        previous = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, previous)
        self.bundled = unittest.mock.patch.object(codex_ro, "bundled_codex", return_value=None)
        self.bundled.start()
        self.addCleanup(self.bundled.stop)

    def assert_outside_checkout(self, launch):
        repo_key = _real(self.repo)
        for part in launch:
            key = _real(part)
            self.assertFalse(key == repo_key or key.startswith(repo_key + os.sep),
                             f"launch part inside the checkout: {part}")

    def plant_npm(self, prefix: Path, *, node_beside=True):
        """An npm layout: codex.cmd, node_modules/@openai/codex/bin/codex.js, node.exe."""
        prefix.mkdir(parents=True, exist_ok=True)
        (prefix / "codex.cmd").write_text("@echo off\r\n", encoding="ascii")
        js = prefix / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
        js.parent.mkdir(parents=True, exist_ok=True)
        js.write_text("// launcher\n", encoding="utf-8")
        if node_beside:
            (prefix / "node.exe").write_bytes(PE_STUB)
        return js


@unittest.skipUnless(IS_WIN, "Windows search rules (current directory, .cmd starter)")
class WindowsCwdDecoyTests(_Layout):
    def setUp(self):
        super().setUp()
        # The decoys: every name the old search would have taken from the cwd.
        self.plant_npm(self.repo)
        (self.repo / "codex.exe").write_bytes(PE_STUB)
        # The real install: a codex.exe in a throwaway folder on PATH.
        self.real = self.bin / "codex.exe"
        self.real.write_bytes(PE_STUB)

    def test_the_decoy_in_the_cwd_is_never_chosen(self):
        with _env([self.bin]):
            launch = codex_ro.find_codex()
        self.assert_outside_checkout(launch)
        self.assertEqual([_real(p) for p in launch], [_real(self.real)])

    def test_the_cwd_in_other_case_on_path_is_no_way_in(self):
        """F72: the cwd written in other case is the same directory on NTFS."""
        with _env([str(self.repo).upper(), self.bin]):
            launch = codex_ro.find_codex()
        self.assert_outside_checkout(launch)
        self.assertEqual([_real(p) for p in launch], [_real(self.real)])

    def test_the_version_probe_never_starts_the_decoy(self):
        def probe(launch, **_kw):
            raise _ReachedProbe(launch)

        with _env([self.bin]), \
                unittest.mock.patch.object(codex_ro, "probe_cli_version", side_effect=probe), \
                self.assertRaises(_ReachedProbe) as caught:
            codex_ro.main(["--prompt", "x", "--out-file", ".claudex-tmp/o.txt"])
        self.assert_outside_checkout(caught.exception.launch)
        self.assertEqual([_real(p) for p in caught.exception.launch], [_real(self.real)])

    def test_a_trusted_npm_install_still_runs_through_node(self):
        prefix = self.bin / "npm"
        js = self.plant_npm(prefix)
        self.real.unlink()
        with _env([prefix]):
            launch = codex_ro.find_codex()
        self.assertEqual([_real(p) for p in launch],
                         [_real(prefix / "node.exe"), _real(js)])

    def test_node_from_the_cwd_is_never_used_for_a_trusted_starter(self):
        prefix = self.bin / "npm"
        js = self.plant_npm(prefix, node_beside=False)
        trusted_node = self.bin / "nodejs"
        trusted_node.mkdir()
        (trusted_node / "node.exe").write_bytes(PE_STUB)
        self.real.unlink()
        with _env([prefix, trusted_node]):
            launch = codex_ro.find_codex()
        self.assert_outside_checkout(launch)
        self.assertEqual([_real(p) for p in launch],
                         [_real(trusted_node / "node.exe"), _real(js)])


@unittest.skipUnless(IS_WIN, "codex.js is only started directly on Windows")
class WindowsCodexJsLinkTests(_Layout):
    """F52: the npm prefix is trusted, but the package directory is a link into the repo."""

    def _junction(self, link: Path, target: Path):
        import _winapi
        link.parent.mkdir(parents=True, exist_ok=True)
        _winapi.CreateJunction(str(target), str(link))

    def _plant(self, cwd: Path):
        prefix = self.bin / "npm"
        prefix.mkdir()
        (prefix / "codex.cmd").write_text("@echo off\r\n", encoding="ascii")
        (prefix / "node.exe").write_bytes(PE_STUB)
        inside = self.repo / "vendor" / "codex"
        (inside / "bin").mkdir(parents=True)
        (inside / "bin" / "codex.js").write_text("// planted\n", encoding="utf-8")
        self._junction(prefix / "node_modules" / "@openai" / "codex", inside)
        os.chdir(cwd)
        return prefix

    def test_a_codex_js_resolving_into_the_repo_is_not_started(self):
        prefix = self._plant(self.repo)
        with _env([prefix]), self.assertRaises(SystemExit) as caught:
            codex_ro.find_codex()
        self.assertEqual(caught.exception.code, codex_ro.EXIT_NO_CODEX)

    def test_also_when_the_cwd_is_only_a_subfolder_of_the_repo(self):
        sub = self.repo / "sub"
        sub.mkdir()
        prefix = self._plant(sub)
        with _env([prefix]), self.assertRaises(SystemExit) as caught:
            codex_ro.find_codex()
        self.assertEqual(caught.exception.code, codex_ro.EXIT_NO_CODEX)


@unittest.skipIf(IS_WIN, "POSIX search rule: `.` in PATH")
class PosixDotOnPathTests(_Layout):
    def _exe(self, path: Path):
        path.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        if noexec_reason(path.parent):
            self.skipTest(noexec_reason(path.parent))

    def test_a_dot_entry_does_not_pick_the_decoy(self):
        self._exe(self.repo / "codex")
        self._exe(self.bin / "codex")
        with _env([".", self.bin]):
            launch = codex_ro.find_codex()
        self.assert_outside_checkout(launch)
        self.assertEqual([_real(p) for p in launch], [_real(self.bin / "codex")])

    def test_the_version_probe_never_starts_the_decoy(self):
        self._exe(self.repo / "codex")
        self._exe(self.bin / "codex")

        def probe(launch, **_kw):
            raise _ReachedProbe(launch)

        with _env([".", self.bin]), \
                unittest.mock.patch.object(codex_ro, "probe_cli_version", side_effect=probe), \
                self.assertRaises(_ReachedProbe) as caught:
            codex_ro.main(["--prompt", "x", "--out-file", ".claudex-tmp/o.txt"])
        self.assert_outside_checkout(caught.exception.launch)


class CopyIsVerbatimTests(unittest.TestCase):
    """The three functions are a copy of redact_payload's (plan B.7), not a variant."""

    def test_the_copy_matches_the_source(self):
        import inspect
        import redact_payload
        # Only the name of the entry point differs (`_trusted_which`: module-private
        # here); the body, docstring included, is byte for byte the source.
        for source, copy in (("_real", "_real"), ("fully_qualified", "fully_qualified"),
                             ("trusted_which", "_trusted_which")):
            with self.subTest(source=source):
                src = inspect.getsource(getattr(redact_payload, source))
                dst = inspect.getsource(getattr(codex_ro, copy))
                self.assertEqual(dst.replace(f"def {copy}(", f"def {source}(", 1), src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
