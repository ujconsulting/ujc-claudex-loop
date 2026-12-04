#!/usr/bin/env python3
"""Tests for the egress rule in the fallback reviewer.

The rule exists because the check it replaced fired only when an API key was
set: a keyless endpoint received the plan and the entire review log in the
clear, to any host. What is worth protecting is the plan, not the key.

    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fallback_review  # noqa: E402
from _fallback_home import CountingProxy, FallbackHome, LoopbackStub, policy_files_above  # noqa: E402

# The allowlist parser is part of the adapter and stdlib-only (T37, U05b): every test
# here runs with and without PyYAML installed, and none may skip for lack of it.

ADAPTER = Path(__file__).resolve().parent.parent / "scripts" / "fallback_review.py"
ATTACK = Path(__file__).resolve().parent.parent / "scripts" / "attack_classes.py"
REMOTE = "https://openrouter.ai/api/v1"
LOOPBACK_ONLY = {"127.0.0.1": ["http", "https"]}


class EgressEnvIsolation(unittest.TestCase):
    """Both egress variables, every time.

    setUp used to save only CLAUDEX_EGRESS_ALLOW while CLAUDEX_EGRESS_ALLOWLIST
    stayed live, so a developer or CI box with a file allowlist configured got
    different results from the host-list tests -- a suite that can pass or fail on
    ambient environment is not measuring the code (audit 2026-08-30).
    """

    def setUp(self):
        self._saved = {
            name: os.environ.get(name)
            for name in (fallback_review.EGRESS_ALLOW_ENV, fallback_review.EGRESS_FILE_ENV)
        }
        for name in self._saved:
            os.environ.pop(name, None)
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        for name, value in self._saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


class PolicyCase(unittest.TestCase):
    """Throwaway home, no CLAUDEX_* variable, and a working directory with no policy above.

    Remote hosts are released only by ~/.claudex/allowed_egress.yaml (plan 2026-12-02,
    B.2); CLAUDEX_EGRESS_ALLOW, CLAUDEX_EGRESS_ALLOWLIST and every
    config/allowed_egress.yaml from the working directory up to the filesystem root only
    narrow that release (B.3). Each test therefore needs a home and a working directory of
    its own, or the real ones of whoever runs the suite would decide the result.
    """

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # FallbackHome moves to a policy-free root when the temp dir has a policy file
        # above it (inspection R1 finding 19); the working directory follows it.
        self.home = FallbackHome(os.path.realpath(tmp.name))
        self.root = self.home.root
        self.addCleanup(self.home.activate())
        self.work = self.root / "work"
        self.work.mkdir()
        self.chdir(self.work)

    def chdir(self, directory):
        previous = os.getcwd()
        os.chdir(directory)
        self.addCleanup(os.chdir, previous)

    def release(self, hosts):
        """Write the user's release list ~/.claudex/allowed_egress.yaml."""
        return self.home.write_allowlist(hosts=hosts)

    @staticmethod
    def narrowing_file(directory, hosts=None, text=None):
        """A config/allowed_egress.yaml in `directory` (narrows, never releases)."""
        target = Path(directory) / "config" / "allowed_egress.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        if text is None:
            rows = ["version: 1", "hosts:"]
            for host, schemes in hosts.items():
                rows += [f"  - host: {host}", f"    schemes: [{', '.join(schemes)}]",
                         "    why: test"]
            text = "\n".join(rows) + "\n"
        target.write_bytes(text.encode("utf-8"))
        return target


class SchemeRuleTests(PolicyCase):
    """Plain http may only ever reach the machine it started on."""

    def test_https_to_a_released_remote_host_passes(self):
        self.release({"openrouter.ai": ["https"]})
        fallback_review.check_egress(REMOTE)

    def test_plain_http_to_a_remote_host_is_refused_even_when_released(self):
        # The floor (plan B.5): the release list may name http, cleartext still never
        # leaves the machine.
        self.release({"evil.example": ["http", "https"]})
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress("http://evil.example/v1")
        self.assertIn("plain http", str(caught.exception))

    def test_plain_http_to_loopback_passes(self):
        for host in ("127.0.0.1:1234", "localhost:1234"):
            with self.subTest(host=host):
                fallback_review.check_egress(f"http://{host}/v1")

    def test_host_docker_internal_is_not_a_loopback_name(self):
        """It is an ordinary DNS name and is no longer in the set at all.

        On Docker Desktop it points at the host ACROSS A BRIDGE. Keeping it in
        LOOPBACK_HOSTS and merely verifying it by resolution was still wrong in
        one place: _opener() keyed its proxy bypass on set membership, so this
        name got its proxy stripped while not being local. (Audit 2026-08-30,
        then CodeRabbit the same day.)
        """
        self.assertNotIn("host.docker.internal", fallback_review.LOOPBACK_HOSTS)
        self.assertFalse(fallback_review._is_loopback_host("host.docker.internal"))
        self.release({"host.docker.internal": ["http", "https"]})
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress("http://host.docker.internal:1234/v1")
        self.assertIn("clear", str(caught.exception))

    def test_the_proxy_bypass_uses_the_verified_answer_not_the_name(self):
        """Set a proxy, so the assertion can actually fail.

        The first version fell back to `or not os.environ.get("HTTP_PROXY")`,
        which made it pass vacuously on any machine without a proxy configured --
        i.e. every developer box. (CodeRabbit, 2026-08-30.)
        """
        proxy = "http://proxy.invalid:3128"
        for name in ("http_proxy", "HTTP_PROXY"):
            saved = os.environ.get(name)
            os.environ[name] = proxy
            self.addCleanup(
                lambda n=name, v=saved: os.environ.__setitem__(n, v)
                if v is not None
                else os.environ.pop(n, None)
            )
        proxy_cls = fallback_review.urllib.request.ProxyHandler
        handlers = [
            h
            for h in fallback_review._opener("http://host.docker.internal:1234/v1").handlers
            if isinstance(h, proxy_cls)
        ]
        self.assertTrue(handlers, "a non-loopback host must not get the proxy stripped")
        self.assertIn(proxy, str(handlers[0].proxies.values()))

    def test_a_non_http_scheme_is_refused(self):
        for url in ("file:///etc/passwd", "ftp://example.org/x", "gopher://example.org"):
            with self.subTest(url=url):
                with self.assertRaises(fallback_review.EgressDenied):
                    fallback_review.check_egress(url)

    def test_a_url_without_a_host_is_refused(self):
        with self.assertRaises(fallback_review.EgressDenied):
            fallback_review.check_egress("https:///v1")


class ReleaseTests(PolicyCase):
    """Only ~/.claudex/allowed_egress.yaml releases a remote host (plan B.2)."""

    def test_unset_means_refusal_not_permission(self):
        """Audit 2026-08-30, HIGH: absence of a policy was read as permission."""
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress("https://anything.example/v1")
        message = str(caught.exception)
        self.assertIn("~/.claudex/allowed_egress.yaml", message, "say where the release goes")
        self.assertIn("only narrow", message)

    def test_the_environment_alone_releases_nothing(self):
        # T28: CLAUDEX_EGRESS_ALLOW used to be a release; it only narrows now.
        os.environ[fallback_review.EGRESS_ALLOW_ENV] = "openrouter.ai"
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn("~/.claudex/allowed_egress.yaml", str(caught.exception))

    def test_a_named_file_alone_releases_nothing(self):
        named = self.narrowing_file(self.root / "elsewhere", {"openrouter.ai": ["https"]})
        os.environ[fallback_review.EGRESS_FILE_ENV] = str(named)
        with self.assertRaises((fallback_review.EgressDenied,
                                fallback_review.AllowlistUnreadable)) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn("~/.claudex/allowed_egress.yaml", str(caught.exception))

    def test_a_repo_file_alone_releases_nothing(self):
        # A repo that ships config/allowed_egress.yaml used to name the plan's receiver.
        (self.work / ".git").mkdir()
        self.narrowing_file(self.work, {"evil.test": ["https"]})
        with self.assertRaises((fallback_review.EgressDenied,
                                fallback_review.AllowlistUnreadable)) as caught:
            fallback_review.check_egress("https://evil.test/v1")
        self.assertIn("~/.claudex/allowed_egress.yaml", str(caught.exception))

    def test_a_released_host_passes_and_an_unreleased_one_does_not(self):
        self.release({"openrouter.ai": ["https"]})
        fallback_review.check_egress(REMOTE)
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress("https://elsewhere.example/v1")
        self.assertIn("elsewhere.example", str(caught.exception))

    def test_a_suffix_lookalike_does_not_match(self):
        """`api.openai.com.attacker.test` ends in a released name. Exact only."""
        self.release({"api.openai.com": ["https"]})
        with self.assertRaises(fallback_review.EgressDenied):
            fallback_review.check_egress("https://api.openai.com.attacker.test/v1")

    def test_matching_ignores_case(self):
        self.release({"OpenRouter.AI": ["https"]})
        os.environ[fallback_review.EGRESS_ALLOW_ENV] = "OPENROUTER.ai"
        fallback_review.check_egress(REMOTE)

    def test_schemes_default_to_https(self):
        self.home.write_allowlist(text="version: 1\nhosts:\n  - host: openrouter.ai\n")
        fallback_review.check_egress(REMOTE)

    def test_an_unreadable_release_list_is_not_read_as_no_release(self):
        # A directory where the file belongs: "cannot tell" must not become "no list".
        self.home.allowlist_file.mkdir()
        with self.assertRaises(fallback_review.AllowlistUnreadable):
            fallback_review.check_egress(REMOTE)

    def test_loopback_needs_no_list_whichever_lists_exist(self):
        """A rule that tightens as you configure more policy is a trap (CodeRabbit 2026-08-30)."""
        fallback_review.check_egress("http://127.0.0.1:1234/v1")
        self.release({"openrouter.ai": ["https"]})
        os.environ[fallback_review.EGRESS_ALLOW_ENV] = "openrouter.ai"
        self.narrowing_file(self.work, {"openrouter.ai": ["https"]})
        fallback_review.check_egress("http://127.0.0.1:1234/v1")
        fallback_review.check_egress("https://localhost:1234/v1")


class NarrowingTests(PolicyCase):
    """Environment and repo files only ever narrow the user's release (plan B.3)."""

    def setUp(self):
        super().setUp()
        self.release({"openrouter.ai": ["https"], "api.openai.com": ["https"]})

    def test_the_environment_list_narrows_and_is_named(self):
        os.environ[fallback_review.EGRESS_ALLOW_ENV] = "api.openai.com"
        fallback_review.check_egress("https://api.openai.com/v1")
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn("narrowed by", str(caught.exception))
        self.assertIn(fallback_review.EGRESS_ALLOW_ENV, str(caught.exception))

    def test_an_environment_list_without_a_name_narrows_to_nothing(self):
        os.environ[fallback_review.EGRESS_ALLOW_ENV] = " , "
        with self.assertRaises(fallback_review.EgressDenied):
            fallback_review.check_egress(REMOTE)

    def test_the_environment_cannot_add_a_host(self):
        os.environ[fallback_review.EGRESS_ALLOW_ENV] = "openrouter.ai, evil.test"
        fallback_review.check_egress(REMOTE)
        with self.assertRaises(fallback_review.EgressDenied):
            fallback_review.check_egress("https://evil.test/v1")

    def test_a_named_file_narrows(self):
        named = self.narrowing_file(self.root / "named", {"openrouter.ai": ["https"]})
        os.environ[fallback_review.EGRESS_FILE_ENV] = str(named)
        fallback_review.check_egress(REMOTE)
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress("https://api.openai.com/v1")
        self.assertIn("narrowed by", str(caught.exception))

    def test_a_named_file_that_is_absent_stops_everything(self):
        os.environ[fallback_review.EGRESS_FILE_ENV] = str(self.root / "gone.yaml")
        with self.assertRaises(fallback_review.AllowlistUnreadable) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn("does not exist", str(caught.exception))

    def test_a_repo_file_with_only_loopback_refuses_the_remote_host(self):
        self.narrowing_file(self.work, LOOPBACK_ONLY)
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn("narrowed by", str(caught.exception))
        fallback_review.check_egress("http://127.0.0.1:1234/v1")

    def test_a_file_above_the_working_directory_narrows_too(self):
        # No `.git` anywhere: the walk goes to the filesystem root (Key decision 6).
        self.narrowing_file(self.root, LOOPBACK_ONLY)
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn(str(self.root / "config"), str(caught.exception))

    def test_the_start_of_the_walk_is_a_parameter(self):
        # U07 passes --review-root here; until then the working directory is the start.
        other = self.root / "other-root"
        other.mkdir()
        self.narrowing_file(other, LOOPBACK_ONLY)
        fallback_review.check_egress(REMOTE)
        with self.assertRaises(fallback_review.EgressDenied):
            fallback_review.check_egress(REMOTE, review_root=str(other))

    def test_a_plain_file_named_config_on_the_way_is_no_narrowing_file(self):
        (self.work / "config").write_text("not a directory\n", encoding="utf-8")
        fallback_review.check_egress(REMOTE)

    def test_a_link_named_config_on_the_way_is_refused(self):
        real = self.root / "elsewhere"
        self.narrowing_file(real, {"openrouter.ai": ["https"]})
        try:
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(str(real / "config"), str(self.work / "config"))
            else:
                os.symlink(real / "config", self.work / "config", target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"links not available here: {exc}")
        with self.assertRaises(fallback_review.AllowlistUnreadable):
            fallback_review.check_egress(REMOTE)

    def test_a_broken_repo_file_stops_everything(self):
        self.narrowing_file(self.work, text="version: 1\nhosts: [ this is not: valid: yaml")
        with self.assertRaises(fallback_review.AllowlistUnreadable):
            fallback_review.check_egress(REMOTE)


class T27Tests(PolicyCase):
    """A narrowing file stays in force from a subdirectory, a mirror and a staged plan.

    The release `CLAUDEX_EGRESS_ALLOW=openrouter.ai` is set as well: it was the valid
    release before plan 2026-12-02, so the red run against the old code measures the
    narrowing and not a missing release (F27). It narrows to the same host now.
    """

    def setUp(self):
        super().setUp()
        self.release({"openrouter.ai": ["https"]})
        os.environ[fallback_review.EGRESS_ALLOW_ENV] = "openrouter.ai"

    def test_a_repo_with_git_and_a_subdirectory_as_working_directory(self):
        repo = self.work / "repo"
        (repo / ".git").mkdir(parents=True)
        self.narrowing_file(repo, LOOPBACK_ONLY)
        (repo / "sub").mkdir()
        self.chdir(repo / "sub")
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn(str(repo / "config" / "allowed_egress.yaml"), str(caught.exception))

    def test_a_mirror_without_git(self):
        mirror = self.work / "mirror"
        mirror.mkdir()
        self.narrowing_file(mirror, LOOPBACK_ONLY)
        self.chdir(mirror)
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn(str(mirror / "config" / "allowed_egress.yaml"), str(caught.exception))

    def test_a_review_run_with_a_staged_plan_copy_sends_nothing(self):
        """The real skill flow: the plan copy is made by `attack_classes.py stage-plan`
        into the scratch dir, the narrowing file sits in the review root.

        Every proxy variable points at a CountingProxy, so a transport attempt to the
        remote host -- preflight, /credits or the chat request -- is counted there instead
        of reaching the network (inspection R1 finding 16). A control request through the
        same environment proves the proxy sees what the adapter would send.
        """
        root = self.work / "review-root"
        (root / "docs" / "plans").mkdir(parents=True)
        narrowing = self.narrowing_file(root, LOOPBACK_ONLY)
        live = root / "docs" / "plans" / "PLAN.md"
        live.write_text("# Plan\n\nstaged copy\n", encoding="utf-8")
        scratch = self.root / "scratch"
        scratch.mkdir()
        if os.name != "nt":
            os.chmod(scratch, 0o700)
        self.home.write_profiles({"openrouter": {"BASE_URL": REMOTE, "MODEL": "m"}})
        base = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        with CountingProxy() as proxy:
            env = self.home.env(base, CLAUDEX_EGRESS_ALLOW="openrouter.ai",
                                CLAUDEX_SCRATCH_DIR=str(scratch), HTTPS_PROXY=proxy.url,
                                HTTP_PROXY=proxy.url, ALL_PROXY=proxy.url, NO_PROXY="")
            plan = scratch / "plan-sent-r1.md"
            staged = subprocess.run(
                [sys.executable, "-I", "-B", str(ATTACK), "stage-plan", "--plan", str(live),
                 "--to", str(plan), "--review-root", str(root)],
                cwd=root, env=env, capture_output=True, timeout=60)
            self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
            self.assertIn(b"STAGE: ok", staged.stdout)
            self.assertEqual(plan.read_bytes(), live.read_bytes())
            # -I as the plugin starts it: no user site-packages, so no PyYAML either.
            done = subprocess.run(
                [sys.executable, "-I", "-B", str(ADAPTER), "--plan", str(plan),
                 "--append-log", str(scratch / "LOG.md"), "--out", str(scratch / "verdict.txt"),
                 "--review-root", str(root)],
                cwd=root, env=env, capture_output=True, timeout=120)
            attempts = proxy.connections
            control = subprocess.run(
                [sys.executable, "-I", "-B", "-c",
                 "import urllib.request\n"
                 "try:\n    urllib.request.urlopen('" + REMOTE + "/models', timeout=10)\n"
                 "except Exception:\n    pass\n"],
                cwd=root, env=env, capture_output=True, timeout=60)
            self.assertEqual(control.returncode, 0, control.stderr)
            deadline = time.monotonic() + 5
            while proxy.connections == attempts and time.monotonic() < deadline:
                time.sleep(0.05)
            seen_by_control = proxy.connections - attempts
        out = done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace")
        self.assertEqual(done.returncode, 2, out)
        self.assertIn("narrowed by", out)
        self.assertIn(str(narrowing), out)
        self.assertGreaterEqual(seen_by_control, 1, "the proxy must see a remote request")
        self.assertEqual(attempts, 0, "no transport attempt may be made: " + out)
        self.assertFalse((scratch / "LOG.md").exists())


ENTRY = "  - host: openrouter.ai\n    schemes: [https]\n    why: RAWMARKER\n"

# Each of these is a list the strict loader must refuse (plan B.4, F8, F24, F41).
BAD_LISTS = {
    "empty schemes": "version: 1\nhosts:\n  - host: openrouter.ai\n    schemes: []\n",
    "schemes as a string": "version: 1\nhosts:\n  - host: openrouter.ai\n    schemes: https\n",
    "unknown scheme": "version: 1\nhosts:\n  - host: openrouter.ai\n    schemes: [ftp]\n",
    "version 2": "version: 2\nhosts:\n" + ENTRY,
    "version true": "version: true\nhosts:\n" + ENTRY,
    "version as a string": "version: '1'\nhosts:\n" + ENTRY,
    "version missing": "hosts:\n" + ENTRY,
    "hosts missing": "version: 1\n",
    "hosts empty": "version: 1\nhosts: []\n",
    "root is a list": "- version: 1\n",
    "duplicate hosts key": "version: 1\nhosts:\n  - host: x.example\nhosts:\n" + ENTRY,
    "duplicate schemes key": ("version: 1\nhosts:\n  - host: openrouter.ai\n"
                              "    schemes: [http]\n    schemes: [https]\n"),
    "duplicate host": "version: 1\nhosts:\n" + ENTRY + ENTRY,
    "unknown entry key": "version: 1\nhosts:\n  - host: openrouter.ai\n    port: 443\n",
    "unknown root key": "version: 1\nextra: 1\nhosts:\n" + ENTRY,
    "host is a number": "version: 1\nhosts:\n  - host: 5\n",
    "host with whitespace": "version: 1\nhosts:\n  - host: 'openrouter.ai evil.test'\n",
    "host empty": "version: 1\nhosts:\n  - host: ''\n",
    "entry is a string": "version: 1\nhosts:\n  - openrouter.ai\n",
    "non-string key": "version: 1\n5: x\nhosts:\n" + ENTRY,
    "anchor": "version: 1\nhosts:\n  - host: openrouter.ai\n    why: &w RAWMARKER\n",
    "alias": ("version: 1\nhosts:\n  - &e {host: openrouter.ai}\n  - *e\n"),
    "merge key": "version: 1\nhosts:\n  - <<: {host: openrouter.ai}\n",
    "too deep": "version: 1\nhosts:\n  - host: openrouter.ai\n    schemes: [[[https]]]\n",
    "broken yaml": "version: 1\nhosts: [ this is not: valid: yaml RAWMARKER",
    "two documents": "version: 1\nhosts:\n" + ENTRY + "---\nversion: 1\n",
}

HEAD = "version: 1\nhosts:\n"

# Syntax the stdlib parser refuses (T37, U05b): (text, line number the refusal names).
# A YAML library would read most of these one way or another; this parser reads none.
BAD_SYNTAX = {
    "tab in the indentation": (HEAD + "\t- host: openrouter.ai\n", 3),
    "tab inside a value": (HEAD + "  - host: openrouter.ai\n    why: a\tRAWMARKER\n", 4),
    "tag on a value": ("version: !!int 1\nhosts:\n" + ENTRY, 1),
    "tag on why": (HEAD + "  - host: openrouter.ai\n    why: !x RAWMARKER\n", 4),
    "anchor on host": (HEAD + "  - host: &h openrouter.ai\n", 3),
    "alias as host": (HEAD + "  - host: *h\n", 3),
    "merge key in an entry": (HEAD + "  - host: openrouter.ai\n    <<: RAWMARKER\n", 4),
    "flow mapping as entry": (HEAD + "  - {host: openrouter.ai, why: RAWMARKER}\n", 3),
    "flow mapping as value": (HEAD + "  - host: {RAWMARKER: 1}\n", 3),
    "flow list as hosts": ("version: 1\nhosts: [{host: openrouter.ai}]\n", 2),
    "document start": ("---\n" + HEAD + ENTRY, 1),
    "document end": (HEAD + ENTRY + "...\n", 6),
    "directive": ("%YAML 1.2\n" + HEAD + ENTRY, 1),
    "literal block scalar": (HEAD + "  - host: openrouter.ai\n    why: |\n      RAWMARKER\n", 4),
    "folded block scalar": (HEAD + "  - host: openrouter.ai\n    why: >-\n      RAWMARKER\n", 4),
    "entry indented by three": (HEAD + "   - host: openrouter.ai\n", 3),
    "entry at the root": ("version: 1\nhosts:\n- host: openrouter.ai\n", 3),
    "entry key indented by six": (HEAD + "  - host: openrouter.ai\n      why: RAWMARKER\n", 4),
    "entry key before any entry": ("version: 1\n    host: openrouter.ai\nhosts:\n" + ENTRY, 2),
    "entry outside hosts": ("hosts:\n" + ENTRY + "version: 1\n  - host: b.example\n", 6),
    "key without a space after the colon": ("version:1\nhosts:\n" + ENTRY, 1),
    "line without a key": (HEAD + ENTRY + "RAWMARKER\n", 6),
    "quoted key": ('"version": 1\nhosts:\n' + ENTRY, 1),
    "complex key": ("? version\n: 1\nhosts:\n" + ENTRY, 1),
    "inline comment": (HEAD + "  - host: openrouter.ai # RAWMARKER\n", 3),
    "escape in double quotes": (HEAD + '  - host: openrouter.ai\n    why: "RAW\\nMARKER"\n', 4),
    "escape in single quotes": (HEAD + "  - host: openrouter.ai\n    why: 'RAW''MARKER'\n", 4),
    "unterminated quote": (HEAD + "  - host: 'openrouter.ai\n", 3),
    "text after a closing quote": (HEAD + "  - host: 'openrouter.ai' RAWMARKER\n", 3),
    "empty entry": (HEAD + "  -\n", 3),
    "entry without host": (HEAD + "  - why: RAWMARKER\n", 3),
    "duplicate why": (HEAD + "  - host: openrouter.ai\n    why: a\n    why: RAWMARKER\n", 5),
    "duplicate version": ("version: 1\nversion: 1\nhosts:\n" + ENTRY, 2),
    "hosts with a scalar": ("version: 1\nhosts: RAWMARKER\n", 2),
    "version 1.0": ("version: 1.0\nhosts:\n" + ENTRY, 1),
    "version 01": ("version: 01\nhosts:\n" + ENTRY, 1),
    "version empty": ("version:\nhosts:\n" + ENTRY, 1),
    "schemes quoted as a whole": (HEAD + '  - host: openrouter.ai\n    schemes: "[https]"\n', 4),
    "schemes nested list": (HEAD + "  - host: openrouter.ai\n    schemes: [https, [http]]\n", 4),
    "schemes upper case": (HEAD + "  - host: openrouter.ai\n    schemes: [HTTPS]\n", 4),
    "schemes trailing comma": (HEAD + "  - host: openrouter.ai\n    schemes: [https,]\n", 4),
    "schemes empty": (HEAD + "  - host: openrouter.ai\n    schemes:\n", 4),
    "host with a scheme": (HEAD + "  - host: https://openrouter.ai\n", 3),
    "host with a path": (HEAD + "  - host: openrouter.ai/api\n", 3),
    "host with a port": (HEAD + "  - host: openrouter.ai:443\n", 3),
    "host with an underscore": (HEAD + "  - host: open_router.ai\n", 3),
    "host label too long": (HEAD + "  - host: " + "a" * 64 + ".example\n", 3),
    "host with a leading hyphen": (HEAD + "  - host: -openrouter.ai\n", 3),
    "host null": (HEAD + "  - host: null\n", 3),
    "host tilde": (HEAD + "  - host: ~\n", 3),
    "host true": (HEAD + "  - host: true\n", 3),
    "host all digits": (HEAD + "  - host: 1.2.3\n", 3),
    "host non-ascii": (HEAD + "  - host: öpenrouter.ai\n", 3),
    "line separator in a value": (HEAD + "  - host: openrouter.ai\n    why: a RAWMARKER\n", 4),
    "control character": (HEAD + "  - host: openrouter.ai\n    why: a\x01RAWMARKER\n", 4),
}

# Forms the parser must read, with what it must read from them.
GOOD_LISTS = {
    "the documented form": (
        "version: 1\nhosts:\n  - host: 127.0.0.1\n    schemes: [http, https]\n"
        "    why: LM Studio on loopback — never leaves the machine.\n"
        "  - host: openrouter.ai\n    schemes: [https]\n    why: remote reviewer\n",
        {"127.0.0.1": {"http", "https"}, "openrouter.ai": {"https"}}),
    "comments, blank lines, trailing spaces": (
        "# release list\n\nversion: 1   \n  # indented comment\nhosts:\n\n"
        "  - host: OpenRouter.AI\n    # why below\n    why: issue#5 is not a comment\n",
        {"openrouter.ai": {"https"}}),
    "quoted values": (
        "version: 1\nhosts:\n  - host: 'openrouter.ai'\n    schemes: ['https', \"http\"]\n"
        "    why: \"text # with a hash and: a colon\"\n",
        {"openrouter.ai": {"http", "https"}}),
    "hosts before version, CRLF": (
        "hosts:\r\n  - host: api.example.com\r\n    schemes: [ https ]\r\nversion: 1\r\n",
        {"api.example.com": {"https"}}),
    "an IPv6 literal and no trailing newline": (
        "version: 1\nhosts:\n  - host: ::1\n    schemes: [http]",
        {"::1": {"http"}}),
    "empty why": (
        "version: 1\nhosts:\n  - host: a.example\n    why:\n",
        {"a.example": {"https"}}),
}


class StrictLoaderTests(PolicyCase):
    """The release list and every narrowing file go through one strict stdlib parser."""

    def test_every_syntax_refusal_names_file_and_line_never_content(self):
        for case, (text, line) in BAD_SYNTAX.items():
            with self.subTest(case=case):
                with self.assertRaises(fallback_review.AllowlistUnreadable) as caught:
                    fallback_review.parse_allowlist(text, "LIST")
                message = str(caught.exception)
                self.assertTrue(message.startswith("LIST"), message)
                self.assertIn(f"line {line}:", message)
                self.assertNotIn("RAWMARKER", message, "no raw content in a refusal")
                self.assertNotIn("RAW", message.replace("LIST", ""))
                message.encode("ascii")  # program output stays ASCII

    def test_every_syntax_refusal_also_stops_check_egress(self):
        for case, (text, _line) in BAD_SYNTAX.items():
            with self.subTest(case=case):
                self.home.write_allowlist(text=text)
                with self.assertRaises(fallback_review.AllowlistUnreadable) as caught:
                    fallback_review.check_egress(REMOTE)
                self.assertIn("allowed_egress.yaml", str(caught.exception))

    def test_the_documented_forms_are_read(self):
        for case, (text, expected) in GOOD_LISTS.items():
            with self.subTest(case=case):
                parsed = fallback_review.parse_allowlist(text, "LIST")
                self.assertEqual({h: set(s) for h, s in parsed.items()}, expected)

    def test_a_bom_from_the_reader_is_tolerated(self):
        self.home.allowlist_file.write_bytes(
            b"\xef\xbb\xbf" + "version: 1\nhosts:\n  - host: openrouter.ai\n".encode("utf-8"))
        fallback_review.check_egress(REMOTE)

    def test_the_test_helper_form_is_read(self):
        self.home.write_allowlist(hosts={"openrouter.ai": ["https"], "127.0.0.1": ["http"]})
        fallback_review.check_egress(REMOTE)
        with self.assertRaises(fallback_review.EgressDenied):
            fallback_review.check_egress("https://api.openai.com/v1")

    def test_every_bad_release_list_is_unreadable_not_a_denial(self):
        for case, text in BAD_LISTS.items():
            with self.subTest(case=case):
                self.home.write_allowlist(text=text)
                with self.assertRaises(fallback_review.AllowlistUnreadable) as caught:
                    fallback_review.check_egress(REMOTE)
                message = str(caught.exception)
                self.assertIn("allowed_egress.yaml", message)
                self.assertNotIn("RAWMARKER", message, "no raw content in a refusal")

    def test_an_entry_error_names_the_entry(self):
        self.home.write_allowlist(text="version: 1\nhosts:\n" + ENTRY
                                  + "  - host: b.example\n    schemes: [gopher]\n")
        with self.assertRaises(fallback_review.AllowlistUnreadable) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn("entry 2", str(caught.exception))

    def test_invalid_utf8_and_oversize_are_unreadable(self):
        for case, data in (("not utf-8", b"version: 1\nhosts:\n  - host: \xff\xfe\n"),
                           ("oversize", b"#" + b"RAWMARKER" * 8000)):
            with self.subTest(case=case):
                self.home.allowlist_file.write_bytes(data)
                with self.assertRaises(fallback_review.AllowlistUnreadable) as caught:
                    fallback_review.check_egress(REMOTE)
                self.assertNotIn("RAWMARKER", str(caught.exception))

    def test_a_narrowing_file_gets_the_same_loader(self):
        self.release({"openrouter.ai": ["https"]})
        self.narrowing_file(self.work, text=BAD_LISTS["duplicate hosts key"])
        with self.assertRaises(fallback_review.AllowlistUnreadable) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn(str(self.work / "config"), str(caught.exception))


class WithoutYamlTests(PolicyCase):
    """Without PyYAML the lists work exactly as with it (T37, U05b).

    The plugin starts the adapter with `python -I`, where a PyYAML from the user's
    site-packages is invisible; a parser that needed it made every list unreadable."""

    def setUp(self):
        super().setUp()
        patcher = mock.patch.dict(sys.modules, {"yaml": None})  # import yaml -> ImportError
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_present_release_list_is_read(self):
        self.home.write_allowlist(hosts={"openrouter.ai": ["https"]})
        fallback_review.check_egress(REMOTE)
        with self.assertRaises(fallback_review.EgressDenied):
            fallback_review.check_egress("https://api.openai.com/v1")

    def test_a_present_narrowing_file_narrows(self):
        self.home.write_allowlist(hosts={"openrouter.ai": ["https"]})
        self.narrowing_file(self.work, LOOPBACK_ONLY)
        with self.assertRaises(fallback_review.EgressDenied) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertIn("narrowed by", str(caught.exception))

    def test_a_broken_list_is_still_unreadable(self):
        self.home.write_allowlist(text=BAD_LISTS["duplicate hosts key"])
        with self.assertRaises(fallback_review.AllowlistUnreadable) as caught:
            fallback_review.check_egress(REMOTE)
        self.assertNotIn("PyYAML", str(caught.exception))

    def test_the_adapter_names_no_yaml_module(self):
        source = ADAPTER.read_text(encoding="utf-8")
        self.assertNotRegex(source, r"(?m)^\s*(import yaml|from yaml)")
        self.assertNotIn("yaml.", source.replace("allowed_egress.yaml", ""))

    def test_an_isolated_child_reads_the_release_list(self):
        # The measured failure: `python -I` hides a user-site PyYAML (04.12.2026).
        self.home.write_allowlist(hosts={"openrouter.ai": ["https"]})
        probe = ("import sys; sys.path.insert(0, sys.argv[1]); import fallback_review as f; "
                 "f.check_egress('https://openrouter.ai/api/v1'); print('RELEASED')")
        env = self.home.env()
        done = subprocess.run([sys.executable, "-I", "-B", "-c", probe, str(ADAPTER.parent)],
                              cwd=self.work, env=env, capture_output=True, timeout=60)
        out = done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace")
        self.assertEqual(done.returncode, 0, out)
        self.assertIn("RELEASED", out)

    def test_loopback_keeps_working(self):
        self.home.write_allowlist(hosts={"openrouter.ai": ["https"]})
        self.narrowing_file(self.work, LOOPBACK_ONLY)
        fallback_review.check_egress("http://127.0.0.1:1234/v1")

    def test_no_list_is_a_plain_denial(self):
        with self.assertRaises(fallback_review.EgressDenied):
            fallback_review.check_egress(REMOTE)


class _Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _RecordingOpener:
    """Stands in for _opener(): records each URL and answers /models and /credits."""

    def __init__(self, on_open=None):
        self.seen = []
        self.on_open = on_open

    def open(self, req, timeout=None):
        url = req.full_url
        self.seen.append(url)
        if self.on_open:
            self.on_open(url)
        if url.endswith("/models"):
            return _Reply(b'{"data": []}')
        if url.endswith("/credits"):
            return _Reply(b'{"data": {"total_credits": 5, "total_usage": 1}}')
        raise AssertionError(f"unexpected request {url}")


class PolicyChangeTests(PolicyCase):
    """The policy is read again at each request; a change in between is a logged refusal.

    The release list is also named in CLAUDEX_EGRESS_ALLOWLIST: before plan 2026-12-02
    that file was the release, so the red run against the old code exercises the same
    revocation. Now it narrows to the same hosts.
    """

    PROFILE = {"name": "openrouter", "base_url": REMOTE, "model": "m", "api_key": None,
               "temperature": 0.1, "max_tokens": 16, "timeout": 5, "autoload": False,
               "context": 1, "local_only": False}

    def setUp(self):
        super().setUp()
        listed = self.release({"openrouter.ai": ["https"]})
        os.environ[fallback_review.EGRESS_FILE_ENV] = str(listed)

    def revoke(self, *_):
        self.release(LOOPBACK_ONLY)

    def test_a_revocation_between_models_and_credits_is_a_logged_refusal(self):
        # F23: /credits used to let EgressDenied escape preflight as a traceback.
        opener = _RecordingOpener(on_open=lambda url: url.endswith("/models") and self.revoke())
        with mock.patch.object(fallback_review, "_opener", lambda url: opener):
            ok, detail = fallback_review.preflight(dict(self.PROFILE))
        self.assertFalse(ok)
        self.assertIn("egress refused", detail)
        self.assertEqual(opener.seen, [REMOTE + "/models"], "/credits must not be contacted")

    def test_a_revocation_before_the_chat_request_is_a_terminal_provider_error(self):
        # F9: the check before the try let EgressDenied escape run_review.
        fallback_review.check_egress(REMOTE + "/chat/completions")
        self.revoke()
        opener = _RecordingOpener()
        args = types.SimpleNamespace(attack_classes=None, system_file=None)
        with mock.patch.object(fallback_review, "_opener", lambda url: opener):
            with self.assertRaises(fallback_review.ProviderError) as caught:
                fallback_review.run_review(dict(self.PROFILE), args, "0" * 64, "the plan")
        self.assertTrue(caught.exception.terminal)
        self.assertIn("egress refused", str(caught.exception))
        self.assertEqual(opener.seen, [], "nothing may be sent")

    def test_a_revocation_in_a_chain_ends_the_first_provider_and_reaches_the_next(self):
        """F9 through main() --chain (inspection R1 finding 16): the release of the first
        host is revoked after its preflight (/models, /credits) and before its chat
        request. That provider ends terminally without a request carrying the plan, and
        the chain moves on to the second profile, a loopback stub that is contacted for
        real. Only the remote transport and the gitleaks binary are stand-ins."""
        reply = ("1. The first finding is long enough to count as one.\n"
                 "2. The second finding is long enough to count as one.\n"
                 "3. The third finding is long enough to count as one.\n"
                 "VERDICT: REVISE\n")
        remote = _RecordingOpener(on_open=lambda url: url.endswith("/credits") and self.revoke())
        real_opener = fallback_review._opener

        def opener(url):
            return remote if url.startswith(REMOTE) else real_opener(url)

        (self.work / ".claudex-tmp").mkdir()
        plan = self.work / ".claudex-tmp" / "plan.md"
        plan.write_text("# Plan\n\nchain\n", encoding="utf-8")
        log = self.work / "PLAN-REVIEW-LOG.md"
        out, err = io.StringIO(), io.StringIO()
        with LoopbackStub({"local": reply}) as stub:
            self.home.write_profiles(
                {"remote": {"BASE_URL": REMOTE, "MODEL": "m"},
                 "local": {"BASE_URL": stub.base_url("local"), "MODEL": "m", "LOCAL_ONLY": "1"}},
                order=["remote", "local"])
            argv = ["fallback_review.py", "--chain", "--plan", str(plan), "--append-log", str(log),
                    "--out", str(self.work / ".claudex-tmp" / "verdict.txt"),
                    "--review-root", str(self.work)]
            with mock.patch.object(fallback_review, "_opener", opener), \
                    mock.patch.object(fallback_review, "_gitleaks_verdict",
                                      lambda directory, *, repo_root, timeout=None: ("clean", [])), \
                    mock.patch.object(fallback_review, "_REVIEW_ROOT", None), \
                    mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = fallback_review.main()
            requests = list(stub.requests)
        text = out.getvalue() + err.getvalue()
        self.assertEqual(remote.seen, [REMOTE + "/models", REMOTE + "/credits"],
                         "the first provider's chat request must never be opened")
        self.assertIn("CHAIN: remote: egress refused", text)
        self.assertIn("[terminal]", text)
        self.assertIn(("POST", "/local/v1/chat/completions"), requests, text)
        self.assertEqual(code, 0, text)
        self.assertIn("via local", log.read_text(encoding="utf-8"))


class InlineKeyTests(EgressEnvIsolation):
    """An inline key is refused, not warned about.

    Adopted from a sister repo's audit: a warning nobody reads is not
    enforcement, and the key sits in the file the whole time it is ignored.
    """

    # Profiles live in ~/.claudex/fallback.env (plan 2026-12-02, B.1): the profile is
    # written into a throwaway home instead of os.environ. The expectations are unchanged.
    FIELDS = {"BASE_URL": "https://example.test/v1", "MODEL": "m"}

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = FallbackHome(os.path.realpath(tmp.name))
        self.addCleanup(self.home.activate())
        # Throwaway home, clean environment AND a working directory of its own (inspection
        # R1 finding 19): profile() walks config/allowed_egress.yaml up from the cwd, so
        # the directory the suite happens to start in must not decide the result.
        work = self.home.root / "work"
        work.mkdir()
        previous = os.getcwd()
        os.chdir(work)
        self.addCleanup(os.chdir, previous)
        # profile() vets base_url through check_egress, which now fails closed: the host is
        # released in the user's allowed_egress.yaml (B.2), the variable only narrows (B.3).
        self.home.write_allowlist(hosts={"example.test": ["https"]})
        os.environ[fallback_review.EGRESS_ALLOW_ENV] = "example.test"

    def test_the_working_directory_is_isolated(self):
        self.assertEqual(os.path.realpath(os.getcwd()),
                         os.path.realpath(str(self.home.root / "work")))
        self.assertEqual(policy_files_above(os.getcwd()), [])

    def test_an_inline_key_stops_the_run(self):
        self.home.write_profiles({"t": dict(self.FIELDS, API_KEY="sk-secret")})
        with self.assertRaises(SystemExit) as caught:
            fallback_review.profile("t")
        self.assertIn("API_KEY_ENV", str(caught.exception))
        self.assertNotIn("sk-secret", str(caught.exception), "the key must not be echoed back")

    def test_a_key_from_an_env_var_is_accepted(self):
        self.home.write_profiles({"t": dict(self.FIELDS, API_KEY_ENV="SOME_INJECTED_VAR")})
        os.environ["SOME_INJECTED_VAR"] = "sk-secret"
        self.addCleanup(lambda: os.environ.pop("SOME_INJECTED_VAR", None))
        self.assertEqual(fallback_review.profile("t")["api_key"], "sk-secret")


class RequestSiteTests(unittest.TestCase):
    """The guard has to sit at the request, not only at the configuration."""

    def test_the_get_helper_checks_before_opening_the_connection(self):
        opened = []
        original = fallback_review.urllib.request.urlopen
        fallback_review.urllib.request.urlopen = lambda *a, **k: opened.append(a)
        try:
            with self.assertRaises(fallback_review.EgressDenied):
                fallback_review.http_get_json("http://evil.example/models", {})
        finally:
            fallback_review.urllib.request.urlopen = original
        self.assertEqual(opened, [], "nothing may be sent before the check passes")


class FallbackHomeRootTests(unittest.TestCase):
    """The shared fixture looks for a policy-free root instead of giving up at the first
    config/allowed_egress.yaml above the requested directory (inspection R1 finding 19)."""

    def test_a_policy_above_the_requested_dir_moves_the_home_to_a_clean_root(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        polluted = Path(os.path.realpath(tmp.name))
        PolicyCase.narrowing_file(polluted, LOOPBACK_ONLY)
        requested = polluted / "deep" / "test"
        home = FallbackHome(requested)
        self.assertNotEqual(home.root, requested)
        self.assertEqual(policy_files_above(home.root), [])
        self.assertTrue(home.dir.is_dir())
        self.assertFalse(str(home.home).startswith(str(polluted)))

    def test_a_clean_requested_dir_is_kept(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        clean = Path(os.path.realpath(tmp.name))
        if policy_files_above(clean):
            self.skipTest("the temp dir itself lies below a policy file")
        self.assertEqual(FallbackHome(clean).root, clean)


if __name__ == "__main__":
    unittest.main(verbosity=2)
