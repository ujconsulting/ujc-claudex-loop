#!/usr/bin/env python3
"""Wrapper 2.8.0: `-c` per allowlist, passed on in a canonical form the wrapper builds.

Plan: docs/plans/2026-12-02-wrapper-egress-allowlists/PLAN.md, A.1-A.4 and A.6,
Verification 1 (Befund 1, T16). Until 2.7.3 a denylist (FORBIDDEN_CONFIG_KEYS)
refused a few keys and let everything else through -- `notify`, model providers and
base URLs, `shell_environment_policy`, `otel`, permissions, hooks, profiles,
experimental keys, the alias `use_legacy_landlock` and spellings such as
`"sandbox_mode"` or `SANDBOX_MODE`. 2.8.0 accepts exactly one key,
`model_verbosity`, with the values low/medium/high, and hands Codex only the
override it built itself: `model_verbosity="<v>"`.

Every test drives codex_ro.main() with a fake Codex (the `_Run` pattern of
test_codex_ro_260.py): a refused call must exit 2 with an ASCII message that never
names the value, and the fake child must never be started. Nothing starts Codex,
nothing touches the network.

Written before the code and seen failing against HEAD aa94e5e (2.7.3) first.

    python -m pytest -q tests/test_codex_ro_config_allowlist.py
"""

from __future__ import annotations

import io
import os
import re
import sys
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import codex_ro  # noqa: E402
from test_codex_ro_260 import PIN_RECORDED_MODEL, _Dir, _Run  # noqa: E402

RESUME_ID = "01a00000-0000-7000-8000-000000000000"

# Verification 1, "abgelehnt": keys that are not on the allowlist, in every spelling
# the old denylist missed or caught.
REFUSED_KEYS = (
    'notify=["x"]',
    "model_provider=x",
    'model_providers.x.base_url="https://e.test"',
    'openai_base_url="https://openai-base.e.test"',
    'chatgpt_base_url="https://chatgpt-base.e.test"',
    'otel.exporter="x"',
    'shell_environment_policy.inherit="all"',
    'default_permissions="x"',
    "permissions.x.network.enabled=true",
    "hooks.Stop=[]",
    'experimental_compact_prompt_file="x"',
    'model="x"',
    'profiles.x.sandbox_mode="danger-full-access"',
    "use_legacy_landlock=true",
    "sandbox_mode=x",
    '"sandbox_mode"=x',
    "SANDBOX_MODE=x",
    " sandbox_mode =x",
    "sandbox_workspace_write . network_access=true",
    "features.x=true",
    "web_search=x",
    "mcp_servers.x.command=x",
    # Until 2.7.3 test_a_lookalike_key_is_not_refused let this one through.
    "sandbox_mode_note=hello",
)

# Verification 1, form errors.
REFUSED_FORMS = (
    "model_verbosity",                       # no `=`
    "=low",                                  # empty key
    "model_verbosity =low",                  # whitespace in the key, no strip()
    "model_verbosity=low\nsandbox_mode=x",   # control character smuggles a second line
    "model_verbosity=löw",              # not ASCII
    "mödel_verbosity=low",              # not ASCII in the key
    "model_verbosity=low\x7f",               # DEL
)

# Verification 1, values that are not exactly v or "v".
REFUSED_VALUES = (
    "model_verbosity=high_x",
    "model_verbosity=HIGH",
    'model_verbosity="low',
    'model_verbosity=low"',
    "model_verbosity='low'",
    "model_verbosity= low",
)

ALLOWED_VALUES = ("low", "medium", "high")
# Inspection R2 finding 20: the plan's budget for a refused key in the error message is
# 80 characters, ellipsis included. Written down here, not read from codex_ro, so a
# changed CONFIG_KEY_MESSAGE_MAX in the product turns these tests red instead of moving
# the yardstick along with it.
KEY_DISPLAY_MAX = 80


def _value_of(override: str) -> str | None:
    return override.split("=", 1)[1] if "=" in override else None


@PIN_RECORDED_MODEL
class ConfigAllowlistMainTests(_Dir, unittest.TestCase):
    def setUp(self):
        super().setUp()
        # 2.8.0: the cwd (repo) is no write root; outputs go to a real .claudex-tmp/.
        # The `.git` marker pins the repo root to this directory (pattern of
        # test_codex_ro_applied.AppliedBase): without it the wrapper walks upward, and a
        # stray `.git` above the temp dir (measured under WSL: /tmp/.git) makes the temp
        # dir the "repo", whose `.claudex-tmp/` does not exist -- exit 2, rightly. (_Dir may
        # have created it already.)
        (self.dir / ".git").mkdir(exist_ok=True)
        self.out = self.dir / ".claudex-tmp"
        self.out.mkdir()
        self.previous = os.getcwd()
        os.chdir(self.dir)
        self.addCleanup(os.chdir, self.previous)

    def _main(self, overrides, *extra):
        argv = ["--prompt", "review this", "--out-file", str(self.out / "o.txt"), *extra]
        for override in overrides:
            argv += ["-c", override]
        # Subtests share one directory: an earlier accepted run leaves its answer file.
        (self.out / "o.txt").unlink(missing_ok=True)
        err = io.StringIO()
        with _Run() as run, unittest.mock.patch.object(sys, "stderr", err):
            try:
                code = codex_ro.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, err.getvalue(), run.calls

    def _assert_refused(self, overrides, *extra):
        code, err, calls = self._main(overrides, *extra)
        self.assertEqual(code, codex_ro.EXIT_REFUSED, err)
        self.assertEqual(calls, [], "the fake Codex must never start on a refusal")
        self.assertFalse((self.out / "o.txt").exists())
        self.assertTrue(err.isascii(), repr(err))
        self.assertTrue(err.strip(), "a refusal must say why")
        for override in overrides:
            value = _value_of(override)
            if value is None:
                continue
            bare = value.strip(" \"'").casefold()
            # Short values (`x`, `[]`) and near-misses of an allowed value cannot be told
            # apart from ordinary message text; everything else must not appear.
            if len(value.strip()) < 3 or bare in ALLOWED_VALUES or bare.startswith("high"):
                continue
            self.assertNotIn(value, err, f"the message names the value of {override!r}")
        return err

    # --- refused -------------------------------------------------------------------

    def test_keys_off_the_allowlist_are_refused_before_codex_starts(self):
        for override in REFUSED_KEYS:
            with self.subTest(override=override):
                self._assert_refused([override])

    def test_keys_off_the_allowlist_are_refused_on_resume_too(self):
        for override in ("notify=[\"x\"]", "sandbox_mode=danger-full-access", "model=\"x\""):
            with self.subTest(override=override):
                self._assert_refused([override], "--resume", RESUME_ID)

    def test_malformed_overrides_are_refused(self):
        for override in REFUSED_FORMS:
            with self.subTest(override=override):
                self._assert_refused([override])

    def test_values_other_than_exactly_v_or_quoted_v_are_refused(self):
        for override in REFUSED_VALUES:
            with self.subTest(override=override):
                self._assert_refused([override])

    def test_the_same_key_twice_is_refused(self):
        for pair in (["model_verbosity=low", "model_verbosity=low"],
                     ["model_verbosity=low", 'model_verbosity="high"']):
            with self.subTest(pair=pair):
                self._assert_refused(pair)

    def test_reasoning_effort_points_at_the_effort_flag(self):
        err = self._assert_refused(["model_reasoning_effort=high"])
        self.assertIn("--effort", err)

    def test_a_secret_looking_value_is_never_echoed(self):
        for override in ('openai_base_url="https://leak.e.test/SENTINEL-4711"',
                         "model_verbosity=SENTINEL-4711",
                         "model_verbosity=low\nSENTINEL-4711"):
            with self.subTest(override=override):
                err = self._assert_refused([override])
                self.assertNotIn("SENTINEL-4711", err)

    def test_a_long_key_is_shortened_in_the_message(self):
        err = self._assert_refused(["k" * 500 + "=1"])
        self.assertNotIn("k" * 81, err)

    def test_the_whole_key_display_fits_the_budget_ellipsis_included(self):
        # Inspection round 1, finding 20: the test above counted only consecutive `k`,
        # so 80 `k` plus "..." (83 characters) passed. This one measures everything
        # between `'-c ` and the closing quote; a key never holds `=`, so a trailing
        # `=...` is the message's own notation, not part of the key.
        for override in ("k" * 500 + "=1",            # allowlist refusal
                         "K" * 500 + "=1",            # form refusal (capitals)
                         "ö" * 200 + "=1",       # non-ASCII, escaped to \xf6
                         "\x01" * 200 + "=1",         # control characters, escaped
                         "k" * 79 + "ö" + "=1"): # the escape lands at the edge
            with self.subTest(override=override[:12]):
                err = self._assert_refused([override])
                match = re.search(r"'-c ([^']*)'", err)
                self.assertIsNotNone(match, err)
                shown = match.group(1)
                if shown.endswith("=..."):
                    shown = shown[: -len("=...")]
                self.assertLessEqual(len(shown), KEY_DISPLAY_MAX, shown)
                self.assertTrue(shown.endswith("..."), shown)

    # --- accepted ------------------------------------------------------------------

    def _canonical_after_fixed_args(self, cmd):
        hits = [i for i, a in enumerate(cmd) if "model_verbosity" in a]
        self.assertEqual(len(hits), 1, cmd)
        i = hits[0]
        self.assertEqual(cmd[i - 1], "-c", cmd)
        # After every fixed argument (the last isolation switch), before `--json -o`.
        last_disable = max(j for j, a in enumerate(cmd) if a == "--disable")
        self.assertGreater(i, last_disable + 1, cmd)
        self.assertLess(i, cmd.index("--json"), cmd)
        return cmd[i]

    def test_no_override_reaches_codex_without_a_verbosity_key(self):
        for extra in ((), ("--resume", RESUME_ID)):
            with self.subTest(extra=extra):
                code, err, calls = self._main([], *extra)
                self.assertEqual(code, 0, err)
                self.assertEqual(len(calls), 1)
                self.assertFalse([a for a in calls[0] if "model_verbosity" in a], calls[0])

    def test_an_allowed_value_reaches_codex_in_canonical_form(self):
        cases = (("model_verbosity=low", 'model_verbosity="low"'),
                 ('model_verbosity="high"', 'model_verbosity="high"'),
                 ("model_verbosity=medium", 'model_verbosity="medium"'))
        for extra in ((), ("--resume", RESUME_ID)):
            for given, expected in cases:
                with self.subTest(given=given, extra=extra):
                    code, err, calls = self._main([given], *extra)
                    self.assertEqual(code, 0, err)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(self._canonical_after_fixed_args(calls[0]), expected)
                    if extra:
                        self.assertIn("resume", calls[0])


class ConfigAllowlistUnitTests(unittest.TestCase):
    """check_config_overrides() itself: the canonical list it returns."""

    def test_the_allowlist_holds_exactly_one_key(self):
        self.assertEqual(codex_ro.ALLOWED_CONFIG_OVERRIDES,
                         {"model_verbosity": ("low", "medium", "high")})

    def test_the_canonical_overrides_are_returned(self):
        self.assertEqual(codex_ro.check_config_overrides([]), [])
        self.assertEqual(codex_ro.check_config_overrides(["model_verbosity=low"]),
                         ['model_verbosity="low"'])
        self.assertEqual(codex_ro.check_config_overrides(['model_verbosity="medium"']),
                         ['model_verbosity="medium"'])

    def test_the_key_display_never_exceeds_the_budget(self):
        limit = KEY_DISPLAY_MAX
        self.assertEqual(codex_ro._config_key_for_message("k" * limit), "k" * limit)
        for key in ("k" * (limit + 1), "k" * 500, "ö" * limit, "\x01" * 30,
                    "k" * (limit - 1) + "ö"):
            with self.subTest(key=key[:12]):
                shown = codex_ro._config_key_for_message(key)
                self.assertLessEqual(len(shown), limit, shown)
                self.assertTrue(shown.isascii(), shown)
                self.assertTrue(shown.endswith("..."), shown)
        # An escape at the edge is left out whole, never cut to a stray backslash.
        self.assertEqual(codex_ro._config_key_for_message("k" * (limit - 4) + "ö" * 3),
                         "k" * (limit - 4) + "...")
        self.assertEqual(codex_ro._config_key_for_message("ö" * limit),
                         "\\xf6" * ((limit - 3) // 4) + "...")

    def test_the_wrapper_version_is_2_8_0(self):
        self.assertEqual(codex_ro.WRAPPER_VERSION, "2.8.0")


if __name__ == "__main__":
    unittest.main()
