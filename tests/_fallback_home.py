"""Shared fixture: a throwaway home for the fallback adapter.

Reviewer profiles come from ``~/.claudex/fallback.env`` and remote hosts are released in
``~/.claudex/allowed_egress.yaml`` (plan 2026-12-02, B.1/B.2). A test that touches either
must therefore never see the real home of whoever runs it, nor a ``CLAUDEX_*`` variable
left in the session: both would decide the result instead of the test.

``FallbackHome`` works for both styles used in this repo:

- unittest:  ``home = FallbackHome(tmp); self.addCleanup(home.activate())``
- pytest:    the ``fallback_home`` fixture below (import it into the test module)
- subprocess: ``env=home.env(EXTRA="1")`` -- a copy of the environment with HOME and
  USERPROFILE on the throwaway home and every ``CLAUDEX_*`` variable removed.

A ``config/allowed_egress.yaml`` above the requested directory would narrow every run
below it. ``FallbackHome`` then looks for a policy-free root of its own (a fresh
directory under the temp dir) instead of giving up at the first hit, and skips the test
with the reason when there is none. ``home.root`` is the root actually used: put the
test's working directories below it, not below the requested one.

``LoopbackStub`` and ``CountingProxy`` are the two transport observers: the first is a
reviewer endpoint on 127.0.0.1 that records every request, the second a proxy port that
counts every connection made to it (and answers none).
"""

from __future__ import annotations

import atexit
import http.server
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

PROFILE_NAME = "fallback.env"
ALLOWLIST_NAME = "allowed_egress.yaml"
CLAUDEX_PREFIX = "CLAUDEX_"
_OWNED_ROOTS = []


def policy_files_above(path):
    """Every ``config/allowed_egress.yaml`` in ``path`` or one of its ancestors.

    A file like that narrows every run below it (plan B.3), so a test whose temp dir
    sits under one would measure that file instead of the code."""
    found = []
    here = Path(os.path.abspath(path))
    for directory in (here, *here.parents):
        candidate = directory / "config" / ALLOWLIST_NAME
        if os.path.lexists(candidate):
            found.append(candidate)
    return found


def _remove_owned_roots():
    for root in _OWNED_ROOTS:
        shutil.rmtree(root, ignore_errors=True)


atexit.register(_remove_owned_roots)


def policy_free_root(preferred):
    """A directory with no ``config/allowed_egress.yaml`` in it or above it.

    ``preferred`` when it qualifies; otherwise a fresh directory under the temp dir
    (removed at interpreter exit) when that one does; otherwise ``unittest.SkipTest``
    with both hits as the reason -- pytest reports it as a skip, never as a pass."""
    preferred = Path(preferred)
    stray = policy_files_above(preferred)
    if not stray:
        return preferred
    fresh = Path(os.path.realpath(tempfile.mkdtemp(prefix="claudex-home-")))
    other = policy_files_above(fresh)
    if not other:
        _OWNED_ROOTS.append(str(fresh))
        return fresh
    shutil.rmtree(fresh, ignore_errors=True)
    raise unittest.SkipTest(f"no policy-free temp root: config/{ALLOWLIST_NAME} at "
                            f"{stray[0]} and at {other[0]} would narrow the result")


class FallbackHome:
    """A throwaway home directory with ``.claudex/`` in it, below a policy-free root."""

    def __init__(self, root):
        self.requested = Path(root)
        self.root = policy_free_root(self.requested)
        self.home = self.root / "home"
        self.dir = self.home / ".claudex"
        self.dir.mkdir(parents=True, exist_ok=True)

    @property
    def profile_file(self):
        return self.dir / PROFILE_NAME

    @property
    def allowlist_file(self):
        return self.dir / ALLOWLIST_NAME

    @staticmethod
    def profile_lines(profiles, order=None):
        """``KEY=VALUE`` lines for ``{name: {FIELD: value}}`` plus ``CLAUDEX_REVIEWERS``."""
        names = list(profiles) if order is None else list(order)
        lines = ["CLAUDEX_REVIEWERS=" + ",".join(names)] if names else []
        for name, fields in profiles.items():
            upper = re.sub(r"[^A-Za-z0-9]", "_", name).upper()
            for field, value in fields.items():
                lines.append(f"CLAUDEX_REVIEWER_{upper}_{field.upper()}={value}")
        return lines

    def write_profiles(self, profiles=None, order=None, extra=()):
        """Write ``fallback.env`` (LF, UTF-8, no BOM) and return its path."""
        lines = self.profile_lines(profiles or {}, order) + list(extra)
        self.profile_file.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        return self.profile_file

    def write_profile_bytes(self, data):
        self.profile_file.write_bytes(data)
        return self.profile_file

    def write_allowlist(self, hosts=None, text=None):
        """Write ``allowed_egress.yaml``: ``hosts`` is ``{host: [schemes]}`` or raw ``text``."""
        if text is None:
            rows = ["version: 1", "hosts:"]
            for host, schemes in (hosts or {}).items():
                rows += [f"  - host: {host}", f"    schemes: [{', '.join(schemes)}]",
                         "    why: test"]
            text = "\n".join(rows) + "\n"
        self.allowlist_file.write_bytes(text.encode("utf-8"))
        return self.allowlist_file

    def env(self, base=None, **extra):
        """Environment for a child process: throwaway home, no ``CLAUDEX_*`` variable."""
        source = os.environ if base is None else base
        env = {k: v for k, v in source.items() if not k.upper().startswith(CLAUDEX_PREFIX)}
        env["HOME"] = str(self.home)
        env["USERPROFILE"] = str(self.home)
        env.update({k: str(v) for k, v in extra.items()})
        return env

    def activate(self):
        """Point this process at the throwaway home; returns the undo callable.

        Also drops the adapter's per-process profile cache, before and after, so a test
        neither inherits nor leaves behind profiles another test loaded."""
        saved = dict(os.environ)
        for key in list(os.environ):
            if key.upper().startswith(CLAUDEX_PREFIX):
                del os.environ[key]
        os.environ["HOME"] = str(self.home)
        os.environ["USERPROFILE"] = str(self.home)
        _reset_profile_cache()

        def restore():
            os.environ.clear()
            os.environ.update(saved)
            _reset_profile_cache()

        return restore


def _reset_profile_cache():
    module = sys.modules.get("fallback_review")
    if module is not None and hasattr(module, "_PROFILES"):
        module._PROFILES = None


class LoopbackStub:
    """A reviewer endpoint on 127.0.0.1 that records every request it receives.

    Profiles point at ``base_url(name)`` = ``http://127.0.0.1:<port>/<name>/v1``. GET
    answers ``{"data": []}`` (the /models probe); POST answers a chat completion whose
    content is ``replies[name]``. ``requests`` lists ``(method, path)`` in arrival order.
    Use as a context manager."""

    def __init__(self, replies=None):
        self.replies = dict(replies or {})
        self.requests = []
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, body):
                data = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802 - the stdlib spells it this way
                stub.requests.append(("GET", self.path))
                self._send({"data": []})

            def do_POST(self):  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                stub.requests.append(("POST", self.path))
                name = self.path.split("/")[1]
                self._send({"choices": [{"message": {"content": stub.replies.get(name, "")},
                                         "finish_reason": "stop"}]})

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def base_url(self, name):
        return f"http://127.0.0.1:{self.port}/{name}/v1"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        return False


class CountingProxy:
    """A listening loopback port that counts every connection and answers none.

    Point HTTPS_PROXY/HTTP_PROXY/ALL_PROXY at ``url``: any transport attempt to a remote
    host then lands here instead of on the network, and ``connections`` says whether one
    was made. Use as a context manager."""

    def __init__(self):
        self.connections = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.url = f"http://127.0.0.1:{self._sock.getsockname()[1]}"
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            self.connections += 1
            conn.close()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()
        return False


try:
    import pytest
except ImportError:  # unittest-only environments: the class above is enough
    pytest = None

if pytest is not None:
    @pytest.fixture
    def fallback_home(tmp_path):
        """A ``FallbackHome`` under ``tmp_path``, active for the test's duration."""
        home = FallbackHome(tmp_path)
        restore = home.activate()
        try:
            yield home
        finally:
            restore()
