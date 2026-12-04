"""Shared skip condition: a stand-in executable on a noexec mount.

The hardened sandbox container (`scripts/sandbox_run.py`) mounts /tmp and /work as tmpfs
with noexec. A stand-in executable placed there exists but cannot start, and the trusted
program search (`trusted_which`) rightly refuses it (`os.access(X_OK)` is False). Tests
that need such a stand-in to be FOUND skip there with this reason; they run on every host
and under WSL, where tmp_path allows exec. Same rule as `_skip_if_noexec` in
tests/test_scan_verdict.py.
"""

from __future__ import annotations

import os


def noexec_reason(path) -> str | None:
    """A skip reason when the file system under `path` is mounted noexec, else None.

    POSIX only; never skips on an error (a failed statvfs is not evidence of noexec)."""
    st_noexec = getattr(os, "ST_NOEXEC", None)
    if not hasattr(os, "statvfs") or st_noexec is None:
        return None
    try:
        if os.statvfs(str(path)).f_flag & st_noexec:
            return (f"{path} is on a noexec mount: a stand-in executable cannot start here and the "
                    "trusted search rightly refuses it; runs where the temp dir allows exec")
    except OSError:
        return None
    return None
