#!/usr/bin/env python3
"""Build the review package for the DoD/Docs/Exposure fallback without any repo driver.

Plan D (docs/plans/2026-12-02-wrapper-egress-allowlists/PLAN.md; findings F37, F51, F59,
F67, F73, F80). Always started by its absolute plugin path, isolated and without bytecode:

    python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/review_package.py" --repo <root> \
        --out-dir <run dir> --name <file> [--part <staged copy> ...] \
        [--excluded <name> ...] [--base <ref> [--staged [--expect-tree <tree id>]]]

- `--part`: copies `attack_classes.py stage-plan` made (spec, DoD, exposure sources). Each
  must be a regular file directly inside `--out-dir`; the repo is never read directly.
- `--excluded`: names stage-plan refused for a credential-like name; listed as
  `excluded: <name> (credential-like name, not sent)` so the reviewer knows they exist.
- `--base`: the diff. With `--staged` it is `<base>` against the index (before the
  commit), otherwise `<base>...HEAD`. An empty diff is an error: a change was expected.
  Both sides are pinned ONCE as tree ids (`<base>^{tree}` and `git write-tree`, or the
  merge-base tree and `HEAD^{tree}`); raw diff, blob check and patch use only these two
  ids, and the package names them under `=== TREES ===`. Replace refs are off for every
  git call (`--no-replace-objects`, `core.useReplaceRefs=false`,
  GIT_NO_REPLACE_OBJECTS=1), so an id always means its own content.
- `--expect-tree`: with `--staged`, the tree the gate recorded (GATE_TREE); an index
  whose tree differs is refused.

The diff never starts anything the repo configures: `git -c core.fsmonitor= diff
--no-ext-diff --no-textconv`, no colour, no renames, fixed prefixes, no GIT_* variables
from the environment, git found by trusted_which (never in the repo or the working
directory). Which paths go in is decided from `git diff --raw -z` first:

- a credential-like path (SECRET_NAME_RE on any component's name or stem, the adapter's
  list) -> `excluded:`;
- a gitlink (mode 160000) -> `submodule: <path> (metadata only)`;
- a blob side with a NUL byte in its first 8000 bytes -> `binary: <path> (metadata
  only)`. Checked by content: type and size from `git cat-file --batch-check`, then at
  most 8000 bytes from one `git cat-file blob` process per blob (deadline, stopped
  after the prefix), independent of repo attributes (`*.bin diff` does not force bytes
  in) and of the blob's size; add and delete have one side.

Only the remaining paths are diffed, by positive literal pathspecs; every other changed
path below a kept one is excluded explicitly (a file that became a directory must not
pull a classified-away descendant in), and each file header of the result is checked
against the released set before the package is written. The package is
created exclusively (never replaces a file) in an EXISTING run dir. Every failure is exit
2 with `PACKAGE: refused`, `DECISION: no-review` and one `REASON:`; a partial package is
removed. Success is exit 0 with `PACKAGE: ok`, `PATH:` and `SHA256:`. ASCII output only.
Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import subprocess
import sys
import threading

SNIFF_BYTES = 8000
MAX_PACKAGE_BYTES = 4 * 1024 * 1024
GIT_TIMEOUT = 120
PATHSPEC_BATCH_CHARS = 16000
NULL_OID = re.compile(r"^0+$")
OID_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")

# Same list as fallback_review.SECRET_NAME_RE (the adapter runs with -I and this script
# must not import from the reviewed tree either, so the pattern is copied).
SECRET_NAME_RE = re.compile(
    r"(^|[.\-_])(env|secrets?|credentials?|htpasswd|netrc|pgpass|keystore)($|[.\-_])"
    r"|\.(pem|key|p12|pfx|jks|kdbx|asc|ppk)$"
    r"|^(id_rsa|id_ed25519|id_ecdsa|\.npmrc|\.pypirc)",
    re.IGNORECASE,
)


class Refused(Exception):
    """The package cannot be built; the message is the reason (ASCII)."""


# --- copy set of redact_payload.py (plan B.7): verbatim, tests/test_review_package.py ---

def _real(path) -> str:
    """Where `path` leads. Part of the copy set of trusted_which (plan B.7): uses only `os`."""
    return os.path.realpath(os.path.abspath(str(path)))


def fully_qualified(path: str, _nt: bool | None = None) -> bool:
    """A path that names one place regardless of the current directory AND drive.

    Windows: a drive or UNC share followed by a separator (`C:\\x`, `\\\\srv\\share\\x`,
    also the device forms `\\\\?\\C:\\x` and `\\\\?\\UNC\\srv\\share\\x`, whose first two
    components are non-empty). `ntpath.isabs()` is not enough: up to Python 3.12 it
    accepts the drive-less `\\x`, which then resolves against whatever drive is current
    (inspection round 2, R2-16). `C:x` is drive-relative and refused too. POSIX: a
    leading `/`. `_nt` lets tests apply the Windows rule on any host; the default
    follows os.name. Uses nothing but `os`, so the wrapper and the adapter can copy it
    verbatim (plan B.7)."""
    if not ((os.name == "nt") if _nt is None else _nt):
        return path.startswith("/")
    p = path.replace("/", "\\")
    if len(p) >= 2 and p[1] == ":" and p[0].isascii() and p[0].isalpha():
        return p[2:3] == "\\"
    if p.startswith("\\\\"):
        parts = p[2:].split("\\", 2)  # server, share, rest
        return len(parts) == 3 and bool(parts[0]) and bool(parts[1])
    return False


def trusted_which(name: str, *, repo_root, _windows: bool | None = None,
                  _path: str | None = None, _cwd: str | None = None) -> str | None:
    """Find a scanner binary without letting the reviewed repo or the working directory
    choose it (plan T29a, D.12; plan B.7/H.2, finding F72).

    `shutil.which` searches the current directory on Windows with Python 3.10/3.11 and
    follows the Windows search rule from 3.12 on; a `gitleaks.bat` planted in a repo
    would run on the host. So: only PATH entries that are fully qualified (on Windows
    with a drive or UNC share, see fully_qualified) and not `.`.

    "Inside the repo or the working directory" is decided by DIRECTORY IDENTITY
    `(st_dev, st_ino)`, not by path text: path text has aliases a string comparison
    cannot see (other case on a case-insensitive volume, `\\\\?\\C:\\x`, a loopback UNC
    share, links). An entry is dropped when any directory on its ancestor chain -- as
    written and as resolved -- has the identity of `repo_root` or the working directory;
    a hit is dropped likewise for the ancestor chain of its realpath. An ancestor whose
    identity cannot be read reliably (stat error, `st_ino == 0`) drops the entry: fail
    closed. A working directory or repo root that cannot be measured refuses the whole
    search (returns None); one that does not exist contains nothing.

    Windows: only a native `<name>.exe` with a PE header (`MZ`); `.bat`, `.cmd`, `.ps1`
    and every other PATHEXT hit are refused, because Windows starts batch files through
    the shell. POSIX: a regular executable file. `repo_root` is required and never
    derived from the working directory. Returns the realpath or None.

    Self-contained on purpose: it uses only `os`, `stat` and the helpers _real and
    fully_qualified (both use only `os`), so codex_ro.py and fallback_review.py -- the
    adapter runs with `-I` and cannot import this module -- copy these three functions
    verbatim (plan B.7)."""
    if repo_root is None:
        raise TypeError("trusted_which() needs repo_root: the reviewed repository")

    def identity(path):
        """(st_dev, st_ino) of what `path` leads to; None if not measurable."""
        try:
            st = os.stat(path)
        except (OSError, ValueError):
            return None
        return (st.st_dev, st.st_ino) if st.st_ino else None

    def chain_hits(path, forbidden) -> bool:
        """True if `path` or an ancestor has a forbidden identity or cannot be measured."""
        current = path
        for _ in range(4096):
            ident = identity(current)
            if ident is None or ident in forbidden:
                return True
            parent = os.path.dirname(current)
            if parent == current:
                return False
            current = parent
        return True

    windows = (os.name == "nt") if _windows is None else _windows
    forbidden = set()
    for root in (_cwd if _cwd is not None else os.getcwd(), str(repo_root)):
        try:
            st = os.stat(root)
        except FileNotFoundError:
            continue  # a directory that does not exist contains nothing
        except (OSError, ValueError):
            return None
        if not st.st_ino:
            return None  # no reliable identity: nothing can be shown to lie outside
        forbidden.add((st.st_dev, st.st_ino))
    entries = (os.environ.get("PATH", "") if _path is None else _path).split(os.pathsep)
    candidate_name = name if (not windows or name.lower().endswith(".exe")) else name + ".exe"
    for entry in entries:
        entry = entry.strip().strip('"')
        if not entry or entry == "." or not fully_qualified(entry):
            continue
        # Both the entry as written and where it leads: os.stat follows every link on
        # the written chain, the realpath chain covers a link whose parent is elsewhere.
        written = os.path.abspath(entry)
        directory = _real(written)
        if chain_hits(written, forbidden) or chain_hits(directory, forbidden):
            continue
        candidate = os.path.join(directory, candidate_name)
        try:
            st = os.stat(candidate)
        except (OSError, ValueError):
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        resolved = _real(candidate)
        if chain_hits(os.path.dirname(resolved), forbidden):
            continue
        if windows:
            if not resolved.lower().endswith(".exe"):
                continue  # a link named gitleaks.exe that leads to a .bat is a .bat
            try:
                with open(resolved, "rb") as fh:
                    if fh.read(2) != b"MZ":
                        continue
            except OSError:
                continue
        elif not os.access(resolved, os.X_OK):
            continue
        return resolved
    return None


# --- helpers -------------------------------------------------------------------------------

def _shown(text: str) -> str:
    """A path or name as one safe ASCII line: control and non-ASCII characters escaped,
    so a file name cannot forge a line such as `DECISION: accept` in the package."""
    out = []
    for ch in text:
        o = ord(ch)
        if 0x20 <= o < 0x7F:
            out.append(ch)
        elif o <= 0xFF:
            out.append(f"\\x{o:02x}")
        elif o <= 0xFFFF:
            out.append(f"\\u{o:04x}")
        else:
            out.append(f"\\U{o:08x}")
    return "".join(out)


def _credential_like(path: str) -> bool:
    """True when any component of the repo path has a credential-like name or stem."""
    for part in path.split("/"):
        if not part:
            continue
        stem = part.rsplit(".", 1)[0] if "." in part[1:] else part
        if SECRET_NAME_RE.search(part) or SECRET_NAME_RE.search(stem):
            return True
    return False


def _is_reparse_or_link(st) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _checked_run_dir(path: str) -> str:
    """The existing run dir, itself not a link or junction; returns its realpath."""
    try:
        st = os.lstat(path)
    except (OSError, ValueError) as exc:
        raise Refused(f"run dir not usable: {exc.__class__.__name__}")
    if _is_reparse_or_link(st) or not stat.S_ISDIR(st.st_mode):
        raise Refused("run dir is not a plain existing directory")
    return _real(path)


def _read_part(path: str, run_dir_real: str) -> bytes:
    """A staged copy: a regular file directly inside the run dir, read without following
    a link at the leaf."""
    real = _real(path)
    if os.path.normcase(os.path.dirname(real)) != os.path.normcase(run_dir_real):
        raise Refused("part is not a staged copy directly inside the run dir")
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        raise Refused("part cannot be read")
    if _is_reparse_or_link(st) or not stat.S_ISREG(st.st_mode):
        raise Refused("part is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as fh:
            now = os.fstat(fh.fileno())
            if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
                raise Refused("part changed while it was opened")
            data = fh.read(MAX_PACKAGE_BYTES + 1)
    except OSError:
        raise Refused("part cannot be read")
    if len(data) > MAX_PACKAGE_BYTES:
        raise Refused("part is larger than the package limit")
    return data


class Git:
    """git with no repo-chosen helper: trusted binary, clean environment, fixed -c."""

    def __init__(self, repo: str):
        self.repo = repo
        exe = trusted_which("git", repo_root=repo)
        if exe is None:
            raise Refused("no trusted git binary on PATH")
        self.exe = exe
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_OPTIONAL_LOCKS"] = "0"
        env["GIT_NO_LAZY_FETCH"] = "1"
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
        # Replace refs (refs/replace/*) would let every separate git process read other
        # content for the same object id (inspection r2, finding 23): off three ways.
        env["GIT_NO_REPLACE_OBJECTS"] = "1"
        self.env = env

    def base(self) -> list:
        return [self.exe, "--no-pager", "--no-replace-objects", "-C", self.repo,
                "-c", "core.useReplaceRefs=false", "-c", "core.fsmonitor=",
                "-c", "core.hooksPath=", "-c", "diff.external="]

    def prefix(self, oid: str, size: int) -> bytes:
        """The first min(size, SNIFF_BYTES) bytes of blob `oid` (inspection r2, finding
        26): its own `git cat-file blob` process, read in bounded chunks, never more
        than SNIFF_BYTES; then the process is stopped. The GIT_TIMEOUT deadline kills it.
        A short read, a timeout, a start failure or -- for a blob read to its end --
        trailing bytes or a non-zero exit is Refused."""
        want = min(size, SNIFF_BYTES)
        try:
            proc = subprocess.Popen(self.base() + ["cat-file", "blob", oid],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env=self.env)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused(f"git could not run: {exc.__class__.__name__}")
        expired = threading.Event()

        def stop():
            expired.set()
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(GIT_TIMEOUT, stop)
        timer.daemon = True
        timer.start()
        chunks, got, tail, code = [], 0, b"", None
        try:
            while got < want:
                chunk = proc.stdout.read(want - got)
                if not chunk:
                    break
                chunks.append(chunk)
                got += len(chunk)
            if got == want and size <= SNIFF_BYTES:
                tail = proc.stdout.read(1)  # whole blob read: the stream must end here
                code = proc.wait()
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
            try:
                proc.stdout.close()
            except OSError:
                pass
            proc.wait()
        if expired.is_set():
            raise Refused("git cat-file blob timed out")
        if got != want:
            raise Refused("git cat-file blob ended early")
        if size <= SNIFF_BYTES and (tail or code != 0):
            raise Refused("git cat-file blob failed or printed more than the blob")
        return b"".join(chunks)

    def run(self, args: list, data: bytes | None = None) -> bytes:
        """One git call with a deadline; any non-zero exit, timeout or start failure is
        Refused. `data` goes to stdin (otherwise stdin is closed)."""
        kw = {"input": data} if data is not None else {"stdin": subprocess.DEVNULL}
        try:
            r = subprocess.run(self.base() + args, capture_output=True, env=self.env,
                               timeout=GIT_TIMEOUT, **kw)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused(f"git could not run: {exc.__class__.__name__}")
        if r.returncode != 0:
            raise Refused(f"git {args[0]} failed with exit {r.returncode}")
        return r.stdout

    def object_id(self, args: list) -> str:
        """A single full object id printed by `args` (rev-parse, write-tree, merge-base)."""
        out = self.run(args).decode("ascii", "replace").strip()
        if not OID_RE.fullmatch(out):
            raise Refused(f"git {args[0]} did not print one object id")
        return out


DIFF_FLAGS = ["--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
              "--ignore-submodules=none"]


def _pin_trees(git: Git, base: str, staged: bool, expect_tree: str | None) -> tuple:
    """(base tree, target tree): both fixed ONCE as immutable tree ids (inspection r1,
    finding 3). Raw diff, blob classification and patch all use exactly these two ids,
    so a moving index or ref between the steps cannot swap content in.

    --staged: base is `<base>^{tree}`, target is `git write-tree` (the index as a tree;
    no hooks). A recorded gate tree (`expect_tree`) must equal it. Otherwise: the
    `<base>...HEAD` range, i.e. merge-base(<base>, HEAD) against HEAD's tree."""
    if staged:
        base_tree = git.object_id(["rev-parse", "--verify", "--quiet", base + "^{tree}"])
        target_tree = git.object_id(["write-tree"])
        if expect_tree is not None and target_tree != expect_tree:
            raise Refused("index tree differs from --expect-tree (index changed since the gate)")
        return base_tree, target_tree
    base_commit = git.object_id(["rev-parse", "--verify", "--quiet", base + "^{commit}"])
    head_commit = git.object_id(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
    merge_base = git.object_id(["merge-base", base_commit, head_commit])
    return (git.object_id(["rev-parse", "--verify", "--quiet", merge_base + "^{tree}"]),
            git.object_id(["rev-parse", "--verify", "--quiet", head_commit + "^{tree}"]))


def _parse_raw(data: bytes) -> list:
    """`git diff --raw -z` -> [(old_mode, new_mode, old_oid, new_oid, status, path)]."""
    fields = data.split(b"\0")
    if fields and fields[-1] == b"":
        fields.pop()
    out = []
    i = 0
    while i < len(fields):
        head = fields[i]
        if not head.startswith(b":") or i + 1 >= len(fields):
            raise Refused("unexpected git diff --raw output")
        parts = head[1:].split(b" ")
        if len(parts) != 5:
            raise Refused("unexpected git diff --raw record")
        status = parts[4][:1]
        if status in (b"R", b"C"):
            raise Refused("rename record despite --no-renames")
        try:
            path = fields[i + 1].decode("utf-8")
            old_mode, new_mode, old_oid, new_oid = (p.decode("ascii") for p in parts[:4])
        except UnicodeDecodeError:
            raise Refused("path or object id is not UTF-8")
        out.append((old_mode, new_mode, old_oid, new_oid, status.decode("ascii"), path))
        i += 2
    return out


def _classify_blobs(git: Git, oids) -> dict:
    """{oid: "text" | "binary"} for every blob id (inspection r1 finding 10, r2 26).

    `git cat-file --batch-check` (GIT_TIMEOUT deadline, exit status checked) gives type
    and size without reading content. Then each blob, whatever its size, is classified
    by a bounded prefix: Git.prefix reads at most SNIFF_BYTES from its own
    `git cat-file blob` process and stops it -- no blob is ever buffered whole, and a
    large blob is not left out (a small text patch to a large file goes into the
    package; the package limit still applies to the diff). `binary` is a NUL byte in
    the first SNIFF_BYTES. No call applies filters, textconv or replace refs. A missing
    object, a non-blob, an unexpected record, a failed, short or timed-out read is
    Refused (no-review)."""
    order = []
    for oid in oids:
        if not OID_RE.fullmatch(oid):
            raise Refused("malformed object id")
        if oid not in order:
            order.append(oid)
    if not order:
        return {}
    request = "".join(o + "\n" for o in order).encode("ascii")
    result = {}
    lines = git.run(["cat-file", "--batch-check"], data=request).split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if len(lines) != len(order):
        raise Refused("unexpected git cat-file --batch-check output")
    for oid, line in zip(order, lines):
        parts = line.split(b" ")
        if len(parts) != 3 or parts[0] != oid.encode("ascii") or parts[1] != b"blob":
            raise Refused("object is missing or not a blob")
        if not re.fullmatch(rb"[0-9]+", parts[2]):
            raise Refused("unexpected git cat-file header")
        result[oid] = "binary" if b"\0" in git.prefix(oid, int(parts[2])) else "text"
    return result


_UNQUOTE = {ord("a"): 7, ord("b"): 8, ord("t"): 9, ord("n"): 10, ord("v"): 11,
            ord("f"): 12, ord("r"): 13, ord('"'): 34, ord("\\"): 92}


def _c_unquote(raw: bytes) -> tuple:
    """Git's C-style quoted name at the start of `raw` -> (bytes, rest after the quote)."""
    if raw[:1] != b'"':
        raise Refused("unexpected quoting in a diff header")
    out = bytearray()
    i = 1
    while i < len(raw):
        c = raw[i]
        if c == 34:  # closing quote
            return bytes(out), raw[i + 1:]
        if c != 92:
            out.append(c)
            i += 1
            continue
        nxt = raw[i + 1:i + 2]
        if nxt and nxt[0] in _UNQUOTE:
            out.append(_UNQUOTE[nxt[0]])
            i += 2
        elif re.fullmatch(rb"[0-3][0-7][0-7]", raw[i + 1:i + 4]):
            out.append(int(raw[i + 1:i + 4], 8))
            i += 4
        else:
            raise Refused("unexpected escape in a diff header")
    raise Refused("unterminated quote in a diff header")


def _header_path(rest: bytes) -> str:
    """The one path of `diff --git <a> <b>` (no renames: a and b must name the same path)."""
    if rest.startswith(b'"'):
        a, tail = _c_unquote(rest)
        if not tail.startswith(b" "):
            raise Refused("unexpected diff header")
        b, tail = _c_unquote(tail[1:])
        if tail:
            raise Refused("unexpected diff header")
    else:
        if (len(rest) - 5) % 2 or len(rest) < 7:
            raise Refused("unexpected diff header")
        n = (len(rest) - 5) // 2
        a, b = rest[:2 + n], rest[3 + n:]
        if rest[2 + n:3 + n] != b" ":
            raise Refused("unexpected diff header")
    if not (a.startswith(b"a/") and b.startswith(b"b/")) or a[2:] != b[2:]:
        raise Refused("diff header names two different paths")
    try:
        return a[2:].decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("path in a diff header is not UTF-8")


def _check_patch(patch: bytes, allowed) -> None:
    """Every file section of `patch` must belong to the released path set (inspection
    r1, finding 2). Output that does not start with a header, a malformed header or a
    path outside `allowed` is Refused: nothing that was classified away goes out."""
    if not patch:
        return
    if not patch.startswith(b"diff --git "):
        raise Refused("diff output does not start with a file header")
    for line in patch.split(b"\n"):
        if line.startswith(b"diff --git "):
            path = _header_path(line[len(b"diff --git "):])
            if path not in allowed:
                raise Refused("diff contains a path outside the released set")
        elif line.startswith((b"Binary files ", b"GIT binary patch")):
            # Every released path was classified as text by the package itself; a binary
            # placeholder means the repo's attributes withheld the hunk (closing gate
            # 2026-12-04). The patch is rendered with --text, so this is a backstop.
            raise Refused("diff withholds the content of a released text path")


def _diff_section(git: Git, base: str, staged: bool, expect_tree: str | None = None) -> tuple:
    """(metadata lines, diff bytes) for the change range, on one pinned pair of trees."""
    if base.startswith("-") or not base.strip() or any(c in base for c in "\0\r\n"):
        raise Refused("base ref looks like an option or is empty")
    base_tree, target_tree = _pin_trees(git, base, staged, expect_tree)
    trees = [base_tree, target_tree]
    raw = git.run(["diff", "--raw", "-z", "--no-abbrev"] + DIFF_FLAGS + trees + ["--"])
    entries = _parse_raw(raw)
    if not entries:
        raise Refused("diff is empty although a change was expected")
    candidates = []
    meta = []
    for old_mode, new_mode, old_oid, new_oid, _status, path in entries:
        if _credential_like(path):
            meta.append(f"excluded: {_shown(path)} (credential-like name, not sent)")
            continue
        if "160000" in (old_mode, new_mode):
            meta.append(f"submodule: {_shown(path)} (metadata only)")
            continue
        sides = [oid for mode, oid in ((old_mode, old_oid), (new_mode, new_oid))
                 if not (NULL_OID.match(oid) or mode == "000000")]
        candidates.append((path, sides))
    kinds = _classify_blobs(git, [oid for _p, sides in candidates for oid in sides])
    keep = []
    for path, sides in candidates:
        found = {kinds[oid] for oid in sides}
        if "binary" in found:
            meta.append(f"binary: {_shown(path)} (metadata only)")
        else:
            keep.append(path)
    pinned = [f"base-tree: {base_tree}", f"target-tree: {target_tree}"]
    # A positive pathspec also matches descendants: when `cfg` turns from a file into a
    # directory (or back), `:(top,literal)cfg` would pull a classified-away `cfg/.env`
    # in. Every other changed path below a kept one is therefore excluded explicitly,
    # and the result is checked header by header (_check_patch) before it is used.
    released = set(keep)
    others = sorted({e[5] for e in entries} - released)
    groups = []
    for path in keep:
        group = [":(top,literal)" + path]
        group += [":(top,literal,exclude)" + o for o in others if o.startswith(path + "/")]
        groups.append(group)
    diff = b""
    batch, size = [], 0
    for group in groups + [None]:
        if group is not None:
            glen = sum(len(s) for s in group)
            if not batch or size + glen <= PATHSPEC_BATCH_CHARS:
                batch += group
                size += glen
                continue
        if batch:
            # --text: the released paths are text by the package's own classification; the
            # repo's `-diff`/`binary` attributes must not withhold their hunks.
            part = git.run(["diff", "--text", "--src-prefix=a/", "--dst-prefix=b/"] + DIFF_FLAGS
                           + ["--submodule=short"] + trees + ["--"] + batch)
            _check_patch(part, released)
            diff += part
            if len(diff) > MAX_PACKAGE_BYTES:
                raise Refused("diff is larger than the package limit")
        if group is not None:
            batch, size = list(group), glen
        else:
            batch = []
    return meta, pinned, diff


def _create_exclusive(run_dir_real: str, name: str, data: bytes) -> str:
    target = os.path.join(run_dir_real, name)
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NOFOLLOW", 0))
    try:
        fd = os.open(target, flags, 0o600)
    except OSError:
        raise Refused("cannot create the package exclusively")
    own = None
    try:
        own = os.fstat(fd)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if own is not None:
            try:
                now = os.stat(target, follow_symlinks=False)
                if (now.st_dev, now.st_ino) == (own.st_dev, own.st_ino):
                    os.unlink(target)
            except OSError:
                pass
        raise Refused("cannot write the package")
    return target


def build(a) -> tuple:
    if not a.name or a.name in (".", "..") or os.path.basename(a.name) != a.name \
            or "/" in a.name or "\\" in a.name or ":" in a.name:
        raise Refused("--name must be a plain file name")
    if not a.part and not a.excluded and a.base is None:
        raise Refused("nothing to package: give --part, --excluded or --base")
    if a.staged and a.base is None:
        raise Refused("--staged needs --base")
    if a.expect_tree is not None and (not a.staged or not OID_RE.fullmatch(a.expect_tree)):
        raise Refused("--expect-tree needs --staged and a full tree id")
    run_dir_real = _checked_run_dir(a.out_dir)
    if not os.path.isdir(a.repo):
        raise Refused("repo is not a directory")
    repo = _real(a.repo)
    chunks = []
    for part in a.part:
        data = _read_part(part, run_dir_real)
        chunks.append(f"=== {_shown(os.path.basename(part))} ===\n".encode("ascii"))
        chunks.append(data if data.endswith(b"\n") or not data else data + b"\n")
    meta = [f"excluded: {_shown(n)} (credential-like name, not sent)" for n in a.excluded]
    diff = None
    pinned = []
    if a.base is not None:
        dmeta, pinned, diff = _diff_section(Git(repo), a.base, a.staged, a.expect_tree)
        meta += dmeta
    if meta:
        chunks.append(b"=== EXCLUDED ===\n")
        chunks.append(("\n".join(meta) + "\n").encode("ascii"))
    if pinned:
        chunks.append(b"=== TREES ===\n")
        chunks.append(("\n".join(pinned) + "\n").encode("ascii"))
    if diff is not None:
        chunks.append(b"=== DIFF ===\n")
        chunks.append(diff)
    data = b"".join(chunks)
    if len(data) > MAX_PACKAGE_BYTES:
        raise Refused("package is larger than the limit")
    target = _create_exclusive(run_dir_real, a.name, data)
    return target, hashlib.sha256(data).hexdigest()


def _out(lines) -> None:
    sys.stdout.write("".join(f"{line}\n" for line in lines))
    sys.stdout.flush()


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused("invalid arguments")


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(newline="\n")
    except (AttributeError, ValueError):
        pass
    ap = _Parser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--part", action="append", default=[])
    ap.add_argument("--excluded", action="append", default=[])
    ap.add_argument("--base")
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--expect-tree")
    try:
        a = ap.parse_args(argv)
        target, digest = build(a)
    except Refused as exc:
        _out(["PACKAGE: refused", "DECISION: no-review", f"REASON: {_shown(str(exc))}"])
        return 2
    _out(["PACKAGE: ok", f"PATH: {_shown(target)}", f"SHA256: {digest}"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
