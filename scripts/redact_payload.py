#!/usr/bin/env python3
"""Redact a directory tree in place before any of it reaches a model.

Plan A, stage 1, item 7 (docs/plans/2026-10-27-sicherheitskette, approved round 7).
Used on the hunt's frozen snapshot (`<run-dir>/input/`) and on every prompt file bound
for `security-verify`. It works on OUR copies, never on the repository: every read and
every rewrite goes through hunt_io (walk_files / read_at / replace_file), so a link, a
junction or a FIFO anywhere in the tree refuses instead of being followed (closing gate
A1-2; Windows residual R5-1 as in hunt_io).

- Detection: gitleaks with the plugin config (config/gitleaks.toml via -c, so a
  repository .gitleaks.toml is never loaded), `--ignore-gitleaks-allow` (measured
  2026-10-27, gitleaks 8.30.1: without it an inline `gitleaks:allow` comment hides a
  token), and an empty plugin ignore file via -i (a repository .gitleaksignore has no
  effect). Plus fixed patterns for Authorization/Cookie headers, bearer tokens and
  secret-named key/value pairs.
- Replacement is LINE-PRESERVING: every line of a secret becomes `[REDACTED:<rule>]`,
  line endings survive, and the line count before and after must match -- so line n of
  the snapshot is line n of the original (R4-4).
- Fail closed: a scanner error, an unexpected exit code, a broken report, a finding
  outside the tree, a file that is not UTF-8, or a second pass that still finds
  anything raises RedactError. Nothing is half-redacted silently.

Returns which lines of which files were redacted, so a hunt record whose evidence sits
on such a line is capped at needs_validation (R4-5).
Messages are ASCII only.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

import hunt_io

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
GITLEAKS_CONFIG = PLUGIN_ROOT / "config" / "gitleaks.toml"
GITLEAKS_IGNORE = PLUGIN_ROOT / "config" / "gitleaksignore.empty"
LEAK_EXIT = 42
SCAN_TIMEOUT = 300

# Value-only patterns: group "v" is what gets replaced. Values never span CR or LF, so a
# CRLF line keeps its CR (inspection round 1, finding 10); a quoted value is taken up to
# its closing quote, spaces included (finding 9).
_NAME = (r"\b[\w.-]*(?:passw(?:or)?d|passwd|secret|token|api[_-]?key|private[_-]?key|"
         r"access[_-]?key|client[_-]?secret)[\w.-]*\b[\"']?[ \t]*[:=][ \t]*")
PATTERNS = [
    ("header-auth", re.compile(r"(?im)^(?P<k>[ \t]*(?:proxy-)?authorization[ \t]*:[ \t]*)(?P<v>[^\r\n]*[^\s\r\n])")),
    ("header-cookie", re.compile(r"(?im)^(?P<k>[ \t]*(?:set-)?cookie[ \t]*:[ \t]*)(?P<v>[^\r\n]*[^\s\r\n])")),
    ("bearer", re.compile(r"(?i)(?P<k>\bbearer[ \t]+)(?P<v>[A-Za-z0-9._~+/=-]{8,})")),
    # Backslash escapes stay inside the value (inspection round 2, finding 24): with
    # [^"]+ a value like "ab\"cd" stopped at the escaped quote and left the tail in clear.
    ("named-secret-dq", re.compile(r"(?i)(?P<k>" + _NAME + r"\")(?P<v>(?:[^\"\\\r\n]|\\[^\r\n]){4,})(?=\")")),
    ("named-secret-sq", re.compile(r"(?i)(?P<k>" + _NAME + r"')(?P<v>(?:[^'\\\r\n]|\\[^\r\n]){4,})(?=')")),
    ("named-secret", re.compile(r"(?i)(?P<k>" + _NAME + r")(?P<v>[^\s\"',;]{4,})")),
]
_LINE_SPLIT = re.compile(r"(\r\n|\n|\r)")
_PLACEHOLDER = re.compile(r"\[REDACTED:[A-Za-z0-9._-]{1,64}\]")


def is_placeholder(value: str) -> bool:
    """True only when `value` is ONE complete placeholder and nothing else. A prefix test
    let `"[REDACTED:x]horse horse"` pass as redacted (fresh closing gate, B-1)."""
    return _PLACEHOLDER.fullmatch(value) is not None


class RedactError(Exception):
    pass


@dataclass
class RedactResult:
    redacted_lines: dict[str, list[int]] = field(default_factory=dict)


def _checked_report(data, returncode: int) -> list[dict]:
    """The report must be a list of findings with file, secret and line (finding 11)."""
    if not isinstance(data, list):
        raise RedactError("gitleaks report is not a list")
    for f in data:
        if (not isinstance(f, dict) or not isinstance(f.get("File"), str) or not f["File"]
                or not isinstance(f.get("Secret"), str) or not f["Secret"]
                or not isinstance(f.get("StartLine"), int)):
            raise RedactError("gitleaks report entry without file, secret or line")
    if (returncode == LEAK_EXIT) != bool(data):
        raise RedactError(f"gitleaks exit {returncode} contradicts a report of {len(data)} finding(s)")
    return data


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


def scanner_env() -> dict:
    """The environment of a scanner call: no GITLEAKS_CONFIG / GITLEAKS_CONFIG_TOML (they
    would replace the plugin config), and Windows' NoDefaultCurrentDirectoryInExePath."""
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")}
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def gitleaks_scan(directory: Path, work_dir: Path | None = None, *, repo_root) -> list[dict]:
    """Scan `directory` with the plugin config; the report comes back on stdout and is
    validated by _checked_report. Raises RedactError on any failure. `repo_root` is the
    reviewed repository, excluded from the binary lookup (trusted_which)."""
    exe = trusted_which("gitleaks", repo_root=repo_root)
    if not exe:
        raise RedactError("gitleaks not found on a trusted PATH entry; refusing to send "
                          "anything unscanned")
    # `-r -` puts the report on stdout (measured 2026-10-27, gitleaks 8.30.1): the raw
    # report, which holds the secret values, never touches the filesystem, so no write
    # of it can be redirected (gate recheck A1-1). `work_dir` is kept for callers.
    del work_dir
    argv = [exe, "dir", str(directory), "-c", str(GITLEAKS_CONFIG),
            "-i", str(GITLEAKS_IGNORE), "--ignore-gitleaks-allow", "--no-banner",
            "-f", "json", "-r", "-", "--exit-code", str(LEAK_EXIT)]
    try:
        done = subprocess.run(argv, capture_output=True, timeout=SCAN_TIMEOUT, env=scanner_env())
    except (OSError, subprocess.SubprocessError) as exc:
        raise RedactError(f"gitleaks did not run: {exc}") from exc
    if done.returncode not in (0, LEAK_EXIT):
        raise RedactError(f"gitleaks exited {done.returncode}")
    try:
        data = json.loads(done.stdout.decode("utf-8"))
    except (ValueError, AttributeError) as exc:
        raise RedactError(f"gitleaks report unreadable: {exc}") from exc
    return _checked_report(data, done.returncode)


def _placeholder_for(secret: str, rule: str) -> str:
    parts = _LINE_SPLIT.split(secret)
    tag = f"[REDACTED:{rule}]"
    return "".join(p if i % 2 else (tag if p else p) for i, p in enumerate(parts))


def _lines_of(text: str, start: int, end: int) -> list[int]:
    first = text.count("\n", 0, start) + text.count("\r", 0, start) - text.count("\r\n", 0, start) + 1
    span = text[start:end]
    n = span.count("\n") + span.count("\r") - span.count("\r\n")
    return list(range(first, first + n + 1))


def _line_count(text: str) -> int:
    return len(_LINE_SPLIT.split(text)) // 2 + 1


def _relative(root: Path, file_field) -> str:
    if not isinstance(file_field, str) or not file_field:
        raise RedactError("scanner finding without a file")
    p = Path(file_field)
    p = p if p.is_absolute() else root / p
    try:
        return Path(os.path.abspath(p)).relative_to(Path(os.path.abspath(root))).as_posix()
    except ValueError as exc:
        raise RedactError(f"scanner finding outside the tree: {file_field}") from exc


def _apply(root: Path, findings, result: RedactResult) -> None:
    if not isinstance(findings, list):
        raise RedactError("scanner report is not a list")
    by_file: dict[str, list[tuple[str, str]]] = {}
    for f in findings:
        if not isinstance(f, dict) or not isinstance(f.get("Secret"), str) or not f["Secret"]:
            raise RedactError("scanner finding without a secret value")
        rel = _relative(root, f.get("File"))
        by_file.setdefault(rel, []).append((f["Secret"], str(f.get("RuleID") or "secret")))
    for rel in _files(root):
        text = _read_text(root, rel)
        before = _line_count(text)
        hit: set[int] = set()
        for secret, rule in sorted(by_file.get(rel, []), key=lambda s: -len(s[0])):
            if secret not in text:
                continue  # already replaced via a longer overlapping secret
            for m in re.finditer(re.escape(secret), text):
                hit.update(_lines_of(text, m.start(), m.end()))
            text = text.replace(secret, _placeholder_for(secret, rule))
        for rule, rx in PATTERNS:
            def sub(m, rule=rule):
                hit.update(_lines_of(text_ref[0], m.start("v"), m.end("v")))
                return m.group("k") + f"[REDACTED:{rule}]"
            text_ref = [text]
            text = rx.sub(sub, text)
        if _line_count(text) != before:
            raise RedactError(f"{rel}: line count changed during redaction")
        if hit:
            try:
                hunt_io.replace_file(root, rel, text.encode("utf-8"))
            except hunt_io.HuntIOError as exc:
                raise RedactError(f"{rel}: cannot rewrite safely: {exc}") from exc
            result.redacted_lines[rel] = sorted(set(result.redacted_lines.get(rel, [])) | hit)


def _files(root: Path) -> list[str]:
    try:
        return hunt_io.walk_files(root)
    except hunt_io.HuntIOError as exc:
        raise RedactError(f"tree refused: {exc}") from exc


def _read_text(root: Path, rel: str) -> str:
    status, data = hunt_io.read_at(root, rel)
    if status != "ok":
        raise RedactError(f"{rel}: refused ({data})")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RedactError(f"{rel}: not UTF-8, cannot redact safely") from exc


def split_lines(text: str) -> list[str]:
    """Lines as the redactor counts them: CR, LF and CRLF only. Every consumer of
    `redacted_lines` must number lines with THIS function -- str.splitlines() also breaks
    at vertical tab, form feed and Unicode separators, which shifted a redacted line off its number and
    let evidence on it be confirmed (closing gate A2-1)."""
    parts = _LINE_SPLIT.split(text)[0::2]
    if parts and parts[-1] == "":
        parts.pop()  # a trailing line ending does not start another line
    return parts


def _scan(scanner, root: Path) -> list[dict]:
    try:
        found = scanner(root)
    except RedactError:
        raise
    except Exception as exc:  # a scanner that breaks is a refusal, never a pass
        raise RedactError(f"scanner failed: {exc}") from exc
    if not isinstance(found, list):  # None, {} or anything else is not "clean" (finding 11)
        raise RedactError("scanner returned no list")
    return found


def redact_tree(root: Path, scanner=None, verify: bool = True, *, repo_root=None) -> RedactResult:
    """Redact every file under `root` in place; raise RedactError on any doubt.

    `scanner` defaults to gitleaks_scan, resolved at CALL time so tests can replace it.
    The default scanner needs `repo_root`, the reviewed repository, which trusted_which
    keeps out of the binary lookup (plan T29a, D.12): it is required then, never derived.
    """
    root = Path(root)
    if scanner is None and repo_root is None:
        raise TypeError("redact_tree() with the default scanner needs repo_root")
    _files(root)  # refuse a linked or special tree BEFORE a scanner walks it
    scanner = scanner or (lambda d: gitleaks_scan(d, repo_root=repo_root))
    result = RedactResult()
    _apply(root, _scan(scanner, root), result)
    if verify:
        again = _scan(scanner, root)
        if again:
            raise RedactError(f"second pass still finds {len(again)} secret(s); refusing")
        for rel in _files(root):
            text = _read_text(root, rel)
            for _rule, rx in PATTERNS:
                for m in rx.finditer(text):
                    if not is_placeholder(m.group("v")):
                        raise RedactError(f"{rel}: pattern hit left")
    return result


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        sys.stderr.write("usage: redact_payload.py <directory>\n")
        return 2
    try:
        # The standalone call excludes the scanned directory itself from the lookup.
        res = redact_tree(Path(args[0]), repo_root=Path(args[0]))
    except RedactError as exc:
        sys.stderr.write(f"redact_payload: REFUSED - {exc}\n")
        return 2
    sys.stdout.write(json.dumps(res.redacted_lines, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
