#!/usr/bin/env python3
"""Fallback plan reviewer over any OpenAI-compatible chat endpoint.

Part of the claudex-loop quota-exhaustion protocol (see FALLBACK.md). Invoked
ONLY after the user explicitly chose to switch reviewers — never automatically,
never silently. Configuring a chain order in CLAUDEX_REVIEWERS is that consent
in standing form: `--chain` walks the configured order and REPORTS every
provider it skipped and why; it never invents a reviewer the user did not list.

Safety model (the two findings from issue #7, addressed by construction):

1. "Read-only" is not read off vendor docs — it is structural. The model gets
   NO file or tool access at all: the plan (and optionally the review log so
   far) is inlined into the prompt, the reply is text. There is nothing to
   escalate, so per-vendor sandbox audits are unnecessary.
2. Rubber-stamping does not count. A reply must end with a VERDICT line, and
   an APPROVED in round 1 with fewer than --min-findings numbered findings is
   treated as an INVALID review (exit 3), not as an approval.

Plan-hash binding: the SHA256 of the plan file is stamped into the verdict
header. A verdict is only valid for exactly that plan state; editing the plan
afterwards self-demotes the approval.

Reviewer profiles live in ONE place: `~/.claudex/fallback.env`, read by a bounded
reader (no link or reparse point on the way, regular file, at most 64 KiB, strict
UTF-8). A `.env` in the working directory is never opened -- the repo under review
does not get to say where the plan goes -- and profile variables in the process
environment are ignored with a NOTE. Only profile keys are taken from the file;
key VALUES come from the process environment only, named by `..._API_KEY_ENV`.
Reviewers are named profiles:

    CLAUDEX_REVIEWERS=lmstudio,openrouter          # chain order, first = default
    CLAUDEX_REVIEWER_LMSTUDIO_BASE_URL=http://127.0.0.1:1234/v1
    CLAUDEX_REVIEWER_LMSTUDIO_MODEL=qwen/qwen3.8-27b
    CLAUDEX_REVIEWER_OPENROUTER_BASE_URL=https://openrouter.ai/api/v1
    CLAUDEX_REVIEWER_OPENROUTER_MODEL=deepseek/deepseek-r1
    CLAUDEX_REVIEWER_OPENROUTER_API_KEY_ENV=OPENROUTER_API_KEY

Any OpenAI-compatible endpoint works: LM Studio, Ollama, OpenRouter, OpenAI,
Google Gemini (…/v1beta/openai) and Anthropic (api.anthropic.com/v1) included.
See .env.example for ready-made profiles (copy them into ~/.claudex/fallback.env).

Egress (2.10.0, plan 2026-12-02 B.2/B.3) — plain http reaches loopback only. The
plan and the whole review log travel in that request, so the old rule ("no
cleartext *if a key is set*") had it backwards and left keyless endpoints
unprotected.

1. Release: a remote host is sent to ONLY if it is listed in the user's
   `~/.claudex/allowed_egress.yaml` (per-host schemes, a place to write down WHY).
   No such file: no remote reviewer. Exact host match, no wildcards or suffixes:
   `api.openai.com.attacker.test` ends in an allowed name.
2. Narrowing: CLAUDEX_EGRESS_ALLOW=host,host, CLAUDEX_EGRESS_ALLOWLIST=<path> and
   every `config/allowed_egress.yaml` from the review root up to the filesystem
   root can only REMOVE hosts or schemes -- the host must be in every source.
   None of them releases anything; a repo cannot widen what the user allowed.
**Fail-closed:** a file that is named but missing, unreadable or refused by the
strict parser means nothing is sent. The parser is part of this file (stdlib
only, no PyYAML), so it also works under `python -I`. Before anything is sent the
request is scanned with gitleaks; only LOCAL_ONLY=1 on a loopback target skips it.

Preflight (`--check`, and automatically per provider in `--chain`): local
endpoints (127.0.0.1/localhost) only need to be reachable; remote providers
get an auth-validity probe (GET /models), and OpenRouter — the only listed
provider with a real balance API — additionally reports remaining credits via
GET /credits. OpenAI/Gemini/Anthropic expose no balance endpoint: exhaustion
there only shows up as HTTP 429/402 on use, which the chain treats as
terminal for that provider and moves on.

Usage (always the plugin copy, started in the review root, which --review-root names):
    env -C "$TARGET" CLAUDEX_SCRATCH_DIR="$SCRATCH_DIR" \
      python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py" --review-root "$TARGET" \
        --plan PLAN.md [--reviewer NAME | --chain]
        [--log PLAN-REVIEW-LOG.md] [--round N] [--out verdict.txt]
        [--min-findings 3] [--require-verdicts NAME:PASS|OTHER,...]
        [--system-file prompt.txt] --append-log PLAN-REVIEW-LOG.md [--check]
    env -C "$TARGET" python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py" \
        --review-root "$TARGET" --plan PLAN.md --append-log LOG.md
        --attack-classes plan|exposure [--attempt 1|2] [--system-file prompt.txt] ...
    python -I -B "${CLAUDE_PLUGIN_ROOT}/scripts/fallback_review.py" --list   (no root needed)

Modes. Legacy (default VERDICT grammar or --require-verdicts): the reply must end in
its verdict line(s), and round 1 needs --min-findings numbered findings for a passing
verdict. Attack-class (--attack-classes, plan T29a): the reply must end in the
AC1..AC10 block and its verdict line (plan: VERDICT, built-in prompt with the plan
questions; exposure: EXPOSURE: SAFE|UNSAFE, the prompt from --system-file), checked by
checked_coverage() instead of the finding minimum. --attempt (1 or 2) feeds the
decision table: an UNSAFE signal (`EXPOSURE: UNSAFE` anywhere, or a CRITICAL/HIGH
finding head) is `unsafe` on EVERY attempt and takes precedence; only without one is an
incomplete exposure block `rerun` on attempt 1 and `no-review` on attempt 2.
In the attack-class modes stdout carries exactly ONE line, `DECISION: accept|revise|
rerun|unsafe|no-review`, and every diagnostic goes to stderr; the same decision is
written into the log entry.

Exit codes: 0 = valid review with verdict (attack-class: block complete); 2 =
config/transport/usage error, in the attack-class modes also a refused or unreadable
input file (or, in --chain mode, every configured provider failed
preflight or errored) -- `DECISION: no-review` in the attack-class modes; 3 = invalid
review in the legacy modes (no verdict line, or rubber-stamp suspicion); 5 = an
attack-class answer was received but its block is incomplete or uncheckable (the
DECISION line says what follows: revise, rerun, unsafe or no-review). Never treat exit
2/3/5 as an approval.
"""
import argparse
import collections
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path, PureWindowsPath
from urllib.parse import urlsplit

SYSTEM_PROMPT = (
    "You are an adversarial reviewer for an implementation plan. Be skeptical "
    "and specific — your job is to find what breaks, not to be agreeable. "
    "Identify concrete flaws: security holes, race conditions, missing edge "
    "cases, schema conflicts, wrong assumptions, observability gaps, simpler "
    "alternatives. Number your findings; anchor each one to a section or line "
    "of the plan and state what concretely goes wrong if the plan ships as-is, "
    "plus a one-line fix. You only see the text you are given — if a claim "
    "cannot be verified from the plan itself, flag it as unverified rather "
    "than assuming it holds. Do NOT reproduce, re-list or line-number the "
    "material you were given — cite it by section or file:line and move on; "
    "your output budget is for findings. End your reply with EXACTLY one line: "
    "'VERDICT: APPROVED' if the plan is sound enough to implement, or "
    "'VERDICT: REVISE' if it still has material problems."
)

# The plan questions of the ten attack classes (plan T29a, A.2). Byte-identical to the
# block between `<!-- claudex-plan-attack-questions:begin/end -->` in skills/plan-review
# and skills/claudex-loop, with the `> ` quote prefix removed; tests/test_attack_classes.py
# holds the three together. Appended to SYSTEM_PROMPT in the `--attack-classes plan` mode.
PLAN_ATTACK_QUESTIONS = "\n".join([
    "**Network surface and attack classes.** Every plan carries the table `## Network surface and attack classes`. For each class marked `yes` answer the question; for classes marked `no`, check that the reason holds. A missing table, a missing row, a `yes` without a required test in `## Verification`, or a `no` without a reason is a `gap`.",
    "- AC1 Stored XSS: where is text rendered that a user or a model wrote (lists, detail pages, admin views, e-mail, exports)?",
    "- AC2 IDOR/BOLA: what is the permission model per object type, who may read, change and delete it, and where is that enforced?",
    "- AC3 Forced browsing and path normalisation: where does authentication run (proxy, application or both), and which routes are public by design?",
    "- AC4 Secrets in the browser bundle: which keys does the client need, and which build variables are public?",
    "- AC5 Row-level security: what is the tenant model, who may see which rows, and which role connects (anon, authenticated, owner)?",
    "- AC6 Prompt injection in product AI: which tools can the model call and with whose rights, where are the approval points, and which foreign text reaches the model (retrieval data flow)?",
    "- AC7 Mass assignment: what is the role model and the registration flow, which fields may the user set, and who assigns roles?",
    "- AC8 Brute force on login and one-time codes: which code type, length and lifetime, what is the limit per account and per code, and what happens after the lockout?",
    "- AC9 Secrets in Git and history: where do secrets live, who rotates them, and is a pre-commit hook set up?",
    "- AC10 Malicious uploads: what is the upload policy (types, size, storage location, delivery), and who may upload?",
    "",
    "**Closing block.** Head every finding with a line that starts with `F<n> [CRITICAL|HIGH|MEDIUM|LOW]` (for example `F1 [HIGH] ...`), one id per finding, never reused; a remark that is not a finding goes on a line starting with `Nit:`. End the reply with these lines, nothing after them and no blank line between them: `AC1: <status> — <evidence>` and so on, one line per class from AC1 to AC10 in this order, where `<status>` is `finding F<n>` (several: `finding F<n>, F<m>`), `checked`, `n/a` or `gap`, and `<evidence>` (at least 12 characters) names the plan section you checked or the reason; or, only when every row of the plan's table is `no`, the single line `AC1-AC10: n/a — <reason>`. Then exactly `VERDICT: APPROVED` or `VERDICT: REVISE` as the last line, the only line of the reply that starts with `VERDICT:`. `VERDICT: APPROVED` only when there is no finding and no `gap`.",
])

# The plan-review system prompt of the attack-class mode: findings are headed `F<n>
# [SEVERITY]` there, so the legacy "number your findings" instruction is replaced.
AC_PLAN_SYSTEM_PROMPT = (
    "You are an adversarial reviewer for an implementation plan. Be skeptical "
    "and specific — your job is to find what breaks, not to be agreeable. "
    "Identify concrete flaws: security holes, race conditions, missing edge "
    "cases, schema conflicts, wrong assumptions, observability gaps, simpler "
    "alternatives. Anchor each finding to a section or line of the plan and "
    "state what concretely goes wrong if the plan ships as-is, plus a one-line "
    "fix. You only see the text you are given — if a claim cannot be verified "
    "from the plan itself, flag it as unverified rather than assuming it holds. "
    "Do NOT reproduce, re-list or line-number the material you were given — "
    "cite it by section and move on; your output budget is for findings.\n\n"
    + PLAN_ATTACK_QUESTIONS
)


# --- attack-class coverage (plan T29a, B.4-B.6) --------------------------------------
#
# The checker proves FORM, not truth: every class is answered, the answer and the
# verdict do not contradict each other. Pure function -- only `re`, no file, network or
# process access. The answer is untrusted model output (AC6 of the plan itself): any
# input yields a Coverage, never an exception.

AC_COUNT = 10
AC_EVIDENCE_MIN = 12
AC_TEST_MIN = 40
# One whitespace character on each side, searched once: `\s+...\s+` with a lazy status
# group retried the separator across every position of a long whitespace run.
_AC_SEP = re.compile(r"\s(?:\u2014|-)\s")
_AC_PREFIX = re.compile(r"^AC([1-9]|10):\s")
# Row SYNTAX above the block (`AC<digits>:` or `AC<n>-AC<m>:`), not just a class name:
# report prose such as `AC3 is covered below` is not an extra row.
_AC_ROW = re.compile(r"^AC\d+(?:-AC\d+)?:")
_AC_SHORT = re.compile(r"^AC1-AC10:\s+n/a\s(?:—|-)\s(.*)$")
_AC_STATUS = re.compile(r"^(?:(checked|n/a|gap)|finding\s+(F\d+(?:\s*,\s*F\d+)*))$")
_HEAD = re.compile(r"^[ \t>#*_-]*(F\d+)\s*\[(CRITICAL|HIGH|MEDIUM|LOW)\]", re.MULTILINE)
_VERDICT_DECOR = r"[\s*_`>#-]*"
# `Checked: <items>, n/a: <items>` is split at the FIRST `,<ws>n/a:` in one search; a
# single regex with a nested quantifier was quadratic when the delimiter was missing.
_CHECKED_PREFIX = "Checked:"
_CHECKED_DELIM = re.compile(r",\s*n/a:")
_TABLE_HEADING = re.compile(r"^ {0,3}##[ \t]+Network surface and attack classes\s*$")
_VERIFICATION_HEADING = re.compile(r"^ {0,3}##[ \t]+Verification\s*$")
_ANY_HEADING = re.compile(r"^ {0,3}#{1,2}(?:[ \t]|$)")
# Indentation, marker, content: `-`, `*`, `+` or an ordered marker of at most 9 digits.
_LIST_ITEM = re.compile(r"^( *)(\d{1,9}[.)]|[-*+])( +)(\S.*)$")
_TABLE_COLUMNS = ("class", "applies?", "where in this plan / why not", "required test")
_DELIMITER_CELL = re.compile(r"^:?-{3,}:?$")
_ANY_DELIMITER_CELL = re.compile(r"^:?-+:?$")  # GFM: any table, for counting only
_CELL_SPLIT = re.compile(r"(?<!\\)\|")  # `\|` is a literal pipe inside a cell


def _nl(text):
    """One newline convention for every parser: CRLF and bare CR become LF."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _ac_line(line):
    """(class number, status, evidence) of `AC<n>: <status> - <evidence>`, else None."""
    m = _AC_PREFIX.match(line)
    if not m:
        return None
    rest = line[m.end():]
    sep = _AC_SEP.search(rest)
    if not sep:
        return None
    return int(m.group(1)), rest[:sep.start()].strip(), rest[sep.end():].strip()


def _checked_line(line):
    """(items, n/a items) of `Checked: <items>, n/a: <items>`, else None. The items run
    to the FIRST `,<ws>n/a:`; one linear search, no backtracking over whitespace runs."""
    if not line.startswith(_CHECKED_PREFIX):
        return None
    rest = line[len(_CHECKED_PREFIX):]
    m = _CHECKED_DELIM.search(rest)
    if not m:
        return None
    return rest[:m.start()].strip(), rest[m.end():].strip()


def _alnum(text):
    """The letters and digits of `text` in any script (str.isalnum): evidence written
    entirely in Cyrillic or CJK is evidence, punctuation alone is not."""
    return "".join(c for c in text if c.isalnum())


class Coverage:
    """Result of attack_class_coverage: `complete`, the named `reasons` and the verdict
    read from exactly this answer (`SAFE|UNSAFE`, `APPROVED|REVISE` or `NONE`)."""

    def __init__(self, complete, reasons, result, heads):
        self.complete = complete
        self.reasons = reasons
        self.result = result
        self.heads = heads  # [(id, severity)] of every finding head in the answer

    def __repr__(self):
        return f"Coverage(complete={self.complete}, result={self.result}, reasons={self.reasons})"


def _ascii(text, limit=120):
    text = "".join(c if 32 <= ord(c) < 127 else "?" for c in str(text))
    return text if len(text) <= limit else text[:limit] + "..."


def _verdict_re(name):
    # Case-sensitive: the closing line is `EXPOSURE: SAFE`, not `exposure: safe`. Lines
    # that only resemble it are still counted (any_rx below, case-insensitive).
    return re.compile(rf"^{_VERDICT_DECOR}{name}:\s*([A-Z]+)[\s*_`.!]*$")


# An opening or closing reasoning tag. Case-insensitive on purpose: a tag the stripper
# does not remove stays visible, and splitting at it as well only ever finds MORE heads.
_THINK_TAG = re.compile(r"</?think\s*>", re.IGNORECASE)


def _regions(text):
    """`text` with every reasoning tag turned into a line break: the text before, inside
    and after a `<think>` span (closed or not) is its own region, each starting on a line
    of its own. A head or verdict written directly after `<think>` or `</think>` is then
    at a line start like any other (gate finding SECURITY-1)."""
    return _THINK_TAG.sub("\n", _nl(text))


def finding_heads(answer):
    """Every `F<n> [SEVERITY]` head in the answer, in order -- under the same newline
    convention as the closing block, so a bare-CR answer hides no head, and with every
    reasoning span as a region of its own, so `<think>F1 [HIGH] ...` hides none either."""
    return [(m.group(1), m.group(2)) for m in _HEAD.finditer(_regions(answer))]


def unsafe_signal(answer):
    """True when the answer anywhere says `EXPOSURE: UNSAFE` or heads a CRITICAL/HIGH
    finding -- the signal a format rerun must never be allowed to replace. Deliberately
    looser than the verdict grammar: a buried `**EXPOSURE: UNSAFE** because ...` counts."""
    if re.search(r"EXPOSURE:[\s*_`]*UNSAFE", answer, re.IGNORECASE):
        return True
    return any(sev in ("CRITICAL", "HIGH") for _id, sev in finding_heads(answer))


def _evidence_ok(evidence):
    words = _alnum(evidence)
    return len(evidence.strip()) >= AC_EVIDENCE_MIN and words != "" and words.lower() != "none"


def _indent(line):
    """Leading indentation in columns, a tab counting to the next multiple of 4."""
    col = 0
    for ch in line:
        if ch == " ":
            col += 1
        elif ch == "\t":
            col += 4 - col % 4
        else:
            break
    return col


# CommonMark HTML block type 1 (raw text): opened by `<pre`, `<script`, `<style` or
# `<textarea` followed by whitespace, `>` or the line end; closed by the first line that
# carries any of the four closing tags. Case-insensitive, as in CommonMark.
_HTML_LITERAL_OPEN = re.compile(r"^<(?:pre|script|style|textarea)(?:[ \t>]|$)", re.IGNORECASE)
_HTML_LITERAL_CLOSE = re.compile(r"</(?:pre|script|style|textarea)>", re.IGNORECASE)
# CommonMark HTML block type 6: `<` or `</` and a block tag name, then whitespace, `>`,
# `/>` or the line end; the block runs to the next blank line (gate N2 SECURITY-1).
_HTML_BLOCK_OPEN = re.compile(
    r"^</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col"
    r"|colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form"
    r"|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu"
    r"|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|table"
    r"|tbody|td|tfoot|th|thead|title|tr|track|ul)(?:[ \t>]|/>|$)", re.IGNORECASE)
# What the opening line of a type-6 block becomes: not blank, so that directly below a
# table it is still a body row and refused (fail closed, as before), but nothing that
# could read as a heading, a table line or a list item.
_HTML_BLOCK_MARK = "<html block>"


def _visible_lines(text):
    """The plan's lines with fenced code blocks, HTML comments and raw HTML literal blocks
    (`<pre>`, `<script>`, `<style>`, `<textarea>`; gate recheck-1 SECURITY-2) blanked out:
    a heading, table or test item shown as an example is not the plan's own. A blanked
    line ends a table like a blank line does. A fence closes only on
    a line of the SAME character, at least as long, with nothing after it (CommonMark):
    ```` is not closed by ```, and ``` is not closed by ```python or ~~~.

    HTML blocks of type 6 (`<div>`, `</table>`, `<details>` ...; gate N2 SECURITY-1) are
    raw HTML up to the next blank line: their lines are blanked, the opening line becomes
    _HTML_BLOCK_MARK, which ends nothing and is refused as a row directly below a table."""
    out, fence, comment, literal, block = [], None, False, False, False
    for line in _nl(text).split("\n"):
        s = line.strip()
        if block:
            block = bool(s)
            out.append("")
        elif literal:
            literal = not _HTML_LITERAL_CLOSE.search(s)
            out.append("")
        elif comment:
            comment = "-->" not in s
            out.append("")
        elif fence:
            if s and s[0] == fence[0] and len(s) >= len(fence) and set(s) == {fence[0]}:
                fence = None
            out.append("")
        elif s.startswith(("```", "~~~")) and not (
                s[0] == "`" and "`" in s.lstrip("`")):
            # Any indentation opens a fence here (also inside list items). The info
            # string of a ``` fence holds no backtick, else it is inline code (CommonMark).
            fence = s[:len(s) - len(s.lstrip(s[0]))]
            out.append("")
        elif s.startswith("<!--"):
            comment = "-->" not in s[4:]
            out.append("")
        elif _HTML_LITERAL_OPEN.match(s) and _indent(line) < 4:
            # CommonMark HTML block type 1: raw text up to the line carrying a closing
            # tag -- headings and tables in it are an example, not the plan's own. A block
            # never closed hides the rest of the plan (fail closed: the plan is refused).
            # Indented 4 columns or more, the line is indented code, not an HTML block.
            literal = not _HTML_LITERAL_CLOSE.search(s)
            out.append("")
        elif _HTML_BLOCK_OPEN.match(s) and _indent(line) < 4:
            # Type 6: may interrupt a paragraph, ends at the next blank line only.
            block = True
            out.append(_HTML_BLOCK_MARK)
        else:
            out.append(line)
    return out


def _section(text, heading_re):
    """The body of every visible section whose heading matches, up to the next visible
    `#`/`##` heading. One pass over the lines: linear in the plan's size."""
    out, current = [], None
    for line in _visible_lines(text):
        if _ANY_HEADING.match(line):
            if current is not None:
                out.append("\n".join(current))
            current = [] if heading_re.match(line) else None
        elif current is not None:
            current.append(line)
    if current is not None:
        out.append("\n".join(current))
    return out


def _cells(line):
    """The cells of one table row, split at unescaped pipes (GFM: `\\|` is a literal)."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    return [c.strip() for c in _CELL_SPLIT.split(s)]


def _has_pipe(line):
    return _CELL_SPLIT.search(line) is not None


def _is_delimiter_row(line):
    """A GFM delimiter row of ANY table (`---|---`, `|:-|-:|`), used to count tables."""
    if _indent(line) > 3 or not _has_pipe(line) or "-" not in line:
        return False
    return all(_ANY_DELIMITER_CELL.match(c) for c in _cells(line))


# A line that opens another block and so ends a GFM table (cmark-gfm closes the table
# when a block quote, ATX heading, fence, thematic break or list item starts). Anything
# else after the table is a body row, a line WITHOUT a pipe included (one cell). An HTML
# line is deliberately not listed: where unsure, the line counts as a row and is checked.
# Only a raw literal block (`<pre>` etc.) ends the table, because _visible_lines blanks it;
# a type-6 block (`<div>` ...) leaves its _HTML_BLOCK_MARK, a refused row (gate N2 SECURITY-1).
_BLOCK_START = re.compile(
    r"^ {0,3}(?:>|#{1,6}(?:[ \t]|$)|`{3,}|~{3,}"
    r"|(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$"
    r"|[-+*](?:[ \t]|$)|\d{1,9}[.)](?:[ \t]|$))")


def _table_blocks(body, opens, continues=None):
    """Runs of table lines in a section body. A run starts where `opens(lines, i)` holds
    and continues over the following lines for which `continues(line)` holds -- by default
    GFM: every line that does not start another block (gate finding SECURITY-3: a body
    row without a pipe is still a row). A blank line or a line indented by four columns
    or more (indented code) ends it."""
    if continues is None:
        def continues(line):
            return not _BLOCK_START.match(line)
    lines = body.split("\n")
    tables, current = [], None
    for i, line in enumerate(lines):
        if not line.strip() or _indent(line) > 3:
            current = None
        elif current is not None and continues(line):
            current.append(line)
        elif opens(lines, i):
            current = [line]
            tables.append(current)
        else:
            current = None
    return tables


def _tables(body):
    """Every GFM table in a section body, as lists of lines: a header line with a pipe
    directly above a delimiter row with the same number of cells (leading pipes or not).
    A pipe-prefixed line without that delimiter row is paragraph text, not a table."""
    def opens(lines, i):
        return (_has_pipe(lines[i]) and i + 1 < len(lines) and _is_delimiter_row(lines[i + 1])
                and len(_cells(lines[i])) == len(_cells(lines[i + 1])))
    return _table_blocks(body, opens)


def _table_candidates(body):
    """Pipe-prefixed runs, for the diagnosis only: when a section holds no real table,
    a lone candidate is checked as the plan table so the refusal names what it lacks
    (header, delimiter row). It never makes a plan acceptable."""
    return _table_blocks(body, lambda lines, i: lines[i].strip().startswith("|"), _has_pipe)


def plan_table(plan_text):
    """Parse the plan's `## Network surface and attack classes` table.

    Returns (rows, reasons): rows maps class number -> applies (`yes`/`no`); reasons
    names every formal defect. Exactly one heading, exactly one table under it, ten
    rows AC1..AC10 once each, `applies?` exactly yes/no, a non-empty reason column."""
    reasons, rows = [], {}
    sections = _section(plan_text, _TABLE_HEADING)
    if len(sections) != 1:
        return rows, [f"plan: expected exactly one '## Network surface and attack classes' "
                      f"section, found {len(sections)}"]
    tables = _tables(sections[0])
    if not tables:
        # No header+delimiter pair: diagnose a lone pipe-prefixed run. It fails the
        # header or delimiter check below, because a real table would have been found.
        candidates = _table_candidates(sections[0])
        if len(candidates) == 1:
            tables = candidates
    if len(tables) != 1:
        return rows, [f"plan: expected exactly one table under the network-surface heading, "
                      f"found {len(tables)}"]
    table = tables[0]
    header = [c.lower() for c in _cells(table[0])]
    if tuple(header) != _TABLE_COLUMNS:
        return rows, ["plan: the network-surface table has no header row '| "
                      + " | ".join(_TABLE_COLUMNS) + " |'"]
    if len(table) < 2 or len(_cells(table[1])) != len(_TABLE_COLUMNS) or \
            not all(_DELIMITER_CELL.match(c) for c in _cells(table[1])):
        return rows, ["plan: the network-surface table header has no delimiter row "
                      "'|---|---|---|---|' directly below it"]
    for line in table[2:]:
        cells = _cells(line)
        m = re.match(r"^AC([1-9]|10)$", cells[0]) if cells else None
        if not m:
            reasons.append(f"plan: unexpected table row {_ascii(cells[0] if cells else line, 40)!r}")
            continue
        n = int(m.group(1))
        if not 1 <= n <= AC_COUNT:
            reasons.append(f"plan: unknown class AC{n} in the table")
            continue
        if n in rows:
            reasons.append(f"plan: AC{n} appears twice in the table")
            continue
        if len(cells) != len(_TABLE_COLUMNS):
            reasons.append(f"plan: AC{n} row has {len(cells)} columns, expected 4")
            rows[n] = "bad"
            continue
        applies = cells[1]
        if applies not in ("yes", "no"):
            reasons.append(f"plan: AC{n} applies? is {_ascii(applies, 20)!r}, expected yes or no")
            rows[n] = "bad"
            continue
        if cells[2] in ("", "-", "\u2013", "\u2014"):
            reasons.append(f"plan: AC{n} has no 'where / why not' entry")
        rows[n] = applies
    missing = [n for n in range(1, AC_COUNT + 1) if n not in rows]
    if missing:
        reasons.append("plan: table rows missing for " + ", ".join(f"AC{n}" for n in missing))
    return rows, reasons


def verification_tests(plan_text):
    """Class numbers that own a list item in `## Verification` beginning with `[AC<n>]`
    and carrying at least AC_TEST_MIN characters of text after the tag. An item runs over
    its INDENTED continuation lines only; unindented prose below it is not part of it.

    A marker counts only where Markdown makes it a list item: indented at most three
    columns beyond the content column of the open list (outside a list: beyond column
    0). Deeper lines are indented code -- an example, not a test. The tag is canonical:
    `[AC8]`, never `[AC08]`."""
    owned = set()
    for body in _section(plan_text, _VERIFICATION_HEADING):
        items, current, base = [], None, None
        for line in body.split("\n"):
            ex = line.expandtabs(4)
            m = _LIST_ITEM.match(ex)
            if m and len(m.group(1)) <= (base or 0) + 3:
                spaces = len(m.group(3))
                base = len(m.group(1)) + len(m.group(2)) + (spaces if spaces <= 4 else 1)
                current = [m.group(4)]
                items.append(current)
            elif not ex.strip():
                current = None  # a blank line ends the item's text, not the list
            elif ex[:1] == " ":
                if current is not None:
                    current.append(ex.strip())
            else:
                current, base = None, None  # unindented prose closes the list
        for item in items:
            text = " ".join(item)
            t = re.match(r"^\[AC([1-9]|10)\]\s*(.*)$", text)
            if t and len(t.group(2).strip()) >= AC_TEST_MIN:
                owned.add(int(t.group(1)))
    return owned


def attack_class_coverage(answer, mode, plan_text=None):
    """Check the closing block of one reviewer answer (plan T29a, B.5).

    `mode` is "exposure" or "plan"; plan mode requires `plan_text` (the bytes the
    prompt was built from). Returns a Coverage; never raises on hostile input."""
    reasons = []
    if mode not in ("exposure", "plan"):
        return Coverage(False, [f"unknown mode {_ascii(mode, 20)!r}"], "NONE", [])
    if not isinstance(answer, str):
        return Coverage(False, ["answer is not text"], "NONE", [])
    verdict_name = "EXPOSURE" if mode == "exposure" else "VERDICT"
    allowed = ("SAFE", "UNSAFE") if mode == "exposure" else ("APPROVED", "REVISE")
    answer = _nl(answer)  # one convention for the block, the heads and the verdict
    lines = [ln.rstrip() for ln in answer.split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    heads = finding_heads(answer)

    # Exactly one verdict line in the whole answer, and it is the last line. Uniqueness is
    # counted over the reasoning regions (the same boundaries as the heads and the
    # adapter's raw count): `<think>VERDICT: REVISE</think>` is a verdict line here too
    # (gate recheck-1 SECURITY-1). The closing verdict must still own the last PHYSICAL line.
    vrx = _verdict_re(verdict_name)
    any_rx = re.compile(rf"^{_VERDICT_DECOR}{verdict_name}:", re.IGNORECASE)
    verdict_idx = [i for i, ln in enumerate(lines) if any_rx.match(ln.strip())]
    region_count = _verdict_line_count(answer, mode)
    result = "NONE"
    if region_count != 1:
        reasons.append(f"expected exactly one {verdict_name}: line, found {region_count}")
    elif len(verdict_idx) != 1:
        reasons.append(f"the {verdict_name}: line does not stand on a line of its own")
    elif verdict_idx[0] != len(lines) - 1:
        reasons.append(f"the {verdict_name}: line is not the last line")
    elif not vrx.match(lines[-1].strip()):
        reasons.append(f"the {verdict_name}: line is not exactly '{verdict_name}: <VALUE>' "
                       f"in capitals")
    else:
        value = vrx.match(lines[-1].strip()).group(1).upper()
        if value in allowed:
            result = value
        else:
            reasons.append(f"{verdict_name}: value {_ascii(value, 20)!r} is not allowed")

    # Duplicate finding ids, wherever they stand.
    seen, dup = set(), set()
    for fid, _sev in heads:
        (dup if fid in seen else seen).add(fid)
    if dup:
        reasons.append("duplicate finding id(s): " + ", ".join(sorted(dup)))
    head_sev = dict(heads)

    # The block: contiguous lines directly above the verdict line.
    end = len(lines) - 1 if lines else 0
    checked_line = None
    if mode == "exposure":
        checked_line = _checked_line(lines[end - 1].strip()) if end >= 1 else None
        if checked_line is not None:
            end -= 1
        else:
            reasons.append("the 'Checked: <items>, n/a: <items>' line (both fields) is missing "
                           "directly above the verdict")
    statuses = {}
    short_form = None
    if mode == "plan" and end >= 1 and _AC_SHORT.match(lines[end - 1].strip()):
        short_form = _AC_SHORT.match(lines[end - 1].strip()).group(1)
        if not _evidence_ok(short_form):
            reasons.append("AC1-AC10: n/a carries no reason of at least 12 characters")
        if end >= 2 and _AC_ROW.match(lines[end - 2].strip()):
            reasons.append("an extra class line stands above 'AC1-AC10: n/a'")
    else:
        start = end - AC_COUNT
        block = lines[start:end] if start >= 0 else []
        if len(block) != AC_COUNT or any(not ln.strip() for ln in block):
            reasons.append("the AC1..AC10 block is missing or not directly above the closing lines")
        else:
            if start >= 1 and _AC_ROW.match(lines[start - 1].strip()):
                reasons.append("an extra class line stands directly above the AC1..AC10 block")
            for pos, line in enumerate(block, 1):
                parsed = _ac_line(line.strip())
                if not parsed:
                    reasons.append(f"line {pos} of the block is not 'AC<n>: <status> - <evidence>'")
                    continue
                n, status, evidence = parsed
                if n != pos:
                    reasons.append(f"AC{n} stands at position {pos} (missing, doubled or out of order)")
                    continue
                sm = _AC_STATUS.match(status)
                if not sm or (sm.group(1) == "gap" and mode != "plan"):
                    reasons.append(f"AC{n}: status {_ascii(status, 30)!r} is not allowed")
                    continue
                if not _evidence_ok(evidence):
                    reasons.append(f"AC{n}: evidence too short or empty")
                kind = sm.group(1) or "finding"
                statuses[n] = kind
                if kind == "finding":
                    for fid in re.findall(r"F\d+", sm.group(2)):
                        if fid not in head_sev:
                            reasons.append(f"AC{n}: finding {fid} has no head '{fid} [SEVERITY]'")
                        elif mode == "exposure" and result == "SAFE" and \
                                head_sev[fid] in ("CRITICAL", "HIGH"):
                            reasons.append(f"AC{n}: EXPOSURE: SAFE with a {head_sev[fid]} finding {fid}")

    if mode == "exposure":
        if result == "SAFE" and any(sev in ("CRITICAL", "HIGH") for _f, sev in heads):
            reasons.append("EXPOSURE: SAFE together with a CRITICAL/HIGH finding head")
        if result == "SAFE" and not heads and checked_line is not None:
            if _alnum(checked_line[0]).lower() in ("", "none"):
                reasons.append("EXPOSURE: SAFE with no finding and an empty Checked: list")
    else:
        if plan_text is None:
            reasons.append("plan mode requires the plan text the prompt was built from")
        else:
            rows, table_reasons = plan_table(plan_text)
            reasons.extend(table_reasons)
            tests = verification_tests(plan_text)
            yes = sorted(n for n, a in rows.items() if a == "yes")
            if short_form is not None and yes:
                reasons.append("AC1-AC10: n/a used although the plan marks "
                               + ", ".join(f"AC{n}" for n in yes) + " as yes")
            for n in yes:
                if statuses.get(n) == "n/a":
                    reasons.append(f"AC{n}: n/a although the plan marks it yes")
                if n not in tests:
                    reasons.append(f"AC{n} is yes but '## Verification' has no item starting "
                                   f"with [AC{n}] (at least {AC_TEST_MIN} characters)")
        if result == "APPROVED":
            if "gap" in statuses.values():
                reasons.append("VERDICT: APPROVED together with a gap")
            if heads:
                reasons.append("VERDICT: APPROVED together with finding head(s): "
                               + ", ".join(f for f, _s in heads[:5]))
    return Coverage(not reasons, reasons, result, heads)


# One fixed table per mode, shared by attack_classes.py (CLI and skills) and the
# adapter's own attack-class modes: (decision, exit code). Plan T29a, B.6.
DECISIONS = ("accept", "revise", "rerun", "unsafe", "no-review")


def coverage_decision(mode, coverage, answer, attempt=1):
    """(DECISION, checker exit) for one checked answer -- the table of plan B.6.

    exposure: any UNSAFE signal -> unsafe on every attempt, ahead of every other rule
    (exit 0 when complete, else 1); otherwise complete and SAFE -> accept, and an
    incomplete block WITHOUT an UNSAFE signal -> rerun on attempt 1, no-review on
    attempt 2 (exit 1).
    plan: complete -> accept/revise by the verdict (exit 0); incomplete -> revise (1)."""
    exit_code = 0 if coverage.complete else 1
    if mode == "exposure":
        if unsafe_signal(answer):
            return "unsafe", exit_code
        if coverage.complete and coverage.result == "SAFE":
            return "accept", 0
        if coverage.complete:
            return "no-review", 1  # unreachable by construction; fail closed anyway
        return ("rerun" if attempt <= 1 else "no-review"), 1
    if mode == "plan":
        if coverage.complete and coverage.result == "APPROVED":
            return "accept", 0
        if coverage.complete:
            return "revise", 0
        return "revise", 1
    return "no-review", 2


# Reviewer profiles: ONE source, the user's own file (plan 2026-12-02, B.1). The `.env`
# of the working directory used to be loaded into os.environ, so the repo under review
# could name the endpoint that received the plan, the log and a key. It is not opened
# any more, and profile variables in the process environment no longer count either.
PROFILE_FILE_RELATIVE = ".claudex/fallback.env"
PROFILE_FILE_SHOWN = "~/.claudex/fallback.env"
POLICY_FILE_MAX_BYTES = 64 * 1024
_PROFILE_KEY_RE = re.compile(
    r"CLAUDEX_REVIEWERS|CLAUDEX_REVIEWER_[A-Z0-9_]+?_(?:BASE_URL|MODEL|TEMPERATURE|MAX_TOKENS|"
    r"TIMEOUT|AUTOLOAD|CONTEXT|API_KEY_ENV|API_KEY|LOCAL_ONLY)")
_PROFILES = None  # {key: value} from the user file; loaded once per process
# The checked --review-root (plan H.4): the working directory, alias-free, set once per
# process by _main / stage-plan. Policy chain, read roots and write roots derive from it.
_REVIEW_ROOT = None


def _read_policy_file(base, relative):
    """Text of `base/relative`, or None when it -- or a directory on the way -- is absent.

    The bounded reader of plan B.4, shared by every policy file. It walks from `base`
    component by component with _open_confined(): no component may be a link, a
    junction or another reparse point, and a redirection is refused before its target
    is touched. The leaf must be a regular file (no FIFO, no device), is opened
    O_NOFOLLOW|O_NONBLOCK where the platform has them, and the open handle must be the
    file that was checked (st_dev/st_ino). At most POLICY_FILE_MAX_BYTES, strict UTF-8
    (a leading BOM is tolerated). Every refusal is an InputRefused that names the path
    and the reason -- never a byte of the content. Absence counts only while the file is
    still being looked for: an open that fails after the leaf passed its check (the file
    removed in between included) is a refusal, so a found narrowing cannot drop out."""
    parts = tuple(p for p in str(relative).replace("\\", "/").split("/") if p)
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"_read_policy_file: bad relative path {relative!r}")
    # The base is trusted (the user's home): canonicalize it, so a home reached through
    # a link is not mistaken for a planted redirection below it.
    root = Path(os.path.realpath(str(base)))
    shown = root.joinpath(*parts)
    label = "policy file"
    try:
        fd, st = _open_confined(root, parts, label, shown, max_bytes=POLICY_FILE_MAX_BYTES)
    except InputRefused as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            return None
        raise
    chunks, total = [], 0
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise InputRefused(f"{label}: {shown} changed between the check and the read; refusing.")
        while total <= POLICY_FILE_MAX_BYTES:
            chunk = os.read(fd, POLICY_FILE_MAX_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        raise InputRefused(f"{label}: cannot read {shown}: {exc.strerror or type(exc).__name__}") from exc
    finally:
        os.close(fd)
    if total > POLICY_FILE_MAX_BYTES:
        raise InputRefused(f"{label}: {shown} is over the {POLICY_FILE_MAX_BYTES}-byte ceiling; "
                           "refusing.")
    try:
        return b"".join(chunks).decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputRefused(f"{label}: {shown} is not valid UTF-8 (at byte {exc.start}); "
                           "refusing.") from None


def _note(message):
    sys.stderr.write("NOTE: " + _ascii(message, 400) + "\n")


def _load_profiles():
    """{key: value} of the accepted profile lines of ~/.claudex/fallback.env.

    Only CLAUDEX_REVIEWERS and CLAUDEX_REVIEWER_<NAME>_<FIELD> are taken; any other line
    is skipped with a NOTE that names line number and key, never the value. Nothing goes
    into os.environ. Raises InputRefused when the file exists but cannot be read safely."""
    ignored = [k for k in os.environ
               if k.upper() == "CLAUDEX_REVIEWERS" or k.upper().startswith("CLAUDEX_REVIEWER_")]
    if ignored:
        _note(f"{len(ignored)} reviewer profile variable(s) in the process environment "
              f"(CLAUDEX_REVIEWERS / CLAUDEX_REVIEWER_*) ignored; reviewer profiles come "
              f"from {PROFILE_FILE_SHOWN}")
    text = _read_policy_file(Path.home(), PROFILE_FILE_RELATIVE)
    store, seen = {}, {}
    if text is None:
        return store
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            _note(f"{PROFILE_FILE_SHOWN} line {number}: not KEY=VALUE, skipped")
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not _PROFILE_KEY_RE.fullmatch(key):
            _note(f"{PROFILE_FILE_SHOWN} line {number}: {_ascii(key, 60)} is not a reviewer "
                  "profile key, skipped (a key value belongs in the process environment, "
                  "named by CLAUDEX_REVIEWER_<NAME>_API_KEY_ENV)")
            continue
        if key in seen:
            _note(f"{PROFILE_FILE_SHOWN} line {number}: {key} repeats line {seen[key]}; "
                  "the later line wins")
        seen[key] = number
        store[key] = value.strip().strip('"').strip("'")
    return store


def _profile_store():
    global _PROFILES
    if _PROFILES is None:
        _PROFILES = _load_profiles()
    return _PROFILES


def _no_reviewers_hint():
    """The only place a working-directory `.env` is mentioned: it is not read."""
    if os.path.lexists(".env"):
        return f"\nNOTE: ./.env is no longer read; reviewer profiles live in {PROFILE_FILE_SHOWN}"
    return ""


def _flag(raw):
    return (raw or "").strip().lower() in ("1", "true", "yes", "on")


def reviewer_names():
    store = _profile_store()
    names = [n.strip() for n in store.get("CLAUDEX_REVIEWERS", "").split(",") if n.strip()]
    if names:
        return names
    # No explicit order: derive from any configured profile blocks.
    found = set()
    for key in store:
        m = re.match(r"CLAUDEX_REVIEWER_([A-Z0-9_]+)_BASE_URL$", key)
        if m:
            found.add(m.group(1).lower())
    return sorted(found)


def profile(name):
    prefix = "CLAUDEX_REVIEWER_" + re.sub(r"[^A-Za-z0-9]", "_", name).upper() + "_"
    store = _profile_store()

    def get(suffix, default=None):
        return store.get(prefix + suffix, default)

    base_url = get("BASE_URL")
    model = get("MODEL")
    if not base_url or not model:
        raise SystemExit(
            f"Reviewer '{name}' is not configured: set {prefix}BASE_URL and "
            f"{prefix}MODEL in {PROFILE_FILE_SHOWN}. See .env.example.")
    # B.9: scheme, host, port and path only. User info would put a credential into a
    # file and into every message that shows the URL; a query or fragment has no
    # business in an API base either. The message never repeats the URL.
    try:
        parts = urlsplit(base_url)
    except ValueError:
        raise SystemExit(f"Reviewer '{name}': {prefix}BASE_URL is not a valid URL.") from None
    if "@" in parts.netloc or parts.query or parts.fragment or "?" in base_url or "#" in base_url:
        raise SystemExit(
            f"Reviewer '{name}': {prefix}BASE_URL carries user info, a query or a fragment. "
            f"Give only scheme, host, port and path; a key goes in the variable named by "
            f"{prefix}API_KEY_ENV.")
    api_key = get("API_KEY")
    key_env = get("API_KEY_ENV")
    if api_key:
        # Was a warning until 2026-08-28. A warning nobody reads is not
        # enforcement, and the key sits in a file the whole time it is ignored.
        raise SystemExit(
            f"Reviewer '{name}': {prefix}API_KEY holds the key inline. Use "
            f"{prefix}API_KEY_ENV=<VARNAME> instead and let your secret manager "
            "inject that variable, so the key never sits in a file.")
    if not api_key and key_env:
        api_key = os.environ.get(key_env)
        if not api_key:
            raise SystemExit(
                f"Reviewer '{name}': {prefix}API_KEY_ENV points at '{key_env}' "
                "but that variable is empty. Refusing to call without the key.")
    base_url = base_url.rstrip("/")
    try:
        check_egress(base_url, review_root=_REVIEW_ROOT)
    except (EgressDenied, AllowlistUnreadable) as exc:
        raise SystemExit(f"Reviewer '{name}': {exc}") from exc

    def num(suffix, default, cast):
        raw = get(suffix, default)
        try:
            return cast(raw)
        except (TypeError, ValueError):
            raise SystemExit(
                f"Reviewer '{name}': {prefix}{suffix}='{raw}' is not a number.") from None

    return {
        "name": name,
        "base_url": base_url,
        "model": model,
        "api_key": api_key,
        "temperature": num("TEMPERATURE", "0.7", float),
        "max_tokens": num("MAX_TOKENS", "8192", int),
        "timeout": num("TIMEOUT", "1800", int),
        # Opt-in, local endpoints only: ask the runtime to load the model first.
        "autoload": _flag(get("AUTOLOAD")),
        "context": num("CONTEXT", "32768", int),
        # The user's own statement that this endpoint forwards nothing (plan B.11). Only
        # read here; what it may switch off is decided where the scan runs. Exactly "1"
        # (plan B.11): true/yes/on -- AUTOLOAD's truth values -- do not waive the scan
        # (inspection R1 finding 9).
        "local_only": (get("LOCAL_ONLY") or "").strip() == "1",
    }


def auth_headers(p):
    headers = {"Content-Type": "application/json"}
    if p["api_key"]:
        headers["Authorization"] = "Bearer " + p["api_key"]
        if "anthropic" in (urlsplit(p["base_url"]).hostname or ""):
            # Anthropic also accepts its native header form; sending both is
            # harmless on the compatibility endpoint and required on native ones.
            headers["x-api-key"] = p["api_key"]
            headers["anthropic-version"] = "2023-06-01"
    return headers


# Names that MAY be loopback -- membership here is a shortcut, not the proof.
# The proof is _resolves_to_loopback(), which asks the resolver.
#
# `host.docker.internal` is gone from this set. It is an ordinary DNS name: on
# Docker Desktop it points at the host ACROSS A BRIDGE, and elsewhere it resolves
# to whatever the resolver says -- so trusting the spelling let the plan travel in
# the clear to somewhere that was not this machine (audit 2026-08-30, HIGH). The
# first fix kept the name and verified it by resolution, which was still wrong in
# one place: _opener() keyed its proxy bypass on membership here rather than on
# the verified answer, so that name got its proxy stripped while not being local
# at all (CodeRabbit, 2026-08-30). Anyone who really needs it names it in the
# allowlist, like any other remote host.
#
# The same objection applies to `localhost` in a tampered hosts file, which is why
# even these three are verified rather than trusted. Use _is_loopback_host().
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# Ceilings for the local-runtime CLI. Neither call had one until 2026-08-30, so a
# hung `lms` blocked the entire chain past every configured reviewer timeout.
LMS_TIMEOUT = 30
LMS_LOAD_TIMEOUT = 600

# Plan B.8: the legacy rubber-stamp floor. CLAUDEX_FALLBACK_MIN_FINDINGS and
# --min-findings can raise it, nothing lowers it.
MIN_FINDINGS_FLOOR = 3

# Plan B.11: the secret scan over everything a request carries. The rules are the
# plugin's own, next to THIS file -- never a repository .gitleaks.toml or .gitleaksignore.
# Same flags and the same reading of exit code and report as `attack_classes.py
# scan-verdict`; copied, not imported, because the adapter runs with `-I`.
_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
GITLEAKS_CONFIG = _PLUGIN_ROOT / "config" / "gitleaks.toml"
GITLEAKS_IGNORE = _PLUGIN_ROOT / "config" / "gitleaksignore.empty"
SCAN_EXIT = 99
SCAN_TIMEOUT = 300

# The only /models failures that mean "this compat layer has no such route"
# rather than "this provider is broken".
COMPAT_TOLERATED_CODES = frozenset({404, 405})

# The exact wording FALLBACK.md requires in every logged round heading. It names
# the limitation the reader has to see: this reviewer got the plan text and
# nothing else -- no repo, no tools.
FALLBACK_LABEL = "fallback — plan-text only, no repo access"
# The exposure pass sends more than plan text: the numbered exposed files, the
# deployment configuration and the diff. Its heading says so (gate-2 DOCS-2).
EXPOSURE_FALLBACK_LABEL = ("fallback — exposure input only (exposed files, deployment "
                           "config, diff), no repo access")

EGRESS_ALLOW_ENV = "CLAUDEX_EGRESS_ALLOW"
EGRESS_FILE_ENV = "CLAUDEX_EGRESS_ALLOWLIST"

# Plan 2026-12-02, B.2/B.3: remote hosts are RELEASED only by the user's own file.
# Everything else -- the two variables above and every config/allowed_egress.yaml from
# the review root up to the filesystem root -- only NARROWS that release. A repo file used
# to be the release itself, so the repo under review chose the plan's receiver.
USER_ALLOWLIST_RELATIVE = ".claudex/allowed_egress.yaml"
USER_ALLOWLIST_SHOWN = "~/.claudex/allowed_egress.yaml"
DEFAULT_ALLOWLIST_RELATIVE = "config/allowed_egress.yaml"
_ALLOWED_SCHEMES = ("http", "https")


class EgressDenied(Exception):
    """The destination is not allowed to receive the plan."""


class AllowlistUnreadable(Exception):
    """The allowlist was asked for but cannot be read.

    Deliberately distinct from EgressDenied and deliberately fatal: "I cannot
    tell whether this is allowed" must not degrade into "go ahead". A missing
    file, an unreadable file and a list the strict parser refuses all land here.
    """


def _repo_root(start=None):
    here = os.path.abspath(start or os.getcwd())
    while True:
        if os.path.exists(os.path.join(here, ".git")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent


class _ListProblem(ValueError):
    """One refusal of the allowlist parser: a problem text that never quotes the file."""


_ALLOWLIST_ROOT_KEYS = ("version", "hosts")
_ALLOWLIST_ENTRY_KEYS = ("host", "schemes", "why")
_ALLOWLIST_KEY_RE = re.compile(r"([a-z]+):(?: (.*))?\Z")
_ALLOWLIST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# Characters that open YAML syntax this format does not have when they start a plain
# value: tags, anchors, aliases, block scalars, flow collections, reserved indicators.
_PLAIN_FORBIDDEN_START = frozenset("!&*|>{}[]%@`#,")
# Plain words a YAML reader turns into null or a boolean: never a host here.
_YAML_NON_STRINGS = frozenset({"null", "~", "true", "false", "yes", "no", "on", "off", "y", "n"})


def _is_list_control(char):
    code = ord(char)
    return code < 32 or 0x7F <= code <= 0x9F or char in "  ﻿"


def _allowlist_key(fragment):
    """(key, raw value or None) of `key: value`; _ListProblem for anything else."""
    match = _ALLOWLIST_KEY_RE.match(fragment)
    if match is None:
        if fragment.startswith("<<"):
            raise _ListProblem("merge keys are not allowed")
        if fragment[:1] in ("'", '"'):
            raise _ListProblem("quoted keys are not allowed")
        if fragment[:1] == "?":
            raise _ListProblem("complex keys are not allowed")
        if fragment[:1] in ("{", "["):
            raise _ListProblem("flow collections are not allowed")
        if fragment[:1] in ("&", "*", "!"):
            raise _ListProblem("anchors, aliases and tags are not allowed")
        raise _ListProblem("expected 'key: value' with a lower-case key and a space after "
                           "the colon")
    raw = (match.group(2) or "").strip(" ")
    return match.group(1), (raw or None)


def _allowlist_scalar(raw):
    """(text, quoted) of one value: plain, or in '...'/"..." without escapes."""
    if raw[:1] in ("'", '"'):
        quote = raw[0]
        close = raw.find(quote, 1)
        if close < 0:
            raise _ListProblem("unterminated quote")
        if close != len(raw) - 1:
            raise _ListProblem("text after a closing quote (no escapes, no doubled quotes)")
        inner = raw[1:close]
        if quote == '"' and "\\" in inner:
            raise _ListProblem("escape sequences are not allowed")
        return inner, True
    if raw[0] in _PLAIN_FORBIDDEN_START:
        raise _ListProblem("tags, anchors, aliases, block scalars and flow collections "
                           "are not allowed")
    if raw[:2] in ("- ", "? ", ": ") or raw in ("-", "?", ":"):
        raise _ListProblem("a value must not start with an indicator")
    if " #" in raw:
        raise _ListProblem("inline comments are not allowed (put a comment on its own line)")
    if ": " in raw or raw.endswith(":"):
        raise _ListProblem("a colon followed by a space needs quotes")
    return raw, False


def _allowlist_host(raw):
    """The host of an entry, lower case; _ListProblem when it is no host name or address."""
    if raw is None:
        raise _ListProblem("'host' must not be empty")
    text, quoted = _allowlist_scalar(raw)
    if not quoted and text.lower() in _YAML_NON_STRINGS:
        raise _ListProblem("'host' must be a host name or an IP address")
    host = text.lower()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if (not host or len(host) > 253 or labels[-1].isdigit()
            or not all(_ALLOWLIST_LABEL_RE.match(label) for label in labels)):
        raise _ListProblem("'host' must be a host name or an IP address (no scheme, port, "
                           "path or whitespace)")
    return host


def _allowlist_schemes(raw):
    """The schemes of an entry from a one-line list literal like [http, https]."""
    problem = "'schemes' must be a non-empty one-line list of http/https, like [https]"
    if raw is None or not (raw.startswith("[") and raw.endswith("]")):
        raise _ListProblem(problem)
    inner = raw[1:-1]
    if any(c in inner for c in "[]{}"):
        raise _ListProblem("nested collections are not allowed")
    items = [item.strip(" ") for item in inner.split(",")]
    if not any(items) or not all(items):
        raise _ListProblem(problem)
    schemes = []
    for item in items:
        value, _quoted = _allowlist_scalar(item)
        if value not in _ALLOWED_SCHEMES:
            raise _ListProblem(problem)
        schemes.append(value)
    return schemes


def parse_allowlist(text, shown):
    """Validate an allowlist text and return {host: frozenset(schemes)}.

    Format (plan B.4) -- the root holds exactly `version` (the integer 1) and `hosts`
    (a non-empty list); each entry holds `host` (a non-empty string without whitespace,
    compared in lower case), optionally `schemes` (a non-empty list of http/https,
    default [https]) and optionally `why`:

        version: 1
        hosts:
          - host: 127.0.0.1
            schemes: [http, https]
            why: LM Studio, loopback only

    The parser is our own and stdlib-only (T37, U05b): the plugin starts the adapter
    with `python -I`, where a PyYAML from the user's site-packages is invisible. It
    reads exactly this form -- entries at two spaces, their keys at four, `schemes` as
    a one-line list literal, values plain or in '...'/"..." without escapes, blank
    lines and whole-line comments -- and refuses everything else YAML would allow:
    tabs, anchors, aliases, tags, merge keys, flow mappings, document markers,
    directives, block scalars, inline comments, unknown or duplicate keys.

    Every deviation is AllowlistUnreadable naming `shown`, the line and, where it
    applies, the entry number -- never the content."""
    if text.startswith("﻿"):
        text = text[1:]

    def refuse(number, problem, entry=None):
        where = f"line {number}: " + (f"entry {entry}: " if entry else "")
        return AllowlistUnreadable(f"{shown}: {where}{problem}")

    root = set()
    in_hosts = False
    entries = []  # [{"line": n, "host": (host, line) | None, "schemes": [...] | None}]
    for number, line in enumerate(text.split("\n"), 1):
        if line.endswith("\r"):
            line = line[:-1]
        if "\t" in line:
            raise refuse(number, "tab character (indent with spaces)")
        if any(_is_list_control(c) for c in line):
            raise refuse(number, "control character")
        body = line.rstrip(" ")
        stripped = body.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(body) - len(stripped)
        try:
            if indent == 0:
                if stripped[:3] in ("---", "..."):
                    raise _ListProblem("document markers (--- or ...) are not allowed")
                if stripped.startswith("%"):
                    raise _ListProblem("directives are not allowed")
                if stripped == "-" or stripped.startswith("- "):
                    raise _ListProblem("the root must be a mapping with 'version' and 'hosts'")
                key, raw = _allowlist_key(stripped)
                if key not in _ALLOWLIST_ROOT_KEYS:
                    raise _ListProblem("unknown root key")
                if key in root:
                    raise _ListProblem("duplicate key")
                root.add(key)
                in_hosts = False
                if key == "version":
                    if raw != "1":
                        raise _ListProblem("'version' must be the integer 1")
                elif raw is not None:
                    raise _ListProblem("'hosts' must be followed by its entries on the "
                                       "next lines (no value, no flow list)")
                else:
                    in_hosts = True
                continue
            if indent == 2 and in_hosts:
                if stripped == "-":
                    raise _ListProblem("empty entry")
                if not stripped.startswith("- "):
                    raise _ListProblem("expected an entry starting with '- '")
                fragment = stripped[2:]
                if fragment.startswith(" "):
                    raise _ListProblem("wrong indentation (entries at 2 spaces, their keys "
                                       "at 4)")
                entries.append({"line": number, "host": None, "schemes": None, "seen": set()})
            elif indent == 4 and in_hosts and entries:
                fragment = stripped
            else:
                raise _ListProblem("wrong indentation (entries at 2 spaces under 'hosts:', "
                                   "their keys at 4)")
        except _ListProblem as exc:
            raise refuse(number, exc) from None
        entry = entries[-1]
        try:
            key, raw = _allowlist_key(fragment)
            if key not in _ALLOWLIST_ENTRY_KEYS:
                raise _ListProblem("unknown key")
            if key in entry["seen"]:
                raise _ListProblem("duplicate key")
            entry["seen"].add(key)
            if key == "host":
                entry["host"] = (_allowlist_host(raw), number)
            elif key == "schemes":
                entry["schemes"] = _allowlist_schemes(raw)
            elif raw is not None:
                _allowlist_scalar(raw)  # `why` is free text, but still plain or quoted
        except _ListProblem as exc:
            raise refuse(number, exc, len(entries)) from None
    if "version" not in root:
        raise AllowlistUnreadable(f"{shown}: 'version' is missing (must be the integer 1)")
    if "hosts" not in root or not entries:
        raise AllowlistUnreadable(f"{shown}: 'hosts' must be a non-empty list")
    allowed = {}
    for number, entry in enumerate(entries, 1):
        if entry["host"] is None:
            raise refuse(entry["line"], "'host' is missing", number)
        host, host_line = entry["host"]
        if host in allowed:
            raise refuse(host_line, "this host is listed twice", number)
        allowed[host] = frozenset(entry["schemes"] or ["https"])
    return allowed


def _read_allowlist(base, relative):
    """(shown path, text) of `base/relative` through the bounded reader, or None if absent.

    Anything but absence -- a link, a reparse point, a FIFO, a directory, oversize, not
    UTF-8 -- is AllowlistUnreadable: "cannot tell" never becomes "no file"."""
    shown = os.path.join(os.path.realpath(str(base)), *relative.split("/"))
    try:
        text = _read_policy_file(base, relative)
    except InputRefused as exc:
        raise AllowlistUnreadable(f"{_ascii(exc, 400)}") from None
    except OSError as exc:
        raise AllowlistUnreadable(f"{shown} cannot be read: "
                                  f"{exc.strerror or type(exc).__name__}") from None
    return None if text is None else (shown, text)


def load_allowlist(path):
    """{host: schemes} of the allowlist file at `path`; AllowlistUnreadable when absent."""
    absolute = os.path.abspath(str(path))
    found = _read_allowlist(os.path.dirname(absolute), os.path.basename(absolute))
    if found is None:
        raise AllowlistUnreadable(f"{absolute} does not exist. Refusing to send anything "
                                  "rather than treating a missing allowlist as permission.")
    return parse_allowlist(found[1], found[0])


def _user_allowlist():
    """(shown, {host: schemes}) of ~/.claudex/allowed_egress.yaml, or None when absent.

    The only source that releases a remote host (plan B.2)."""
    found = _read_allowlist(Path.home(), USER_ALLOWLIST_RELATIVE)
    if found is None:
        return None
    return USER_ALLOWLIST_SHOWN, parse_allowlist(found[1], found[0])


def _plain_file_named_config(directory):
    """True when `directory/config` is an ordinary file: nothing can lie beneath it.

    Only that case counts as "no narrowing file here". A link, a junction or any other
    reparse point named `config` still goes to the bounded reader and is refused there,
    and an lstat that fails for another reason than absence is not read as absence."""
    try:
        st = os.lstat(os.path.join(directory, "config"))
    except FileNotFoundError:
        return False  # the reader reports the absence itself
    except OSError:
        return False  # let the reader fail closed
    return stat.S_ISREG(st.st_mode) and not _is_reparse(st)


def _narrowing_sources(review_root=None):
    """[(label, {host: schemes})] of every source that narrows the release (plan B.3).

    - CLAUDEX_EGRESS_ALLOW: a host list, both schemes; set but naming no host -- empty,
      blanks only or just commas -- narrows to nothing (fail closed),
    - CLAUDEX_EGRESS_ALLOWLIST: a file; absent is AllowlistUnreadable,
    - every config/allowed_egress.yaml in `review_root` (default: the working directory)
      and each directory above it up to the filesystem root, with no stop at `.git`: a
      mirror without `.git` and a subdirectory keep the narrowing (T27, F5).

    Each source fails closed: named or present and unreadable is AllowlistUnreadable."""
    sources = []
    raw = os.environ.get(EGRESS_ALLOW_ENV)
    if raw is not None:  # set at all: even "" or "   " is a list without a host
        names ={h.strip().lower() for h in raw.split(",") if h.strip()}
        sources.append((EGRESS_ALLOW_ENV, {h: frozenset(_ALLOWED_SCHEMES) for h in names}))
    named = os.environ.get(EGRESS_FILE_ENV, "").strip()
    if named:
        sources.append((f"{EGRESS_FILE_ENV} ({os.path.abspath(named)})", load_allowlist(named)))
    here = os.path.abspath(str(review_root) if review_root is not None else os.getcwd())
    while True:
        found = None if _plain_file_named_config(here) else _read_allowlist(
            here, DEFAULT_ALLOWLIST_RELATIVE)
        if found is not None:
            sources.append((found[0], parse_allowlist(found[1], found[0])))
        parent = os.path.dirname(here)
        if parent == here:
            break
        here = parent
    return sources


def _resolves_to_loopback(host):
    """True only when EVERY address this name resolves to is a loopback address.

    A name is not a location. `host.docker.internal` was trusted by spelling and
    points across a bridge; `localhost` can be redirected in a hosts file. Asking
    the resolver is the only version of this check that means anything, and
    "every address" rather than "any" so a name with one loopback answer and one
    public answer does not pass (audit 2026-08-30).
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    addresses = {info[4][0] for info in infos}
    if not addresses:
        return False
    for address in addresses:
        try:
            if not ipaddress.ip_address(address.split("%", 1)[0]).is_loopback:
                return False
        except ValueError:
            return False
    return True


def _is_loopback_host(host):
    """The one loopback test. Name plausible AND resolver agrees.

    Every caller uses this: check_egress for policy, _opener for the proxy
    bypass, is_local for the profile. They disagreed once -- _opener trusted the
    name alone -- and that is exactly how a bridge address got treated as local.
    """
    host = (host or "").lower()
    return host in LOOPBACK_HOSTS and _resolves_to_loopback(host)


def check_egress(url, review_root=None):
    """Refuse a destination before anything is sent to it.

    1. **Plain http only to VERIFIED loopback.** The check this replaced fired
       only when an API key was set — so a keyless endpoint received the plan and
       the whole review log in the clear, to any host. The protected content is
       the plan, not the key. (Sister-repo audit, 2026-08-28.) And "loopback" is
       decided by the resolver, not by the hostname's spelling. Verified loopback
       needs no list: the profiles come from the user's own file.
    2. **A remote host needs the user's release. Absence is refusal.** Only
       ~/.claudex/allowed_egress.yaml releases a host (plan 2026-12-02, B.2). It used
       to be CLAUDEX_EGRESS_ALLOW or the repo's config/allowed_egress.yaml -- so the
       environment of the call or the repo under review chose where the plan went.
    3. **Everything else only narrows** (B.3): CLAUDEX_EGRESS_ALLOW,
       CLAUDEX_EGRESS_ALLOWLIST and every config/allowed_egress.yaml from
       `review_root` (default: the working directory) up to the filesystem root. The
       host must be in each of them; the schemes are the intersection. A refusal
       names the source that removed the host.
    4. **Exact host match** — no wildcards and no suffix matching:
       `api.openai.com.attacker.test` ends in an allowed name and would otherwise
       slip through.

    Raises EgressDenied, or AllowlistUnreadable when a list that exists or is named
    cannot be read. Never logs and continues — an allowlist you can ignore is not one.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    scheme = (parts.scheme or "").lower()
    if not host or not scheme:
        raise EgressDenied(f"destination has no host or scheme: {url!r}")

    if scheme not in ("http", "https"):
        raise EgressDenied(f"scheme '{scheme}' is not allowed for review traffic.")

    local = _is_loopback_host(host)
    if local:
        # Verified loopback needs no allowlist, whichever allowlist exists.
        # Previously it needed one as soon as ANY was configured -- so adding
        # `openrouter.ai` to reach a remote reviewer silently broke the local LM
        # Studio profile, while loopback stayed free for anyone who had
        # configured nothing at all. A rule that tightens as you configure more
        # policy is a trap. (CodeRabbit, 2026-08-30.)
        return

    release = _user_allowlist()
    if release is None:
        raise EgressDenied(
            f"no release list {USER_ALLOWLIST_SHOWN} exists, so '{host}' is refused. This "
            f"fails CLOSED on purpose: the plan, the review log and any file you passed "
            f"would go to that host.\n"
            f"  Release it deliberately, with a reason, in {USER_ALLOWLIST_SHOWN}:\n"
            f"    version: 1\n"
            f"    hosts:\n"
            f"      - host: {_ascii(host, 80)}\n"
            f"        schemes: [https]\n"
            f"        why: <reason>\n"
            f"  {EGRESS_ALLOW_ENV}, {EGRESS_FILE_ENV} and repo files config/allowed_egress.yaml "
            f"only narrow that release. Loopback endpoints need no list.")
    shown, allowed = release
    schemes = allowed.get(host)
    if schemes is None:
        raise EgressDenied(
            f"host '{host}' is not released in {shown}. Add it deliberately, with a "
            "reason -- that is the question the review will ask anyway.")
    for label, narrowing in _narrowing_sources(review_root):
        if host not in narrowing:
            raise EgressDenied(
                f"host '{host}' is released in {shown} but narrowed by {label}, which "
                "does not list it.")
        schemes = schemes & narrowing[host]
        if scheme not in schemes:
            raise EgressDenied(
                f"scheme '{scheme}' for host '{host}' is narrowed by {label} "
                f"(left: {', '.join(sorted(schemes)) or 'none'}).")
    if scheme not in schemes:
        raise EgressDenied(
            f"scheme '{scheme}' is not released for host '{host}' in {shown} "
            f"(released: {', '.join(sorted(schemes))}).")

    # The floor, checked last so a more specific message wins: cleartext never
    # leaves the machine, no matter what any allowlist says.
    if scheme == "http" and not local:
        detail = (
            f"'{host}' is a name this machine does not resolve to a loopback address"
            if host in LOOPBACK_HOSTS
            else f"the non-loopback host '{host}'"
        )
        raise EgressDenied(
            f"refusing plain http to {detail}. The plan and the review log would "
            f"travel in the clear, whether or not a key goes with them. Use https.")


def is_local(p):
    return _is_loopback_host(urlsplit(p["base_url"]).hostname)


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Follow nothing. A redirect is a destination nobody checked.

    check_egress() vets the URL we chose; urlopen's default handler then follows
    30x hops without asking again, and Python re-sends the Authorization header
    on a same-scheme redirect. An allowlisted provider could therefore bounce the
    plan -- and the API key -- to a host that is not on the list (audit
    2026-08-30, HIGH). No LLM endpoint here has any business redirecting, so this
    refuses rather than re-validating: fewer moving parts, same guarantee.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise EgressDenied(
            f"{req.full_url} answered {code} redirecting to {newurl}. Redirects are "
            f"not followed: the new host was never checked against the allowlist, "
            f"and the credentials would travel with the request. Point the profile "
            f"straight at the endpoint that answers."
        )


def _opener(url):
    """An opener that follows no redirect and proxies no loopback request.

    Proxy environment (HTTP_PROXY/ALL_PROXY) is honoured by urllib for loopback
    URLs too unless no_proxy happens to cover them, which would route a cleartext
    `http://127.0.0.1` request through whatever that variable names -- with the
    plan in it. Loopback traffic gets an empty ProxyHandler; remote traffic is
    https-only anyway, so a proxy sees a CONNECT tunnel and nothing else.
    """
    handlers = [_RefuseRedirects()]
    # _is_loopback_host, not membership in LOOPBACK_HOSTS: stripping the proxy
    # for a name that merely LOOKS local is how a bridge address got treated as
    # this machine. (CodeRabbit, 2026-08-30.)
    if _is_loopback_host(urlsplit(url).hostname):
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def http_get_json(url, headers, timeout=15):
    # Every request, not just the one the profile declared; the narrowing chain starts at
    # the checked review root (plan H.4).
    check_egress(url, review_root=_REVIEW_ROOT)
    req = urllib.request.Request(url, headers=headers)
    with _opener(url).open(req, timeout=timeout) as resp:
        return json.load(resp)


# --- Trusted program search (plan B.7, F17/F72) ---------------------------------------
# The next three functions are a VERBATIM COPY of redact_payload._real,
# redact_payload.fully_qualified and redact_payload.trusted_which; only the name of the
# last one differs (`_trusted_which`). Copied, not imported: the adapter runs with `-I`
# and imports no neighbour module, and the copies in the wrapper, the adapter and
# redact_payload must stay one rule -- tests/test_fallback_scan.py compares them byte for
# byte with the source. Change the source first, then copy it here again.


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


def _trusted_which(name: str, *, repo_root, _windows: bool | None = None,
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


def _search_root():
    """The repo whose files must not choose a program: the checked review root (H.4),
    else the working directory. None when neither can be determined."""
    if _REVIEW_ROOT is not None:
        return _REVIEW_ROOT
    try:
        return os.getcwd()
    except OSError:
        return None


def _enclosing_checkout(root):
    """The checkout that holds `root`: the OUTERMOST of `root` and its ancestors with a
    `.git` entry (directory or file), else `root` itself (inspection R1 finding 5, R2
    finding 24).

    A review started in a subdirectory of a checkout makes that subdirectory the review
    root and the working directory; the rest of the checkout is still repository
    content and must not choose a program either. The outermost marker, not the nearest:
    a `.git` entry inside the reviewed tree (a nested repo, a submodule, or one the repo
    planted itself) would otherwise shrink the exclusion back to that inner directory
    and free the surrounding checkout. The outermost checkout contains every inner one,
    so taking it can only widen the exclusion."""
    start = os.path.abspath(str(root))
    outermost = start
    here = start
    while True:
        if os.path.lexists(os.path.join(here, ".git")):
            outermost = here
        parent = os.path.dirname(here)
        if parent == here:
            return outermost
        here = parent


def _program_search_root():
    """The repo_root for _trusted_which: the checkout around the review root (or the
    review root itself without one). It contains the review root, and _trusted_which
    always excludes the working directory as well, so neither the review root, the
    working directory nor the rest of the checkout can place `lms` or `gitleaks`. The
    copy of trusted_which stays verbatim; the wider exclusion is decided here."""
    root = _search_root()
    return None if root is None else _enclosing_checkout(root)


def _trusted_lms():
    """Absolute path of the `lms` CLI, or None (plan B.7, F17).

    `shutil.which("lms")` plus `subprocess.run(["lms", ...])` let a `lms.bat`/`lms.cmd`/
    `lms.exe` in the working directory (Windows) or an executable `lms` behind `.` in PATH
    (POSIX) run on the host as soon as a profile set AUTOLOAD. Only a fully qualified PATH
    entry outside the working directory, the review root and the checkout around it
    (_program_search_root) counts, on Windows only a native lms.exe -- the rule of
    _trusted_which."""
    root = _program_search_root()
    if root is None:
        return None
    return _trusted_which("lms", repo_root=root)


def _child_env():
    """Environment of a program this adapter starts: Windows must not search the current
    directory for anything the child itself starts."""
    env = dict(os.environ)
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _scanner_env():
    """The environment of the gitleaks call: no GITLEAKS_CONFIG / GITLEAKS_CONFIG_TOML (they
    would replace the plugin config), and Windows' NoDefaultCurrentDirectoryInExePath.
    Same rule as redact_payload.scanner_env."""
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")}
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _gitleaks_verdict(directory, *, repo_root, timeout=SCAN_TIMEOUT):
    """(state, detail) for the files in `directory`: ("clean", []), ("findings",
    [(rule, file, line)]) or ("no-evidence", reason). A copy of the reading in
    `attack_classes.scan_verdict`: only exit 0 with a valid empty list is clean, only exit
    SCAN_EXIT with a valid non-empty list is a find, everything else is no evidence.
    `--redact` keeps the values out of the report; exit code and report come from the
    same child process. File mode on our own copies only -- never `gitleaks git`, which
    runs repository textconv drivers."""
    exe = _trusted_which("gitleaks", repo_root=repo_root)
    if not exe:
        return "no-evidence", "gitleaks not found on a trusted PATH entry"
    if not (GITLEAKS_CONFIG.is_file() and GITLEAKS_IGNORE.is_file()):
        return "no-evidence", ("the plugin rules config/gitleaks.toml and "
                               "config/gitleaksignore.empty are not next to this adapter")
    argv = [exe, "dir", str(directory), "-c", str(GITLEAKS_CONFIG), "-i", str(GITLEAKS_IGNORE),
            "--ignore-gitleaks-allow", "--no-banner", "--redact", "-f", "json", "-r", "-",
            "--exit-code", str(SCAN_EXIT)]
    try:
        done = subprocess.run(argv, capture_output=True, timeout=timeout, env=_scanner_env(),
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return "no-evidence", f"gitleaks did not finish within {timeout}s"
    except (OSError, subprocess.SubprocessError) as exc:
        return "no-evidence", f"gitleaks did not start: {_ascii(exc, 200)}"
    try:
        data = json.loads(done.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError, AttributeError):
        return "no-evidence", f"gitleaks exit {done.returncode} with an unreadable report"
    if not isinstance(data, list):
        return "no-evidence", "gitleaks report is not a list"
    rows = []
    for f in data:
        if (not isinstance(f, dict) or not isinstance(f.get("RuleID"), str) or not f["RuleID"]
                or not isinstance(f.get("File"), str) or not f["File"]
                or not isinstance(f.get("StartLine"), int) or isinstance(f["StartLine"], bool)
                or f["StartLine"] < 1):
            return "no-evidence", "gitleaks report entry without rule, file or line"
        rows.append((f["RuleID"], f["File"], f["StartLine"]))
    if done.returncode == 0 and not rows:
        return "clean", []
    if done.returncode == SCAN_EXIT and rows:
        return "findings", rows
    return "no-evidence", f"gitleaks exit {done.returncode} contradicts a report of {len(rows)} finding(s)"


def compose_sections(sections):
    """(text, sources) of a message built from [(text, input label or None)].

    `text` is the plain concatenation -- exactly what goes into the request. `sources`
    is [(first line, last line, label)] for every labelled section, 1-based lines of the
    composed text, so a scan finding can be traced back to the input it came from and to
    that input's own line (inspection R1 finding 11). Unlabelled sections are the
    adapter's own framing."""
    sources, before = [], 0
    for text, label in sections:
        lines = text.count("\n") + (0 if not text or text.endswith("\n") else 1)
        if label is not None and lines:
            sources.append((before + 1, before + lines, label))
        before += text.count("\n")
    return "".join(text for text, _ in sections), sources


def _trace_line(label, line, sources):
    """(input label, line in that input) for a line of a composed message."""
    for first, last, source in sources or ():
        if first <= line <= last:
            return source, line - first + 1
    return (f"{label} (adapter framing)" if sources else label), line


def scan_request(parts):
    """Secret scan over exactly the texts a request carries (plan B.11, F59/F65/F66).

    `parts` is [(label, text)] or [(label, text, sources)] with `sources` from
    compose_sections(). Each text is written, as the UTF-8 that goes into the request,
    to its own file in a fresh private temp folder (mkdtemp) that is removed afterwards,
    and gitleaks scans that folder -- the composed message as one file, as it is sent.
    Returns (state, detail) with the states of _gitleaks_verdict; a finding is (rule,
    label, line) with the label and line of the INPUT it came from (--plan, --log, ...)
    when `sources` says so -- never the value. Fails closed: any problem on the way is
    ("no-evidence", reason)."""
    root = _program_search_root()  # gitleaks: not from the review root or its checkout
    if root is None:
        return "no-evidence", "the working directory cannot be determined"
    try:
        directory = tempfile.mkdtemp(prefix="claudex-scan-")
    except OSError as exc:
        return "no-evidence", f"cannot create a scan folder: {_ascii(exc, 200)}"
    try:
        labels = {}
        for number, part in enumerate(parts, 1):
            label, text = part[0], part[1]
            name = f"part-{number}.txt"
            with open(os.path.join(directory, name), "xb") as fh:
                fh.write(text.encode("utf-8", "replace"))
            labels[name] = (label, part[2] if len(part) > 2 else None)
        state, detail = _gitleaks_verdict(directory, repo_root=root)
        if state != "findings":
            return state, detail
        rows = []
        for rule, file, line in detail:
            known = labels.get(os.path.basename(file))
            if known is None:
                return "no-evidence", "gitleaks reported a file that was not scanned"
            source, at = _trace_line(known[0], line, known[1])
            rows.append((rule, source, at))
        return "findings", rows
    except OSError as exc:
        return "no-evidence", f"cannot stage the request for the scan: {_ascii(exc, 200)}"
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def scan_refusal(p, scan):
    """None when `p` may receive the request, else the reason it may not (plan B.11).

    Every profile needs a clean scan -- loopback too, because a local service can forward
    (F75). The one waiver is CLAUDEX_REVIEWER_<NAME>_LOCAL_ONLY=1 in the user's file AND a
    verified loopback endpoint. `scan` is a callable returning scan_request()'s result, so
    the scan runs once and only when a profile needs it. Messages name rule, input and
    line, never a value."""
    if p.get("local_only"):
        if is_local(p):
            return None
        _note(f"{p['name']}: LOCAL_ONLY ignored -- the endpoint is not a verified loopback "
              "address; the secret scan applies")
    state, detail = scan()
    if state == "clean":
        return None
    if state == "findings":
        rows = "; ".join(_ascii(f"{rule} in {label} line {line}", 160)
                         for rule, label, line in detail[:20])
        more = f" (+{len(detail) - 20} more)" if len(detail) > 20 else ""
        return (f"secret scan found {len(detail)} finding(s) in what the request would "
                f"carry: {rows}{more}. Nothing was sent; remove the secret from the input")
    return (f"secret scan gave no evidence ({_ascii(detail, 300)}). Nothing was sent: "
            "gitleaks on a trusted PATH entry is required for the fallback, except for a "
            "loopback profile confirmed with CLAUDEX_REVIEWER_<NAME>_LOCAL_ONLY=1 in "
            f"{PROFILE_FILE_SHOWN}")


def ensure_model_loaded(p):
    """Have the local runtime load this profile's model, if the profile asked.

    Returns (ok, detail). A no-op — (True, "") — unless ALL of these hold: the
    profile sets AUTOLOAD, the endpoint is local, and `lms` is on a trusted PATH
    entry (_trusted_lms; it is started by that absolute path only). The
    adapter is generic and must not assume LM Studio is what is listening.

    Why it exists at all: preflight probes GET /models, and LM Studio lists the
    models it has DOWNLOADED, not the one it has LOADED. So the check goes green
    and the run fails afterwards. This was the one thing the LM-Studio-specific
    predecessor did better than the generic adapter; here it is, as an option.
    """
    if not p.get("autoload") or not is_local(p):
        return True, ""
    lms = _trusted_lms()
    if not lms:
        return False, ("AUTOLOAD is set but the `lms` CLI is not on PATH -- cannot "
                       "load the model (only a fully qualified PATH entry outside the "
                       "working directory and the review root counts; on Windows only "
                       "lms.exe). Load it in LM Studio, or unset AUTOLOAD.")

    model, context = p["model"], p["context"]
    root = p["base_url"].rsplit("/v1", 1)[0]
    try:
        data = http_get_json(root + "/api/v0/models", {})
        for entry in data.get("data", []):
            if entry.get("id") != model or entry.get("state") != "loaded":
                continue
            if (entry.get("loaded_context_length") or 0) >= context:
                return True, f"{model} already loaded"
            # Loaded, but too small a window for a plan plus the log so far.
            try:
                subprocess.run(
                    [lms, "unload", model], capture_output=True, timeout=LMS_TIMEOUT,
                    env=_child_env())
            except (subprocess.TimeoutExpired, OSError) as exc:
                return False, f"`lms unload {model}` did not finish: {exc}"
            break
    except (EgressDenied, AllowlistUnreadable):
        raise
    except (urllib.error.URLError, OSError, ValueError):
        pass  # no /api/v0 here; let the load attempt below be the verdict

    # Bounded on purpose. Without a timeout a hung local runtime blocks preflight
    # and with it the whole chain, however small the configured reviewer timeout
    # is -- the one deadline the operator set does not reach this call (audit
    # 2026-08-30, HIGH). Loading a large model is slow, so the ceiling is generous
    # rather than tight; the point is that one exists.
    try:
        result = subprocess.run(
            [lms, "load", model, "--context-length", str(context), "--yes"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=LMS_LOAD_TIMEOUT, env=_child_env())
    except subprocess.TimeoutExpired:
        return False, (f"`lms load {model}` did not finish within {LMS_LOAD_TIMEOUT}s "
                       f"— treating the runtime as unavailable rather than waiting.")
    except OSError as exc:
        return False, f"`lms load {model}` could not be started: {exc}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[:300]
        return False, f"`lms load {model}` failed: {detail}"
    return True, f"{model} loaded (context {context})"


def preflight(p):
    """Cheap availability probe BEFORE burning a review round.

    Returns (ok, detail). Local endpoints: reachability only. Remote: auth
    probe via GET /models; OpenRouter additionally reports remaining credits
    (the only listed provider with a balance API — elsewhere exhaustion only
    shows on use, as 429/402, which the caller handles).
    """
    headers = auth_headers(p)
    host = urlsplit(p["base_url"]).hostname or ""

    loaded, detail = ensure_model_loaded(p)
    if not loaded:
        return False, detail

    try:
        http_get_json(p["base_url"] + "/models", headers)
    except (EgressDenied, AllowlistUnreadable) as exc:
        # Should not fire — profile() already vetted base_url — but a probe URL
        # that the allowlist rejects is a refusal, not an outage. Say which.
        return False, f"egress refused ({exc})"
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return False, f"auth rejected (HTTP {exc.code})"
        if exc.code in (402, 429):
            return False, f"quota/payment exhausted (HTTP {exc.code})"
        if exc.code not in COMPAT_TOLERATED_CODES:
            # Everything else -- 500, 503, a gateway error -- means the provider is
            # not healthy. This used to fall through to "reachable is good enough",
            # which burned a review round against an endpoint that had already said
            # it was broken (audit 2026-08-30).
            return False, f"provider unhealthy (HTTP {exc.code})"
        # 404/405 only: some compat layers genuinely do not expose /models.
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return False, f"unreachable ({getattr(exc, 'reason', exc)})"

    if is_local(p):
        return True, "local endpoint (no credit check needed, nothing leaves the machine)"

    if "openrouter" in host:
        try:
            data = http_get_json(p["base_url"] + "/credits", headers).get("data", {})
            remaining = float(data.get("total_credits", 0)) - float(data.get("total_usage", 0))
            if remaining <= 0:
                return False, f"no credits left (remaining {remaining:.2f} USD)"
            return True, f"credits remaining: {remaining:.2f} USD"
        except (EgressDenied, AllowlistUnreadable) as exc:
            # F23: the policy is read again for /credits; a release revoked since /models
            # is a recorded refusal, not a traceback out of preflight.
            return False, f"egress refused ({exc})"
        except (urllib.error.URLError, OSError, ValueError, KeyError):
            return True, "reachable; credit lookup failed (proceeding, 402/429 on use is terminal)"

    return True, "reachable + auth ok (no balance API — exhaustion only shows on use)"


# Files whose contents must never be inlined into a prompt bound for a remote
# model, whatever the caller asked for. --plan / --log / --system-file had no
# restriction at all: `.env`, a key file or unredacted scanner output could be
# selected and shipped (audit 2026-08-30, HIGH).
# Matched against the file's STEM as well as its full name, so `secrets.yaml`,
# `.env.production` and `credentials.json` are caught alongside bare `.env`.
SECRET_NAME_RE = re.compile(
    r"(^|[.\-_])(env|secrets?|credentials?|htpasswd|netrc|pgpass|keystore)($|[.\-_])"
    r"|\.(pem|key|p12|pfx|jks|kdbx|asc|ppk)$"
    r"|^(id_rsa|id_ed25519|id_ecdsa|\.npmrc|\.pypirc)",
    re.IGNORECASE,
)

MAX_INPUT_BYTES = 4 * 1024 * 1024


SCRATCH_DIR_ENV = "CLAUDEX_SCRATCH_DIR"


def _as_typed(path):
    """Comparison key for --review-root: normcase() and at most ONE trailing separator
    removed -- deliberately no abspath()/normpath(), which collapse `..`, `.` and
    trailing dots into "reduces to the cwd" (same rule as codex_ro --expect-workdir)."""
    key = os.path.normcase(path)
    return key[:-1] if key.endswith(os.sep) and len(key) > 1 else key


def review_root_problem(raw, cwd):
    """None when `raw` (--review-root) names the working directory `cwd` itself,
    alias-free; otherwise the reason, as one line (plan H.4).

    The rule of codex_ro.py check_expected_workdir(), copied (the adapter runs with -I and
    cannot import the wrapper): lexical refusals first, then a plain string comparison,
    then the cwd's own alias-freedom, then samefile() as a belt. An ASSERTION, never a
    selector: the value cannot move the policy chain, the read roots or the write roots
    anywhere but the directory the process already runs in."""
    if raw is None or not str(raw).strip():
        return "--review-root is empty; name the review root (the working directory)."
    raw = str(raw)
    shown = _ascii(raw, 300)
    if any(not ch.isprintable() for ch in raw):
        return f"--review-root contains a non-printable character: {shown}"
    if raw.replace("\\", "/").startswith("//"):
        return f"--review-root is a UNC or device path, not a plain absolute directory: {shown}"
    if not os.path.isabs(raw):
        return f"--review-root must be the absolute path of the working directory: {shown}"
    if _as_typed(raw) != _as_typed(cwd):
        return ("--review-root does not match the working directory; start the adapter in "
                f"the review root (env -C \"$TARGET\").\n  review root: {shown}\n"
                f"  working directory: {_ascii(cwd, 300)}")
    try:
        real = os.path.realpath(cwd)
    except (OSError, ValueError):
        return "--review-root: the working directory cannot be resolved; refusing."
    if os.path.normcase(real) != os.path.normcase(cwd):
        return ("--review-root: the working directory is reached through a link, junction "
                f"or other alias; start at its real path: {_ascii(real, 300)}")
    try:
        identical = os.path.samefile(cwd, raw)
    except (OSError, ValueError):
        identical = False
    if not identical:
        return f"--review-root could not be confirmed as the working directory: {shown}"
    return None


def _is_private_dir(path):
    """True when no other local user can replace this directory or its parents.

    A copy of codex_ro.py _is_private_dir (2.8.0, A.5); the adapter runs with -I and
    cannot import the wrapper. The leaf is ours and closed to group and other; every
    ancestor belongs to root or to us and is closed to group and other, or sticky
    (the /tmp case). ⛔ On Windows this is no check at all (os.stat reports 0o777
    for everything); there the scratch must lie in the review root or below the temp
    dir, which is the whole remaining rule."""
    if os.name == "nt":
        return True
    try:
        me = os.geteuid()
    except AttributeError:  # pragma: no cover - POSIX always has it
        return True
    for depth, candidate in enumerate((path, *path.parents)):
        try:
            st = os.stat(candidate)
        except OSError:
            return False
        if depth == 0:
            if st.st_uid != me or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return False
            continue
        if st.st_uid not in (0, me):
            return False
        if not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            continue
        if st.st_mode & stat.S_ISVTX:
            continue
        return False
    return True


def _inside(path, base, strictly=False):
    """True when the (already resolved) `path` is `base` or below it; `strictly`: below."""
    p = os.path.normcase(os.path.normpath(str(path)))
    b = os.path.normcase(os.path.normpath(str(base)))
    if p == b:
        return not strictly
    return p.startswith(b if b.endswith(os.sep) else b + os.sep)


_SCRATCH_NOTED = set()


def _scratch_dir(root):
    """The accepted CLAUDEX_SCRATCH_DIR (resolved Path), or None (plan C.1).

    Only from the process environment, and only when it is absolute, exists as a
    directory and lies in the review root, or STRICTLY below tempfile.gettempdir() (not
    the temp dir itself) and passes _is_private_dir on POSIX. Anything else gets one
    NOTE with the reason and is not a root: the filesystem root, the home directory or a
    folder outside repo and temp used to be accepted as a read root by name alone."""
    named = os.environ.get(SCRATCH_DIR_ENV, "").strip()
    if not named:
        return None

    def refuse(why):
        if (named, why) not in _SCRATCH_NOTED:
            _SCRATCH_NOTED.add((named, why))
            _note(f"{SCRATCH_DIR_ENV}={named} is not accepted ({why}); the roots stay the "
                  f"review root and <root>/.claudex-tmp/.")
        return None

    if not os.path.isabs(named):
        return refuse("not an absolute path")
    if not os.path.isdir(named):
        return refuse("not an existing directory")
    try:
        real = Path(os.path.realpath(named))
        temp = os.path.realpath(tempfile.gettempdir())
    except (OSError, ValueError):
        return refuse("cannot be resolved")
    if _inside(real, root):
        return real
    if not _inside(real, temp, strictly=True):
        return refuse("neither in the review root nor strictly below the temp dir")
    if not _is_private_dir(real):
        return refuse("another user can write to it or to a directory above it")
    return real


def _root_dir():
    """The review root, resolved: the checked --review-root, else the working directory
    (in-process callers). Never _repo_root() upwards: a mirror without `.git` must not
    pick a parent git tree as its root (plan H.4)."""
    return Path(os.path.realpath(_REVIEW_ROOT if _REVIEW_ROOT is not None else os.getcwd()))


def _confined_roots():
    """Where a file that will be sent to a remote model may come from.

    The review root (plan H.4), because that is the work. `<root>/.claudex-tmp/` and
    CLAUDEX_SCRATCH_DIR, because that is where the skills stage prompts -- the latter
    only when _scratch_dir() accepts it: absolute, existing, and in the review root or
    strictly below the temp dir (POSIX: private). A hard-linked input is refused later,
    in _open_confined() (plan C.2).

    ⛔ NOT the whole OS temp dir, which is what this used to allow. On Linux and
    macOS that is `/tmp`: world-writable, and a path any local user can plant a
    file in. The skills' own rule already says "⛔ Never /tmp. Prefer the harness
    scratchpad; otherwise <repo>/.claudex-tmp/" -- this is that rule enforced
    instead of merely written down. (CodeRabbit, 2026-08-30.)
    """
    root = _root_dir()
    roots = [root, root / ".claudex-tmp"]
    scratch = _scratch_dir(root)
    if scratch is not None:
        roots.append(scratch)
    return roots


# Plan H.1: names no write target may carry, anywhere (policy files of B.2/B.3).
POLICY_FILE_NAMES = ("allowed_egress.yaml", "fallback.env")
# The ledger (--append-log, F56): `*log.md`, never an instruction file or below one of
# the directories that carry instructions. Hygiene, not a complete list (F63).
_LEDGER_RE = re.compile(r"(?i).*log\.md\Z")
_LEDGER_FORBIDDEN_NAMES = ("agents.md", "claude.md", "changelog.md", "skill.md")
_LEDGER_FORBIDDEN_DIRS = ("skills", "agents", "hooks", ".claude", ".codex")


def _usable_claudex_tmp(root):
    """`<root>/.claudex-tmp` when it is a real directory (no link, no reparse point)."""
    tmp = root / ".claudex-tmp"
    try:
        st = os.lstat(tmp)
    except OSError:
        return None
    if _is_link_or_reparse(st) or not stat.S_ISDIR(st.st_mode):
        return None
    return tmp


def write_target_problem(label, path, ledger=False):
    """Reason to refuse `path` as a write target, else None -- see checked_write_target()."""
    return checked_write_target(label, path, ledger=ledger)[0]


def _has_parent_segment(path):
    """True when `path` has a `..` component (either separator). abspath() collapses it
    lexically while the OS resolves it after any link before it, so the checked and the
    written location could differ (inspection R1 finding 4)."""
    return ".." in re.split(r"[\\/]+", str(path))


def checked_write_target(label, path, ledger=False):
    """(problem, None) to refuse `path` as a write target, else (None, checked path).

    The checked path is `<confirmed root>/<components>`: the allowed root (resolved) and
    the components below it that were just inspected. Callers lock, unlink and write
    ONLY that path, never the name they were given (inspection R1 finding 4).

    Decided before any lock, unlink or write:
    - a `..` segment anywhere in the name (it would be resolved after a link, not
      lexically as the check sees it);
    - a policy file name (POLICY_FILE_NAMES), anywhere, any case;
    - not in the scratch -- a usable `<root>/.claudex-tmp/` or the accepted
      CLAUDEX_SCRATCH_DIR; a ledger (`ledger=True`, --append-log) may also lie in the
      review root;
    - in the review root but outside `<root>/.claudex-tmp/` (a non-ledger), decided on
      the real path, also when the scratch contains the root (F55);
    - a link, junction or non-directory on the way below its root;
    - a ledger whose name is not `*log.md`, is an instruction file or lies below
      skills/, agents/, hooks/, .claude/ or .codex/ of the review root.
    The leaf itself (link, hard link, FIFO) is _refuse_outputs()' business."""
    shown = _ascii(path, 300)

    def refuse(problem):
        return problem, None

    if _has_parent_segment(path):
        return refuse(f"{label} {shown} contains a '..' segment; name the target without "
                      "it (a link before '..' would move the write elsewhere).")
    alias = _alias_spelling_problem(label, path)
    if alias:  # before abspath(), which drops a trailing dot or space on Windows
        return refuse(alias)
    requested = Path(os.path.abspath(str(path)))
    name = requested.name
    if name.casefold() in POLICY_FILE_NAMES:
        return refuse(f"{label} {shown} names a policy file ({name.casefold()}); refusing "
                      "to write it.")
    root = _root_dir()
    tmp = _usable_claudex_tmp(root)
    scratch = [r for r in (tmp, _scratch_dir(root)) if r is not None]
    try:
        real = Path(os.path.realpath(str(requested.parent))) / name
    except (OSError, ValueError) as exc:
        return refuse(f"{label} {shown} cannot be resolved ({exc}); refusing to touch it.")
    in_root = _inside(real, root)
    in_tmp = tmp is not None and _inside(real, tmp)
    if in_root and not in_tmp and not ledger:
        return refuse(f"{label} {shown} lies in the review root outside <root>/.claudex-tmp/; "
                      "the review root is no write root. Write into <root>/.claudex-tmp/ or "
                      "the session scratchpad (CLAUDEX_SCRATCH_DIR).")
    allowed = scratch + ([root] if ledger else [])
    base, parts = _confined_root_of(requested, allowed)
    if base is None or not parts:
        where = "the scratch or the review root" if ledger else "the scratch"
        return refuse(f"{label} {shown} is outside {where} (<root>/.claudex-tmp/ or an "
                      f"accepted {SCRATCH_DIR_ENV}); refusing to write there.")
    current = Path(base)
    for part in parts[:-1]:
        current = current / part
        try:
            st = os.lstat(current)
        except OSError as exc:
            return refuse(f"{label} {shown} cannot be inspected at {part!r} ({exc}); refusing.")
        if _is_link_or_reparse(st) or not stat.S_ISDIR(st.st_mode):
            return refuse(f"{label} {shown} has a link, reparse point or non-directory at "
                          f"{part!r}; refusing to write through it.")
    if ledger:
        low = name.casefold()
        if not _LEDGER_RE.match(name):
            return refuse(f"{label} {shown} is no review ledger: the name must end in log.md "
                          "(e.g. PLAN-REVIEW-LOG.md).")
        if low in _LEDGER_FORBIDDEN_NAMES or low.startswith("readme"):
            return refuse(f"{label} {shown} is an instruction file, not a review ledger; "
                          "refusing.")
        if in_root:
            below = [p.casefold() for p in real.relative_to(root).parts[:-1]] if real != root else []
            hit = next((p for p in below if p in _LEDGER_FORBIDDEN_DIRS), None)
            if hit is not None:
                return refuse(f"{label} {shown} lies below {hit}/ of the review root, which "
                              "carries instructions; refusing to write a ledger there.")
    return None, str(Path(base).joinpath(*parts))


def _same_path(a, b):
    """True when two names address the same file: by normcase(abspath), by real path,
    or by identity when both exist."""
    key = lambda p: os.path.normcase(os.path.abspath(str(p)))  # noqa: E731
    if key(a) == key(b):
        return True
    try:
        if os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(os.path.realpath(str(b))):
            return True
        if os.path.exists(a) and os.path.exists(b):
            return os.path.samefile(a, b)
    except (OSError, ValueError):
        return False
    return False


def _refuse_write_targets(args):
    """Plan H.1 for the adapter: write roots and collisions, before anything is touched.
    Only --log == --append-log is allowed (F54); every other input/output pair is
    refused (F62).

    On success args.out and args.append_log are replaced by their CHECKED paths
    (checked_write_target): every lock, unlink and write after this uses only those
    (inspection R1 finding 4)."""
    checked = {}
    for label, attr, ledger in (("--out", "out", False), ("--append-log", "append_log", True)):
        path = getattr(args, attr)
        if path:
            problem, confirmed = checked_write_target(label, path, ledger=ledger)
            if problem:
                return problem
            checked[attr] = confirmed
    for attr, confirmed in checked.items():
        setattr(args, attr, confirmed)
    outputs = [("--out", args.out, False), ("--append-log", args.append_log, True)]
    inputs = [("--plan", args.plan), ("--system-file", args.system_file), ("--log", args.log)]
    for out_label, out_path, _ in outputs:
        for in_label, in_path in inputs:
            if not out_path or not in_path:
                continue
            if out_label == "--append-log" and in_label == "--log":
                continue
            if _same_path(out_path, in_path):
                return (f"{out_label} {_ascii(out_path, 300)} is the same file as {in_label}; "
                        "refusing before anything is deleted or written.")
    return None


class InputRefused(SystemExit):
    """read_confined_bytes refused or could not read an input; the message is the reason.

    A SystemExit, so an in-process caller that does not handle it still stops (legacy
    adapter modes, stage-plan's own `STAGE: refused`). The attack-class CLI catches it at
    its boundary and keeps the documented contract: exit 2, `DECISION: no-review` on
    stdout, the reason on stderr (gate recheck-1 QUALITY-1)."""


def read_confined_bytes(path, label):
    """Read a file the review will send onward -- or refuse (InputRefused), with the reason.

    Three refusals, in the order that gives the most useful message:

    1. outside the roots _confined_roots() allows -- the review root, `<root>/.claudex-tmp/`
       and CLAUDEX_SCRATCH_DIR when it is absolute, exists and lies in the review root or
       strictly below the temp dir (POSIX: private). NOT the OS temp dir itself, which
       this docstring claimed until CodeRabbit read it against the code (2026-08-30);
    2. a name that reads as a credential store -- the requested spelling, and on Windows
       again the canonical name of the open handle (an 8.3 alias is no way around it);
    3. larger than MAX_INPUT_BYTES;
    4. not a regular file, hard-linked to a second name (plan C.2), reached through a
       link below its root, or not the same file on the open handle as at the check (R2
       finding 8: a swap between check and open, a FIFO that would block) -- see
       _open_confined().

    The size cap is not politeness -- an oversized input is read whole into memory
    and then paid for at every provider in the chain.

    Only the ROOT is canonicalized (R3 finding 6). The requested path is normalized
    lexically, never resolved; its root is the SHORTEST ancestor whose real path is an
    allowed root (a link above the root -- macOS /tmp, a mapped drive -- still works),
    and every component below it is walked without following links. A link already
    present below the root is refused, even one whose target is allowed as well.
    """
    requested = Path(os.path.abspath(os.path.expanduser(str(path))))
    roots = _confined_roots()
    root, parts = _confined_root_of(requested, roots)
    resolved = requested  # the name shown in messages: as asked, not as resolved
    if root is None:
        listed = ", ".join(str(r) for r in roots)
        raise InputRefused(
            f"{label}: {resolved} is outside the allowed roots ({listed}).\n"
            f"  This file would be inlined into a prompt and sent to a remote model, "
            f"so it has to come from the work, not from anywhere on disk.\n"
            f"  Stage it in the repo, in <repo>/.claudex-tmp/, or in the directory "
            f"named by CLAUDEX_SCRATCH_DIR.")
    if any(SECRET_NAME_RE.search(part) for part in (resolved.name, resolved.stem)):
        raise InputRefused(
            f"{label}: refusing to inline {resolved.name} — that name reads as a "
            f"credential file, and this content goes to a remote model.")
    if not parts:
        raise InputRefused(f"{label}: {resolved} is not a regular file; refusing.")
    fd, st = _open_confined(root, parts, label, resolved)
    try:
        # Identity and type on the OPEN handle: the file that was checked is the file
        # that is read -- a swap between check and open, or a FIFO, ends here.
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_ino, fst.st_dev) != (st.st_ino, st.st_dev):
            raise InputRefused(f"{label}: {resolved} changed between the check and the read; "
                             "refusing.")
        if fst.st_nlink > 1:  # plan C.2, again on the open handle
            raise InputRefused(f"{label}: {resolved} is hard-linked to another name; refusing.")
        # The credential rule again, on the name the OPEN handle carries: on Windows an
        # 8.3 alias (CREDEN~1.JSO) opens `credentials.json` while the requested spelling
        # passes the check above (gate finding SECURITY-2). Checked before any byte is read.
        final = _handle_name(fd)
        if final is not None:
            leaf = PureWindowsPath(final)
            if any(SECRET_NAME_RE.search(part) for part in (leaf.name, leaf.stem)):
                raise InputRefused(
                    f"{label}: refusing to inline {resolved.name} -- it opens {_ascii(leaf.name)}, "
                    f"a name that reads as a credential file, and this content goes to a "
                    f"remote model.")
        chunks, total = [], 0
        while total <= MAX_INPUT_BYTES:
            block = os.read(fd, min(65536, MAX_INPUT_BYTES + 1 - total))
            if not block:
                break
            chunks.append(block)
            total += len(block)
    except OSError as exc:
        raise InputRefused(f"{label}: cannot read {resolved}: {exc}") from exc
    finally:
        os.close(fd)
    if total > MAX_INPUT_BYTES:
        raise InputRefused(f"{label}: {resolved} grew past the {MAX_INPUT_BYTES}-byte ceiling "
                         "while it was read; refusing.")
    return b"".join(chunks)


def _handle_name(fd):
    """Windows: the canonical path of the open file (GetFinalPathNameByHandleW,
    normalized -- long names, never an 8.3 alias). None on other systems, which have no
    second spelling of a file name. A failing call raises OSError: the caller refuses."""
    if os.name != "nt":
        return None
    import ctypes
    import msvcrt
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_name = kernel32.GetFinalPathNameByHandleW
    get_name.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    get_name.restype = wintypes.DWORD
    handle = msvcrt.get_osfhandle(fd)
    size = 512
    for _ in range(4):
        buf = ctypes.create_unicode_buffer(size)
        n = get_name(handle, buf, size, 0)  # 0 = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
        if n == 0:
            raise OSError(ctypes.get_last_error(), "GetFinalPathNameByHandleW failed")
        if n < size:
            return buf.value
        size = n + 1
    raise OSError("GetFinalPathNameByHandleW: name keeps growing")


def _confined_root_of(requested, roots):
    """(root, parts) for a lexically normalized absolute path, or (None, ()).

    The ancestors are tried from the filesystem anchor down; the first whose real path
    equals an allowed root is the root, and `parts` are the requested components below
    it, unresolved. Shortest first, so a link below a root that points back at an
    allowed root cannot itself become the root and be followed. The path itself is
    tried last: a path that IS a root yields empty parts (not a regular file)."""
    def key(p):
        return os.path.normcase(os.path.normpath(str(p)))
    allowed = {key(r): Path(r) for r in roots}
    chain = list(reversed(requested.parents)) + [requested]
    for ancestor in chain:
        try:
            real = os.path.realpath(str(ancestor))
        except (OSError, ValueError):
            continue
        root = allowed.get(key(real))
        if root is not None:
            return root, requested.relative_to(ancestor).parts
    return None, ()


# Test seam: called between the last check and the open (R2 finding 8). None in use.
_AFTER_CONFINED_CHECK = None
_CONFINED_READ_FLAGS = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_NONBLOCK", 0))


def _open_confined(root, parts, label, shown, max_bytes=None):
    """(fd, stat) of root/parts, opened without following any link BELOW the root.

    POSIX: the root is opened once and every directory below it relative to the handle
    before, O_NOFOLLOW|O_DIRECTORY; the leaf is stat-ed through that handle (no follow),
    must be a regular file within the size cap, and is opened O_NOFOLLOW|O_NONBLOCK -- a
    FIFO can neither pass nor block. Swapping a component after the check cannot
    redirect the read. Windows has no dir_fd: lstat per component, reparse points
    refused, path-based open; the caller's fstat identity check catches a swapped leaf
    (the R5-1 residual hunt_io.py documents for a swapped directory applies).
    `max_bytes` adds a smaller ceiling for policy files (_read_policy_file)."""
    def refuse(why):
        raise InputRefused(f"{label}: {shown} {why}; refusing.")

    def check_leaf(st):
        if _is_link_or_reparse(st):
            refuse("is a link or reparse point")
        if not stat.S_ISREG(st.st_mode):
            refuse("is not a regular file")
        if st.st_nlink > 1:
            # Plan C.2 (F7): a second name for the same data -- a hard link with a harmless
            # name on a file outside the roots or with a credential name.
            refuse("is hard-linked to another name")
        if max_bytes is not None and st.st_size > max_bytes:
            # A policy file (_read_policy_file): its own, smaller ceiling.
            refuse(f"is {st.st_size} bytes, over the {max_bytes}-byte ceiling")
        if st.st_size > MAX_INPUT_BYTES:
            raise InputRefused(
                f"{label}: {shown} is {st.st_size} bytes, over the {MAX_INPUT_BYTES}-byte "
                f"ceiling. Trim it — every provider in the chain would be billed for it.")

    def open_checked(opener):
        # The leaf passed its check: from here on a failure -- the file gone included --
        # is "cannot open what was checked", never absence. The cause is deliberately
        # not chained, so _read_policy_file() cannot read it as a FileNotFoundError and
        # drop a narrowing file it already found (inspection R1 finding 7).
        if _AFTER_CONFINED_CHECK:
            _AFTER_CONFINED_CHECK()
        try:
            return opener()
        except OSError as exc:
            raise InputRefused(f"{label}: {shown} passed the check but cannot be opened "
                               f"({exc.strerror or type(exc).__name__}); refusing.") from None

    anchored = (os.name != "nt" and hasattr(os, "O_DIRECTORY")
                and os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd)
    try:
        if anchored:
            dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            dfd = os.open(str(root), dir_flags)
            try:
                for part in parts[:-1]:
                    nxt = os.open(part, dir_flags, dir_fd=dfd)
                    os.close(dfd)
                    dfd = nxt
                st = os.stat(parts[-1], dir_fd=dfd, follow_symlinks=False)
                check_leaf(st)
                return open_checked(
                    lambda: os.open(parts[-1], _CONFINED_READ_FLAGS, dir_fd=dfd)), st
            finally:
                os.close(dfd)
        current = Path(root)
        for part in parts[:-1]:
            current = current / part
            st = os.lstat(current)
            if _is_link_or_reparse(st) or not stat.S_ISDIR(st.st_mode):
                refuse(f"has a link, reparse point or non-directory at {part!r}")
        st = os.lstat(current / parts[-1])
        check_leaf(st)
        return open_checked(lambda: os.open(current / parts[-1], _CONFINED_READ_FLAGS)), st
    except OSError as exc:
        raise InputRefused(f"{label}: cannot read {shown}: {exc}") from exc


def read_confined(path, label):
    """read_confined_bytes, decoded (UTF-8, BOM tolerated, undecodable bytes replaced)."""
    return decode_text(read_confined_bytes(path, label))


def decode_text(data):
    return data.decode("utf-8-sig", errors="replace")


def strip_thinking(text):
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


# A finding says something. An outline entry ("1. Security", "2. Tests") does not,
# and counting those is how a three-line summary used to satisfy the anti-rubber-
# stamp floor -- the old comment called over-counting harmless, and it was not
# (audit 2026-08-30). Length is a crude proxy for substance, but it is the one
# that cannot be gamed by accident.
FINDING_RE = re.compile(r"^[ \t]*\d{1,2}[.)]\s+(\S.*?)(?=\n[ \t]*\d{1,2}[.)]\s+\S|\Z)", re.M | re.S)
MIN_FINDING_CHARS = 40


def count_findings(text, heads=False):
    """Count findings: `F<n> [SEVERITY]` heads in the attack-class modes (`heads=True`),
    otherwise numbered findings with enough substance to be one (legacy grammar).

    Each entry runs to the NEXT numbered line, not to its own line ending. Real
    findings are multi-line -- an anchor, then the failure, then the fix -- and
    measuring only the first line dropped every one whose opening line was short
    ("1. **CRITICAL** -- `wrapper_guard.py:51`"). That undercounts, and the count
    feeds the anti-rubber-stamp floor: a thorough review could be rejected as a
    rubber stamp for formatting its findings the normal way. (CodeRabbit,
    2026-08-30.)

    Numbers are not de-duplicated: multi-section reports restart numbering per
    section, so `1.` may legitimately appear several times.
    """
    if heads:
        return len(finding_heads(text))
    return sum(1 for body in FINDING_RE.findall(text) if len(body.strip()) >= MIN_FINDING_CHARS)


class ProviderError(Exception):
    """Transport/HTTP failure. terminal=True means: don't retry THIS provider."""

    def __init__(self, message, terminal=False):
        super().__init__(message)
        self.terminal = terminal


def system_prompt_for(args):
    """The system message of a request: --system-file, else the built-in prompt."""
    if args.system_file:
        return read_confined(args.system_file, "--system-file")
    return AC_PLAN_SYSTEM_PROMPT if getattr(args, "attack_classes", None) == "plan" else SYSTEM_PROMPT


def run_review(p, args, plan_hash, user_content, plan_text=None, system_prompt=None):
    """One review call against one provider. Returns the exit code.

    Raises ProviderError on transport/HTTP failure so a chain can move on. In the
    attack-class modes the effective DECISION is stored on `args.decision` and goes
    into the same log entry as the report. `system_prompt` is the text _review() already
    read and scanned (plan B.11); it is read here only when a caller passes none.
    """
    ac_mode = getattr(args, "attack_classes", None)
    if system_prompt is None:
        system_prompt = system_prompt_for(args)
    payload = json.dumps({
        "model": p["model"],
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ],
        "temperature": p["temperature"],
        "max_tokens": p["max_tokens"],
        "stream": False,
    }).encode("utf-8")

    chat_url = p["base_url"] + "/chat/completions"
    try:
        # The request that actually carries the plan. Inside the try (plan B.6, F9): the
        # policy is read again here, and a release revoked since preflight is a terminal
        # provider error the chain records and moves past -- not a traceback.
        check_egress(chat_url, review_root=_REVIEW_ROOT)
        req = urllib.request.Request(chat_url, data=payload, headers=auth_headers(p))
        with _opener(chat_url).open(req, timeout=p["timeout"]) as resp:
            body = json.load(resp)
    except (EgressDenied, AllowlistUnreadable) as exc:
        # _RefuseRedirects raises EgressDenied from inside urlopen. Uncaught it
        # left run_review as a traceback instead of a recorded round, so the
        # chain could neither move on nor log what happened -- while preflight()
        # already handled the same two exceptions properly. Terminal: a provider
        # that redirects will redirect again. (CodeRabbit, 2026-08-30.)
        raise ProviderError(f"egress refused ({exc})", terminal=True) from exc
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        # Quota/auth errors are terminal for this provider; 5xx may be transient.
        terminal = exc.code in (401, 402, 403, 404, 429)
        raise ProviderError(f"HTTP {exc.code} from {p['base_url']} — {detail}",
                            terminal=terminal) from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise ProviderError(f"endpoint unreachable or bad reply ({exc})",
                            terminal=False) from exc

    # The envelope's shape is checked BEFORE any field access (R2 finding 6): a list, a
    # string or a number where an object belongs is a provider error the chain can
    # record and move past -- not a TypeError that skips the log.
    choices = body.get("choices") if isinstance(body, dict) else None
    choice = choices[0] if isinstance(choices, list) and choices else None
    if not isinstance(choice, dict) or "message" not in choice:
        raise ProviderError(f"unexpected response shape: {_ascii(json.dumps(body), 300)}",
                            terminal=True)
    msg = choice["message"]
    # A message that is no object, or a content/reasoning field that is no text, is an
    # answer that was received: it is recorded below as uncheckable, never dropped by a
    # crash and never retried at the next provider.
    if isinstance(msg, dict):
        content, reasoning = msg.get("content"), msg.get("reasoning_content")
        non_text = any(v is not None and not isinstance(v, str) for v in (content, reasoning))
    else:
        content, reasoning, non_text = None, None, True
    content = content if isinstance(content, str) else ""
    reasoning = reasoning if isinstance(reasoning, str) else ""
    critique = strip_thinking(content)
    # The answer is `content`. Only when a provider puts NOTHING there is the separate
    # reasoning field read as the answer (some local servers route the whole reply into
    # it). Either way the verdict check below also sees everything that was sent.
    answer_from_reasoning = not critique and bool(reasoning)
    if answer_from_reasoning:
        critique = strip_thinking(reasoning)
    raw_answer = content + "\n" + reasoning  # what the model sent, <think> included
    finish = choice.get("finish_reason")
    if finish == "length":
        # Seen in practice: a dense local model re-listed the inlined diff with
        # line numbers and ran out of output budget before any verdict line.
        print(f"WARNING: {p['name']} hit max_tokens ({p['max_tokens']}) — the reply "
              "is truncated. Raise CLAUDEX_REVIEWER_<NAME>_MAX_TOKENS, shorten the "
              "input, or pick a model that doesn't echo the material; the verdict "
              "check below will (correctly) reject this round.")

    # Validate FIRST, write SECOND — the output file carries the verdict status
    # in its header, so a reader who ignores the exit code cannot mistake an
    # invalid review for a recorded round.
    decision = None
    if ac_mode and non_text:
        code, status, decision = (EXIT_AC_INCOMPLETE,
                                  "INVALID: the provider answered with non-text content", "no-review")
        # Uncheckable is not unheard: a HIGH head or EXPOSURE: UNSAFE in the text that
        # DID arrive still decides (R2 finding 6).
        if ac_mode == "exposure" and unsafe_signal(raw_answer):
            decision = "unsafe"
            status += " | UNSAFE signal in the text that arrived"
        args.decision = decision
    elif ac_mode:
        code, status, decision = validate_attack_classes(
            critique, ac_mode, plan_text, getattr(args, "attempt", 1), raw=raw_answer,
            field=reasoning if answer_from_reasoning else content)
        if answer_from_reasoning:
            status += " | answer taken from the reasoning field (content was empty)"
        # The unsafe signal is read from everything the model sent (a HIGH head or an
        # EXPOSURE: UNSAFE that strip_thinking() removed still decides) INSIDE
        # validate_attack_classes, so exit, status and decision agree (R3 finding 1).
        args.decision = decision
    else:
        code, status = validate(critique, args, p)
    header = (f"# Reviewer: {p['model']} via {p['name']} (fallback — not the primary reviewer)\n"
              f"# Round: {args.round_no} | Plan SHA256: {plan_hash}\n"
              f"# Status: {status}\n"
              + (f"# Effective decision: {decision}\n" if decision else "") + "\n")
    output = header + critique + "\n"
    if args.out:
        try:
            write_atomically(args.out, output)
        except OSError as exc:
            print(f"ERROR: cannot write {args.out}: {exc}; no verdict was published.")
            return 2
        print(f"Review written: {args.out}")
    else:
        print(output)
    print(f"{status} | findings: {count_findings(critique, heads=bool(ac_mode))} "
          f"| plan-sha256: {plan_hash} | reviewer: {p['name']}")
    # FALLBACK.md: "Every fallback round is recorded as: ## Round <n> — <model>
    # (via <reviewer>, fallback — plan-text only, no repo access)". Both halves of
    # that rule were broken: the log was optional, and the heading dropped the
    # limitation the rule exists to put in front of the reader (audit 2026-08-30).
    base = EXPOSURE_FALLBACK_LABEL if ac_mode == "exposure" else FALLBACK_LABEL
    label = base if code == 0 else f"{base}, INVALID ATTEMPT, does not count as a round"
    entry = (f"\n## Round {args.round_no} — {p['model']} (via {p['name']}, {label})\n\n"
             f"_Status: {status} · plan SHA256 {plan_hash}_\n\n")
    if decision:
        # One entry per attempt: the report AND the decision that counts, written
        # together under the lock -- the skill appends nothing (plan T29a, B.7).
        # The decision is metadata ABOVE the report, and every report line is quoted
        # with `> `, split by every line break str.splitlines() knows: no line of the
        # model's text can begin like `effective decision:` or `## Round` (R2 finding 7).
        quoted = "\n".join(("> " + ln) if ln else ">" for ln in critique.splitlines())
        entry += (f"effective decision: {decision}\n\n"
                  f"Report (quoted verbatim, not metadata):\n\n{quoted}\n")
    else:
        entry += f"{critique}\n"
    try:
        with _open_append(args.append_log) as fh:
            fh.write(entry)
    except LogRefused as exc:
        print(f"ERROR: {exc}")
        return 2
    print(f"Round appended to {args.append_log}")
    return code


PART_SUFFIX = ".claudex-part"
# Same value as codex_ro.LOCK_SUFFIX (a test pins them together). Kept local: this
# script is the egress boundary and does not import the wrapper at runtime.
LOCK_SUFFIX = ".claudex-lock"
_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT


def write_atomically(target, text):
    """Replace the target only once the whole reply is on disk.

    A failed round used to leave the PREVIOUS round's verdict sitting at --out,
    so a reader who checked the file rather than the exit code saw a stale
    approval for the current plan (audit 2026-08-30).

    The staging file has a unique, exclusively created name (mkstemp in the
    target's directory): the old fixed `<out>.claudex-part` let two runs write
    through one file and let a pre-planted name or link redirect the write
    (T24, plan 2026-11-02). Only this call's own staging file is ever removed.
    """
    target = Path(target)
    fd, staging_name = tempfile.mkstemp(prefix=target.name + ".", suffix=PART_SUFFIX,
                                        dir=str(target.parent))
    try:
        try:
            fh = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        except BaseException:
            # fdopen did not take ownership: close the raw descriptor, or the
            # staging file stays open (and undeletable on Windows).
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(staging_name, target)
    finally:
        try:
            os.unlink(staging_name)
        except FileNotFoundError:
            pass


class OutputBusy(Exception):
    """An output lock is held by another run; nothing was touched."""


class LogRefused(Exception):
    """The append log changed into something it is not safe to write through."""


def _lstat(path):
    """lstat, or None when the path is absent. Any other error propagates:
    "cannot tell" must never be read as "nothing there"."""
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _is_reparse(st):
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_POINT)


def _open_append(path):
    """Open the append log through a handle that was validated after opening.

    The check done before the long review request is stale by the time the
    append happens, so it is repeated here under the lock, on the handle itself.
    lstat immediately before (a link or reparse point refuses), then open: an
    absent log only exclusively (O_CREAT|O_EXCL, so nothing that appears in
    between is written through), an existing one without O_CREAT; O_NOFOLLOW
    where the platform has it. Then (st_dev, st_ino) of the lstat must match
    fstat of the handle, and the handle must be a regular file with a single
    link and not a reparse point.
    """
    flags = (os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_BINARY", 0))
    try:
        before = _lstat(path)
        if _is_link_or_reparse(before):
            raise LogRefused(f"the append log {path} is a symlink or reparse point; "
                             "nothing was written to it.")
        if before is not None and not stat.S_ISREG(before.st_mode):
            raise LogRefused(f"the append log {path} is not a regular file; "
                             "nothing was written to it.")
        if before is None:
            # Absent: create it exclusively, so nothing that appears between the
            # lstat and the open (a link, another run's file) is written through.
            try:
                fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                raise LogRefused(f"the append log {path} was created by someone else "
                                 "while the review ran; nothing was written to it.") from None
        else:
            # O_NONBLOCK (POSIX): a FIFO swapped in after the lstat must fail
            # (ENXIO) instead of blocking while both locks are held; the fstat
            # below then rejects anything that is not a regular file.
            fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0), 0o600)
    except OSError as exc:
        raise LogRefused(f"cannot open the append log {path} safely: {exc}") from None
    try:
        fst = os.fstat(fd)
        problem = None
        if not stat.S_ISREG(fst.st_mode) or _is_reparse(fst):
            problem = "is not a regular file"
        elif fst.st_nlink != 1:
            problem = "is hard-linked to another name"
        elif before is not None and (_is_link_or_reparse(before)
                                     or (before.st_dev, before.st_ino) != (fst.st_dev, fst.st_ino)):
            problem = "was replaced while the review ran"
        if problem:
            raise LogRefused(f"the append log {path} {problem}; nothing was written to it.")
        return os.fdopen(fd, "a", encoding="utf-8", newline="\n")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _is_link_or_reparse(st):
    if st is None:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(
        getattr(st, "st_file_attributes", 0) & _REPARSE_POINT)


def _alias_spelling_problem(label, path):
    """Reason to refuse a Windows alias or stream spelling of the leaf name, else None.
    Lexical, on the name AS GIVEN: abspath() on Windows already drops a trailing dot or
    space, so this must run before any normalisation (checked_write_target)."""
    base = os.path.basename(str(path))
    if (base and (base[-1] in ". " or ":" in base or re.search(r"~\d", base)
                  or any(ord(c) < 32 or ord(c) == 127 for c in base))):
        return (f"{label} {path} uses a Windows alias or stream spelling (trailing dot "
                "or space, ':', 8.3 '~<digit>' name, control character); refusing it "
                "on every OS because it would address a file under a different lock.")
    return None


def _refuse_outputs(out, log):
    """Reason to refuse these output names before anything is touched, else None."""
    named = [("--out", out)] if out else []
    named.append(("--append-log", log))
    for label, path in named:
        alias = _alias_spelling_problem(label, path)
        if alias:
            return alias
        base = os.path.basename(str(path))
        low = base.lower()
        for suffix in (LOCK_SUFFIX, PART_SUFFIX):
            if low.endswith(suffix):
                return (f"{label} {path} ends in {suffix}, a name this tool reserves "
                        "for its own lock/staging files; choose another name.")
        try:
            st = _lstat(path)
        except OSError as exc:
            return f"{label} {path} cannot be inspected ({exc}); refusing to touch it."
        if _is_link_or_reparse(st):
            return f"{label} {path} is a symlink or reparse point; refusing to write through it."
        if label == "--append-log" and st is not None and not stat.S_ISREG(st.st_mode):
            return (f"{label} {path} is not a regular file (FIFO, device, directory); "
                    "refusing to open it.")
        if st is not None and st.st_nlink > 1:
            return (f"{label} {path} is hard-linked to another name; refusing to write "
                    "data that other names share.")
    if out:
        a, b = os.path.realpath(out), os.path.realpath(log)
        same = os.path.normcase(a) == os.path.normcase(b)
        if not same and os.path.exists(out) and os.path.exists(log):
            try:
                same = os.path.samefile(out, log)
            except OSError:
                same = False
        if same:
            return "--out and --append-log name the same file; the verdict would overwrite the log."
    return None


def _lock_diagnostic(lock):
    """Holder text of an existing lock for the message, bounded and link-safe.

    POSIX: lstat must show a regular single-link file, it is opened O_NOFOLLOW |
    O_NONBLOCK, fstat must show the same inode, at most 200 bytes are read.
    Windows: the text is never read (an open() there cannot be bounded or made
    reparse-safe with the standard library) -- the message names the path only.
    """
    named = f"{lock}"
    if os.name == "nt":
        return named
    try:
        st = os.lstat(lock)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return f"{named} (holder not shown)"
        fd = os.open(lock, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
        try:
            fst = os.fstat(fd)
            if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISREG(fst.st_mode):
                return f"{named} (holder not shown)"
            raw = os.read(fd, 200)
        finally:
            os.close(fd)
    except OSError:
        return f"{named} (holder not shown)"
    holder = raw.decode("utf-8", errors="replace").strip()
    holder = "".join(c if c.isprintable() else "?" for c in holder)
    return f"{named}: {holder}"


def _release_locks(locks):
    for lock in locks:
        try:
            os.unlink(lock)
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f"WARNING: could not remove the lock {lock}: {exc} -- delete it by hand.")


def _acquire_locks(paths):
    """Create `<path>.claudex-lock` for every path (sorted, O_EXCL) or raise OutputBusy.

    Any existing lock, or any failure to create one, releases what this call already
    took and raises: nothing is deleted or written by a run that did not get them all.
    """
    taken = []
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_BINARY", 0))
    for lock in sorted({str(p) + LOCK_SUFFIX for p in paths}):
        try:
            fd = os.open(lock, flags, 0o600)
        except FileExistsError:
            _release_locks(taken)
            raise OutputBusy(
                f"another run holds {_lock_diagnostic(lock)}\n"
                "  Refusing: sharing an output would let the two runs overwrite each "
                "other's evidence. If no run is active the lock is left over from a "
                "crash -- check, then delete it by hand.") from None
        except OSError as exc:
            _release_locks(taken)
            raise OutputBusy(f"cannot create the lock {lock}: {exc}") from None
        taken.append(lock)  # owned from the moment it exists
        try:
            try:
                fh = os.fdopen(fd, "w", encoding="utf-8")
            except BaseException:
                # fdopen did not take ownership: close the raw descriptor first,
                # an open handle blocks deleting the lock on Windows.
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            with fh:
                fh.write(f"fallback_review pid={os.getpid()} "
                         f"{time.strftime('%Y-%m-%dT%H:%M:%S')}\n")
        except BaseException as exc:
            _release_locks(taken)
            if isinstance(exc, Exception):
                raise OutputBusy(f"cannot initialise the lock {lock}: {exc}") from None
            raise
    return taken


def validate(critique, args, p, plan_text=None):
    """Apply the verdict grammar and the rubber-stamp gate.

    Returns (exit_code, status_line). Legacy modes (VERDICT or --require-verdicts):
    0 with the verdict summary, or 3 with an 'INVALID: ...' reason. Attack-class modes
    (`args.attack_classes` = plan|exposure): the coverage check of
    validate_attack_classes() instead of the finding minimum -- 0 when the AC1..AC10
    block is complete, EXIT_AC_INCOMPLETE (5) when the answer was received but the block
    is incomplete or uncheckable; plan mode needs `plan_text`, the text the prompt was
    built from. The effective decision of those modes is not returned here: run_review()
    logs it and main() prints it as the one stdout line `DECISION: <value>`. Markdown
    decoration around a verdict line is tolerated (**VERDICT: X**, etc.).

    The verdict must be the LAST non-blank line, which is what the system prompt
    asks for ("End your reply with EXACTLY one line"). The parser used to accept
    the last match anywhere in the reply, so a model could write `VERDICT:
    APPROVED` mid-text and carry on -- the documented grammar was a suggestion
    rather than a boundary (audit 2026-08-30). With several named verdicts the
    requirement is that they occupy the closing lines, in any order.
    """
    ac_mode = getattr(args, "attack_classes", None)
    if ac_mode:
        code, status, _decision = validate_attack_classes(
            critique, ac_mode, plan_text, getattr(args, "attempt", 1))
        return code, status
    DECOR = r"[\s*_`>#-]*"
    lines = [line for line in critique.splitlines() if line.strip()]
    # As many closing lines as there are verdicts to find, plus nothing else.
    expected = len(args.require_verdicts.split(",")) if args.require_verdicts else 1
    tail = "\n".join(lines[-expected:]) if lines else ""

    def last_verdict(name, values):
        rx = rf"^{DECOR}{re.escape(name)}:\s*({'|'.join(map(re.escape, values))})[\s*_`.!]*$"
        found = re.findall(rx, tail, flags=re.MULTILINE | re.IGNORECASE)
        return found[-1].upper() if found else None

    findings = count_findings(critique)
    if args.require_verdicts:
        # Custom grammar: every named verdict must appear; first value = pass.
        results, missing, all_pass = [], [], True
        for entry in args.require_verdicts.split(","):
            name, _, vals = entry.strip().partition(":")
            values = [v.strip() for v in vals.split("|") if v.strip()]
            got = last_verdict(name.strip(), values)
            if got is None:
                missing.append(name.strip())
                continue
            results.append(f"{name.strip().upper()}: {got}")
            if got != values[0].upper():
                all_pass = False
        if missing:
            return 3, (f"INVALID: missing verdict line(s) {missing} — "
                       "do not record this as a round")
        if args.round_no == 1 and all_pass and findings < args.min_findings:
            return 3, (f"INVALID: rubber-stamp suspicion — all verdicts passing in "
                       f"round 1 with only {findings} finding(s) (< {args.min_findings})")
        return 0, " | ".join(results)

    verdict = last_verdict("VERDICT", ["APPROVED", "REVISE"])
    if verdict is None:
        return 3, ("INVALID: no VERDICT line at the end of the reply — "
                   "do not record this as a round")
    if args.round_no == 1 and verdict == "APPROVED" and findings < args.min_findings:
        return 3, (f"INVALID: rubber-stamp suspicion — APPROVED in round 1 with only "
                   f"{findings} finding(s) (< {args.min_findings}); check the "
                   "model/prompt, or skip the review and log the plan as not cross-reviewed")
    return 0, f"VERDICT: {verdict}"


# Exit code of a received plan or exposure answer whose attack-class block is incomplete
# (plan T29a, B.7). Exit 2 and 3 keep their documented meaning.
EXIT_AC_INCOMPLETE = 5


def _verdict_line_count(text, mode):
    """How many lines of `text` read as a verdict line of `mode` -- the same loose,
    case-insensitive match attack_class_coverage() counts with."""
    name = "EXPOSURE" if mode == "exposure" else "VERDICT"
    any_rx = re.compile(rf"^{_VERDICT_DECOR}{name}:", re.IGNORECASE)
    return sum(1 for ln in _regions(text).split("\n") if any_rx.match(ln.strip()))


def _closing_line_owned(field, mode):
    """True when the last non-blank PHYSICAL line of `field` (the answer field as the
    provider sent it, reasoning spans included) is the closing verdict line on its own --
    the rule attack_class_coverage() applies to the native answer file (gate N2 DOD-1)."""
    lines = [ln for ln in _nl(field).split("\n") if ln.strip()]
    name = "EXPOSURE" if mode == "exposure" else "VERDICT"
    return bool(lines) and _verdict_re(name).match(lines[-1].strip()) is not None


def checked_coverage(answer, mode, plan_text=None, raw=None, field=None):
    """attack_class_coverage() plus the two contradiction rules -- the ONE coverage check
    behind both the native checker (attack_classes.py check) and the fallback adapter, so
    the two cannot disagree on the same answer (gate finding DOD-1).

    `raw` (adapter only) is everything the provider sent: content with its `<think>` spans
    AND the separate reasoning field. A second verdict line or a finding head there that
    the visible answer does not carry makes the block incomplete (R2 finding 5, R3 finding
    1); heads are matched as a multiset by (id, severity), in linear time.

    `field` (adapter only) is the answer field `answer` was stripped from. Its closing
    verdict must own the last physical line there, as in the native answer file: a
    `<think>` span sharing or following that line makes the block incomplete (gate N2
    DOD-1), where stripping the span first would have accepted it.

    Exposure: an UNSAFE signal (in `raw` if given, else in the answer) against a verdict
    that is not `EXPOSURE: UNSAFE` is a contradiction -- incomplete, never COMPLETE. The
    decision stays `unsafe` (coverage_decision reads the signal first); the checker exits
    1 for it, the adapter EXIT_AC_INCOMPLETE."""
    cov = attack_class_coverage(answer, mode, plan_text)
    if mode not in ("exposure", "plan") or not isinstance(answer, str):
        return cov
    name = "EXPOSURE" if mode == "exposure" else "VERDICT"
    sent = answer if raw is None else raw
    extra, hidden = [], []
    if field is not None and not _closing_line_owned(field, mode):
        extra.append(f"the {name}: line does not stand on the last line of its own in the "
                     f"answer as sent (a <think> span shares or follows it)")
    if raw is not None:
        if _verdict_line_count(raw, mode) > 1:
            extra.append(f"more than one {name}: line in what the provider sent (a <think> "
                         f"span or the reasoning field carries another one)")
        visible = collections.Counter(cov.heads)
        for head in finding_heads(raw):
            if visible[head] > 0:
                visible[head] -= 1  # multiset: each visible head covers one raw copy
            else:
                hidden.append(head)
        if hidden:
            extra.append("finding head(s) in what the provider sent that the visible answer "
                         "does not carry (a <think> span or the reasoning field): "
                         + ", ".join(f"{f} [{s}]" for f, s in hidden[:5]))
    if extra:
        cov = Coverage(False, cov.reasons + extra, cov.result, cov.heads + hidden)
    if mode == "exposure" and cov.complete and cov.result != "UNSAFE" and unsafe_signal(sent):
        cov = Coverage(False, cov.reasons + [
            f"an UNSAFE signal contradicts the verdict EXPOSURE: {cov.result}"],
            cov.result, cov.heads)
    return cov


def validate_attack_classes(critique, mode, plan_text, attempt=1, raw=None, field=None):
    """The attack-class modes: (exit_code, status_line, decision).

    The same checker and the same decision table as attack_classes.py -- this IS the
    plugin file, and both go through checked_coverage(), so there is no second check
    that could disagree with the log. No minimum finding count here: a complete
    SAFE/APPROVED without findings is valid. 0 = complete; EXIT_AC_INCOMPLETE = received
    but incomplete (or uncheckable).

    `raw` is everything the provider sent (see checked_coverage): an early verdict or a
    head that strip_thinking() removed still counts, and the UNSAFE signal is read from
    `raw`. Exit, status and decision all come from this one check, so the status can
    never read `SAFE | COVERAGE: COMPLETE` beside an `unsafe` decision: an UNSAFE signal
    against a visible SAFE verdict is incomplete, and the status shows `RESULT: UNSAFE`."""
    name = "EXPOSURE" if mode == "exposure" else "VERDICT"
    try:
        cov = checked_coverage(critique, mode, plan_text, raw, field)
        sent = critique if raw is None else raw
        decision, _check_exit = coverage_decision(mode, cov, sent, attempt)
        unsafe_hidden = (mode == "exposure" and raw is not None and unsafe_signal(raw)
                         and not unsafe_signal(critique))
    except Exception as exc:  # a checker that breaks is no review, never a pass
        return EXIT_AC_INCOMPLETE, f"INVALID: attack-class check failed ({_ascii(exc)})", "no-review"
    if cov.complete:
        return 0, f"{name}: {cov.result} | COVERAGE: COMPLETE", decision
    # Every reason: the next plan round carries each one forward as a finding (B.7).
    why = "; ".join(_ascii(r) for r in cov.reasons)
    shown = "UNSAFE" if decision == "unsafe" else cov.result
    status = f"INVALID: attack-class block incomplete ({why}) | RESULT: {shown}"
    if unsafe_hidden:
        status += " | UNSAFE signal outside the visible answer"
    return EXIT_AC_INCOMPLETE, status, decision


class _UsageError(Exception):
    """An argument error in the attack-class modes: it ends in `DECISION: no-review`."""


class _Parser(argparse.ArgumentParser):
    """argparse, except that in the attack-class modes a usage error is routed through
    the one-line decision envelope instead of leaving stdout empty (R2 finding 14)."""

    decision_envelope = False

    def error(self, message):
        if self.decision_envelope:
            raise _UsageError(message)
        super().error(message)


def _asks_for_attack_classes(argv):
    """True when the command line names --attack-classes or --attempt in any spelling
    argparse accepts (`--x=v`, an unambiguous prefix such as `--att`). Decided BEFORE
    parsing, so that a parse error in that mode still prints the decision line."""
    for tok in argv:
        if tok == "--":
            break
        opt = tok.split("=", 1)[0]
        if opt.startswith("--at") and (
                "--attack-classes".startswith(opt) or "--attempt".startswith(opt)):
            return True
    return False


def _usage_no_review(ap, message):
    """The attack-class usage error: diagnostics on stderr, ONE decision line on stdout."""
    ap.print_usage(sys.stderr)
    sys.stderr.write(f"{ap.prog}: error: {message}\n")
    sys.stderr.flush()
    try:
        sys.stdout.reconfigure(newline="\n")
    except (AttributeError, ValueError):
        pass
    sys.stdout.write("DECISION: no-review\n")
    sys.stdout.flush()
    return 2


def main():
    ap = _Parser(description=__doc__.splitlines()[0])
    ap.add_argument("--plan", help="plan file (inlined into the prompt)")
    ap.add_argument("--log", help="review log so far (inlined; replaces the "
                                  "resumed-session memory the primary reviewer had)")
    ap.add_argument("--reviewer", help="profile name, one of CLAUDEX_REVIEWERS in "
                                       "~/.claudex/fallback.env (default: the first)")
    ap.add_argument("--chain", action="store_true",
                    help="walk CLAUDEX_REVIEWERS in order: preflight each, use the "
                         "first viable one, move on when a provider is out of "
                         "quota/credits — every skip is reported")
    ap.add_argument("--round", type=int, default=1, dest="round_no")
    ap.add_argument("--out", help="write the critique here (default: stdout)")
    ap.add_argument("--append-log",
                    help="REQUIRED for a review run. Appends this round to the review "
                         "log (e.g. PLAN-REVIEW-LOG.md) as '## Round <n> — <model> "
                         "(via <reviewer>, " + FALLBACK_LABEL + ")' with the status "
                         "line and the full critique — INVALID attempts are appended "
                         "too, labeled as not counting. Findings never live only in a "
                         "chat transcript.")
    ap.add_argument("--system-file",
                    help="file whose content replaces the built-in plan-review "
                         "system prompt — lets other gates (e.g. codex-verify) "
                         "reuse the transport/preflight/chain with their own prompt")
    ap.add_argument("--require-verdicts",
                    help="comma-list NAME:PASSVAL|OTHERVAL[|...] replacing the "
                         "default 'VERDICT: APPROVED|REVISE' grammar, e.g. "
                         "'DOD:COMPLETE|INCOMPLETE,QUALITY:ACCEPTABLE|REVISE,"
                         "SECURITY:PASS|FAIL'. Every named verdict line must "
                         "appear or the review is invalid (exit 3); the FIRST "
                         "value of each entry counts as its passing value for "
                         "the rubber-stamp gate")
    ap.add_argument("--min-findings", type=int, default=None,
                    help="legacy modes, round 1: an APPROVED with fewer numbered findings "
                         "is treated as a rubber stamp (exit 3); default "
                         "CLAUDEX_FALLBACK_MIN_FINDINGS (an integer >= 3), else 3. May "
                         "only raise that minimum, never lower it. Not used with "
                         "--attack-classes")
    ap.add_argument("--attack-classes", choices=("plan", "exposure"),
                    help="attack-class mode (plan T29a): the reply must end in the AC1..AC10 "
                         "block; checked by attack_class_coverage() instead of the minimum "
                         "finding count. plan: the built-in prompt carries the plan questions; "
                         "exposure: --system-file carries the exposure prompt. stdout is ONE "
                         "line 'DECISION: <value>', everything else goes to stderr; exit 5 = "
                         "received but the block is incomplete")
    ap.add_argument("--attempt", type=int, default=1,
                    help="attack-class modes: attempt number for the decision table "
                         "(exposure: an UNSAFE signal is unsafe on every attempt; only "
                         "without one is an incomplete block 1 -> rerun, 2 -> no-review)")
    ap.add_argument("--review-root",
                    help="REQUIRED except with --list: the review root (\"$TARGET\"), which "
                         "must be the working directory itself, alias-free. The policy "
                         "chain, the read roots and the write roots derive from it")
    ap.add_argument("--list", action="store_true", help="list configured reviewers and exit")
    ap.add_argument("--check", action="store_true",
                    help="preflight all configured reviewers (reachability/auth/"
                         "credits where the provider exposes them) and exit")
    ap.decision_envelope = _asks_for_attack_classes(sys.argv[1:])
    try:
        args = ap.parse_args()
        if args.attack_classes:
            ap.decision_envelope = True
            if args.require_verdicts:
                ap.error("--attack-classes replaces --require-verdicts; pass only one")
            if args.attack_classes == "exposure" and not args.system_file:
                ap.error("--attack-classes exposure needs --system-file (the exposure prompt)")
            if args.attack_classes == "plan" and args.system_file:
                ap.error("--attack-classes plan uses the built-in prompt; drop --system-file")
            if args.list or args.check:
                ap.error("--attack-classes is a review mode; not with --list/--check")
            # Checked before any preflight or provider contact: the decision table
            # knows attempts 1 and 2 only (R2 finding 14).
            if args.attempt not in (1, 2):
                ap.error(f"--attempt must be 1 or 2, not {args.attempt}")
        else:
            ap.decision_envelope = False
            # The environment default is read here, in the one mode that uses it: an
            # invalid value used to raise a traceback while the parser was still being
            # built, even in the attack-class modes, which ignore it (gate-2 QUALITY-2).
            # Plan B.8 (F22, F39): the trusted minimum is the variable when set (an
            # integer >= MIN_FINDINGS_FLOOR, never silently raised), else the floor; the
            # argument is taken only when it is at least that high. Both can only RAISE
            # the bar -- a rubber stamp with zero findings is no longer one flag away.
            floor = MIN_FINDINGS_FLOOR
            raw = os.environ.get("CLAUDEX_FALLBACK_MIN_FINDINGS")
            if raw is not None:
                try:
                    floor = int(raw)
                except ValueError:
                    ap.error(f"CLAUDEX_FALLBACK_MIN_FINDINGS must be an integer, not {_ascii(raw, 40)!r}")
                if floor < MIN_FINDINGS_FLOOR:
                    ap.error(f"CLAUDEX_FALLBACK_MIN_FINDINGS must be at least "
                             f"{MIN_FINDINGS_FLOOR}, not {floor}; it can only raise the minimum")
            if args.min_findings is None:
                args.min_findings = floor
            elif args.min_findings < floor:
                ap.error(f"--min-findings {args.min_findings} is below the trusted minimum "
                         f"{floor} (CLAUDEX_FALLBACK_MIN_FINDINGS, else {MIN_FINDINGS_FLOOR}); "
                         "it can only raise it")
    except _UsageError as exc:
        return _usage_no_review(ap, str(exc))
    if args.attack_classes:
        return _main_attack_classes(args, ap)
    return _main(args, ap)


def _main_attack_classes(args, ap):
    """The attack-class modes: stdout carries exactly one line, `DECISION: <value>`, as
    the last action; every diagnostic -- provider errors included, whose HTTP bodies can
    hold any text -- goes to stderr. Exit codes as _main, plus 5."""
    real_stdout = sys.stdout
    for stream in (sys.stderr,):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    args.decision = None
    code = 2
    try:
        with contextlib.redirect_stdout(sys.stderr):
            try:
                code = _main(args, ap)
            except _UsageError as exc:  # e.g. --plan or --append-log missing
                ap.print_usage(sys.stderr)
                sys.stderr.write(f"{ap.prog}: error: {exc}\n")
                code = 2
            except InputRefused as exc:  # plan, log or system file refused or unreadable
                sys.stderr.write(f"ERROR: {_ascii(exc, 2000)}\n")
                code = 2
    finally:
        decision = args.decision if code in (0, EXIT_AC_INCOMPLETE) and args.decision else "no-review"
        try:
            real_stdout.reconfigure(newline="\n")
        except (AttributeError, ValueError):
            pass
        real_stdout.write(f"DECISION: {decision}\n")
        real_stdout.flush()
    return code


def _main(args, ap):
    global _REVIEW_ROOT
    # Plan H.4: every mode that sends or writes names its review root, and it must be the
    # working directory itself. Checked first, before profiles, inputs or outputs.
    if args.review_root is None:
        if not args.list:
            ap.error("--review-root is required (the review root, run from it: "
                     "env -C \"$TARGET\" ... --review-root \"$TARGET\"); only --list "
                     "goes without it")
    else:
        try:
            cwd = os.getcwd()
        except OSError:
            print("ERROR: --review-root: the working directory cannot be determined.")
            return 2
        problem = review_root_problem(args.review_root, cwd)
        if problem:
            print(f"ERROR: {problem}")
            return 2
        _REVIEW_ROOT = cwd

    # Profiles come from ~/.claudex/fallback.env only; a working-directory .env is never
    # opened (plan B.1). An unreadable or unsafe user file stops here, before anything
    # else happens.
    try:
        _profile_store()
    except InputRefused as exc:
        print(f"ERROR: reviewer profiles: {_ascii(exc, 2000)}")
        return 2

    if args.list or args.check:
        names = reviewer_names()
        if not names:
            print("No reviewers configured (CLAUDEX_REVIEWERS / CLAUDEX_REVIEWER_*_BASE_URL "
                  f"in {PROFILE_FILE_SHOWN})." + _no_reviewers_hint())
            return 2
        worst = 0
        for n in names:
            try:
                p = profile(n)
            except SystemExit as exc:
                print(f"{n}: INCOMPLETE — {exc}")
                worst = 2
                continue
            key = "key set" if p["api_key"] else "no key (local endpoint?)"
            line = f"{n}: {p['model']} @ {p['base_url']} [{key}]"
            if args.check:
                ok, detail = preflight(p)
                line += f" -> {'OK' if ok else 'UNAVAILABLE'}: {detail}"
                if not ok:
                    worst = max(worst, 1)
            print(line)
        return worst if args.check else 0

    if not args.plan:
        ap.error("--plan is required (unless --list/--check)")
    if not args.append_log:
        # FALLBACK.md: "Findings never live only in the chat." The flag was
        # optional until 2026-08-30, so the documented rule held only for whoever
        # remembered to pass it.
        ap.error("--append-log is required: every fallback round is recorded, "
                 "including the invalid ones. Name the review log.")
    if args.reviewer is not None:
        # B.10: --reviewer picks from the chain the user configured; a profile that is
        # defined but left out of CLAUDEX_REVIEWERS cannot be selected directly.
        # Checked before any output is touched.
        names = reviewer_names()
        if args.reviewer not in names:
            print(f"ERROR: --reviewer {_ascii(args.reviewer, 60)!r} is not in the configured "
                  f"chain (CLAUDEX_REVIEWERS in {PROFILE_FILE_SHOWN}: "
                  f"{', '.join(names) or 'none'}).")
            return 2

    # Plan H.1: write roots and collisions first, then the leaf checks -- all of it
    # before a lock is taken or --out is cleared in _review().
    refusal = _refuse_write_targets(args) or _refuse_outputs(args.out, args.append_log)
    if refusal:
        print(f"ERROR: {refusal}")
        return 2
    try:
        locks = _acquire_locks([p for p in (args.out, args.append_log) if p])
    except OutputBusy as exc:
        print(f"ERROR: {exc}")
        return 2
    try:
        return _review(args)
    finally:
        _release_locks(locks)


def _review(args):
    """The review proper, run while this process holds the output locks."""
    # Clear a previous round's verdict BEFORE anything can fail. Otherwise a run
    # that never reaches run_review() leaves a stale approval at --out for the
    # current plan. The locks are held, so no other run is mid-publication.
    if args.out and os.path.lexists(args.out):
        os.unlink(args.out)

    names = reviewer_names()
    if args.chain:
        candidates = names
    else:
        name = args.reviewer or (names[0] if names else None)
        candidates = [name] if name else []
    if not candidates:
        print("ERROR: No fallback reviewer configured. Set CLAUDEX_REVIEWERS and a "
              f"CLAUDEX_REVIEWER_<NAME>_* profile in {PROFILE_FILE_SHOWN} (see .env.example)."
              + _no_reviewers_hint())
        return 2

    # ONE read of the plan: hash and prompt come from the same bytes (plan T29a, B.7).
    # Hashing the path and reading it again were two reads, and a write between them
    # made the stamped hash certify a text the reviewer never saw.
    plan_bytes = read_confined_bytes(args.plan, "--plan")
    plan_hash = hashlib.sha256(plan_bytes).hexdigest()
    plan_text = decode_text(plan_bytes)  # reaches the check only as run_review's parameter
    # read_confined, not read_text: everything joined here is inlined into a
    # prompt bound for a remote model.
    # Composed from labelled sections, so a scan finding names the input and its own line
    # (inspection R1 finding 11); the text is the same as before.
    sections = []
    if args.log:
        sections += [
            ("Review history so far (earlier findings and the planner's "
             "responses — check whether they are addressed, and find what is "
             "new):\n=== BEGIN LOG ===\n", None),
            (read_confined(args.log, "--log"), "--log"),
            ("\n=== END LOG ===\n\n", None)]
    sections += [
        (f"Review round {args.round_no}. The plan under review "
         f"(SHA256 {plan_hash[:16]}):\n=== BEGIN PLAN ===\n", None),
        (plan_text, "--plan"),
        ("\n=== END PLAN ===", None)]
    user_content, user_sources = compose_sections(sections)
    # Read ONCE: the text that is scanned is the text that is sent (plan B.11).
    system_prompt = system_prompt_for(args)
    system_label = "--system-file" if args.system_file else "built-in system prompt"
    scanned = []

    def scan():
        # Lazily, at most once per run: only a profile that needs it starts gitleaks.
        if not scanned:
            scanned.append(scan_request([(system_label, system_prompt),
                                         ("user message", user_content, user_sources)]))
        return scanned[0]

    for name in candidates:
        try:
            p = profile(name)
        except SystemExit as exc:
            if not args.chain:
                print(f"ERROR: {exc}")
                return 2  # config error — keep the documented exit-code contract
            print(f"CHAIN: skipping '{name}' — {exc}")
            continue

        # Plan B.11: before ANY contact with this provider, preflight included.
        refusal = scan_refusal(p, scan)
        if refusal:
            if not args.chain:
                print(f"ERROR: {name}: {refusal}")
                return 2
            print(f"CHAIN: skipping '{name}' -- {refusal}")
            continue

        ok, detail = preflight(p)
        if not ok and args.chain and detail.startswith("unreachable"):
            # Transient network stumble gets one retry before the chain moves on.
            print(f"CHAIN: preflight {name}: {detail} — retrying once ...")
            ok, detail = preflight(p)
        print(f"{'CHAIN: ' if args.chain else ''}preflight {name}: "
              f"{'OK' if ok else 'UNAVAILABLE'} — {detail}")
        if not ok:
            if not args.chain:
                print("ERROR: reviewer unavailable — pick another (--reviewer/--chain) "
                      "or wait/skip per FALLBACK.md.")
                return 2
            continue

        attempts = 2  # one retry for transient failures on this provider
        while attempts:
            attempts -= 1
            try:
                return run_review(p, args, plan_hash, user_content, plan_text, system_prompt)
            except ProviderError as exc:
                kind = "terminal" if exc.terminal else "transient"
                print(f"{'CHAIN: ' if args.chain else 'ERROR: '}{name}: {exc} [{kind}]")
                if exc.terminal:
                    break
                if attempts:
                    print(f"{'CHAIN: ' if args.chain else ''}retrying {name} once ...")
        if not args.chain:
            return 2
        print(f"CHAIN: '{name}' failed — moving to the next configured reviewer.")

    if args.chain:
        print("ERROR: every configured reviewer failed preflight or errored. "
              "Remaining options per FALLBACK.md: wait for the Codex reset, or "
              "skip the review with an explicit log entry.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
