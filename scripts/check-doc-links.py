#!/usr/bin/env python3
# STATUS: DIAMANT VGT SUPREME
"""Validate relative documentation links and the root Markdown layout.

The checker is deliberately stdlib-only so it can run in the existing CI image
next to the other release gates. It scans every Markdown file in the repository
while ignoring generated/vendored trees and the local ``Next.md`` handoff note.

Rules:
* Markdown inline links/images, reference definitions, resolved reference
  usages and simple HTML ``<img src>`` / ``<a href>`` attributes are checked.
* External URLs (``http``, ``https``, ``mailto``, ``data``, ``file`` and other
  URI schemes), protocol-relative URLs and fragment-only links are skipped.
* Fenced code blocks, inline code spans and HTML comments are ignored.
* Query strings, fragments and percent-encoded paths (for example ``%20``) are
  handled; a target must stay inside the repository root.
* The repository root must contain exactly the eight standard Markdown files
  and no other Markdown file. ``Next.md`` is local and ignored.
"""

from __future__ import annotations

import argparse
import bisect
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT_MARKDOWN_FILES = frozenset(
    {
        "README.md",
        "README.de.md",
        "README.ru.md",
        "README.zh.md",
        "AGENTS.md",
        "ARCHITECTURE.md",
        "CHANGELOG.md",
        "SECURITY.md",
    }
)
EXCLUDED_DIR_NAMES = frozenset({".git", "node_modules", "target"})
EXCLUDED_DIR_PREFIXES = ("rust/vendor",)
IGNORED_MARKDOWN_NAMES = frozenset({"Next.md"})

MAX_LINK_TEXT = 4096
MAX_INLINE_DESTINATION = 16384

SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
REF_DEF_RE = re.compile(r"^ {0,3}\[([^\]\n]+)\]:[ \t]*(.*)$")
MD_ESCAPE_RE = re.compile(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])")
HTML_TAG_RE = re.compile(r"<(?:img|a|source)\b[^>]*>", re.IGNORECASE | re.DOTALL)
HTML_ATTR_RE = re.compile(
    r"\b(src|href)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE
)
HTML_TAG_NAME_RE = re.compile(r"<\s*([A-Za-z]+)")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)


def _mask_preserving_newlines(chunk: str) -> str:
    return re.sub(r"[^\n]", " ", chunk)


def mask_fenced_code(text: str) -> str:
    """Blank fenced code blocks while preserving the line count."""
    out: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in text.split("\n"):
        if not fence_char:
            match = FENCE_OPEN_RE.match(line)
            if match and not (match.group(1)[0] == "`" and "`" in match.group(2)):
                fence_char = match.group(1)[0]
                fence_len = len(match.group(1))
                out.append("")
                continue
            out.append(line)
            continue
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        is_closing_fence = (
            indent <= 3
            and len(stripped) >= fence_len
            and set(stripped) == {fence_char}
        )
        if is_closing_fence:
            fence_char = ""
            fence_len = 0
        out.append("")
    return "\n".join(out)


def _is_escaped(text: str, index: int) -> bool:
    backslashes = 0
    index -= 1
    while index >= 0 and text[index] == "\\":
        backslashes += 1
        index -= 1
    return backslashes % 2 == 1


def mask_inline_code(text: str) -> str:
    """Blank CommonMark code spans, including variable backtick-run lengths."""
    chars = list(text)
    length = len(text)
    position = 0
    while position < length:
        if text[position] != "`" or _is_escaped(text, position):
            position += 1
            continue
        run_end = position
        while run_end < length and text[run_end] == "`":
            run_end += 1
        run_len = run_end - position
        search = run_end
        closing_start = -1
        closing_end = -1
        while search < length:
            if text[search] != "`":
                search += 1
                continue
            candidate_end = search
            while candidate_end < length and text[candidate_end] == "`":
                candidate_end += 1
            if candidate_end - search == run_len:
                closing_start = search
                closing_end = candidate_end
                break
            search = candidate_end
        if closing_start < 0:
            position = run_end
            continue
        for masked_position in range(position, closing_end):
            if chars[masked_position] != "\n":
                chars[masked_position] = " "
        position = closing_end
    return "".join(chars)


def mask_html_comments(text: str) -> str:
    return HTML_COMMENT_RE.sub(
        lambda match: _mask_preserving_newlines(match.group(0)), text
    )


def find_matching(text: str, start: int, open_char: str, close_char: str, limit: int) -> int:
    """Return the index closing the bracket/paren opened at ``start``."""
    depth = 0
    stop = min(len(text), start + limit)
    position = start
    while position < stop:
        char = text[position]
        if char == "\\":
            position += 2
            continue
        if char == open_char:
            depth += 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return position
        position += 1
    return -1


def parse_inline_destination(text: str, open_paren: int) -> str | None:
    """Extract the destination from ``(target "optional title")``."""
    close = find_matching(text, open_paren, "(", ")", MAX_INLINE_DESTINATION)
    if close < 0:
        return None
    inside = text[open_paren + 1 : close].strip()
    if not inside:
        return ""
    if inside.startswith("<"):
        end = inside.find(">")
        if end < 0:
            return None
        return inside[1:end].strip()
    position = 0
    while position < len(inside):
        char = inside[position]
        if char == "\\":
            position += 2
            continue
        if char in " \t\r\n":
            break
        position += 1
    return inside[:position] or None


def normalize_reference_label(label: str) -> str:
    return re.sub(r"\s+", " ", label.strip()).casefold()


class DocLinkChecker:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.md_files = 0
        self.links = 0
        self.broken = 0
        self.root_md = 0
        self.errors: list[str] = []
        self.root_errors: list[str] = []
        self.unreadable = 0

    def markdown_files(self) -> list[Path]:
        found: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel_dir = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
            kept: list[str] = []
            for name in sorted(dirnames):
                rel_child = name if rel_dir == "." else f"{rel_dir}/{name}"
                excluded_prefix = any(
                    rel_child == prefix or rel_child.startswith(prefix + "/")
                    for prefix in EXCLUDED_DIR_PREFIXES
                )
                if name in EXCLUDED_DIR_NAMES or excluded_prefix:
                    continue
                kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames):
                if name in IGNORED_MARKDOWN_NAMES or not name.lower().endswith(".md"):
                    continue
                found.append(Path(dirpath) / name)
        return sorted(found, key=lambda item: item.relative_to(self.root).as_posix())

    def _broken(
        self, source: Path, line: int, kind: str, target: str, reason: str
    ) -> None:
        self.broken += 1
        relative = source.relative_to(self.root).as_posix()
        self.errors.append(f"{relative}:{line}: broken {kind} -> {target!r}: {reason}")

    def _check_target(self, source: Path, line: int, kind: str, raw_target: str) -> None:
        target = raw_target.strip()
        if not target or target.startswith("#") or target.startswith("//"):
            return
        if DRIVE_PATH_RE.match(target) or target.startswith(("/", "\\")):
            self.links += 1
            self._broken(
                source, line, kind, raw_target, "absolute path outside the repository"
            )
            return
        if SCHEME_RE.match(target):
            return
        decoded = MD_ESCAPE_RE.sub(r"\1", target)
        path_part = decoded.split("#", 1)[0].split("?", 1)[0]
        if not path_part:
            return
        path_part = unquote(path_part)
        if not path_part:
            return
        self.links += 1
        if "\x00" in path_part:
            self._broken(source, line, kind, raw_target, "target contains a NUL byte")
            return
        local = path_part.replace("\\", "/")
        if local.startswith("/") or DRIVE_PATH_RE.match(local):
            self._broken(
                source, line, kind, raw_target, "absolute path outside the repository"
            )
            return
        try:
            resolved = (source.parent / local).resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            self._broken(source, line, kind, raw_target, f"cannot resolve target: {exc}")
            return
        try:
            resolved.relative_to(self.root)
        except ValueError:
            self._broken(
                source, line, kind, raw_target, "target escapes the repository root"
            )
            return
        if not resolved.exists():
            self._broken(source, line, kind, raw_target, "target does not exist")

    def check_file(self, source: Path) -> None:
        relative = source.relative_to(self.root).as_posix()
        try:
            original = source.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            self.unreadable += 1
            self.errors.append(f"{relative}: cannot read Markdown file: {exc}")
            return
        text = original.replace("\r\n", "\n").replace("\r", "\n")
        masked = mask_fenced_code(text)
        masked = mask_inline_code(masked)
        masked = mask_html_comments(masked)
        newlines = [index for index, char in enumerate(masked) if char == "\n"]

        def line_of(position: int) -> int:
            return bisect.bisect_right(newlines, position) + 1

        lines = masked.split("\n")
        definitions: dict[str, str] = {}
        definition_lines: set[int] = set()
        for index, line in enumerate(lines):
            match = REF_DEF_RE.match(line)
            if not match:
                continue
            label = normalize_reference_label(match.group(1))
            rest = match.group(2).strip()
            if not label or not rest:
                continue
            if rest.startswith("<"):
                end = rest.find(">")
                if end <= 0:
                    continue
                destination = rest[1:end]
            else:
                cursor = 0
                while cursor < len(rest):
                    if rest[cursor] == "\\":
                        cursor += 2
                        continue
                    if rest[cursor] in " \t":
                        break
                    cursor += 1
                destination = rest[:cursor]
            if not destination:
                continue
            definitions.setdefault(label, destination)
            definition_lines.add(index)
            self._check_target(source, index + 1, "reference definition", destination)

        skipped_brackets: set[int] = set()
        position = 0
        length = len(masked)
        while position < length:
            if (
                masked[position] != "["
                or position in skipped_brackets
                or _is_escaped(masked, position)
            ):
                position += 1
                continue
            if line_of(position) - 1 in definition_lines:
                position += 1
                continue
            close = find_matching(masked, position, "[", "]", MAX_LINK_TEXT)
            if close < 0:
                position += 1
                continue
            line = line_of(position)
            after = masked[close + 1] if close + 1 < length else ""
            is_image = (
                position > 0
                and masked[position - 1] == "!"
                and not _is_escaped(masked, position - 1)
            )
            if after == "(":
                destination = parse_inline_destination(masked, close + 1)
                if destination is not None:
                    self._check_target(
                        source, line, "image" if is_image else "link", destination
                    )
            elif after == "[":
                label_close = find_matching(masked, close + 1, "[", "]", MAX_LINK_TEXT)
                if label_close >= 0:
                    skipped_brackets.add(close + 1)
                    label_text = masked[close + 2 : label_close]
                    collapsed = label_text == ""
                    if collapsed:
                        label_text = masked[position + 1 : close]
                    normalized = normalize_reference_label(label_text)
                    if normalized in definitions:
                        self.links += 1
                    # An unresolved reference is literal Markdown text, not a
                    # link. Only definitions (and resolved usages) are checked.
            else:
                normalized = normalize_reference_label(masked[position + 1 : close])
                if normalized in definitions:
                    self.links += 1
            position += 1

        for tag_match in HTML_TAG_RE.finditer(masked):
            tag = tag_match.group(0)
            name_match = HTML_TAG_NAME_RE.match(tag)
            tag_name = name_match.group(1).lower() if name_match else "tag"
            for attr_match in HTML_ATTR_RE.finditer(tag):
                attr_name = attr_match.group(1).lower()
                value = (
                    attr_match.group(2)
                    if attr_match.group(2) is not None
                    else attr_match.group(3)
                )
                if value is None:
                    continue
                self._check_target(
                    source,
                    line_of(tag_match.start()),
                    f"HTML <{tag_name}> {attr_name}",
                    value,
                )

    def check_root_layout(self) -> None:
        actual = sorted(
            entry.name
            for entry in self.root.iterdir()
            if entry.is_file()
            and entry.name.lower().endswith(".md")
            and entry.name not in IGNORED_MARKDOWN_NAMES
        )
        self.root_md = len(actual)
        for name in actual:
            if name not in ROOT_MARKDOWN_FILES:
                self.root_errors.append(
                    f"root layout: unexpected Markdown file {name!r} "
                    f"(allowed: {', '.join(sorted(ROOT_MARKDOWN_FILES))})"
                )
        for name in sorted(ROOT_MARKDOWN_FILES):
            if name not in actual:
                self.root_errors.append(
                    f"root layout: missing standard Markdown file {name!r}"
                )

    def run(self) -> int:
        files = self.markdown_files()
        self.md_files = len(files)
        for source in files:
            self.check_file(source)
        self.check_root_layout()
        for error in self.errors:
            print(f"ERROR {error}", file=sys.stderr)
        for error in self.root_errors:
            print(f"ERROR {error}", file=sys.stderr)
        if self.errors or self.root_errors:
            print("Documentation link check FAILED", file=sys.stderr)
        else:
            print("Documentation link check PASS")
        print(
            f"SUMMARY md_files={self.md_files} links={self.links} "
            f"broken={self.broken} root_md={self.root_md}"
        )
        return 1 if (self.errors or self.root_errors or self.unreadable) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Check relative Markdown/HTML links and enforce the eight-file "
            "root Markdown layout."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help=(
            "repository root to scan (default: parent of the scripts/ directory "
            "containing this checker)"
        ),
    )
    args = parser.parse_args(argv)
    root = args.root if args.root is not None else Path(__file__).resolve().parent.parent
    if not root.resolve().is_dir():
        print(f"ERROR: repository root is not a directory: {root}", file=sys.stderr)
        return 1
    return DocLinkChecker(root).run()


if __name__ == "__main__":
    raise SystemExit(main())
