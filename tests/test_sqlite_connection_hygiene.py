"""Static guard: no sqlite3.connect() used directly as a context manager.

The sqlite3 connection context manager only commits or rolls back; it never
closes. A connection left to garbage collection keeps its file undeletable on
Windows (WinError 32), which broke ``semantic_contracts`` there. Every site
must use ``with closing(sqlite3.connect(...)) as db:`` (committing explicitly
where the old block relied on commit-on-exit) or close in a finally.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Matches the banned with-statement form (module.connect used directly as
# a context manager), including split forms. The closing() wrapper does not
# match and is the required style.
OFFENDER = re.compile(r"with\s+sqlite3\.connect\s*\(")
ENV_OVERRIDE = "NC25_HYGIENE_ROOT"


def scanned_python_files():
    """Returns (files, display_root); the display root makes offender paths
    readable both for the tracked tree and for a mutation scratch tree."""
    override = os.environ.get(ENV_OVERRIDE)
    if override:
        root = Path(override).resolve()
        return sorted(root.rglob("*.py")), root
    result = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "*.py"],
        capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError("GIT_LS_FILES_FAILED")
    return [ROOT / line for line in result.stdout.splitlines() if line], ROOT


def format_offender(path, display_root, lineno, line):
    """The offender line, OS-independent: always forward slashes, so the guard's
    output and every consumer of it are byte-identical on every host."""
    return f"{path.relative_to(display_root).as_posix()}:{lineno}: {line.strip()}"


class SQLiteConnectionHygiene(unittest.TestCase):
    def test_no_connect_context_manager_anywhere(self):
        offenders = []
        files, display_root = scanned_python_files()
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), 1):
                if OFFENDER.search(line):
                    offenders.append(format_offender(path, display_root, lineno, line))
        self.assertEqual(
            offenders,
            [],
            "sqlite3.connect() used directly as a context manager (never closes; "
            "use contextlib.closing and an explicit commit): " + "; ".join(offenders),
        )


class OffenderFormatTests(unittest.TestCase):
    def test_offender_path_is_forward_slashes_on_every_os(self):
        # On Windows, Path.__str__ renders backslashes; the offender line and
        # the mutation runner's "tests/test_reader.py:<line>" expectation must
        # not depend on the host separator.
        root = Path("project")
        windows_style = root / "tests" / "test_reader.py"
        banned = "    with sqlite" + "3.connect(path):"  # not the literal form: this file is scanned too
        self.assertEqual(format_offender(windows_style, root, 50, banned),
                         "tests/test_reader.py:50: with sqlite" + "3.connect(path):")


if __name__ == "__main__":
    unittest.main(verbosity=2)
