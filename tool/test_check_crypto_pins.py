#!/usr/bin/env python3
"""The crypto-pin check fails when a version or a content hash drifts."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_crypto_pins as pins  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _copy_locks(root: Path) -> None:
    for side in ("protocol", "app"):
        dest = root / side
        dest.mkdir()
        shutil.copy(ROOT / side / "pubspec.lock", dest / "pubspec.lock")


def _crypto_block(text: str) -> tuple[int, int, str]:
    start = text.index("  crypto:\n")
    lines = text[start:].splitlines(keepends=True)
    end_rel = len(lines[0])
    for line in lines[1:]:
        # The next package is indented exactly two spaces, then a name.
        if len(line) > 2 and line.startswith("  ") and line[2] != " ":
            break
        end_rel += len(line)
    return start, start + end_rel, text[start : start + end_rel]


def _rewrite_crypto(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    start, end, block = _crypto_block(text)
    if old not in block:
        raise AssertionError(f"{old!r} is not in the crypto block of {path}")
    path.write_text(text[:start] + block.replace(old, new, 1) + text[end:])


class CryptoPinTest(unittest.TestCase):
    def test_repo_agrees(self) -> None:
        problems, shared = pins.problems_in(ROOT)
        self.assertEqual(problems, [])
        self.assertTrue(any(item.startswith("crypto ") for item in shared), shared)
        self.assertTrue(any(item.startswith("pqcrypto ") for item in shared), shared)

    def test_version_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_locks(root)
            _rewrite_crypto(root / "app" / "pubspec.lock", 'version: "3.0.7"', 'version: "3.0.8"')
            problems, _shared = pins.problems_in(root)
            self.assertTrue(any(item.startswith("crypto:") for item in problems), problems)

    def test_hash_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_locks(root)
            path = root / "protocol" / "pubspec.lock"
            text = path.read_text()
            start, end, block = _crypto_block(text)
            marker = "sha256: "
            at = block.index(marker) + len(marker)
            flipped = ("0" if block[at] != "0" else "1") + block[at + 1 :]
            path.write_text(text[:start] + block[:at] + flipped + text[end:])
            problems, _shared = pins.problems_in(root)
            self.assertTrue(any(item.startswith("crypto:") for item in problems), problems)


if __name__ == "__main__":
    unittest.main()
