#!/usr/bin/env python3
"""The version-parity check passes on this tree and fails when iOS drifts."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_version_parity as parity  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class VersionParityTest(unittest.TestCase):
    def test_repo_matches(self) -> None:
        self.assertEqual(parity.problems(ROOT), [])

    def test_pubspec_line(self) -> None:
        self.assertEqual(parity.pubspec_version("name: z\nversion: 5.0.0+256\n"), ("5.0.0", "256"))
        self.assertIsNone(parity.pubspec_version("version: 5.0.0\n"))

    def test_framework_plist_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                parity.PUBSPEC,
                parity.GRADLE,
                parity.INFO_PLIST,
                parity.FRAMEWORK_PLIST,
                parity.PBXPROJ,
            ):
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / rel, dest)
            plist = root / parity.FRAMEWORK_PLIST
            # The current build number, so a version bump does not turn this
            # drift into a no-op.
            parsed = parity.pubspec_version((root / parity.PUBSPEC).read_text())
            self.assertIsNotNone(parsed)
            build = parsed[1]
            current = f"<string>{build}</string>"
            text = plist.read_text()
            self.assertIn(current, text)
            drifted = "1" if build != "1" else "2"
            text = text.replace(current, f"<string>{drifted}</string>")
            plist.write_text(text)
            found = parity.problems(root)
            self.assertTrue(any("AppFrameworkInfo.plist" in item for item in found), found)


if __name__ == "__main__":
    unittest.main()
