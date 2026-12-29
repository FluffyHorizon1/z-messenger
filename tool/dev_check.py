#!/usr/bin/env python3
"""Run the fast local checks CI runs before the test suites.

Format needs each package resolved first: `dart format` reads the language
version from `.dart_tool/package_config.json`, and without that file it
reports a formatted tree as changed. The Python checks below are the ones
that need no secret, no live host, and no built artifact.

`flutter analyze` and the four test suites stay separate commands. CI runs
the app suite serially, and that is documented in docs/BUILD.md.

Usage:  python3 tool/dev_check.py
Exit:   0 every command succeeded; the first failure's status otherwise.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Order matches CI: resolve, format, then the repository checks. Each test
# script runs immediately before the check it covers.
COMMANDS: list[tuple[str | None, list[str]]] = [
    ("app", ["flutter", "pub", "get"]),
    ("protocol", ["flutter", "pub", "get"]),
    (None, ["dart", "format", "--output=none", "--set-exit-if-changed", "."]),
    (None, ["python3", "tool/test_check_version_parity.py"]),
    (None, ["python3", "tool/check_version_parity.py"]),
    (None, ["python3", "tool/check_ios_readiness.py"]),
    (None, ["python3", "tool/test_check_osv_ignores.py"]),
    (None, ["python3", "tool/check_osv_ignores.py", "osv-scanner.toml"]),
    (None, ["python3", "tool/test_check_crypto_pins.py"]),
    (None, ["python3", "tool/check_crypto_pins.py"]),
    (None, ["python3", "tool/check_audit_scope.py"]),
    (None, ["python3", "tool/test_verify_reproducible.py"]),
    (None, ["python3", "tool/check_workflow.py"]),
    (None, ["python3", "tool/check_ios_release_signing.py"]),
    (None, ["python3", "tool/check_windows_notices.py"]),
    (None, ["python3", "tool/check_blueprints.py"]),
    (None, ["python3", "tool/check_android_data_safety.py"]),
    (None, ["python3", "tool/test_check_live_relay.py"]),
    (None, ["python3", "tool/check_a11y.py"]),
    (None, ["python3", "tool/check_test_criteria.py"]),
    (None, ["python3", "tool/check_l10n.py"]),
    (None, ["python3", "tool/check_relay_url.py"]),
    (None, ["python3", "tool/check_ga.py"]),
    (None, ["python3", "tool/check_ios_privacy_manifest.py"]),
    (None, ["python3", "tool/check_appstore_metadata.py"]),
]


def main() -> int:
    for cwd, command in COMMANDS:
        where = ROOT / cwd if cwd else ROOT
        print("+", " ".join(command), flush=True)
        completed = subprocess.run(command, cwd=where)
        if completed.returncode != 0:
            print(
                f"dev_check: {' '.join(command)} exited {completed.returncode}",
                file=sys.stderr,
            )
            return completed.returncode
    print("dev_check: fast checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
