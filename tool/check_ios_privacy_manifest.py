#!/usr/bin/env python3
"""Keep the iOS privacy manifest present, bundled, and honest.

App Store Connect requires a privacy manifest (PrivacyInfo.xcprivacy) for
apps that use required-reason APIs, and rejects uploads whose manifests are
malformed. The plugins and the Flutter engine carry their own; this checks
the app's own, app/ios/Runner/PrivacyInfo.xcprivacy:

  1. it exists, parses as a plist, and has the four top-level keys;
  2. NSPrivacyTracking is false and NSPrivacyTrackingDomains is empty;
  3. the Runner target copies it into the bundle (it is in the Runner
     resources build phase of project.pbxproj);
  4. every required-reason API category that Runner's own Swift code appears
     to call is declared with at least one reason. The scan is deliberately
     coarse (it looks for the API names), so a false alarm is fixed by
     declaring the category, never by weakening the scan.
"""

from __future__ import annotations

import plistlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = "app/ios/Runner/PrivacyInfo.xcprivacy"
PBXPROJ = "app/ios/Runner.xcodeproj/project.pbxproj"
SWIFT_DIR = "app/ios/Runner"

TOP_KEYS = (
    "NSPrivacyTracking",
    "NSPrivacyTrackingDomains",
    "NSPrivacyCollectedDataTypes",
    "NSPrivacyAccessedAPITypes",
)

# Required-reason API categories and names in Runner's Swift that suggest use.
API_HINTS = {
    "NSPrivacyAccessedAPICategoryUserDefaults": [r"\bUserDefaults\b"],
    "NSPrivacyAccessedAPICategoryFileTimestamp": [
        r"\.creationDate\b",
        r"\.modificationDate\b",
        r"attributesOfItem\b",
        r"\bfileModificationDate\b",
        r"\bgetattrlist",
        r"\bfstat\b",
    ],
    "NSPrivacyAccessedAPICategorySystemBootTime": [
        r"\bsystemUptime\b",
        r"\bmach_absolute_time\b",
    ],
    "NSPrivacyAccessedAPICategoryDiskSpace": [
        r"volumeAvailableCapacity",
        r"\bsystemFreeSize\b",
        r"\bstatfs\b",
    ],
    "NSPrivacyAccessedAPICategoryActiveKeyboards": [r"\bactiveInputModes\b"],
}


def problems(root: Path) -> list[str]:
    out: list[str] = []
    manifest = root / MANIFEST
    if not manifest.is_file():
        return [f"{MANIFEST} is missing"]
    try:
        data = plistlib.loads(manifest.read_bytes())
    except Exception as exc:  # plistlib raises several types
        return [f"{MANIFEST} does not parse as a plist: {exc}"]
    if not isinstance(data, dict):
        return [f"{MANIFEST} is not a plist dictionary"]
    for key in TOP_KEYS:
        if key not in data:
            out.append(f"{MANIFEST} has no {key}")
    if data.get("NSPrivacyTracking") is not False:
        out.append(f"{MANIFEST} must set NSPrivacyTracking to false")
    if data.get("NSPrivacyTrackingDomains") not in ([], None):
        out.append(f"{MANIFEST} lists tracking domains")

    declared: dict[str, list[str]] = {}
    for entry in data.get("NSPrivacyAccessedAPITypes") or []:
        if isinstance(entry, dict):
            declared[str(entry.get("NSPrivacyAccessedAPIType"))] = list(
                entry.get("NSPrivacyAccessedAPITypeReasons") or []
            )

    pbx = root / PBXPROJ
    if not pbx.is_file():
        out.append(f"{PBXPROJ} is missing")
    else:
        text = pbx.read_text()
        m = re.search(
            r"/\* Begin PBXResourcesBuildPhase section \*/(.*?)/\* End PBXResourcesBuildPhase section \*/",
            text,
            re.S,
        )
        phases = m.group(1) if m else ""
        runner = [
            block
            for block in re.findall(r"isa = PBXResourcesBuildPhase;.*?\n\t\t\};", phases, re.S)
        ]
        if not any("PrivacyInfo.xcprivacy in Resources" in b for b in runner):
            out.append(f"{PBXPROJ} does not copy PrivacyInfo.xcprivacy into Runner.app")

    swift = ""
    swift_dir = root / SWIFT_DIR
    if swift_dir.is_dir():
        for f in sorted(swift_dir.glob("*.swift")):
            swift += f.read_text() + "\n"
    for category, hints in API_HINTS.items():
        if any(re.search(h, swift) for h in hints) and not declared.get(category):
            out.append(
                f"{SWIFT_DIR} appears to use a {category} API, "
                f"but {MANIFEST} declares no reason for it"
            )
    return out


def main() -> int:
    found = problems(ROOT)
    for p in found:
        print(p, file=sys.stderr)
    if found:
        return 1
    print("iOS privacy manifest: present, bundled, tracking off")
    return 0


if __name__ == "__main__":
    sys.exit(main())
