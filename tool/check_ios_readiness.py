#!/usr/bin/env python3
"""Lock the iOS Secure Enclave biometric path and the macOS keychain fix.

These are source contracts. A device is what proves the prompt; CI proves
the wiring cannot silently go back to "Android only" or to a sandbox that
cannot use the keychain.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REQUIRED = {
    "app/ios/Runner/BioKey.swift": [
        'static let channelName = "z/biokey"',
        "kSecAttrTokenIDSecureEnclave",
        ".biometryCurrentSet",
        "SecKeyCreateEncryptedData",
        "SecKeyCreateDecryptedData",
        '"cancelled"',
        '"unavailable"',
        '"invalidated"',
        '"failed"',
    ],
    "app/ios/Runner/AppDelegate.swift": [
        "bioKey.attach(messenger: registrar.messenger())",
    ],
    "app/ios/Runner.xcodeproj/project.pbxproj": [
        "BioKey.swift in Sources",
    ],
    "app/lib/core/app_lock.dart": [
        "Platform.isAndroid || Platform.isIOS",
    ],
    "app/lib/core/vault.dart": [
        "mOptions: MacOsOptions()",
        "Platform.isMacOS && await file.exists()",
    ],
    "app/ios/Runner/Info.plist": [
        "NSFaceIDUsageDescription",
    ],
    "app/macos/Runner/DebugProfile.entitlements": [
        "keychain-access-groups",
    ],
    "app/macos/Runner/Release.entitlements": [
        "keychain-access-groups",
    ],
}


def problems(root: Path) -> list[str]:
    out: list[str] = []
    for rel, needles in REQUIRED.items():
        path = root / rel
        if not path.is_file():
            out.append(f"{rel} is missing")
            continue
        text = path.read_text()
        for needle in needles:
            if needle not in text:
                out.append(f"{rel} does not contain {needle!r}")
    return out


def main() -> int:
    found = problems(ROOT)
    if found:
        print(f"{len(found)} iOS readiness problem(s):\n")
        for item in found:
            print(f"  - {item}")
        return 1
    print("iOS Secure Enclave biometrics and the macOS keychain entitlement are wired.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
