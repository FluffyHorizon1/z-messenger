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
        "isMacOS && await file.exists()",
    ],
    "app/ios/Runner/Info.plist": [
        "NSFaceIDUsageDescription",
    ],
}


def _body(text: str, name: str) -> str:
    """The text of the Swift function name, up to the next private func."""
    start = text.find(f"private func {name}(")
    if start < 0:
        return ""
    end = text.find("private func ", start + 1)
    return text[start:] if end < 0 else text[start:end]


def problems(root: Path) -> list[str]:
    out: list[str] = []
    # keychain-access-groups needs a provisioning profile. Without one,
    # macOS kills the app at launch, so neither macOS entitlements file may
    # claim it until the macOS build is signed with a profile.
    for rel in (
        "app/macos/Runner/DebugProfile.entitlements",
        "app/macos/Runner/Release.entitlements",
    ):
        path = root / rel
        if path.is_file() and "keychain-access-groups" in path.read_text():
            out.append(f"{rel} claims keychain-access-groups, which stops the app launching without a provisioning profile")
    bio = root / "app/ios/Runner/BioKey.swift"
    if bio.is_file():
        text = bio.read_text()
        # "unavailable" means only that a Secure Enclave key could not be
        # made. A prompt that did not complete comes back as "failed" (or
        # "cancelled"), so Dart reports it instead of enrolling another way.
        for fn in ("codeForStatus", "codeForError"):
            body = _body(text, fn)
            if not body:
                out.append(f"BioKey.swift has no {fn}")
            elif '"unavailable"' in body:
                out.append(f"BioKey.swift {fn} maps a prompt error to unavailable")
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
    print("iOS Secure Enclave biometrics are wired; the macOS entitlements launch without a profile.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
