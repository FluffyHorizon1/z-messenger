#!/usr/bin/env python3
"""Lock the iOS Secure Enclave biometric path and the macOS keychain fix.

These are source contracts. A device is what proves the prompt; CI proves
the wiring cannot silently go back to "Android only", to a sandbox that
cannot launch, or to a seal that drops the enrolled key before the new one
is confirmed. The prompt itself is not executed here: the simulator has no
Secure Enclave.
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


def seal_drops_live_key_early(text: str) -> list[str]:
    """The enrolled key must still be there if the confirming prompt is cancelled."""
    body = _body(text, "seal")
    if not body:
        return ["BioKey.swift has no seal"]
    confirm = body.find("decrypt(")
    if confirm < 0:
        return ["BioKey.swift seal does not confirm the new key before replacing the old one"]
    head = body[:confirm]
    if "forget()" in head or "deleteKey(BioKey.tag)" in head:
        return ["BioKey.swift seal drops the existing key before the new one is confirmed"]
    return []


def prompt_runs_on_main(text: str) -> list[str]:
    """seal and open show a system prompt, so they must leave the main thread."""
    out: list[str] = []
    if "workQueue.async" not in text or "DispatchQueue.main.async" not in text:
        out.append("BioKey.swift does not run the biometric prompt off the main thread and return on it")
    if 'case "seal", "open", "forget":' not in text or "runOffMain" not in text:
        out.append("BioKey.swift does not dispatch seal and open off the main thread")
    return out


def problems(root: Path) -> list[str]:
    out: list[str] = []
    vault = root / "app/lib/core/vault.dart"
    if vault.is_file() and "_eraseLegacyDeviceFileIfMatch" in vault.read_text():
        out.append("app/lib/core/vault.dart removes the legacy .device file after the keychain copy")
    # keychain-access-groups needs a provisioning profile. Without one,
    # macOS kills the app at launch, so neither macOS entitlements file may
    # claim it until a signed build has shown the entitlement is applied.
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
        out.extend(seal_drops_live_key_early(text))
        out.extend(prompt_runs_on_main(text))
        if "pendingTag" not in text or "SecItemUpdate" not in text:
            out.append("BioKey.swift does not stage the new key and swap it in after the prompt")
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


def _self_test() -> list[str]:
    """The ordering checks have to fail a seal that drops the key first."""
    early = """
    private func seal(_ secret: Data, result: @escaping FlutterResult) {
      forget()
      deleteKey(BioKey.tag)
      switch decrypt(ct, reason: "x", tag: BioKey.pendingTag) {
      default:
        break
      }
    }
    private func next() {}
    """
    if not seal_drops_live_key_early(early):
        return ["readiness self-test missed a seal that drops the key before confirm"]
    staged = """
    private func seal(_ secret: Data, result: @escaping FlutterResult) {
      deleteKey(BioKey.pendingTag)
      switch decrypt(ct, reason: "x", tag: BioKey.pendingTag) {
      case .success:
        deleteKey(BioKey.tag)
      default:
        break
      }
    }
    private func next() {}
    """
    if seal_drops_live_key_early(staged):
        return ["readiness self-test flagged a seal that confirms before dropping the old key"]
    on_main = "case \"available\":\n  handle(call, result: result)\n"
    if not prompt_runs_on_main(on_main):
        return ["readiness self-test missed a prompt that stays on the main thread"]
    return []


def main() -> int:
    broken = _self_test()
    if broken:
        print(f"{len(broken)} iOS readiness self-test failure(s):\n")
        for item in broken:
            print(f"  - {item}")
        return 1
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
