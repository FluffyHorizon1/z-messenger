#!/usr/bin/env python3
"""Fail when the Android and iOS version numbers are not the same pair.

Both must follow app/pubspec.yaml's `version: NAME+NUMBER` (NAME is the
user-visible version, NUMBER is the build number). Android reads it through
the Flutter Gradle plugin (`flutter.versionName` / `flutter.versionCode`).
iOS reads it through FLUTTER_BUILD_NAME / FLUTTER_BUILD_NUMBER on the Runner
target, and App.framework's plist carries the same pair in source so a
build that does not rewrite that plist still matches.

RunnerTests stays on 1.0. It is not the app that ships.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PUBSPEC = Path("app/pubspec.yaml")
GRADLE = Path("app/android/app/build.gradle.kts")
INFO_PLIST = Path("app/ios/Runner/Info.plist")
FRAMEWORK_PLIST = Path("app/ios/Flutter/AppFrameworkInfo.plist")
PBXPROJ = Path("app/ios/Runner.xcodeproj/project.pbxproj")


def pubspec_version(text: str) -> tuple[str, str] | None:
    match = re.search(r"^version:\s*(\S+)\s*$", text, re.MULTILINE)
    if not match:
        return None
    raw = match.group(1)
    if "+" not in raw:
        return None
    name, number = raw.split("+", 1)
    if not name or not number.isdigit():
        return None
    return name, number


def plist_string(text: str, key: str) -> str | None:
    match = re.search(
        rf"<key>{re.escape(key)}</key>\s*<string>([^<]*)</string>",
        text,
    )
    if not match:
        return None
    return match.group(1).strip()


def runner_configs(text: str) -> list[str]:
    """Build-setting blocks for the shipping iOS app, not RunnerTests."""
    blocks = re.split(r"/\* (?:Debug|Release|Profile) \*/ = \{", text)
    found: list[str] = []
    for block in blocks[1:]:
        body = block.split("name = ", 1)[0]
        if "PRODUCT_BUNDLE_IDENTIFIER = com.zmessenger.www;" not in body:
            continue
        if "INFOPLIST_FILE = Runner/Info.plist;" not in body:
            continue
        found.append(body)
    return found


def problems(root: Path) -> list[str]:
    out: list[str] = []

    def read(rel: Path) -> str | None:
        path = root / rel
        if not path.is_file():
            out.append(f"{rel.as_posix()} is missing")
            return None
        return path.read_text()

    pubspec = read(PUBSPEC)
    gradle = read(GRADLE)
    info = read(INFO_PLIST)
    framework = read(FRAMEWORK_PLIST)
    project = read(PBXPROJ)
    if pubspec is None or gradle is None or info is None or framework is None or project is None:
        return out

    version = pubspec_version(pubspec)
    if version is None:
        out.append(
            f"{PUBSPEC.as_posix()} has no `version: NAME+NUMBER` line "
            "(NAME is the release, NUMBER is the integer build)"
        )
        return out
    name, number = version

    if "versionName = flutter.versionName" not in gradle:
        out.append(
            f"{GRADLE.as_posix()} must set versionName = flutter.versionName "
            f"so Android ships {name} from the pubspec"
        )
    if "versionCode = flutter.versionCode" not in gradle:
        out.append(
            f"{GRADLE.as_posix()} must set versionCode = flutter.versionCode "
            f"so Android's build number is {number} from the pubspec"
        )

    short = plist_string(info, "CFBundleShortVersionString")
    build = plist_string(info, "CFBundleVersion")
    if short != "$(FLUTTER_BUILD_NAME)":
        out.append(
            f"{INFO_PLIST.as_posix()} CFBundleShortVersionString is "
            f"{short!r}, expected '$(FLUTTER_BUILD_NAME)' so iOS ships {name}"
        )
    if build != "$(FLUTTER_BUILD_NUMBER)":
        out.append(
            f"{INFO_PLIST.as_posix()} CFBundleVersion is {build!r}, "
            f"expected '$(FLUTTER_BUILD_NUMBER)' so iOS build number is {number}"
        )

    fw_short = plist_string(framework, "CFBundleShortVersionString")
    fw_build = plist_string(framework, "CFBundleVersion")
    if fw_short != name or fw_build != number:
        out.append(
            f"{FRAMEWORK_PLIST.as_posix()} is {fw_short}+{fw_build}, "
            f"pubspec is {name}+{number}. App.framework must match Android."
        )

    configs = runner_configs(project)
    if len(configs) != 3:
        out.append(
            f"{PBXPROJ.as_posix()} has {len(configs)} Runner configs "
            "with the app bundle id; expected Debug, Release and Profile"
        )
    for index, body in enumerate(configs, start=1):
        if 'MARKETING_VERSION = "$(FLUTTER_BUILD_NAME)";' not in body:
            out.append(
                f"Runner config {index} MARKETING_VERSION is not "
                '"$(FLUTTER_BUILD_NAME)"'
            )
        if 'CURRENT_PROJECT_VERSION = "$(FLUTTER_BUILD_NUMBER)";' not in body:
            out.append(
                f"Runner config {index} CURRENT_PROJECT_VERSION is not "
                '"$(FLUTTER_BUILD_NUMBER)"'
            )
    return out


def main() -> int:
    found = problems(ROOT)
    if found:
        print(f"{len(found)} version mismatch(es):\n")
        for item in found:
            print(f"  - {item}")
        return 1
    pubspec = (ROOT / PUBSPEC).read_text()
    name, number = pubspec_version(pubspec) or ("?", "?")
    print(f"Android and iOS both follow pubspec {name}+{number}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
