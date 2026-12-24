#!/usr/bin/env python3
"""The Windows zip has to carry libmpv's licence notices.

`media_kit_libs_windows_audio` 1.0.9 downloads `libmpv-2.dll` and the
Windows build copies it next to `zapp.exe`. Release v4.9.2's zip had the
DLL and no licence, no copyright notice, and no source offer. The texts
live in LICENSES/ and THIRD_PARTY_NOTICES.md. CMake installs them beside
the DLL, and the Windows job refuses to zip a folder that is missing them.

This checks those three things agree. It does not open a DLL. A bump of
`media_kit_libs_windows_audio` still has to be read by a person; the notice
says so, and this fails if that sentence disappears.
"""

import hashlib
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print(
        "PyYAML is not installed, so this cannot check the Windows libmpv notices.\n"
        "Install it (python3 -m pip install PyYAML) — a green run without it "
        "would mean nothing.",
        file=sys.stderr,
    )
    sys.exit(1)

ROOT = Path(__file__).resolve().parent.parent

# SHA-256 of the verbatim upstream texts. See THIRD_PARTY_NOTICES.md for
# which tree each file was copied from. A rewrite, including a "tidied"
# address line, changes the hash and fails here.
LICENCE_SHA256 = {
    "LICENSES/LGPL-2.1.txt":
        "dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551",
    "LICENSES/GPL-2.0.txt":
        "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643",
    "LICENSES/LGPL-3.0.txt":
        "da7eabb7bafdf7d3ae5e9f223aa5bdc1eece45ac569dc21b3b037520b4464768",
    "LICENSES/GPL-3.0.txt":
        "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903",
}

LICENCE_TITLES = {
    "LICENSES/LGPL-2.1.txt": "GNU LESSER GENERAL PUBLIC LICENSE",
    "LICENSES/GPL-2.0.txt": "GNU GENERAL PUBLIC LICENSE",
    "LICENSES/LGPL-3.0.txt": "GNU LESSER GENERAL PUBLIC LICENSE",
    "LICENSES/GPL-3.0.txt": "GNU GENERAL PUBLIC LICENSE",
}

# Facts the notice has to keep stating. Each one was checked against the
# DLL, the package, or the upstream file named in THIRD_PARTY_NOTICES.md.
NOTICE_PHRASES = (
    "652a1dd90711839acdccc08004056d25514ef2d8",
    "2023-09-24",
    "media_kit_libs_windows_audio",
    "1.0.9",
    "cd738e16e2a19626d7cfa48801524f8c",
    "0a5a0b476866c91a639a4e511e8153968f8fa23564461b0aa09acdba816164a4",
    "-Dgpl=false",
    "--disable-gpl",
    "--disable-nonfree",
    "--enable-version3",
    "FFmpeg version n6.0",
    "LGPL version 3 or later",
    "ea3d24bbe3c58b171e55fe2151fc7ffaca3ab3d2",
    "does not embed a separate FFmpeg commit",
    "f5a6f879c9b8bef6a73e52c8c0f35e51636c96e5",
    "--enable-gpl",
    "three years",
    "libmpv source request",
    "MPL-2.0",
    "dbus",
    "file_picker_linux",
    "flutter_local_notifications_linux",
    "0.7.15",
    "v4.9.2",
)

BUNDLE_NAMES = (
    "zapp.exe",
    "libmpv-2.dll",
    "THIRD_PARTY_NOTICES.md",
    "LICENSES\\LGPL-2.1.txt",
    "LICENSES\\GPL-2.0.txt",
    "LICENSES\\LGPL-3.0.txt",
    "LICENSES\\GPL-3.0.txt",
)


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    sys.exit(1)


def check_texts() -> None:
    for rel, expect in LICENCE_SHA256.items():
        path = ROOT / rel
        if not path.is_file():
            fail(f"missing {rel}")
        data = path.read_bytes()
        if b"\r" in data:
            fail(f"{rel} contains CR; the upstream text is LF")
        digest = hashlib.sha256(data).hexdigest()
        if digest != expect:
            fail(f"{rel} sha256 {digest} != {expect}")
        title = LICENCE_TITLES[rel]
        if title not in data.decode("utf-8", errors="replace"):
            fail(f"{rel} does not contain {title!r}")
        # A paraphrase starts by dropping the "changing it is not allowed" line.
        if b"changing it is not allowed" not in data:
            fail(f"{rel} is not the verbatim FSF text")


def check_notice() -> None:
    text = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    missing = [phrase for phrase in NOTICE_PHRASES if phrase not in text]
    if missing:
        fail("THIRD_PARTY_NOTICES.md dropped: " + ", ".join(missing))
    for rel in LICENCE_SHA256:
        if rel not in text or LICENCE_SHA256[rel] not in text:
            fail(f"THIRD_PARTY_NOTICES.md does not name {rel} and its sha256")


def check_cmake() -> None:
    cmake = (ROOT / "app/windows/CMakeLists.txt").read_text(encoding="utf-8")
    for rel in ("THIRD_PARTY_NOTICES.md", *LICENCE_SHA256):
        leaf = rel.split("/", 1)[-1] if rel.startswith("LICENSES/") else rel
        needle = f"LICENSES/{leaf}" if rel.startswith("LICENSES/") else rel
        if needle not in cmake:
            fail(f"app/windows/CMakeLists.txt does not install {needle}")
    if "DESTINATION \"${CMAKE_INSTALL_PREFIX}/LICENSES\"" not in cmake:
        fail("CMake does not install the licence texts into LICENSES/ beside the exe")


def zip_step_script(workflow: dict) -> str:
    windows = workflow.get("jobs", {}).get("windows")
    if not isinstance(windows, dict):
        fail("build.yml has no windows job")
    for step in windows.get("steps", []):
        if isinstance(step, dict) and step.get("name") == "Zip Windows build":
            run = step.get("run")
            if not isinstance(run, str):
                fail("Zip Windows build has no run script")
            return run
    fail("build.yml has no 'Zip Windows build' step")
    return ""


def check_workflow() -> None:
    path = ROOT / ".github/workflows/build.yml"
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    script = zip_step_script(workflow)
    if "Compress-Archive -Path * -DestinationPath z-windows-x64.zip" not in script:
        fail("Zip Windows build no longer archives the whole Release folder")
    for name in BUNDLE_NAMES:
        if name not in script:
            fail(f"Zip Windows build does not require {name} in the folder it zips")
    signing = workflow.get("jobs", {}).get("sign-windows")
    if not isinstance(signing, dict):
        fail("build.yml has no sign-windows job")
    found = False
    for step in signing.get("steps", []):
        run = step.get("run") if isinstance(step, dict) else None
        if isinstance(run, str) and "Compress-Archive -Path *" in run:
            found = True
    if not found:
        fail(
            "sign-windows no longer re-packs the unpacked tree with "
            "Compress-Archive -Path *, so a signed zip can drop the notices"
        )


def main() -> None:
    check_texts()
    check_notice()
    check_cmake()
    check_workflow()
    print("Windows libmpv notices: licence texts, notice, CMake install, and zip step agree.")


if __name__ == "__main__":
    main()
