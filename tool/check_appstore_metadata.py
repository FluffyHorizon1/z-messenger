#!/usr/bin/env python3
"""Check the App Store metadata draft against App Store Connect's limits."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "app" / "distribution" / "appstore"
LIMITS = {  # characters, except keywords which is bytes
    "name.txt": 30,
    "subtitle.txt": 30,
    "promotional_text.txt": 170,
    "description.txt": 4000,
    "release_notes.txt": 4000,
}
REQUIRED_TOP = ["primary_category.txt", "copyright.txt", "privacy_url.txt", "support_url.txt"]
REQUIRED_LOCALE = list(LIMITS) + ["keywords.txt"]


def main() -> int:
    problems: list[str] = []
    if not ROOT.is_dir():
        print(f"{ROOT} is missing", file=sys.stderr)
        return 1
    for name in REQUIRED_TOP:
        if not (ROOT / name).is_file():
            problems.append(f"{name} is missing")
    locales = sorted(p for p in (ROOT / "metadata").iterdir() if p.is_dir() and "-" in p.name)
    if not locales:
        problems.append("no locale folders under metadata/")
    for loc in locales:
        for name in REQUIRED_LOCALE:
            f = loc / name
            if not f.is_file():
                problems.append(f"{loc.name}/{name} is missing")
                continue
            text = f.read_text(encoding="utf-8").strip()
            if not text:
                problems.append(f"{loc.name}/{name} is empty")
            if name == "keywords.txt":
                if len(text.encode("utf-8")) > 100:
                    problems.append(f"{loc.name}/keywords.txt is over 100 bytes")
                if ", " in text:
                    problems.append(f"{loc.name}/keywords.txt has spaces after commas, which waste bytes")
            elif len(text) > LIMITS[name]:
                problems.append(f"{loc.name}/{name} is {len(text)} characters, over {LIMITS[name]}")
        kw = loc / "keywords.txt"
        name = loc / "name.txt"
        if kw.is_file() and name.is_file():
            words = {w.strip().lower() for w in kw.read_text().split(",")}
            if name.read_text().strip().lower() in words:
                problems.append(f"{loc.name}/keywords.txt repeats the app name")
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        return 1
    print(f"App Store metadata draft: {len(locales)} locales within limits")
    return 0


if __name__ == "__main__":
    sys.exit(main())
