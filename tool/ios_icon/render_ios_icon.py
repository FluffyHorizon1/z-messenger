#!/usr/bin/env python3
"""Render the iOS app icon set from the Z mark, as vector geometry.

The only raster sources of the launcher icon in this repository are the
256 px Windows icon and the 192 px Android one, so a 1024 px iOS icon cut
from either is a blown-up picture. This redraws the mark (the outlined Z in a
speech bubble, with its soft halo, on the dark ground) from its measured
outline at any size, so every slot is drawn, not scaled up.

The output is OPAQUE (RGB, no alpha channel): the App Store rejects an iOS
icon with transparency, and iOS rounds the corners itself.

Usage:  python3 tool/ios_icon/render_ios_icon.py   (needs Pillow and CairoSVG)
"""
import io
import json
import pathlib

import cairosvg
from PIL import Image, ImageFilter

ROOT = pathlib.Path(__file__).resolve().parents[2]
SET = ROOT / "app/ios/Runner/Assets.xcassets/AppIcon.appiconset"
SIZE = 1024
# The mark's outline, in a 256-unit square (centre line of the stroke).
PATH = "M84 73.5H171V103.5L134 123.5H171V155H119L93.5 180.5V155H84V123.5L119 103.5H84Z"


def layer(stroke, width, opacity=1.0, ground=False):
    bg = (
        '<defs><radialGradient id="g" cx="128" cy="128" r="181" '
        'gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#060F1B"/>'
        '<stop offset="1" stop-color="#050810"/></radialGradient></defs>'
        '<rect width="256" height="256" fill="url(#g)"/>'
        if ground
        else ""
    )
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">{bg}'
        f'<path d="{PATH}" fill="none" stroke="{stroke}" stroke-width="{width}" '
        f'stroke-opacity="{opacity}" stroke-linejoin="miter" stroke-miterlimit="2"/></svg>'
    )
    png = cairosvg.svg2png(
        bytestring=svg.encode(), output_width=SIZE, output_height=SIZE
    )
    return Image.open(io.BytesIO(png)).convert("RGBA")


def master():
    ground = layer("none", 0, ground=True)
    halo = layer("#0A5A82", 12, 0.6).filter(ImageFilter.GaussianBlur(SIZE / 256 * 3))
    mark = layer("#00B4FE", 3.75)
    out = Image.alpha_composite(Image.alpha_composite(ground, halo), mark)
    return out.convert("RGB")  # drops alpha: the ground is already opaque


def main():
    m = master()
    contents = json.loads((SET / "Contents.json").read_text())
    for img in contents["images"]:
        base = float(img["size"].split("x")[0])
        px = round(base * int(img["scale"].rstrip("x")))
        m.resize((px, px), Image.LANCZOS).save(SET / img["filename"], optimize=True)
        print(img["filename"], px)


if __name__ == "__main__":
    main()
