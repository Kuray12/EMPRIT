"""Derive every product logo asset from the official artwork.

    python brand/build_assets.py            (requires Pillow)

Source: brand/source/emprit-logo-official.png (1254x1254, emblem + wordmark + tagline on #080A0F).
The background is removed by keying against its colour; dark regions *inside* the emblem (the eye
mask) are kept opaque by flood-filling transparency only from the image border. Proportions are
never changed - every crop is padded to its target canvas, not stretched.
"""
from __future__ import annotations

from collections import deque
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "brand" / "source" / "emprit-logo-official.png"
OUT = ROOT / "frontend" / "public" / "brand"
PUBLIC = ROOT / "frontend" / "public"

# Element bounds measured on the official artwork (x0, y0, x1, y1).
EMBLEM = (400, 346, 884, 684)
WORDMARK = (236, 726, 1018, 832)
FULL = (230, 340, 1024, 896)
GRAPHITE = (11, 17, 24)


def keyed(img: Image.Image, box: tuple[int, int, int, int]) -> Image.Image:
    crop = img.crop(box).convert("RGB")
    w, h = crop.size
    px = crop.load()
    bg = img.getpixel((8, 8))[:3]

    def dist(c):
        return max(abs(c[0] - bg[0]), abs(c[1] - bg[1]), abs(c[2] - bg[2]))

    # 1. pixels connected to the border and close to the background colour are "outside"
    outside = bytearray(w * h)
    q = deque((x, y) for x in range(w) for y in (0, h - 1)) + deque((x, y) for y in range(h) for x in (0, w - 1))
    while q:
        x, y = q.popleft()
        i = y * w + x
        if outside[i] or dist(px[x, y]) > 40:
            continue
        outside[i] = 1
        for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
            if 0 <= nx < w and 0 <= ny < h and not outside[ny * w + nx]:
                q.append((nx, ny))

    out = Image.new("RGBA", (w, h))
    op = out.load()
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            if not outside[y * w + x]:
                op[x, y] = (r, g, b, 255)
                continue
            # anti-aliased edge: un-composite from the known background. The artwork's background
            # carries grain up to ~12 levels, so everything below that floor is fully transparent.
            a = max(0.0, min(1.0, (dist((r, g, b)) - 12) / 28.0))
            if a <= 0.0:
                op[x, y] = (0, 0, 0, 0)
                continue
            rr = round((r - bg[0] * (1 - a)) / a)
            gg = round((g - bg[1] * (1 - a)) / a)
            bb = round((b - bg[2] * (1 - a)) / a)
            op[x, y] = (max(0, min(255, rr)), max(0, min(255, gg)), max(0, min(255, bb)), round(a * 255))
    return out.crop(out.getbbox())


def fit(img: Image.Image, size: tuple[int, int], pad: float = 0.08, bg=(0, 0, 0, 0)) -> Image.Image:
    cw, ch = size
    iw, ih = img.size
    scale = min(cw * (1 - 2 * pad) / iw, ch * (1 - 2 * pad) / ih)
    resized = img.resize((max(1, round(iw * scale)), max(1, round(ih * scale))), Image.LANCZOS)
    canvas = Image.new("RGBA", size, bg)
    canvas.alpha_composite(resized, ((cw - resized.width) // 2, (ch - resized.height) // 2))
    return canvas


def mono(img: Image.Image, rgb: tuple[int, int, int]) -> Image.Image:
    alpha = img.getchannel("A")
    solid = Image.new("RGBA", img.size, rgb + (255,))
    solid.putalpha(alpha)
    return solid


def scale_to_height(img: Image.Image, height: int) -> Image.Image:
    return img.resize((round(img.width * height / img.height), height), Image.LANCZOS)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    src = Image.open(SRC).convert("RGBA")

    emblem = keyed(src, EMBLEM)
    wordmark = keyed(src, WORDMARK)
    full = keyed(src, FULL)

    scale_to_height(emblem, 256).save(OUT / "emprit-emblem.png", optimize=True)
    scale_to_height(wordmark, 96).save(OUT / "emprit-wordmark.png", optimize=True)
    full.save(OUT / "emprit-logo-full.png", optimize=True)
    scale_to_height(mono(emblem, (234, 240, 246)), 256).save(OUT / "emprit-emblem-mono-light.png", optimize=True)
    scale_to_height(mono(emblem, GRAPHITE), 256).save(OUT / "emprit-emblem-mono-dark.png", optimize=True)

    # Icons sit on graphite so the white/silver bird reads on any browser tab or launcher.
    tile = GRAPHITE + (255,)
    fit(emblem, (32, 32), pad=0.02, bg=tile).save(PUBLIC / "favicon-32.png", optimize=True)
    fit(emblem, (180, 180), pad=0.12, bg=tile).save(PUBLIC / "apple-touch-icon.png", optimize=True)
    fit(emblem, (512, 512), pad=0.12, bg=tile).save(PUBLIC / "icon-512.png", optimize=True)
    for f in sorted(OUT.iterdir()):
        print(f.relative_to(ROOT), Image.open(f).size)


if __name__ == "__main__":
    main()
