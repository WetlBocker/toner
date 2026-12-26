"""The Toner logo: sharp at the sizes Windows draws it small, visible on a dark page, and the same in the files the installers use.

Run:  python tests/test_logo.py        (off-screen)
"""
import os
import struct
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from PySide6.QtGui import QImage
from PySide6.QtWidgets import QApplication

from ui import logo, themes

ok = bad = 0


def check(name, cond, extra=""):
    global ok, bad
    if cond:
        ok += 1
        print("  ok  ", name)
    else:
        bad += 1
        print("  FAIL", name, extra)


app = QApplication.instance() or QApplication([])

# the pins line up with the pixels: across the plug's lower edge every pixel of the lit pin is the tone itself, and its neighbours the plug
for size in (16, 20, 24, 32, 40, 48):
    im = logo.pixmap(size).toImage()
    row = max((y for y in range(size) if im.pixelColor(size // 2, y).name() == logo.TONE), default=0)
    line = [im.pixelColor(x, row).name() for x in range(size)]
    lit = [x for x, c in enumerate(line) if c == logo.TONE]
    check(f"{size} px: the lit pin is sharp and in the middle", len(lit) >= 2 and lit[0] + lit[-1] == size - 1
          and line[lit[0] - 1] == logo.PLUG == line[lit[-1] + 1], line)

dark = themes.FIXED[themes.DARK]["bg"]
edge = logo.pixmap(128).toImage().pixelColor(64, 6).name()
check("the tile stands out from a dark page", themes.contrast(edge, dark) >= 1.8, themes.contrast(edge, dark))

# the files the installers use are what the code draws
raw = open(os.path.join(ROOT, "assets", "toner.ico"), "rb").read()
count = struct.unpack("<HHH", raw[:6])[2]
images = {}
for i in range(count):
    w, _h, _c, _r, _p, _b, length, offset = struct.unpack("<BBBBHHII", raw[6 + 16 * i:22 + 16 * i])
    images[w or 256] = QImage.fromData(raw[offset:offset + length])
check("the Windows icon file has every size, 20 and 40 px (125% scaling) too", sorted(images) == sorted(logo.SIZES), sorted(images))


def same(a, b):
    """The same picture, give or take the last bit of a colour (another version of Qt may round a gradient its own way)."""
    if a.size() != b.size():
        return False
    pick = range(0, a.width(), max(1, a.width() // 32))
    return all(abs(p - q) <= 6 for x in pick for y in pick
               for p, q in zip(a.pixelColor(x, y).getRgb(), b.pixelColor(x, y).getRgb()))


check("the icon file is today's logo (python -m ui.logo writes it)", all(same(im, logo.pixmap(s).toImage()) for s, im in images.items()))
check("so is the picture", same(QImage(os.path.join(ROOT, "assets", "toner.png")), logo.pixmap(512).toImage()))

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
