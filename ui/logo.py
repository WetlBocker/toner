"""The Toner logo: a white RJ45 plug on a blue tile, its pins open at the lower edge, the middle one lit in cyan, and two cyan
signal waves above the latch.

Drawn in code, so it is sharp at every size. `python -m ui.logo` writes assets/toner.png and toner.ico: run it after a change here
(tests/test_logo.py compares them). At 48 px and below every straight edge sits on a whole pixel (PINS), and at 24 px and below there
are three pins and one wave, so the icon stays readable.
"""
import os
import struct

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap

TILE_TOP, TILE_BOTTOM, TONE, PLUG = "#25587f", "#0f2c48", "#22d3ee", "#ffffff"
SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)
# the small sizes, in whole pixels: half the plug's width, where the dark pins start (from the middle), their width, the lit pin's width
PINS = {16: (6, (3,), 1, 2), 20: (7, (3,), 2, 2), 24: (8, (4,), 2, 2), 32: (11, (3, 7), 2, 2), 40: (13, (4, 8), 2, 4), 48: (16, (5, 10), 2, 4)}


def _tile(p, size):
    """The rounded square, lighter at the top, with a faint light rim that shows its edge on a dark page."""
    radius, rim = 27 * size / 120, max(1.0, size / 64)
    ground, light = QLinearGradient(0, 0, 0, size), QLinearGradient(0, 0, 0, size)
    ground.setColorAt(0, QColor(TILE_TOP))
    ground.setColorAt(1, QColor(TILE_BOTTOM))
    light.setColorAt(0, QColor(255, 255, 255, 46))
    light.setColorAt(1, QColor(255, 255, 255, 26))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(ground)
    p.drawRoundedRect(QRectF(0, 0, size, size), radius, radius)
    p.setPen(QPen(QBrush(light), rim))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(rim / 2, rim / 2, size - rim, size - rim), radius - rim / 2, radius - rim / 2)


def _box(x, y, w, h, r):
    path = QPainterPath()
    path.addRoundedRect(QRectF(x, y, w, h), r, r)
    return path


def _pin(x, top, w, bottom):
    """A pin: round at the top, open at the plug's lower edge."""
    foot = QPainterPath()
    foot.addRect(QRectF(x, top + w / 2, w, bottom - top - w / 2))
    return _box(x, top, w, bottom - top, w / 2).united(foot)


def paint(p, size):
    """Draw the logo into a size x size square (a 120 x 120 grid scaled to fit)."""
    u, mid = size / 120.0, size / 2.0
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    _tile(p, size)

    # the plug: latch and body in one shape, with the pins cut out of it
    latch, body, foot, pins, latch_half = (round(v * u) if size in PINS else v * u for v in (46, 58, 102, 82, 15))
    half, starts, dark, lit = PINS.get(size) or (35 * u, (11 * u, 22 * u), 5 * u, 7 * u)
    plug = _box(mid - half, body, 2 * half, foot - body, 8 * u).united(_box(mid - latch_half, latch, 2 * latch_half, body - latch + 8 * u, 4 * u))
    tone = _pin(mid - lit / 2, pins, lit, foot)
    for start in starts:
        plug = plug.subtracted(_pin(mid + start, pins, dark, foot)).subtracted(_pin(mid - start - dark, pins, dark, foot))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(PLUG))
    p.drawPath(plug.subtracted(tone))
    p.setBrush(QColor(TONE))
    p.drawPath(tone)

    # the signal waves above the latch: radius, where each starts and how far it goes (degrees)
    small = size <= 24
    radii, start, sweep, centre = ((19,), 35, 110, latch + u) if small else ((18, 32), 40, 100, latch + 4 * u)
    p.setPen(QPen(QColor(TONE), max(2, 8 * u) if small else 6.5 * u, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.setBrush(Qt.BrushStyle.NoBrush)
    for r in radii:
        p.drawArc(QRectF(mid - r * u, centre - r * u, 2 * r * u, 2 * r * u), start * 16, sweep * 16)


def pixmap(size, ratio=1.0):
    pm = QPixmap(int(size * ratio), int(size * ratio))
    pm.setDevicePixelRatio(ratio)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    paint(p, size)
    p.end()
    return pm


def icon():
    ic = QIcon()
    for s in SIZES:
        ic.addPixmap(pixmap(s))
    return ic


def _png(size):
    data = QByteArray()
    buf = QBuffer(data)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    pixmap(size).save(buf, "PNG")
    return bytes(data)


def write_ico(path, sizes=SIZES):
    """A multi-size .ico (PNG images inside, as Windows Vista and later read them)."""
    images = [(s, _png(s)) for s in sizes]
    head = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, blobs = b"", b""
    for s, png in images:
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(png), offset + len(blobs))
        blobs += png
    with open(path, "wb") as fh:
        fh.write(head + entries + blobs)


if __name__ == "__main__":
    from PySide6.QtWidgets import QApplication
    app = QApplication([])
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets")
    os.makedirs(out, exist_ok=True)
    pixmap(512).save(os.path.join(out, "toner.png"))
    write_ico(os.path.join(out, "toner.ico"))
    print("wrote", out)
