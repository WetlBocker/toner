"""Whose reports they are: the company name and logo of Settings > Reports, in place of Toner's own in every report, its file name and
its email. Both are kept in the settings, so the background service has them, and an organization can have its own. Only read_logo needs Qt."""
import base64
import re

from core import db

WIDE, HIGH = 720, 256                # a stored logo's largest size in pixels (sharp in print at the size a report shows it)
BIGGEST = 20 * 1024 * 1024           # bytes of a file that is still opened


def name():
    """The company's name, or '' while reports carry Toner's."""
    return db.get_setting("report_brand").strip()


def logo():
    """{'png': base64, 'w', 'h', 'plate': on a white plate, 'file'}, or None."""
    return db.get_setting("report_logo") or None


def titled(title):
    """'Toner Hardening Report' as 'Sentinel Technologies Hardening Report'. A title that does not start with Toner is kept."""
    return f"{name()} {title[6:]}" if name() and title.startswith("Toner ") else title


def file_word():
    """What a report's file name starts with: 'Toner', or the company's name as safe letters ('Sentinel-Technologies')."""
    return re.sub(r"[^\w-]+", "-", name()).strip("-_")[:60] or "Toner"


def said(text):
    """A message of the program as a client reads it: 'Toner could not ...' names the program only while reports do. (The word alone is
    left: a printer's toner is one too.)"""
    if not name() or "Toner" not in (text or ""):
        return text
    out = re.sub(r"\bToner(?='s\b| (?:can|could|does|did|has|is|was)\b)", "the monitoring software", text)
    return re.sub(r"(^|[.!?] )the monitoring", lambda m: m[1] + "The monitoring", out)


def read_logo(path):
    """A picture file (PNG, JPEG, SVG and what else Qt reads) as logo() gives it: its empty edges cut off, no larger than WIDE x HIGH.
    ValueError with the reason when it can't be used."""
    import os
    from PySide6.QtCore import QBuffer, QByteArray, QIODevice, Qt
    from PySide6.QtGui import QImage, QImageReader
    if not os.path.isfile(path):
        raise ValueError(f"the logo file '{path}' does not exist.")
    if os.path.getsize(path) > BIGGEST:
        raise ValueError("the logo file is over 20 MB.")
    reader = QImageReader(path)
    reader.setAutoTransform(True)
    size = reader.size()
    if bytes(reader.format()) in (b"svg", b"svgz") and size.isValid():        # (a drawing has no pixels of its own: make it large enough)
        reader.setScaledSize(size.scaled(2 * WIDE, 2 * HIGH, Qt.AspectRatioMode.KeepAspectRatio))
    img = reader.read()
    if img.isNull():
        raise ValueError("the logo file is not a picture Toner can read. Use a PNG, JPEG or SVG file.")
    img = img.convertToFormat(QImage.Format.Format_RGBA8888)
    if img.width() > 2 * WIDE or img.height() > 2 * HIGH:
        img = img.scaled(2 * WIDE, 2 * HIGH, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
    w, h = img.width(), img.height()
    alpha = bytes(img.constBits())[3::4]                                     # (RGBA: a line of pixels is w * 4 bytes, no padding)
    rows, cols = [y for y in range(h) if max(alpha[y * w:(y + 1) * w]) > 8], [x for x in range(w) if max(alpha[x::w]) > 8]
    if not rows:
        raise ValueError("the logo is empty: every part of it is transparent.")
    img = img.copy(cols[0], rows[0], cols[-1] - cols[0] + 1, rows[-1] - rows[0] + 1)
    if img.width() > WIDE or img.height() > HIGH:
        img = img.scaled(WIDE, HIGH, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
    data = QByteArray()
    buf = QBuffer(data)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    img.save(buf, "PNG")
    return {"png": base64.b64encode(bytes(data)).decode("ascii"), "w": img.width(), "h": img.height(), "plate": _plate(img), "file": os.path.basename(path)}


def _plate(img):
    """True when a logo needs white behind it on a report's dark head: more of it would be lost on the dark blue than on white. A solid picture
    has a background of its own, so there it is that background (at its corners) that decides, unless the whole picture is dark."""
    w, h, step = img.width(), img.height(), max(1, img.width() * img.height() // 20000)
    data = bytes(img.constBits())
    light = lambda i: (0.2126 * data[i] ** 2.2 + 0.7152 * data[i + 1] ** 2.2 + 0.0722 * data[i + 2] ** 2.2) / 255 ** 2.2
    spots = range(0, w * h, step)
    seen = [light(4 * i) for i in spots if data[4 * i + 3] > 128]
    on_navy, on_white = sum(v < 0.08 for v in seen), sum(v > 0.6 for v in seen)         # (nearly the same as what is behind it: contrast under about 1.6)
    if len(seen) > 0.99 * len(spots):
        return on_navy > 0.98 * len(seen) or min(light(4 * i) for i in (0, w - 1, (h - 1) * w, h * w - 1)) > 0.8
    return on_navy >= on_white
