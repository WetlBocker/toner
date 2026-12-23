"""What Windows itself says about the look, and the one thing Toner tells it: the accent colour the person picked in Windows, and a
title bar in the page's colour. Elsewhere (Linux, or a Windows too old for it) both do nothing and Toner uses its own blue and the
window frame it is given."""
import ctypes
import sys

from core import quiet

_ACCENT_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent"
_LIGHT_2, _DARK_1 = 1, 4             # AccentPalette is eight RGBA colours: Light 3, Light 2, Light 1, the accent, Dark 1, Dark 2, Dark 3, and one unused
_CAPTION_COLOR, _TEXT_COLOR = 35, 36   # DWMWA_CAPTION_COLOR and DWMWA_TEXT_COLOR (Windows 11, build 22000 and later)


def shades(raw):
    """(the accent for light windows, the accent for dark ones) from AccentPalette's bytes: the shades Windows 11's own apps use;
    None when it is not what it should be."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 32:
        return None
    colour = lambda i: "#%02x%02x%02x" % tuple(raw[i * 4:i * 4 + 3])
    return colour(_DARK_1), colour(_LIGHT_2)


def accent():
    """Windows' accent as shades() gives it, or None."""
    if sys.platform != "win32":
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _ACCENT_KEY) as key:
            return shades(winreg.QueryValueEx(key, "AccentPalette")[0])
    except OSError:                                      # never picked, or a trimmed-down Windows
        return None


def colorref(hexcol):
    """'#rrggbb' as the 0x00bbggrr number Windows takes."""
    return int(hexcol[5:7] + hexcol[3:5] + hexcol[1:3], 16)


def _can_paint():
    return sys.platform == "win32" and sys.getwindowsversion().build >= 22000


def paint_title_bars(app, tokens):
    """Every open window's title bar, after a change of theme."""
    if _can_paint():
        for window in app.topLevelWidgets():
            if window.isVisible():
                paint_title_bar(window, tokens)


def paint_title_bar(window, tokens):
    """The window's title bar in the page's colour, its title in the text colour, so the frame and the page are one surface."""
    if not tokens or not _can_paint():
        return
    try:
        handle = int(window.winId())
        for what, colour in ((_CAPTION_COLOR, tokens["bg"]), (_TEXT_COLOR, tokens["text"])):
            value = ctypes.c_int(colorref(colour))
            ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(handle), what, ctypes.byref(value), ctypes.sizeof(value))
    except Exception:                                    # only paint: a window with the usual frame is fine
        quiet.ignored()
