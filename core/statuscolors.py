"""The colour of each status (OK, WARN, FAIL, ERROR, N/A), as chosen in Settings > Appearance: `COLORS` holds the soft fills in use, and
ink() and chip() turn one into a colour that reads on white paper. No Qt here: the reports use it from the background service too.
(On screen ui/status.py does the same for the theme in use.)"""
import colorsys

DEFAULT_COLORS = {"OK": "#c8e6c9", "WARN": "#fff3b0", "FAIL": "#ffcdd2", "ERROR": "#e0b0ff"}
COLOR_PRESETS = {
    "Default": DEFAULT_COLORS,
    # Blue / yellow / orange / purple differ in lightness as well as hue, so they stay distinct
    # for red-green colour blindness. The status word is always shown too.
    "Color-blind safe": {"OK": "#b3d9ff", "WARN": "#ffe08a", "FAIL": "#ffab76", "ERROR": "#cdb4f0"},
}
NA_COLOR = "#e0e0e0"                 # N/A (a check that does not apply): a quiet grey in every preset
COLORS = {**DEFAULT_COLORS, "N/A": NA_COLOR}   # the colours currently in use; modified in place by apply_colors()
INKS = {"OK": "#0f7b0f", "WARN": "#9d5d00", "FAIL": "#c42b1c", "ERROR": "#6b2fb3"}      # the Light theme's own (ui/themes.py), for the default fills
NA_INK = "#6b6b6b"


def apply_colors(preset="Default", custom=None):
    """Select a preset, then lay any individually chosen colours over it."""
    COLORS.clear()
    COLORS.update(COLOR_PRESETS.get(preset, DEFAULT_COLORS))
    COLORS.update({k: v for k, v in (custom or {}).items() if k in DEFAULT_COLORS})
    COLORS["N/A"] = NA_COLOR


def _rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def luminance(h):
    lin = lambda c: (c / 255 / 12.92) if c / 255 <= 0.03928 else ((c / 255 + 0.055) / 1.055) ** 2.4
    r, g, b = (lin(c) for c in _rgb(h))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def fg_for(bg_hex):
    """Dark text on light backgrounds, white on dark ones (WCAG relative luminance)."""
    if len(bg_hex.lstrip("#")) != 6:
        return "#1a1a1a"
    return "#1a1a1a" if luminance(bg_hex) > 0.18 else "#ffffff"


def ink(status):
    """The status colour strong enough for a mark or a word on white (contrast 4.5): the theme's own for the default fills, else the
    chosen fill made darker."""
    fill = COLORS.get(status)
    if status == "N/A" or not fill or len(fill.lstrip("#")) != 6:
        return NA_INK
    if fill == DEFAULT_COLORS.get(status):
        return INKS[status]
    h, light, s = colorsys.rgb_to_hls(*(c / 255 for c in _rgb(fill)))
    s = max(s, 0.7) if s > 0.02 else s                     # a grey chosen by hand stays grey
    while True:
        out = "#%02x%02x%02x" % tuple(round(c * 255) for c in colorsys.hls_to_rgb(h, light, s))
        if light <= 0 or 1.05 / (luminance(out) + 0.05) >= 4.6:
            return out
        light -= 0.02


def chip(status):
    """(background, word) of the chip a status is written in. As on screen: a faint tint of the ink, and ERROR solid so it is the
    loudest. A fill chosen in Settings is used as it is."""
    fill = COLORS.get(status, NA_COLOR)
    if status in DEFAULT_COLORS and fill != DEFAULT_COLORS[status]:
        return fill, fg_for(fill)
    strong = ink(status)
    if status == "ERROR":
        return strong, "#ffffff"
    return "#%02x%02x%02x" % tuple(round(c + (255 - c) * 0.9) for c in _rgb(strong)), strong
