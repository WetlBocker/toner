"""The colours of the Light and Dark themes, and the pure maths on them.

Nothing here touches Qt or the database, so it is cheap to test. ui/theme.py turns the result into a palette and a stylesheet;
the names (and what an older Toner's names mean) are in core/themenames.py."""
from core.themenames import DARK, LIGHT, NAMES, SYSTEM, current as legacy_name      # noqa: F401  (the names are asked for here too)

# ---- the two themes. Neutral surfaces, one accent, and a colour for each status, as Windows 11's own apps have.
BASE_KEYS = ("bg", "surface", "surface2", "border", "text", "muted", "input", "accent", "accent_text", "hover", "scroll", "icon",
             "ok", "warn", "fail", "error")
FIXED = {
    LIGHT: dict(dark=False, bg="#f3f3f3", surface="#ffffff", surface2="#ebebeb", border="#e0e0e0", text="#1b1b1b", muted="#5d5d5d",
                input="#ffffff", accent="#005fb8", accent_text="#ffffff", hover="#f0f0f0", scroll="#b8b8b8", icon="#454545",
                ok="#0f7b0f", warn="#9d5d00", fail="#c42b1c", error="#6b2fb3"),
    DARK:  dict(dark=True, bg="#202020", surface="#2b2b2b", surface2="#363636", border="#3d3d3d", text="#ffffff", muted="#c8c8c8",
                input="#313131", accent="#60cdff", accent_text="#00131f", hover="#383838", scroll="#6b6b6b", icon="#d6d6d6",
                ok="#6ccb5f", warn="#fce100", fail="#ff99a4", error="#c4a7ff"),
}
NOTES = {SYSTEM: "Light or dark, following Windows.", LIGHT: "Always light.", DARK: "Always dark."}
DEFAULT_THEME = SYSTEM
MOTIONS = ["Off", "Subtle", "Lively"]
CONTRASTS = ["Normal", "More", "Most"]
DEFAULT_LOOK = dict(theme=SYSTEM, motion="Subtle", contrast="Normal")


def note(name):
    """The one-line description of a theme (its card's tooltip)."""
    return NOTES.get(name, "")


# ---- colour maths (hex strings in, hex strings out)
def _rgb(h):
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _hex(r, g, b):
    return "#%02x%02x%02x" % (max(0, min(255, int(round(r)))), max(0, min(255, int(round(g)))), max(0, min(255, int(round(b)))))


def mix(a, b, m):
    """a moved m of the way (0..1) toward b."""
    (r1, g1, b1), (r2, g2, b2) = _rgb(a), _rgb(b)
    return _hex(r1 + (r2 - r1) * m, g1 + (g2 - g1) * m, b1 + (b2 - b1) * m)


def rgba(h, alpha):
    r, g, b = _rgb(h)
    return f"rgba({r},{g},{b},{alpha})"


def luminance(h):
    def f(x):
        x /= 255
        return x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4
    r, g, b = _rgb(h)
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def contrast(a, b):
    la, lb = sorted((luminance(a), luminance(b)))
    return (lb + 0.05) / (la + 0.05)


def reach(base, toward, grounds, need):
    """`base` moved toward `toward` just far enough to read at `need` (WCAG contrast) on every ground; `base` itself when it does."""
    for step in range(21):
        c = mix(base, toward, step / 20)
        if min(contrast(c, g) for g in grounds) >= need:
            return c
    return toward


def resolve(look, ctx=None):
    """The colours for a chosen look. look: {theme, motion, contrast} (missing keys take DEFAULT_LOOK's). ctx: {system_dark, accent};
    accent is Windows' own accent as (its shade for light windows, its shade for dark ones), or None for the theme's blue."""
    look = {**DEFAULT_LOOK, **(look or {})}
    ctx = ctx or {}
    name = legacy_name(look["theme"])
    p = dict(FIXED[(DARK if ctx.get("system_dark") else LIGHT) if name == SYSTEM else name])
    dark = p["dark"]
    if ctx.get("accent"):
        p["accent"] = ctx["accent"][1 if dark else 0].lower()
    # whatever accent the person has in Windows, it stands out from the page (3:1) and the word on it reads (4.5:1)
    p["accent"] = reach(p["accent"], p["text"], [p["bg"], p["surface"]], 3.0)
    p["accent_text"] = max(("#ffffff", "#000000") if ctx.get("accent") else (p["accent_text"],), key=lambda c: contrast(c, p["accent"]))
    lvl = {"More": 1, "Most": 2}.get(look["contrast"], 0)
    if lvl:
        p["muted"] = mix(p["muted"], p["text"], 0.4 * lvl)
        p["border"] = mix(p["border"], p["text"], 0.22 * lvl)
    for key, m in (("accent_hover", 0.10), ("accent_pressed", 0.20)):          # a step toward the surface, unless the word on it would not read
        c = mix(p["accent"], p["surface"], m)
        p[key] = c if contrast(c, p["accent_text"]) >= 4.5 else mix(p["accent"], p["text"] if not dark else "#ffffff", m)
    p.update(name=name, motion=look["motion"] or "Subtle", contrast=look["contrast"] or "Normal")
    return p
