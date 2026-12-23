# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The themes themselves: Light and Dark read (WCAG AA), System and the accent follow Windows, an older Toner's settings migrate, and motion is
# still when it should be.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import json, os, sys, time
from core.sqldb import sqlite3          # Toner's own driver: a second SQLite library on the same file breaks POSIX locking
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "themes%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingthemes%d" % int(time.time()))
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from core import themenames
from ui import themes, winlook

print("== both themes read")
HEX = lambda s: isinstance(s, str) and len(s) == 7 and s[0] == "#" and all(c in "0123456789abcdef" for c in s[1:])
check("System, Light and Dark are all there is", themes.NAMES == ["System", "Light", "Dark"] and sorted(themes.FIXED) == ["Dark", "Light"] and themes.DEFAULT_THEME == "System")
for name in themes.FIXED:
    for level in themes.CONTRASTS:
        p = themes.resolve(dict(theme=name, contrast=level))
        grounds = (p["bg"], p["surface"])
        least = lambda key: round(min(themes.contrast(p[key], g) for g in grounds), 2)
        label = f"{name}, contrast {level}"
        check(f"{label}: every colour is there, as lower-case hex", all(HEX(p.get(k, "")) for k in themes.BASE_KEYS + ("accent_hover", "accent_pressed")), p)
        check(f"{label}: dark says what the page colour says", p["dark"] == (themes.luminance(p["bg"]) < 0.3))
        check(f"{label}: text reads at 7:1, muted text and every status at 4.5:1", least("text") >= 7 and all(least(k) >= 4.5 for k in ("muted", "ok", "warn", "fail", "error")),
              {k: least(k) for k in ("text", "muted", "ok", "warn", "fail", "error")})
        check(f"{label}: the word on a main button reads at 4.5:1, also under the mouse and pressed", all(themes.contrast(p[k], p["accent_text"]) >= 4.5 for k in ("accent", "accent_hover", "accent_pressed")),
              [round(themes.contrast(p[k], p["accent_text"]), 2) for k in ("accent", "accent_hover", "accent_pressed")])
    check(f"{name}: has a one-line description", len(themes.note(name)) > 10)
base, more, most = (themes.resolve(dict(theme="Dark", contrast=c)) for c in themes.CONTRASTS)
check("Contrast makes muted text and borders stronger, step by step", themes.contrast(base["muted"], base["bg"]) < themes.contrast(more["muted"], more["bg"]) < themes.contrast(most["muted"], most["bg"])
      and themes.contrast(base["border"], base["bg"]) < themes.contrast(more["border"], more["bg"]) < themes.contrast(most["border"], most["bg"]))
check("...and leaves the rest alone", most["bg"] == base["bg"] and most["accent"] == base["accent"] and most["text"] == base["text"])

print("== following Windows")
check("System is Light or Dark after Windows", themes.resolve({}, dict(system_dark=True))["bg"] == themes.FIXED["Dark"]["bg"]
      and themes.resolve({}, dict(system_dark=False))["bg"] == themes.FIXED["Light"]["bg"] and themes.resolve({})["name"] == "System")
check("Light and Dark do not ask Windows", not themes.resolve(dict(theme="Light"), dict(system_dark=True))["dark"] and themes.resolve(dict(theme="Dark"), dict(system_dark=False))["dark"])
raw = bytes.fromhex("99ebff00" "4cc2ff00" "0091f800" "0078d400" "0067c000" "003e9200" "001a6800" "f7630c00")
check("the accent comes from Windows' own palette: a dark shade for light windows, a light one for dark", winlook.shades(raw) == ("#0067c0", "#4cc2ff"))
check("...and anything else there is ignored", winlook.shades(None) is None and winlook.shades(b"123") is None and winlook.shades("text") is None)
check("light windows get the first, dark ones the second", themes.resolve(dict(theme="Light"), dict(accent=("#0067C0", "#4cc2ff")))["accent"] == "#0067c0"
      and themes.resolve(dict(theme="Dark"), dict(accent=("#0067c0", "#4cc2ff")))["accent"] == "#4cc2ff")
bad_ones = []
for light in range(0, 256, 51):                                        # every sort of accent somebody could have picked
    for g in range(0, 256, 51):
        for b in range(0, 256, 51):
            c = "#%02x%02x%02x" % (light, g, b)
            for name in themes.FIXED:
                p = themes.resolve(dict(theme=name), dict(accent=(c, c)))
                if themes.contrast(p["accent"], p["surface"]) < 3 or themes.contrast(p["accent"], p["bg"]) < 3 or themes.contrast(p["accent"], p["accent_text"]) < 4.5:
                    bad_ones.append((name, c, p["accent"], p["accent_text"]))
check("whatever accent is picked in Windows, a main button stands out and its word reads", not bad_ones, bad_ones[:5])
check("a title bar colour is handed to Windows blue first", winlook.colorref("#102030") == 0x302010)

print("== what an older Toner saved")
check("its light themes are Light, its dark ones Dark", all(themes.legacy_name(n) == "Light" for n in ("Daylight", "Linen", "Mist", "Constellation Light", "Clay"))
      and all(themes.legacy_name(n) == "Dark" for n in ("Midnight", "Aurora", "Constellation", "Ember", "Follows health", "High contrast")))
check("the clock's theme, and a name nobody knows, are System", all(themes.legacy_name(n) == "System" for n in ("Time of day", "Nope", "", None, 5)))
check("today's names stay", [themes.legacy_name(n) for n in themes.NAMES] == themes.NAMES)
from core import db
db.init()
def rows():
    c = sqlite3.connect(os.environ["NETCHECK_DB"])
    out = {k: json.loads(v) for k, v in c.execute("SELECT key, value FROM settings")}
    c.close()
    return out
def started_with(**settings):
    """The settings a database holds after Toner starts on it, when an older one left these."""
    c = sqlite3.connect(os.environ["NETCHECK_DB"])
    c.execute("DELETE FROM settings")
    c.executemany("INSERT INTO settings(key, value) VALUES(?, ?)", [(k, json.dumps(v)) for k, v in settings.items()])
    c.commit(); c.close()
    db.init()
    return rows()
now = started_with(theme="Ember", look="Terminal", panels="Raised", custom_accent="#ff00aa", custom_base="Light", custom_tint=True, panel_opacity=70, ui_style="Ops console",
                   motion="Lively", contrast="More", font_size=12, status_colors={"OK": "#00ff00"})
check("the theme becomes Dark and what only the old themes used is gone", now.get("theme") == "Dark" and not set(now) & set(themenames.GONE_SETTINGS), now)
check("...while motion, contrast, text size and status colours stay as they were", (now.get("motion"), now.get("contrast"), now.get("font_size"), now.get("status_colors")) == ("Lively", "More", 12, {"OK": "#00ff00"}), now)
db.init()
check("starting again changes nothing", rows().get("theme") == "Dark")
check("Your colour keeps its light or dark base", started_with(theme="Your colour", custom_base="Light")["theme"] == "Light" and started_with(theme="Your colour")["theme"] == "Dark")
now = started_with(theme="High contrast")
check("High contrast is Dark with Contrast on Most, so it stays easy to read", (now["theme"], now["contrast"]) == ("Dark", "Most"), now)
check("...unless a contrast was picked", started_with(theme="High contrast", contrast="More")["contrast"] == "More")
check("a theme that is not even a name is System", started_with(theme=["x"])["theme"] == "System")
check("nothing saved: nothing written", "theme" not in started_with(motion="Off") and db.get_setting("theme") == "System")
check("an exported file from before imports: its theme mapped, what is gone left out", db.import_settings({"ui_style": "Standard", "look": "Soft", "panel_opacity": 60, "theme": "Linen"}) == (["theme"], ["ui_style", "look", "panel_opacity"])
      and db.get_setting("theme") == "Light")
check("the settings are this computer's own and have defaults", all(k in db.GLOBAL_ONLY and k in db.DEFAULT_SETTINGS for k in themes.DEFAULT_LOOK) and not set(themenames.GONE_SETTINGS) & (set(db.DEFAULT_SETTINGS) | db.GLOBAL_ONLY))

print("== motion")
from PySide6.QtWidgets import QApplication
app = QApplication([])
from ui import motion, theme
check("with no screen (offscreen), nothing moves", not motion.system_allows() and motion.level() == "Off" and not motion.enabled())
real_run, real_platform = motion.subprocess.run, motion.sys.platform
said = lambda text: (lambda *a, **k: type("Out", (), {"stdout": text})())
stills = []
for platform, text in (("linux", "false\n"), ("linux", "true\n"), ("darwin", "1\n"), ("darwin", "0\n")):
    motion.sys.platform, motion.subprocess.run = platform, said(text)
    motion._desktop_says_still.cache_clear()
    stills.append(motion._desktop_says_still())
motion.sys.platform, motion.subprocess.run = real_platform, real_run
motion._desktop_says_still.cache_clear()
check("GNOME's animations off and macOS' Reduce motion on keep everything still; on, they do not", stills == [True, False, True, False], stills)
got = []
check("an animation with motion off lands on its end value at once", motion.animate(app, 300, got.append) is None and got == [1.0])
motion.force("Lively")
check("a test can force a level", motion.level() == "Lively" and motion.lively() and motion.enabled())
got = []
anim = motion.animate(app, 50, got.append)
check("...and then an animation runs", anim is not None)
t0 = time.time()
while anim.state() == anim.State.Running and time.time() - t0 < 2:
    app.processEvents(); time.sleep(0.01)
check("...to its end", got and abs(got[-1] - 1.0) < 1e-6, got[-3:])
motion.force(None)
theme.apply(app, dict(themes.DEFAULT_LOOK, theme="Dark", motion="Lively"))
check("the setting is read from the look in use, under the system's say", theme.current()["motion"] == "Lively" and motion.level() == "Off")

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
