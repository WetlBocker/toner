# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Switching between Light, Dark and System: the stylesheet's shapes and states, every section in both, over and over, and from Ctrl+K.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = SP + (r"\switch%d.db").replace("\\", os.sep) % int(time.time()); os.environ["APPDATA"] = os.path.join(SP, "roamingswitch%d" % int(time.time()))
from core import db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from drivers.base import Result
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMessageBox, QTableWidget, QTableWidgetItem
app = QApplication([])
import app as A
from ui import nav, theme, themes, widgets
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)

print("== shapes, sizes and states")
light, dark = theme.tokens("Light"), theme.tokens("Dark")
check("4 px corners on controls and 8 px on cards, lists and menus, in both themes", all((t["r_btn"], t["r_input"], t["r_card"], t["r_list"], t["r_menu"]) == (4, 4, 8, 8, 8) for t in (light, dark)))
check("type sizes follow the text size: 14, 20 and 12 px as it comes", (light["title_pt"], light["caption_pt"]) == (15.0, 9.0) and theme.tokens("Light", None, 14)["title_pt"] == 20.0)
from PySide6.QtGui import QColor as _QC
far = lambda a, b: sum(abs(x - y) for x, y in zip(_QC(a).getRgb()[:3], _QC(b).getRgb()[:3]))
check("a row under the mouse is tinted, but nearer the background than a selected row, so it never looks selected", all(
      0 < far(t["row_hover"], t["surface"]) < far(t["row_hover"], t["select"]) for t in (light, dark)), [(t["row_hover"], t["select"]) for t in (light, dark)])
check("a field's edge shows at 3:1 on every ground, a danger button's word reads at 4.5:1 empty and filled", all(
      min(themes.contrast(t["edge"], g) for g in (t["bg"], t["surface"], t["input"])) >= 3 and themes.contrast(t["fail"], t["fail_soft"]) >= 4.5
      and themes.contrast(t["fail_text"], t["fail"]) >= 4.5 and themes.contrast(t["fail_text"], t["fail_hover"]) >= 4.5 for t in (light, dark)))
A.apply_look(app)
keys = widgets.KeyboardAccess(app); app.installEventFilter(keys)
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QWidget
box = QWidget(); row = QHBoxLayout(box)
buttons = {}
for kind in ("standard", "primary", "danger", "ghost", "segment"):
    b = buttons[kind] = QPushButton("Delete"); row.addWidget(b)
    if kind != "standard":
        b.setProperty(kind, True)
db.set_setting("theme", "Light"); A.apply_look(app); box.show(); app.processEvents()
ground = lambda b: b.grab().toImage().pixelColor(b.width() // 2, 4).name()
word = lambda b: {b.grab().toImage().pixelColor(x, y).name() for x in range(8, b.width() - 8) for y in range(8, b.height() - 8)}
check("the main button is filled with the accent, a standard one is a panel", ground(buttons["primary"]) == theme.current()["accent"] and ground(buttons["standard"]) == light["surface"],
      (ground(buttons["primary"]), ground(buttons["standard"])))
check("a danger button's word is in the FAIL colour", light["fail"] in word(buttons["danger"]) and light["fail"] not in word(buttons["standard"]))
buttons["danger"].setEnabled(False); app.processEvents()
check("...and not while it is disabled", light["fail"] not in word(buttons["danger"]))
buttons["danger"].setEnabled(True)
box.activateWindow(); app.processEvents()
edge = lambda b: b.grab().toImage().pixelColor(b.width() // 2, 1).name()
for kind, b in buttons.items():
    size = b.sizeHint()
    b.setFocus(Qt.FocusReason.MouseFocusReason); app.processEvents(); clicked = edge(b)
    buttons["ghost" if kind != "ghost" else "standard"].setFocus(Qt.FocusReason.OtherFocusReason)
    b.setFocus(Qt.FocusReason.TabFocusReason); app.processEvents()
    check(f"{kind}: reached with Tab it has the 2 px focus ring, clicked it has not, and it keeps its size", edge(b) == light["ring"] and clicked != light["ring"] and b.sizeHint() == size,
          (edge(b), clicked, size, b.sizeHint()))
box.close(); app.removeEventFilter(keys)
db.set_setting("theme", "System")

acme = db.create_folder("Acme")
for i, (n, v) in enumerate((("sw1", "cisco"), ("fw1", "fortinet"), ("dc1", "windows"))):
    db.save_device(dict(name=n, vendor=v, host=f"10.0.0.{i + 1}", port=0, platform="", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=acme, tags="", fields=""))
db.save_run([Result("sw1", "cpu", "OK", "5%"), Result("fw1", "wan links", "FAIL", "1/2", "down: wan2"), Result("dc1", "disk C:", "WARN", "86% used", "high"), Result("dc1", "cpu", "OK", "5%")])
A.apply_look(app)
w = A.Main(); w.resize(1300, 820); w.show(); app.processEvents()
SECTIONS = ("Overview", "Results", "Inventory", "Configs", "Scanning", "History", "Tools", "Sessions", "Automation/AI", "Settings", "About")

print("== switching over and over, on every section")
wrong = []
for turn, sec in enumerate(SECTIONS):                    # (each switch takes a second or more: every widget is gone through)
    name = ("Dark", "Light", "System")[turn % 3]
    w.go(sec)
    w.preview_look(name); app.processEvents()
    if theme.current()["name"] != name or app.palette().window().color().name() != theme.current()["bg"]:
        wrong.append((turn, name, sec))
w.reset_look(); app.processEvents()
check(f"{len(SECTIONS)} switches: the window keeps up each time", not wrong, wrong[:5])
errors = []
for mode in ("Dark", "Light"):
    db.set_setting("theme", mode); w.settings_applied()
    for sec in SECTIONS:
        try:
            w.go(sec); app.processEvents(); w.grab()
        except Exception as e:
            errors.append((mode, sec, repr(e)))
    check(f"{mode}: every section draws", not errors, errors)
    check(f"{mode}: its colours are in use", theme.current()["bg"] == themes.FIXED[mode]["bg"], theme.current()["bg"])

print("== the status chip")
t = QTableWidget(2, 1); t.resize(220, 90)
for r, s in enumerate(("FAIL", "OK")): t.setItem(r, 0, QTableWidgetItem(s))
t.setItemDelegateForColumn(0, widgets.StatusDelegate(t)); t.show(); app.processEvents()
imgs = []
for mode in ("Light", "Dark"):
    db.set_setting("theme", mode); w.settings_applied(); app.processEvents()
    imgs.append(t.grab().toImage())
check("it is drawn in each theme's own colours", imgs[0] != imgs[1])

print("== from the search (Ctrl+K)")
def offered():
    w.open_palette(); ents = {e[0]: e[2] for e in w.palette.entries}; w.palette.close()
    return ents
ents = offered()
check("it offers the other themes, and nothing of the old looks", {"Theme: System", "Theme: Light"} <= set(ents) and "Theme: Dark" not in ents and not [e for e in ents if e.startswith("Look")])
ents["Theme: Light"](); app.processEvents()
check("choosing one switches at once, and the Settings page and the sign-in window follow", not theme.current()["dark"] and db.get_setting("theme") == "Light"
      and next(p for p in w.settings.pages if p.title == "Appearance").grid.current() == "Light" and theme.plain_look()["theme"] == "Light")
check("and then offers the way back", "Theme: Dark" in offered() and "Theme: Light" not in offered())
asked, answer = [], [False]
w.settings.unsaved_count = lambda: 1
w.settings.confirm_leave = lambda before="leaving Settings", reload=True: asked.append((before, reload)) or answer[0]
w.set_theme("Dark"); app.processEvents()
check("with unsaved settings it asks first; Stay in Settings changes nothing", asked == [("changing the theme", True)] and db.get_setting("theme") == "Light" and not theme.current()["dark"], asked)
answer[0] = True
w.set_theme("Dark"); app.processEvents()
check("Save or Discard: the theme changes", len(asked) == 2 and db.get_setting("theme") == "Dark" and theme.current()["dark"])
del w.settings.unsaved_count, w.settings.confirm_leave

print("== Windows switches while Toner runs")
w.set_theme("System"); app.processEvents()
real = theme.context
theme.context = lambda *a, **k: dict(system_dark=True, accent=None)
w.relook(); app.processEvents()
check("to dark: Toner follows", theme.current()["dark"])
theme.context = lambda *a, **k: dict(system_dark=True, accent=("#744da9", "#c3a5ea"))
w.relook(); app.processEvents()
check("to another accent: Toner follows", theme.current()["accent"] == "#c3a5ea", theme.current()["accent"])
theme.context = lambda *a, **k: dict(system_dark=False, accent=("#744da9", "#c3a5ea"))
w._scheme_changed(); app.processEvents()
check("to light, as Windows announces it", theme.current()["accent"] == "#744da9" and not theme.current()["dark"], theme.current()["accent"])
theme.context = real

print("== a line graph's frame has the cards' corners")
from ui.history import TrendChart
tc = TrendChart()
check("8 px", "border-radius: 8px" in tc.styleSheet(), tc.styleSheet())

print("== Enter in New session")
from ui.sessions import SessionDialog
dlg = SessionDialog(); dlg.show(); app.processEvents()
check("connects; it does not make a folder", dlg.connect_btn.isDefault() and not dlg.new_folder_btn.isDefault())
dlg.close()

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
