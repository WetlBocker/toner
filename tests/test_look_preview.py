# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Settings > Appearance shows a theme at once and puts the saved one back when the edit is dropped; drop-down menus open upward when there is no room below; the import step shows the whole of each name.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "lookprev%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roaminglookprev%d" % int(time.time()))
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
from PySide6.QtCore import QPoint
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication, QColorDialog, QMainWindow, QMenu, QMessageBox, QPushButton, QWidget
app = QApplication([])
from ui.widgets import layout_at, widget_at       # not lay.itemAt(i).widget(): see ui/widgets.py _let_go
import app as A
A.apply_look(app)
from ui import theme, themes

print("== asking for a look")
check("a theme's name alone is enough", theme.tokens("Light")["accent"] == themes.FIXED["Light"]["accent"] and theme.tokens("Dark")["dark"] and theme.tokens()["name"] == "System")
check("icons are brighter than muted text in the dark theme", QColor(theme.tokens("Dark")["icon"]).lightness() > QColor(theme.tokens("Dark")["muted"]).lightness())
check("no accent is stored: it is Windows'", not [k for k in db.DEFAULT_SETTINGS if "accent" in k])
check("an older settings export still imports: its accent and style left out, its theme mapped",
      db.import_settings({"accent": "#8e44ad", "theme": "Dark", "ui_style": "Ops console"}) == (["theme"], ["accent", "ui_style"]) and db.get_setting("theme") == "Dark")
db.set_setting("theme", "System")

print("== Settings > Appearance")
import ui.settings as ST
S = ST.SettingsTab(); S.resize(1200, 800); S.show(); app.processEvents()
page = next(p for p in S.pages if p.title == "Appearance")
shown, reset = [], []
S.look_preview.connect(lambda look: shown.append(look))
S.look_reset.connect(lambda: reset.append(1))
check("the saved theme's card is the chosen one", page.grid.current() == "System")
other = "Dark"
page.grid.set_current(other, emit=True); app.processEvents(); time.sleep(0.2); app.processEvents()
check("choosing a theme shows it at once", shown and shown[-1]["theme"] == other, shown[-1:])
S.check_dirty()
check("it counts as an unsaved change, named", S.unsaved_count() >= 1 and any(n == "Theme" for t, rows in S.pending_changes() if t == "Appearance" for n, _a, _b in rows), S.pending_changes())
S.cancel(); app.processEvents()
check("Cancel puts the saved look back", reset and page.grid.current() == db.get_setting("theme"))
n = len(shown); S.reload(); app.processEvents(); time.sleep(0.2); app.processEvents()
check("loading the saved values does not count as a preview", len(shown) == n)
page.grid.set_current("Dark", emit=True)
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
page.save()
check("Save stores the theme", db.get_setting("theme") == "Dark")
S.reload(); page = next(p for p in S.pages if p.title == "Appearance")
check("and it comes back after a reload", page.grid.current() == "Dark")
A.apply_look(app)
check("the dark Toner theme is in use", theme.current()["dark"] and theme.current()["name"] == "Dark")
page.contrast.setCurrentText("Most"); app.processEvents(); time.sleep(0.2); app.processEvents()
check("a knob previews too", shown[-1]["contrast"] == "Most")
S.cancel(); app.processEvents()
check("Cancel drops that as well", page.contrast.currentText() == "Normal" and page.grid.current() == "Dark")

print("== drop-down menus near the bottom")
from ui.widgets import MenuPlacer, place_menu
placer = MenuPlacer(app); app.installEventFilter(placer)
win = QMainWindow(); win.setGeometry(100, 100, 600, 400)
holder = QWidget(); win.setCentralWidget(holder); win.show(); app.processEvents()
low = QPushButton("New session", holder); low.setGeometry(20, 360, 120, 28); low.show()
high = QPushButton("More", holder); high.setGeometry(20, 10, 120, 28); high.show()
app.processEvents()
def menu_for(button):
    m = QMenu(button)
    for i in range(8):
        m.addAction(f"item {i}")
    return m
m = menu_for(low); m.move(low.mapToGlobal(QPoint(0, low.height()))); place_menu(m, low)
check("a menu that would run past the window's bottom opens above its button",
      m.y() + m.sizeHint().height() <= low.mapToGlobal(QPoint(0, 0)).y(), (m.y(), m.sizeHint().height(), low.mapToGlobal(QPoint(0, 0)).y()))
m2 = menu_for(high); below = high.mapToGlobal(QPoint(0, high.height())); m2.move(below); place_menu(m2, high)
check("one with room below stays below", m2.pos() == below, (m2.pos(), below))
m3 = menu_for(low); m3.popup(low.mapToGlobal(QPoint(0, low.height()))); app.processEvents()
check("menus are placed that way as they are shown, without each button doing it", m3.y() < low.mapToGlobal(QPoint(0, 0)).y(), m3.y())
m3.close()

print("== the import step shows each whole name")
from ui import orgassign
long_name = "core-switch-with-a-really-quite-long-name-" + "x" * 40
dlg = orgassign.OrgAssignDialog([(long_name, ["Acme", "Building 7"], "Device"), ("short", [], "Device")])
dlg.show(); dlg.tree.expandAll(); app.processEvents()
need = dlg.tree.fontMetrics().horizontalAdvance("Building 7/" + long_name)
check("the Name column fits the longest name", dlg.tree.columnWidth(0) >= need, (dlg.tree.columnWidth(0), need))
check("the window grew to show it", dlg.width() > 640, dlg.width())
check("but not past the screen (unless the screen is narrower than the window can be)",
      dlg.width() <= max(dlg.screen().availableGeometry().width(), dlg.minimumSizeHint().width()), (dlg.width(), dlg.screen().availableGeometry().width()))

print(f"\nRESULT: {ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
