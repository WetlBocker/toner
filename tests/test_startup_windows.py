# Run directly (python tests/test_startup_windows.py). Starting Toner puts one window on the screen: a part shown before it has a parent
# is a window of its own for a moment, and the screen flashes with them. Nor does going through the sections bring one up.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_os.environ.setdefault("TONER_NO_WEBCHARTS", "1")
import os, time, traceback
from _leave import leave
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "sw%d.db" % int(time.time() * 1000)); os.environ["APPDATA"] = SP
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u))
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from core import datakey, db, session
PW = "correct horse battery 42"
datakey.create("Admin", PW); db.init()
session.sign_out(); session.sign_in("admin", PW)
for name, host, vendor in (("sw1", "192.0.2.1", "cisco_ios"), ("fw1", "192.0.2.2", "fortinet"), ("srv1", "192.0.2.3", "windows"), ("ap1", "192.0.2.4", "")):
    db.save_device({"name": name, "host": host, "vendor": vendor})
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from PySide6.QtCore import QEvent, QObject
from PySide6.QtWidgets import QApplication, QLineEdit, QWidget
app = QApplication([])
import app as A
from ui import dialogframe, kit, tablefit
from ui.widgets import KeyboardAccess, MenuPlacer
app._menu_placer = MenuPlacer(app); app.installEventFilter(app._menu_placer)          # as app.main does
app._keys = KeyboardAccess(app); app.installEventFilter(app._keys)
tablefit.install_everywhere(app); dialogframe.install_everywhere(app)
A.apply_look(app)

class Shown(QObject):
    """What came up as a window, and the line of Toner's that showed it."""
    def __init__(self):
        super().__init__()
        self.seen = []

    def eventFilter(self, obj, ev):
        if ev.type() == QEvent.Type.Show and isinstance(obj, QWidget) and obj.isWindow():
            at = [f"{os.path.basename(f.filename)}:{f.lineno}" for f in traceback.extract_stack()[:-1]]
            self.seen.append((type(obj).__name__, " < ".join(reversed(at[-4:]))))
        return False

    def take(self):
        got, self.seen = self.seen, []
        return got
shown = Shown(); app.installEventFilter(shown)

def settle(seconds=0.3):
    end = time.time() + seconds
    while time.time() < end: app.processEvents(); time.sleep(0.01)

print("== a field of a form")
f = kit.Field("Host", QLineEdit())
check("it is not shown before it is in its form", not shown.take() and not f.isVisible())
page = QWidget(); form = kit.FormGrid(); form.setParent(page)
gone = QLineEdit(); gone.hide()
here, away = form.add("Host", QLineEdit()), form.add("Port", gone)
check("...nor is one added to a form", not shown.take())
page.show(); settle(0.05); shown.take()
check("it shows with its form; one whose control is hidden does not", here.isVisible() and not away.isVisible())
gone.show()
check("...until the control is shown", away.isVisible())
gone.hide()
check("...and goes with it again", not away.isVisible())
page.close(); shown.take()

print("== Toner starting")
w = A.Main()
got = shown.take()
check("nothing comes up while the window is built", not got, f"{len(got)}: {got[:5]}")
w.show(); settle(1)
got = shown.take()
check("then Toner's window, and only that", [k for k, _at in got] == ["Main"], got[:5])

print("== every section")
for i in range(w.tabs.count()):
    w.tabs.setCurrentIndex(i); settle(0.05)
got = shown.take()
check("no section brings up a window of its own", not got, got[:5])
print(f"\n{ok} passed, {bad} failed", flush=True)
leave(1 if bad else 0)
