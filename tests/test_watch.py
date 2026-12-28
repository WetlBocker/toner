# Run directly (python tests/test_watch.py) or all together (python tests/run_all.py).
# Toner's event filters are on every widget, through the style (ui/watch.py), and never on the application: there a filter written in
# Python is handed the browser engine's own objects too, and PySide crashes on some of them as a chart loads or gets the focus.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_os.environ.pop("TONER_NO_WEBCHARTS", None)                       # this file wants a real chart
if hasattr(_os, "geteuid") and _os.geteuid() == 0:                 # Chromium will not sandbox as root (a container)
    _os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--no-sandbox --disable-gpu")
import glob, os, re, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "watch%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingwatch%d" % int(time.time()))
from core import db
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

from PySide6.QtCore import QEvent, QObject
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QVBoxLayout, QWidget
from ui import chartspec, dialogframe, ipmenu, tablefit, theme, watch, webchart
from ui.widgets import KeyboardAccess, MenuPlacer
webchart.prepare_application()
app = QApplication([])
theme.apply(app)

class Log(QObject):
    def __init__(self):
        super().__init__()
        self.seen = []
    def eventFilter(self, o, e):
        self.seen.append((o, e.type()))
        return False

def pump(cond, ms=60000):
    t0 = time.time()
    while time.time() - t0 < ms / 1000:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.01)
    return cond()

print("== nothing of Toner's is a filter on the application")
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
on_app = [f"{os.path.relpath(p, root)}:{i}" for p in [os.path.join(root, "app.py")] + glob.glob(os.path.join(root, "ui", "**", "*.py"), recursive=True)
          for i, line in enumerate(open(p, encoding="utf-8"), 1) if re.search(r"(\bapp|instance\(\)|qApp)\.installEventFilter\(", line)]
check("no file puts an event filter on the application", not on_app, on_app)

print("== a filter is on every widget")
early = QLineEdit(); early.show(); app.processEvents()
log = Log(); watch.add(log); watch.add(log)
page = QWidget(); lay = QVBoxLayout(page); label, box = QLabel("a"), QLineEdit(); lay.addWidget(label); lay.addWidget(box)
page.show(); app.processEvents()
def saw(w, kind): return sum(1 for o, k in log.seen if o is w and k == kind)
check("a new widget's Polish is seen, once", [saw(w, QEvent.Type.Polish) for w in (page, label, box)] == [1, 1, 1], [saw(w, QEvent.Type.Polish) for w in (page, label, box)])
check("and its Show, once", saw(page, QEvent.Type.Show) == 1 and saw(box, QEvent.Type.Show) == 1)
early.hide()
check("a widget shown before the filter was added has it too", saw(early, QEvent.Type.Hide) == 1)
theme.apply(app); app.processEvents()
check("a change of look tells it nothing again", saw(box, QEvent.Type.Polish) == 1)
watch.remove(log); n = len(log.seen)
box.hide(); QLineEdit().ensurePolished()
check("once removed it hears nothing", len(log.seen) == n)
gone = Log(); watch.add(gone); gone.deleteLater(); app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
check("a filter that ends is forgotten", len(watch._filters) == 0, watch._filters)

print("== charts, with all of Toner's filters on")
if not webchart.available():
    print("  (QtWebEngine is not available here)")
else:
    app._p, app._k = MenuPlacer(app), KeyboardAccess(app)
    watch.add(app._p); watch.add(app._k); tablefit.install_everywhere(app); dialogframe.install_everywhere(app); ipmenu.install(app)
    views = []
    for i in range(4):
        v = webchart.ChartView(); v.resize(500, 300); views.append(v)
        v.draw(lambda p: chartspec.donut(p, {"OK": 3, "FAIL": 1}, title="t"))
        v.show(); v.activateWindow()
        pump(lambda: v._loaded)
        v._view.setFocus(); pump(lambda: False, 300)
        v.hide()
    check("chart after chart loads and takes the focus (on the application, the filters crash the program here)", all(v._loaded for v in views))

print()
print(f"{ok} passed, {bad} failed")
_sys.stdout.flush()
os._exit(1 if bad else 0)
