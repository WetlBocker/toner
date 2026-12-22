"""A theme change with leftover widgets about: Python's garbage collector must not delete one while Qt goes through the widgets."""
# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import gc, os, subprocess, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = SP + (r"\tg%d.db").replace("\\", os.sep) % int(time.time()); os.environ["APPDATA"] = SP
from PySide6.QtWidgets import QApplication, QLabel, QMenu
app = QApplication([])
from ui import theme

if "--child" in sys.argv:                            # the crash itself, in a process of its own: it takes the process down
    class Leftover(QMenu):
        """As pyqtgraph's chart menu: no parent, and in a reference cycle, so only the garbage collector deletes it."""
        def __init__(self):
            super().__init__()
            self.me, self.subs = self, [self.addMenu(str(i)) for i in range(6)]
    labels = [QLabel(str(i)) for i in range(200)]
    theme.apply(app, theme.plain_look())
    gc.collect(); gc.disable()
    for _ in range(60):
        Leftover()
    before = len(app.allWidgets())
    polish = theme.RoundedMenus.polish
    def busy(self, what):                            # what a big window does: enough new objects to set the collector off, here in the first widgets
        gc.set_threshold(50, 1, 1)
        for _ in range(20):
            ring = []; ring.append(ring)
        return polish(self, what)
    theme.RoundedMenus.polish = busy
    gc.set_threshold(1000000, 10, 10); gc.enable()   # not before Qt has begun
    theme.apply(app, theme.plain_look())
    gc.set_threshold(700, 10, 10); gc.collect()
    print("leftovers deleted afterwards:", before - len(app.allWidgets()) >= 60 * 7)
    sys.stdout.flush(); os._exit(0)

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

r = subprocess.run([sys.executable, os.path.abspath(__file__), "--child"], capture_output=True, text=True, timeout=120)
check("a theme change with leftover menus about does not crash", r.returncode == 0, (r.returncode, r.stderr[-300:]))
check("and the leftovers are deleted once it is done", "leftovers deleted afterwards: True" in r.stdout, r.stdout[-300:])

label, seen, polish = QLabel("x"), [], theme.RoundedMenus.polish
theme.RoundedMenus.polish = lambda self, what: (seen.append(gc.isenabled()), polish(self, what))[1]
theme.apply(app, theme.plain_look())
check("the collector is off while the look is applied, and on again after", seen and not any(seen) and gc.isenabled(), (len(seen), any(seen), gc.isenabled()))
gc.disable(); theme.apply(app, theme.plain_look())
check("off before, it stays off", not gc.isenabled())
gc.enable()
sheet, theme.stylesheet = theme.stylesheet, lambda t: 1 / 0
try:
    theme.apply(app, theme.plain_look()); raised = False
except ZeroDivisionError:
    raised = True
theme.stylesheet = sheet
check("on again also when applying fails", raised and gc.isenabled(), (raised, gc.isenabled()))

print(f"\n{ok} passed, {bad} failed")
sys.stdout.flush(); os._exit(1 if bad else 0)
