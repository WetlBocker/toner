"""Background work and the window that started it: a window may go, or Toner may close, while its thread is still working.
Qt ends the whole program ("QThread: Destroyed while thread '' is still running") when a thread's object goes first."""
# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import gc, glob, os, re, subprocess, sys, time
from _leave import leave
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, f"threads{os.getpid()}.db"); os.environ["APPDATA"] = SP
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def child(case):
    """One way for a window to go, in a process of its own: the crash takes the process down."""
    from PySide6.QtCore import QEvent
    from PySide6.QtWidgets import QApplication, QWidget
    app = QApplication([])
    from core import db
    db.init()
    ended = []

    def slow(*_a, **_k):                          # (a ping window sends five)
        time.sleep(0.5 if case.startswith("ping") else 1.5); ended.append(1)

    def spin(seconds):
        end = time.time() + seconds
        while time.time() < end:
            app.processEvents(); app.sendPostedEvents(None, QEvent.Type.DeferredDelete); time.sleep(0.01)
    top = QWidget(); top.show()
    what, how = case.split("-")
    if what == "ping":
        from core import pinger
        from ui.pingpop import ping_popup
        pinger.ping_once = slow
        dlg = ping_popup(top, "sw1", "192.0.2.1")
    elif what == "whois":
        from ui import whois
        whois.gather = lambda ip: slow() or {}
        dlg = whois.whois_popup(top, "8.8.8.8")
    elif what == "link":
        from core import extstore
        from ui.linkitem import LinkDialog
        extstore.active = lambda: "bitwarden"
        extstore.connector = lambda: type("Manager", (), {"connect": slow})()
        extstore.keep_new_secrets = lambda *_: None
        dlg = LinkDialog(top); dlg.show()
    elif what == "snmp":
        from core import snmp
        from ui.tools import SnmpTab
        snmp.query = slow
        dlg = SnmpTab(); dlg.setParent(top); dlg.host.setText("192.0.2.1"); dlg.start()
    elif what == "quit":
        from core import threads
        from ui.tools import Call
        work = Call(lambda: time.sleep(60)); work.start(); time.sleep(0.2)
        threads.leave(7, seconds=0.5)
    spin(0.3)
    if how == "ok": dlg.accept()
    elif how == "escape": dlg.reject()
    else: dlg.close()
    del dlg
    if how == "parent": top.deleteLater()
    spin(0.2); gc.collect(); spin(3)
    from core import threads
    print("ended:", len(ended), "left:", len(threads._running)); leave(0)


if "--child" in sys.argv:
    child(sys.argv[-1])

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)


CASES = {"ping-ok": "OK in the ping window while it pings", "ping-escape": "Escape in the ping window while it pings",
         "ping-x": "closing the ping window while it pings", "whois-escape": "Escape in WHOIS Lookup while it asks",
         "link-parent": "a device window going while its Link window still searches", "snmp-parent": "the SNMP page going in the middle of a query"}
kids = {c: subprocess.Popen([sys.executable, os.path.abspath(__file__), "--child", c], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for c in [*CASES, "quit-now"]}
for c, name in CASES.items():
    out, err = kids[c].communicate(timeout=120)
    check(f"{name}: Toner carries on", kids[c].returncode == 0, (kids[c].returncode, err[-400:]))
    check("...the work ended by itself and was then let go", re.search(r"ended: [1-9]\d* left: 0", out), out[-200:])
out, err = kids["quit-now"].communicate(timeout=120)
check("Toner closing with work still going ends with its own exit code", kids["quit-now"].returncode == 7 and "Destroyed" not in err, (kids["quit-now"].returncode, err[-400:]))

from PySide6.QtCore import QCoreApplication, QThread
from core import threads
app = QCoreApplication([])
where = []
class Quick(threads.Thread):
    def run(self): time.sleep(0.05)
    def _let_go(self):
        where.append(QThread.currentThread() == app.thread()); super()._let_go()
t = Quick(); t.start()
check("a thread is kept from its start", t in threads._running)
check("it is named after what it does, for Qt's own messages", t.objectName() == "Quick", t.objectName())
end = time.time() + 10
while t in threads._running and time.time() < end: app.processEvents(); time.sleep(0.01)
check("and let go, on the window's thread, once it has ended", t not in threads._running and where == [True], where)
heard = []
class Says(threads.Thread):
    def run(self): time.sleep(0.3)
s = Says(); s.finished.connect(lambda: heard.append(1)); s.start(); threads.hush()
s.wait(); app.processEvents()
check("after Sign out nothing it says reaches the windows that are gone", not heard)
t2 = Quick(); t2.start()
check("...and it is let go when the next one starts", s not in threads._running)
t2.wait()

plain = [f"{os.path.relpath(f, ROOT)}:{n}" for d in ("core", "ui") for f in glob.glob(os.path.join(ROOT, d, "**", "*.py"), recursive=True)
         for n, line in enumerate(open(f, encoding="utf-8"), 1) if re.match(r"\s*class \w+\(QThread\)", line) and os.path.basename(f) != "threads.py"]
check("every thread in Toner is a core.threads.Thread", not plain, plain)

print(f"\n{ok} passed, {bad} failed")
leave(1 if bad else 0)
