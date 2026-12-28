# Run directly (python tests/test_scheduler_signout.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched, and no device is contacted: the
# workers are replaced below.
# Sign out closes the window and deletes it while Toner stays open (app.main). Nothing of the schedules may run after that: the
# health checks, the config backups, other organizations' runs, a run on start that was not yet due, and the scheduled scan.
# 2.0.0 logged "Internal C++ object (PySide6.QtWidgets.QLabel) already deleted" from Scheduler._fire after a sign-out.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":          # the offscreen platform finds no fonts on Windows by itself
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, sys, threading, time
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "so%d.db" % int(time.time())); os.environ["APPDATA"] = SP
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from core import db, jobs, orgs, scansched, service
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

import shiboken6
from PySide6.QtCore import QEvent
from PySide6.QtWidgets import QApplication
import app as A
from ui import configs, results, scheduler
app = QApplication.instance() or QApplication(sys.argv)

started, raised = [], []                             # runs that began; exceptions nothing caught (what Toner writes to its log)
sys.excepthook = lambda kind, value, tb: raised.append(f"{kind.__name__}: {value}")
def no_run(what):
    def stop(*_a, **_k):
        started.append(what)
        raise AssertionError(f"{what} started")
    return stop
results.ResultsTab._worker = no_run("health checks")                    # the only places a run reaches a device
configs.BackupWorker = no_run("config backups")
service.own_devices = lambda groups=None: started.append("another organization's run") or []
service.owns_schedule = lambda: True                 # this window runs the schedule (no service does)
scansched.scan_due = lambda now=None: False          # no scan here until the end

def dev(name):
    db.save_device(dict(name=name, vendor="cisco", host=name, port=0, platform="cisco_ios", username="", site="default", verify_ssl=0,
                        ha_expected=0, enabled=1, location="", details="", folder_id=None))
def schedules(on_start):
    for key in ("schedule_enabled", "backup_enabled"):
        db.set_setting(key, True)
    for key in ("schedule_on_start", "backup_on_start"):
        db.set_setting(key, on_start)
dev("c1")
acme = orgs.create("Acme Charter", "ACME")
with db.within(acme):
    dev("a1")

def spin(seconds):
    end = time.time() + seconds
    while time.time() < end:
        app.processEvents(); time.sleep(0.005)
def window():
    win = A.Main(); win.show(); app.processEvents()
    return win
def sign_out(win):
    """What Sign out does: Main.sign_out closes the window, then app.main deletes it and goes back to the sign-in page."""
    win.sign_out()
    win.deleteLater(); app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
def alive(obj):
    return shiboken6.isValid(obj)
scheduler.Schedules.DELAY = 0.05                      # (2 seconds in Toner)
def looked(win):
    """The schedules have been read once."""
    end = time.time() + 5
    while not win.scheduler.engine._looked and time.time() < end: spin(0.02)
    return win.scheduler.engine
LATER = datetime.now() + timedelta(days=3)

print("== signed out while the schedules are armed")
schedules(on_start=False)
with db.within(acme):
    schedules(on_start=False)
win = window(); engine = looked(win); sch, loop = win.scheduler, win.scheduler.loop
check("(armed: checks and backups, here and in another organization)", all(engine.next_at(o, k) for o in (0, acme) for k in ("checks", "backup")))
housekeeping = win.housekeeping
sign_out(win)
check("the window has gone", not alive(win) and not alive(win.results.summary))
check("the schedules went with it, and their thread has ended", not alive(sch) and not loop.is_alive())
check("...and the housekeeping that makes the scheduled reports", not alive(housekeeping))
check("a schedule coming due afterwards runs nothing", engine.step(LATER) == [] and started == [], started)
spin(0.2)
check("...and raises nothing", raised == [], raised)
started.clear(); raised.clear()

print("== signed out before the run on start was due")
scheduler.Schedules.DELAY = 0.5
schedules(on_start=True)
with db.within(acme):
    schedules(on_start=True)
win = window()
sign_out(win)
spin(1.0)
check("no run on start begins on the window that has gone", started == [], started)
check("...and nothing is raised", raised == [], raised)
started.clear(); raised.clear()

print("== closed, not yet deleted (a factory reset stops everything before it deletes)")
win = window()
win.scheduler.shutdown()
spin(1.0)
check("shutdown() stops the runs on start that were not yet due", started == [], started)
schedules(on_start=False)
with db.within(acme):
    schedules(on_start=False)
win.scheduler.apply(); engine = looked(win)
check("apply() arms them again (a factory reset that deleted nothing)", all(engine.next_at(o, k) for o in (0, acme) for k in ("checks", "backup")))
sign_out(win)
spin(0.2)
check("nothing was raised", raised == [], raised)
started.clear(); raised.clear()
scheduler.Schedules.DELAY = 0.05

from PySide6.QtCore import QThread, Signal
print("== a scheduled scan still running at sign-out")
scanned = []
scansched.devices = lambda: [{"name": "c1", "org": 0}]
scansched.scan = lambda devices, on_rows=None: (time.sleep(0.6), scanned.append(len(devices)))[1] or []
with db.within(0): jobs.ask("scan")
win = window(); engine = looked(win)
check("(the scan is running)", engine.active("scan") == [(0, "scan")] and not scanned)
sign_out(win)
check("sign-out waits for it to end", not engine.active() and scanned == [1], scanned)
spin(0.2)
check("...and its end tells no window that has gone", raised == [], raised)

print("== another organization's run still going when the window closes")
real_own = service.own_devices; service.own_devices = lambda groups=None: [{"name": "a1"}]
held, finished = threading.Event(), []
service.run_checks = lambda *a, **k: (held.wait(10), finished.append(db.target()))[1] or []
with db.within(acme): jobs.ask("checks")
win = window(); engine = looked(win); told = []; win.on_background_run = lambda *a: told.append(a)
check("(it is running)", engine.active() == [(acme, "checks")], engine.active())
sch, loop = win.scheduler, win.scheduler.loop
t0 = time.time(); sch.shutdown(seconds=0.3)
check("a run that takes too long is not waited for", time.time() - t0 < 3.5 and engine.active() == [(acme, "checks")])
from core import threads
rest = lambda: [t for t in threads._running if t.objectName() == "_Rest" and t.isRunning()]
check("...and Toner still knows of it (core.threads.leave)", len(rest()) == 1)
sign_out(win); held.set(); spin(0.5)
check("it ends on its own, tells no window and raises nothing", finished == [acme] and not raised and not told and not rest(), (finished, raised, told))
service.own_devices = real_own

print("== a scheduled run in a section, still going when the window closes")
from ui.results import ResultsTab
real_shutdown = ResultsTab.shutdown; ResultsTab.shutdown = lambda self: None      # (its half a minute is over)
held, running = threading.Event(), []
class Held(threads.Thread):
    batch = Signal(list); check = Signal(str, str)
    def run(self): running.append(1); held.wait(10); running.pop()
results.ResultsTab._worker = lambda self, devices: Held()
def due():
    with db.within(0): jobs.put("checks", since=1.0, last=1.0, good=1.0, state="")
due(); db.set_home(0); win = window(); engine = looked(win); spin(0.3)
check("(it runs in Results)", len(running) == 1 and win.results.running() and engine.active() == [(0, "checks")], (running, engine.active()))
sign_out(win); win = window(); engine2 = looked(win); spin(0.5)
check("the next sign-in does not start it again beside the first", len(running) == 1 and not win.results.running(), running)
held.set(); spin(0.5); engine2.step(); spin(0.3)
check("...but once that one has ended, as nothing of it was kept", win.scheduler._sections or not engine2.active(), engine2.active())
ResultsTab.shutdown = real_shutdown
sign_out(win); results.ResultsTab._worker = no_run("health checks")

print("== a topology discovery still going when the window closes")
class Slowly(threads.Thread):
    def run(self): time.sleep(0.5)
scheduler.TopologyJob.current = job = Slowly(); job.start()
win = window(); sign_out(win)
check("is waited for", not job.isRunning()); scheduler.TopologyJob.current = None

print("== a health-check run and a scan started by hand, still going at sign-out")
ended = []
class Slow(QThread):                                 # a run that takes a while and reaches no device
    batch = Signal(list); check = Signal(str, str)
    def __init__(self, what):
        super().__init__(); self.what = what
    def run(self):
        time.sleep(0.4); ended.append(self.what)
win = window()
win.results._worker = lambda devices: Slow("checks")
win.scanning._worker = lambda devices: Slow("scan")
win.results.start(); win.scanning.start(); app.processEvents()
workers = [win.results.worker, win.scanning.worker]
check("(both are running)", all(w is not None and w.isRunning() for w in workers))
sign_out(win)
check("sign-out waits for both to end (they would go on reaching devices with the data closed)",
      not any(w.isRunning() for w in workers) and sorted(ended) == ["checks", "scan"], ended)
spin(0.6)
check("...and nothing is raised", raised == [], raised)

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
