# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Global's list with the queue: Overdue, how far each organization's job is, Check organizations and the number at once (ui/orgboard.py, ui/checkorgs.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":          # the offscreen platform finds no fonts on Windows by itself
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, threading, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "orgqueue%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingorgqueue%d" % int(time.time()))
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
from PySide6.QtWidgets import QApplication
from PySide6.QtTest import QTest
app = QApplication([])
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QLabel
from core import jobs, orgs, orgsummary, service
from drivers.base import Result
from ui import orgboard, scheduler
from ui.checkorgs import CheckOrgs
from ui.orgboard import OrgBoard
from ui.settings_pages.general import AutomationPage

def dev(name, org, vendor="cisco"):
    db.save_device(dict(name=name, vendor=vendor, host="10.0.0.1", port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None, org=org))
def within(org, fn, *a, **k):
    with db.within(org): return fn(*a, **k)
def until(cond, seconds=30):
    end = time.monotonic() + seconds
    while not cond() and time.monotonic() < end: QTest.qWait(10)
    if not cond():                                        # where it hangs: every other thread's last lines of ours
        import traceback
        for t, f in _sys._current_frames().items():
            if t != threading.get_ident(): stuck.append(" < ".join(f"{_os.path.basename(x.filename)}:{x.lineno}" for x in reversed(traceback.extract_stack(f)[-6:])))
        stuck.append(f"after {seconds} s")
    return bool(cond())
stuck = []
NOW = time.time()
names = ["Down", "Failing", "Fine", "Warned", "New", "Busy", "Queued"]
ids = {n: orgs.create(n, n[:3].upper()) for n in names}
how = {"Down": ("connection", "ERROR"), "Failing": ("ha", "FAIL"), "Fine": ("cpu", "OK"), "Warned": ("cpu", "WARN"), "Busy": ("cpu", "OK"), "Queued": ("cpu", "OK")}
for n, o in ids.items():
    dev("sw", o)
    if n in how: within(o, db.save_run, [Result("sw", how[n][0], how[n][1], "", "x")])
db.set_setting("schedule_enabled", True); db.set_setting("schedule_minutes", 60)

print("== Overdue")
late = NOW - 91 * 60
for n in ("Down", "Failing", "Fine", "Warned", "New"): within(ids[n], jobs.put, "checks", since=NOW - 9e5, good=late, last=late)
for n in ("Busy", "Queued"): within(ids[n], jobs.put, "checks", since=NOW - 9e5, good=NOW - 89 * 60, last=NOW - 89 * 60)
b = OrgBoard(); b.resize(900, 500); b.show(); b.fill(); until(lambda: not b.busy() and len(b.known) == 8)
def row(n): return next(b.tree.topLevelItem(i) for i in range(b.tree.topLevelItemCount()) if b.tree.topLevelItem(i).text(0).startswith(n))
got = {n: row(n).text(1) for n in names}
check("it takes the place of OK, WARN and Not checked, not of FAIL or ERROR", got == {"Down": "ERROR", "Failing": "FAIL", "Fine": "Overdue", "Warned": "Overdue", "New": "Overdue", "Busy": "OK", "Queued": "OK"}, got)
order = [b.tree.topLevelItem(i).text(1) for i in range(b.tree.topLevelItemCount())]
check("it is listed after FAIL, before the rest", order == ["ERROR", "FAIL", "Overdue", "Overdue", "Overdue", "OK", "OK"], order)
check("it counts as needing attention", b.summary.startswith("5 of 7"), b.summary)
check("nothing about it is kept in the summary", within(ids["Fine"], orgsummary.read)[0]["status"] == "OK")
db.set_setting("schedule_enabled", False); b.look(list(ids.values())); until(lambda: not b.busy())
check("with the schedule off nothing is overdue", row("Fine").text(1) == "OK" and row("New").text(1) == "Not checked", (row("Fine").text(1), row("New").text(1)))

print("== what is running")
check("nothing: it looks now and then", b._again.interval() == orgboard.LOOK_EVERY)
within(ids["Busy"], jobs.put, "checks", state="running", owner="x", done=0, total=0); within(ids["Queued"], jobs.ask, "checks")
b.look(list(ids.values())); until(lambda: not b.busy())
check("the row says so in Last run", (row("Busy").text(6), row("Queued").text(6), row("Fine").text(6)) == ("Checking", "Waiting", "just now"), [row(n).text(6) for n in names])
check("...and the list looks more often", b._again.interval() == orgboard.LOOK_BUSY)
same = row("Busy"); b.tree.setCurrentItem(row("Fine")); drawn = []; real_clear = b.tree.clear; b.tree.clear = lambda: (drawn.append(1), real_clear())
within(ids["Busy"], jobs.put, "checks", done=120, total=512); b.look(list(ids.values())); until(lambda: not b.busy())
check("how far along it is", same.text(6) == "Checking 23%" and same.toolTip(6) == "Checking: 120 of 512 devices" and not drawn, (same.text(6), same.toolTip(6), drawn))
for kind, word in (("backup", "Backing up 33%"), ("scan", "Scanning 33%")):
    within(ids["Busy"], jobs.put, "checks", state=""); within(ids["Busy"], jobs.put, "backup", state=""); within(ids["Busy"], jobs.put, kind, state="running", done=3, total=9)
    b.look([ids["Busy"]]); until(lambda: not b.busy()); check(f"{kind}: {word}", row("Busy").text(6) == word, row("Busy").text(6))
within(ids["Busy"], jobs.put, "scan", state=""); within(ids["Queued"], jobs.put, "checks", asked=0); b.look(list(ids.values())); until(lambda: not b.busy())
check("afterwards the time is back", row("Busy").text(6) == "just now" and "Switch" in row("Busy").toolTip(6) and b._again.interval() == orgboard.LOOK_EVERY, row("Busy").text(6))
print("== only what changed is read")
real_read, read = orgsummary.read, []
def counting(now=None): read.append(db.target()); return real_read(now)
orgsummary.read = counting
def look(): del read[:]; b.look([0, *ids.values()]); until(lambda: not b.busy()); return sorted(set(read))
look(); check("nothing changed: no file is opened", look() == [], read)
within(ids["Fine"], jobs.put, "checks", state="running", done=1, total=4)
check("one's job moves on: that one", look() == [ids["Fine"]] and row("Fine").text(6) == "Checking 25%", (read, row("Fine").text(6)))
within(ids["Fine"], jobs.put, "checks", state=""); look()
db.set_setting("schedule_minutes", 30); check("the schedule changes: all of them, any can be Overdue now", look() == [0, *sorted(ids.values())], read)
b.fill(); until(lambda: not b.busy()); keep, orgboard.AFRESH = orgboard.AFRESH, 0
check("and all of them after a while", look() == [0, *sorted(ids.values())], read)
orgboard.AFRESH, orgsummary.read = keep, real_read; db.set_setting("schedule_minutes", 60)
check("no wait ran out", not stuck, stuck[-6:])
b.shutdown(); b.close()

print("== Check organizations")
old = orgs.create("Old", "OLD"); orgs.set_archived(old, True)
d = CheckOrgs()
check("every organization that is not archived, none ticked, and nothing to press yet", d.list.count() == 7 and d.chosen() == [] and not d.go.isEnabled())
item = lambda n: next(it for it in d._items() if it.text().startswith(n))
item("Fine").setCheckState(Qt.CheckState.Checked)
check("the button says how many", d.go.text() == "Check 1 organization" and d.go.isEnabled(), d.go.text())
d.find.setText("ed"); d.all.click()
check("Select all ticks those the search shows and leaves the others", {n for n in names if ids[n] in d.chosen()} == {"Fine", "Warned", "Queued"}, d.chosen())
d.find.setText(""); check("...and is no longer ticked when more are shown", not d.all.isChecked()); d.all.click()
check("all of them", len(d.chosen()) == 7 and d.go.text() == "Check 7 organizations" and d.all.isChecked()); d.all.click()
check("and none", d.chosen() == [])
class Part(QLabel):
    progress = Signal(int, int)
    def __init__(self): super().__init__(); self.schedule_note = QLabel()
    def running(self): return False
ran = []; service.run_checks = lambda groups=None, **k: ran.append((db.target(), list(groups), k["scheduled"])) or []
s = scheduler.Schedules(Part(), Part(), Part()); s.DELAY = 0.01; told = []; s.asked.connect(told.append); s.apply(); until(lambda: s.engine._looked)
s.ask([ids["Fine"], ids["Down"]]); until(lambda: len(ran) == 2 and told)
check("they are checked at once, all their devices, as a run by hand", sorted(ran) == sorted([(ids["Fine"], [], False), (ids["Down"], [], False)]), ran)
check("...and only they", until(lambda: not s.engine.active()) and len(ran) == 2 and told == [[ids["Fine"], ids["Down"]]], (ran, told))
s.shutdown()
ran.clear(); mine = service.owns_schedule; service.owns_schedule = lambda: False
s = scheduler.Schedules(Part(), Part(), Part()); s.DELAY = 0.01; s.apply(); s.ask([ids["Fine"]]); until(lambda: within(ids["Fine"], jobs.read)["checks"]["asked"])
QTest.qWait(200); check("while the service has the schedules, the request waits for it in the file", not ran and within(ids["Fine"], jobs.glance)["state"] == "waiting"); s.shutdown()
service.owns_schedule = mine
srv = service.Daemon(log=lambda m: None); srv.tick(); check("...which runs it", ran == [(ids["Fine"], [], False)], ran)

print("== the whole window")
import app as A
from core import notify
for o in ids.values(): within(o, jobs.put, "checks", since=0, last=0, good=0, asked=0)
scheduler.Schedules.DELAY = 0.01
real_run = service.run_checks
def one_fails(groups=None, on_result=None, **k):
    res = [Result("sw", "ha", "FAIL", "", "not in sync", org=db.target())]; db.save_run(res); orgsummary.after_run([db.target()]); return res
service.run_checks = one_fails; sent = []; notify.process_run = lambda results, ran, scheduled, **k: sent.append((ran, scheduled))
wrong = []; _sys.excepthook = lambda kind, value, tb: wrong.append(f"{kind.__name__}: {value}")
A.Main.SOON = 100
w = A.Main(); w.show(); until(lambda: w.scheduler.engine._looked)
w.dashboard.check_orgs.emit([ids["New"]]); w.tabs.org.setCurrentIndex(w.tabs.org.findData(ids["New"]))
check("(the organization is picked while it is being checked)", db.home() == ids["New"])
check("Check organizations says so and raises nothing", until(lambda: sent) and not wrong, wrong)
check("...and alerts as a run by hand", sent == [(["sw"], False)], sent)
check("the organization being looked at shows what was found", until(lambda: any(r.status == "FAIL" for r in w.results.results) and w.dashboard.names), [(r.device, r.status) for r in w.results.results])
s = w.scheduler; s.engine.stop(0); noted = []; s.engine.note = lambda *a: noted.append(a)
w.results.progress.emit(3, 100)
check("a run by hand is not taken for the schedule's progress", noted == [], noted)
w.close(); db.set_home(0); service.run_checks = real_run

print("== the number at once")
pg = AutomationPage(); pg.load()
check("Global, with organizations: shown, 10 to begin with", pg.form.isRowVisible(pg.at_once) and pg.at_once.value() == 10)
pg.at_once.setValue(3); pg.save(); check("saved", db.get_setting("checks_at_once") == 3)
db.set_home(ids["Fine"]); pg = AutomationPage(); pg.load(); check("not with an organization picked", not pg.form.isRowVisible(pg.at_once))
pg.save(); db.set_home(0); check("...and saving there changes nothing", db.get_setting("checks_at_once") == 3)

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
