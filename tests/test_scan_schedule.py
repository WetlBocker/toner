# Run directly (python tests/test_scan_schedule.py). Scheduled scans (Settings > Scanning > Scan automatically): the shared period table,
# which devices a scan covers, that a failing source cannot make it repeat, the service's tick, the window's hook and the settings page.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time, types
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "ss%d.db" % int(time.time())); os.environ["APPDATA"] = SP
from core import db, periods, service, trends
db.init()
db.set_setting("cve_update", "manual"); db.set_setting("rules_update", "manual")      # no CVE database and no rules are fetched here
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from drivers.base import Result
from core import advisories, jobs, scansched

NOW = datetime(2026, 6, 15, 12, 0, 0)
F = periods.FMT
print("== the period table")
check("the periods and their labels", periods.DAYS == {"daily": 1, "weekly": 7, "biweekly": 14, "monthly": 28, "quarterly": 91}
      and periods.LABELS == {"": "Off", "daily": "Daily", "weekly": "Weekly", "biweekly": "Bi-Weekly", "monthly": "Monthly", "quarterly": "Quarterly"})
for kind, days in periods.DAYS.items():
    short = (NOW - timedelta(days=days) + timedelta(minutes=1)).strftime(F); exact = (NOW - timedelta(days=days)).strftime(F)
    check(f"{kind}: a minute short is not due, exactly on is", not periods.is_due(kind, short, NOW) and periods.is_due(kind, exact, NOW))
check("off or unknown is never due, even never run", not periods.is_due("", "", NOW) and not periods.is_due("yearly", "", NOW))
check("never run, or an unreadable date, is due", periods.is_due("daily", "", NOW) and periods.is_due("daily", "garbage", NOW) and periods.is_due("daily", None, NOW))
db.set_setting("trend_schedule", "weekly"); db.set_setting("trend_last", (NOW - timedelta(days=7)).strftime(F))
check("the trend report answers as before: weekly", trends.due(NOW) and not trends.due(NOW - timedelta(minutes=1)))
db.set_setting("trend_schedule", "monthly")
check("...monthly stays 28 days", trends.due(NOW + timedelta(days=21)) and not trends.due(NOW + timedelta(days=20)))
db.set_setting("trend_schedule", "")

print("== which devices, and what is kept")
def dev(name, vendor, enabled=1, location=""):
    db.save_device(dict(name=name, vendor=vendor, host=name, port=0, platform="cisco_ios", username="", site="default", verify_ssl=0, ha_expected=0, enabled=enabled, location=location, details="", folder_id=None))
dev("c1", "cisco"); dev("c2", "cisco", enabled=0); dev("f1", "fortinet"); dev("c3", "cisco")
seen = []
def round_(now=NOW):
    """A whole round, as the service runs it: every organization asked, each scanned in its own file. Returns the rows."""
    rows = []
    for o in scansched.begin(now, "service"):
        with db.within(o): rows += scansched.scan(scansched.devices()); jobs.put("scan", asked=0)
    return rows
def fake_scan(d):
    seen.append(d["name"])
    if d["name"] == "c3":
        raise RuntimeError("source down")
    return [Result(d["name"], advisories.SOFTWARE, "OK", "1.0", "m", org=d.get("org"))]
advisories.scan = fake_scan
cisco = [g for g in db.group_labels() if "isco" in g]
check("the Cisco group exists", len(cisco) == 1, db.group_labels())
check("off: not due", not scansched.scan_due(NOW))
db.set_setting("scan_schedule", "daily"); db.set_setting("scan_groups", cisco)
check("on and never run: due", scansched.scan_due(NOW))
rows = round_()
check("it scans only the enabled devices of the chosen groups", sorted(seen) == ["c1", "c3"], seen)
check("a device whose scan raises gives an ERROR row and the others still count", sorted(r.device for r in rows) == ["c1", "c3"] and {r.device: r.status for r in rows}["c3"] == "ERROR", [(r.device, r.status) for r in rows])
saved = db.latest_scan_results()[0]
check("the rows are saved as the Scanning page saves them (its Latest scan shows them)", sorted(r["device"] for r in saved) == ["c1", "c3"], saved)
check("scan_last is stored and a second tick a minute later does not scan again", db.get_setting("scan_last") == NOW.strftime(F)
      and not scansched.scan_due(NOW + timedelta(minutes=1)) and scansched.scan_due(NOW + timedelta(days=1)))
a = db.connect().execute("SELECT actor, action, detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()
check("one audit line, in the config backup style", (a["action"], a["detail"]) == ("scan", "2 device(s) (service)"), tuple(a))
seen.clear(); db.set_setting("scan_last", ""); db.set_setting("scan_groups", ["Vendor: Gone"])
check("groups that have all gone scan nothing, and it still does not repeat", round_() == [] and not seen and not scansched.scan_due(NOW + timedelta(minutes=1)))
db.set_setting("scan_groups", [])
seen.clear(); db.set_setting("scan_last", ""); round_()
check("no group chosen means every enabled device", sorted(seen) == ["c1", "c3", "f1"], seen)

print("== every organization, one clock")
from core import orgs
acme = orgs.create("Acme Charter", "ACME"); beta = orgs.create("Beta Works", "BETA"); gone = orgs.create("Gone Ltd", "GONE")
for o, names in ((acme, ("a1", "a2")), (beta, ("b1", "b2")), (gone, ("g1", "g2"))):
    with db.within(o):
        dev(names[0], "cisco"); dev(names[1], "fortinet")
orgs.set_archived(gone, True)
db.set_setting("scan_groups", cisco); db.set_setting("scan_schedule", "daily"); db.set_setting("scan_last", ""); seen.clear()
db.set_home(acme)                                   # the window shows one organization
rows = round_()
check("it covers Global's and every active organization's devices in the chosen group, and skips an archived one", sorted(seen) == ["a1", "b1", "c1", "c3"], seen)
db.set_home(db.GLOBAL)
here = {}
for o in (db.GLOBAL, acme, beta, gone):
    with db.within(o):
        here[o] = sorted({r["device"] for r in db.connect().execute("SELECT device FROM scan_results")})
check("each row is saved in the file of the organization its device belongs to", here[db.GLOBAL] == ["c1", "c3", "f1"] and here[acme] == ["a1"] and here[beta] == ["b1"] and here[gone] == [], here)
check("scan_last is Global's, not the organization's", db.get_setting("scan_last") == NOW.strftime(F) and "scan_last" not in db.ORG_LOCAL)
with db.within(acme):
    check("...and an organization reads the same one", db.get_setting("scan_last") == NOW.strftime(F))
check("the schedule, its groups and its clock are Global-only, as scan_enabled is", {"scan_schedule", "scan_groups", "scan_last"} <= db.GLOBAL_ONLY)
db.set_home(acme); db.set_setting("scan_schedule", "weekly"); db.set_home(db.GLOBAL)
with db.within(acme), db.connect() as c:
    stray = c.execute("SELECT value FROM settings WHERE key = 'scan_schedule'").fetchone()
check("...so one written while an organization is on screen (an imported settings file) is Global's, the one the scan reads",
      stray is None and db.get_setting("scan_schedule") == "weekly", stray)
db.set_setting("scan_schedule", "daily")
n = db.connect().execute("SELECT COUNT(*) FROM audit WHERE action='scan'").fetchone()[0]
check("one audit line for the whole scan, in Global", n >= 1 and db.connect().execute("SELECT detail FROM audit WHERE action='scan' ORDER BY id DESC LIMIT 1").fetchone()[0] == "4 device(s) (service)")
seen.clear(); db.set_setting("scan_last", ""); db.set_setting("scan_groups", ["Vendor: Gone"])
check("groups that exist nowhere scan nothing", round_() == [] and not seen)
db.set_setting("scan_groups", cisco)

real_all = advisories.scan_all
def boom(devs, **k): raise RuntimeError("everything down")
advisories.scan_all = boom; db.set_setting("scan_last", "")
try: round_(); raised = False
except RuntimeError: raised = True
advisories.scan_all = real_all
check("a scan that fails outright has stored scan_last and does not start again a minute later", raised and db.get_setting("scan_last") == NOW.strftime(F) and not scansched.scan_due(NOW + timedelta(minutes=1)))

print("== the service's tick")
db.set_setting("scan_groups", cisco); db.set_setting("scan_last", ""); seen.clear()
d = service.Daemon(log=lambda m: None)
did = d.tick(NOW)
check("the owning process runs it in its loop, every organization as a job of its own", sum(n for k, n in did if k == "scan") == 4 and sorted(seen) == ["a1", "b1", "c1", "c3"], (did, seen))
d.tick(NOW + timedelta(minutes=1))
check("and not again a minute later", len(seen) == 4, seen)
orig = service.owns_schedule; service.owns_schedule = lambda: False
db.set_setting("scan_last", ""); seen.clear(); did = d.tick(NOW + timedelta(days=2))
service.owns_schedule = orig
check("a process that does not own the schedule does not scan", not seen and not any(k == "scan" for k, _ in did), (did, seen))

print("== the window")
from PySide6.QtWidgets import QApplication, QLabel
app = QApplication([])
import app as A
from ui import scheduler
import threading
def gset(k, v):
    with db.within(db.GLOBAL): db.set_setting(k, v)
def gget(k):
    with db.within(db.GLOBAL): return db.get_setting(k)
db.set_home(acme)
def until(cond, seconds=10):
    end = time.time() + seconds
    while not cond() and time.time() < end: app.processEvents(); time.sleep(0.01)
    return bool(cond())
from PySide6.QtCore import QObject, Signal
class Section(QLabel):                               # stands in for Results, Configs and Scanning
    progress = Signal(int, int)
    def __init__(self): super().__init__(); self.busy = False; self.schedule_note = QLabel()
    def running(self): return self.busy
def schedules(busy=False):
    parts = [Section(), Section(), Section()]; parts[2].busy = busy
    sch = scheduler.Schedules(*parts); sch.parts = parts; sch.ended = []; sch.scanned.connect(lambda: sch.ended.append(1)); sch.DELAY = 0.01
    return sch
gset("scan_last", ""); seen.clear(); hold = threading.Event(); quick = advisories.scan_all
advisories.scan_all = lambda devs, **k: (hold.wait(10), quick(devs, **k))[1]
sch = schedules(); sch.apply()
check("the window shows Acme and starts the scan on threads of its own", until(lambda: len(sch.engine.active("scan")) == 3) and not seen, seen)
check("scan_last is stored before the network work", gget("scan_last") != "" and not seen)
gset("scan_last", ""); sch.apply(); until(lambda: False, 0.3)
check("not while the previous round is still running", gget("scan_last") == "")
gset("scan_last", NOW.strftime(F).replace("2026", "2099")); hold.set()
check("it scans every organization", until(lambda: len(sch.ended) == 3) and sorted(seen) == ["a1", "b1", "c1", "c3"], (seen, sch.ended))
sch.shutdown(); advisories.scan_all = quick; n0 = len(seen)
gset("scan_last", ""); sch = schedules(busy=True); sch.apply(); until(lambda: False, 0.4)
check("not while a manual scan is running (nothing stored)", len(seen) == n0 and gget("scan_last") == ""); sch.shutdown()
service.owns_schedule = lambda: False; sch = schedules(); sch.apply(); until(lambda: False, 0.4); sch.shutdown(); service.owns_schedule = orig
check("not when the service owns the schedule", len(seen) == n0 and gget("scan_last") == "")
db.set_home(db.GLOBAL)

print("== Settings > Scanning")
from ui.settings_pages.scanning import ScanningPage
import ui.settings as ST
db.set_setting("scan_schedule", "weekly"); db.set_setting("scan_groups", cisco)
pg = ScanningPage(); pg.load()
labels = [l.text() for l in pg.findChildren(QLabel)]
check("the rows are 'Scan automatically' and 'Devices'", "Scan automatically" in labels and "Devices" in labels, labels)
check("the options are Off, Daily, Weekly, Bi-Weekly, Monthly", [pg.schedule.itemText(i) for i in range(pg.schedule.count())] == ["Off", "Daily", "Weekly", "Bi-Weekly", "Monthly"])
check("it loads the stored schedule and groups", pg.schedule.currentData() == "weekly" and pg.groups.selected() == cisco)
pg.schedule.setCurrentIndex(pg.schedule.findData("biweekly")); pg.groups.set_selected(["Vendor: Fortinet"]); pg.save()
check("it saves both", db.get_setting("scan_schedule") == "biweekly" and db.get_setting("scan_groups") == ["Vendor: Fortinet"])
S = ST.SettingsTab(); S.resize(1200, 800); S.show(); app.processEvents()
S.select_page("Scanning"); app.processEvents(); time.sleep(0.2); app.processEvents(); S.check_dirty()
sp = S.pages[S.stack.currentIndex()]; i = S.stack.currentIndex()
check("opened, the page is not dirty", not S._dirty.get(i))
sp.schedule.setCurrentIndex(sp.schedule.findData("daily")); S.check_dirty()
check("a changed schedule is tracked as an unsaved edit", S._dirty.get(i), dict(S._dirty))
sp.load(); S.check_dirty(); sp.groups.set_selected(cisco); S.check_dirty()
check("a changed group choice is tracked too", S._dirty.get(i), dict(S._dirty))
check("the labels of the two settings", ST.KEY_LABELS["scan_schedule"] == "Scan automatically" and ST.KEY_LABELS["scan_groups"] == "Devices")
note_text = "Scans the chosen devices for vulnerabilities and hardening while Toner or its background service is running. The results are on the Scanning page."
check("the approved note is on the page", any(l.text() == note_text for l in pg.findChildren(QLabel)))

print("== each device is scanned against its own organization's backups")
from core import backup, hardening
BAD = "hostname sw\nenable password cisco\nip http server\nip finger\nsnmp-server community public RO\nline vty 0 4\n transport input telnet\n"
CLEAN = "hostname sw\n"
def cdev(name):
    db.save_device(dict(name=name, vendor="cisco", host=name, port=0, platform="cisco_ios", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None))
cdev("gw"); backup.store("gw", BAD, mask=False)
with db.within(acme): cdev("sw"); backup.store("sw", CLEAN, mask=False)
with db.within(beta): cdev("sw"); cdev("bx"); backup.store("sw", BAD, mask=False)
advisories.scan = lambda dv: advisories.versions(dv) + hardening.scan(dv)             # the real scan: only the network lookups are off
db.set_setting("scan_enabled", False); db.set_setting("scan_groups", cisco)
for shown in (acme, beta, db.GLOBAL):
    db.set_home(shown)
    got = round_()
    db.set_home(db.GLOBAL)
    def hard(name, org):
        return [r for r in got if r.device == name and r.org == org and r.check.startswith("Hardening")]
    tel = lambda name, org: next((r.status for r in hard(name, org) if r.check == "Hardening: Telnet allowed on VTY lines"), None)
    fails = lambda name, org: sum(r.status == "FAIL" for r in hard(name, org))
    where = f"(window shows {db.org_name(shown) if shown else 'Global'})"
    check(f"a Global device reads Global's backup {where}", fails("gw", 0) > 0, [(r.check, r.status) for r in hard("gw", 0)][:3])
    check(f"Acme's 'sw' reads its own backup (Telnet fine), not Beta's {where}", tel("sw", acme) == "OK", [(r.check, r.status, r.message[:30]) for r in hard("sw", acme)][:3])
    check(f"Beta's 'sw' reads its own backup (Telnet allowed) {where}", tel("sw", beta) == "FAIL")
    check(f"a device with no backup says so {where}", [r.message for r in hard("bx", beta)] == [hardening.NO_BACKUP], [r.message for r in hard("bx", beta)])


print("== the window's jobs: a failure, shutdown, and the real Scanning page")
import logging
from ui.scanning import ScanningTab
class Catch(logging.Handler):
    def __init__(self): super().__init__(); self.lines = []
    def emit(self, r): self.lines.append(r.getMessage())
catch = Catch(); logging.getLogger("ui.scheduler").addHandler(catch); logging.getLogger("ui.scheduler").setLevel(logging.INFO)
real_scan = scansched.scan
def gset(k, v):
    with db.within(db.GLOBAL): db.set_setting(k, v)
def locked(devs, on_rows=None): raise RuntimeError("database is locked")
scansched.scan = locked
db.set_home(acme); gset("scan_last", ""); gset("scan_schedule", "daily")
sch = schedules(); sch.apply()
check("a scan that raises in its job is logged, and the job ends", until(lambda: sum("scan failed" in l for l in catch.lines) == 3 and not sch.engine.active()), catch.lines)
scansched.scan = real_scan; n0 = len(sch.ended); gset("scan_last", ""); sch.apply()
check("...and the next scheduled scan can run", until(lambda: len(sch.ended) == n0 + 3))
slow, going = threading.Event(), threading.Event(); scansched.scan = lambda devs, on_rows=None: (going.set(), slow.wait(10), [])[2]
gset("scan_last", ""); sch.apply(); until(going.is_set); threading.Timer(0.5, slow.set).start(); t0 = time.time(); sch.shutdown()
check("shutting down waits for a running scheduled scan", 0.3 < time.time() - t0 < 5, time.time() - t0)
scansched.scan = real_scan
for o in (0, acme, beta):
    with db.within(o): jobs.put("scan", asked=0, state="")
real = ScanningTab(); real.resize(900, 500); real.show(); app.processEvents()
db.set_home(acme); real.reset_view(); before = len(real.results)
gset("scan_last", "")
with db.within(acme):
    with db.connect() as c: c.execute("DELETE FROM scan_results"); c.execute("DELETE FROM scans")
real.reset_view(); empty = len(real.results)
sch = scheduler.Schedules(Section(), Section(), real); sch.DELAY = 0.01; sch.scanned.connect(real.reload); sch.apply()
t0 = time.time()
while not real.results and time.time() - t0 < 10: app.processEvents(); time.sleep(0.02)
check("the real Scanning page shows the new latest scan when the job ends", empty == 0 and real.stored and any(r.device.split("@@")[0] == "sw" for r in real.results), (empty, real.stored, [r.device for r in real.results][:4]))
sch.shutdown()
db.set_home(db.GLOBAL)
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
