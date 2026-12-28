# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The queue of checks, backups and scans, one organization at a time (core/jobs.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, sys, threading, time
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "jobs%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingjobs%d" % int(time.time()))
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
from core import advisories, jobs, orgs, scansched, service
from drivers.base import Result

print("== when one is due, and when it is late")
H = 3600.0
row = lambda **k: {**jobs.FIELDS, **k}
check("off: never due, never late", jobs.due_at(row(since=5), None, 10) is None and not jobs.late(row(since=5), None, 1e9))
check("never run: an interval after the schedule was turned on", jobs.due_at(row(since=1000), H, 1500) == 1000 + H)
check("then an interval after the last one began", jobs.due_at(row(since=1000, last=9000), H, 9100) == 9000 + H)
check("one missed while Toner was closed is due at once", jobs.due_at(row(since=1000, last=9000), H, 900000) == 9000 + H < 900000)
check("a clock put back never makes the wait longer than an interval", jobs.due_at(row(since=1000, last=900000), H, 9000) == 9000 + H)
check("late after one and a half intervals, not a minute before", jobs.late(row(since=0.1, good=1000), H, 1000 + 1.5 * H + 1) and not jobs.late(row(since=0.1, good=1000), H, 1000 + 1.5 * H - 60))
check("a run that failed does not count", jobs.late(row(since=0.1, good=1000, last=1000 + 1.4 * H), H, 1000 + 1.6 * H))
check("turned on just now: not late, however old the last run", not jobs.late(row(since=9e5, good=1000), H, 9e5 + H))

print("== what a file remembers")
acme, beta, gamma, delta = (orgs.create(n, n[:3].upper()) for n in ("Acme", "Beta", "Gamma", "Delta"))
ALL = [acme, beta, gamma, delta]
def dev(name, org, **k):
    db.save_device(dict(name=name, vendor="cisco", host="10.0.0.1", port=0, platform="cisco_ios", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None, org=org, **k))
for o in ALL:
    dev("sw", o); dev("fw", o, tags="core")
rows = lambda org: within(org, jobs.read)
def within(org, fn, *a, **k):
    with db.within(org): return fn(*a, **k)
check("nothing yet: a row of zeros for each kind", rows(acme) == {k: jobs.FIELDS for k in jobs.KINDS}, rows(acme))
within(acme, jobs.ask, "checks"); within(acme, jobs.put, "backup", state="running", owner="other", done=3, total=9)
check("a request waits", rows(acme)["checks"]["asked"] == 1)
g = within(acme, jobs.glance)
check("the list is told of the one that runs, before the one that waits", (g["kind"], g["state"], g["done"], g["total"]) == ("backup", "running", 3, 9), g)
within(acme, jobs.adopt, "other"); check("adopt leaves its own", rows(acme)["backup"]["state"] == "running")
within(acme, jobs.adopt, "me"); check("...clears another's and keeps the request", rows(acme)["backup"]["state"] == "" and rows(acme)["checks"]["asked"] == 1)
g = within(acme, jobs.glance); check("asked for: it waits", (g["kind"], g["state"]) == ("checks", "waiting"), g)
within(acme, jobs.put, "checks", asked=0)
check("another organization's file knows nothing of it", rows(beta)["backup"]["total"] == 0)

print("== the queue")
class Runs:
    """Stand-ins for the runs: each waits until it is let go."""
    def __init__(self): self.lock = threading.Lock(); self.now, self.most, self.seen, self.go, self.how = set(), 0, [], {}, {}
    def __call__(self, groups=None, do_notify=True, scheduled=True, on_result=None, own=False):
        org = db.target()
        with self.lock:
            self.now.add(org); self.most = max(self.most, len(self.now)); self.seen.append(org); self.how[org] = (list(groups), do_notify, scheduled, own)
        self.go.setdefault(org, threading.Event())
        if on_result: on_result([])
        self.go[org].wait(10)
        with self.lock: self.now.discard(org)
        if org in self.fail: raise RuntimeError("disk full")
        return [Result("sw", "cpu", "OK", "1%", org=org)]
    fail = ()
    def free(self, *which):
        for o in which: self.go.setdefault(o, threading.Event()).set()
def fresh():
    r = Runs(); service.run_checks = r; service.run_backups = r; return r
def until(cond, seconds=5):
    end = time.time() + seconds
    while not cond() and time.time() < end: time.sleep(0.01)
    return cond()
def wipe():
    for o in [0] + ALL:
        if not o or db.org_path(o).exists():
            with db.within(o), db.connect() as c: c.execute("DELETE FROM jobs")
T = datetime(2026, 6, 15, 12, 0); M = timedelta(minutes=1)
db.set_setting("schedule_enabled", True); db.set_setting("schedule_minutes", 60); db.set_setting("checks_at_once", 2)
lines, ended = [], []
def engine(**k): return jobs.Engine(log=lines.append, done=lambda *a: ended.append(a), **k)

r = fresh(); e = engine()
check("after the update nothing runs at once: each organization starts an interval", e.step(T) == [] and e.next_at(acme, "checks") == T + 60 * M, e.next_at(acme, "checks"))
within(gamma, jobs.put, "checks", last=(T - 600 * M).timestamp())          # the one left waiting longest
within(gamma, jobs.put, "checks", since=(T - 900 * M).timestamp())
joined = e.step(T + 61 * M)
check("when they are due they all join", sorted(joined) == [(o, "checks") for o in sorted([0] + ALL)], joined)
check("...and only as many as the setting says run", until(lambda: len(r.now) == 2) and (time.sleep(0.2), len(r.now) == 2)[1], r.now)
check("the latest one goes first", r.seen[0] == gamma or gamma in r.seen[:2], r.seen)
waiting = [o for o in ALL if o not in r.seen]
check("those that wait say so in their file", all(rows(o)["checks"]["state"] == "waiting" for o in waiting) and rows(gamma)["checks"]["state"] == "running", {o: rows(o)["checks"]["state"] for o in ALL})
check("due again while it is queued or running: skipped", e.step(T + 125 * M) == [])
check("how far along it is gets written down", rows(gamma)["checks"]["done"] == 1 and rows(gamma)["checks"]["total"] == 2, rows(gamma)["checks"])
last = waiting[-1]; within(last, jobs.ask, "checks"); e.step(T + 70 * M)
running = set(r.now); r.free(*running)
check("one asked for goes before those that were only due", until(lambda: last in r.seen[2:4]), (r.seen, last))
db.set_setting("checks_at_once", 10); e.step(T + 70 * M)
check("a higher number counts at once", until(lambda: len(r.seen) == 5), r.seen)
r.free(0, *ALL); check("the queue empties", e.drain(10) and not e.active())
check("each ran once, on its own organization", sorted(r.seen) == sorted([0] + ALL), r.seen)
check("a schedule's run covers its groups and alerts as scheduled", r.how[gamma] == ([], True, True, True), r.how[gamma])
check("the one asked for alerts as a run by hand", r.how[last] == ([], True, False, True) and rows(last)["checks"]["asked"] == 0, r.how[last])
check("afterwards the file says when, and nothing of a job", all(rows(o)["checks"]["state"] == "" and rows(o)["checks"]["good"] == rows(o)["checks"]["last"] > 0 for o in ALL))
check("the names of the devices are passed on", sorted(next(a for a in ended if a[0] == acme)[3]) == ["fw", "sw"], ended[:1])

print("== one fails")
wipe(); r = fresh(); r.fail = (beta,); r.free(0, *ALL); e = engine(); e.step(T); lines.clear(); ended.clear()
e.step(T + 61 * M); e.drain(10)
check("the others carry on", sorted(a[0] for a in ended) == [0, acme, gamma, delta], ended)
check("it is logged with the organization's name", any("Beta: checks failed: RuntimeError: disk full" in l for l in lines), lines)
b = rows(beta)["checks"]
check("it waits an interval before the next try", b["last"] > 0 and b["good"] == 0 and "disk full" in b["error"] and e.step(T + 62 * M) == [], b)
check("...and is Overdue in time", within(beta, jobs.glance, (T + 91 * M).timestamp())["late"] and not within(acme, jobs.glance, (T + 91 * M).timestamp())["late"])

print("== the clock is put back")
wipe(); r = fresh(); r.free(0, *ALL); e = engine(); within(acme, jobs.put, "checks", last=(T + 48 * 60 * M).timestamp(), good=(T + 48 * 60 * M).timestamp(), since=1.0)
e.step(T); e.step(T + 30 * M); e.step(T + 59 * M)
check("the next run is one interval from then, however often the schedule is looked at", acme not in r.seen and e.next_at(acme, "checks") == T + 60 * M, e.next_at(acme, "checks"))
e.step(T + 61 * M); e.drain(5); check("...and it comes", acme in r.seen, r.seen)

print("== groups")
wipe(); r = fresh(); r.free(0, *ALL); e = engine()
with db.within(acme): db.set_setting("schedule_groups", ["Tag: core"])
with db.within(beta): db.set_setting("schedule_groups", ["Tag: gone"])
e.step(T); e.step(T + 61 * M); e.drain(10)
check("the schedule's groups are passed on", r.how[acme][0] == ["Tag: core"], r.how)
check("groups that have all gone: nothing runs, and it is not overdue for it", beta not in r.seen and not within(beta, jobs.glance, (T + 100 * M).timestamp())["late"], r.seen)
for o in (acme, beta): within(o, jobs.ask, "checks")
e.step(T + 63 * M); e.drain(10)
check("asked for by hand, every device is checked", r.how[acme][0] == [] and r.how[beta][0] == [], r.how)
with db.within(acme): db.set_setting("schedule_groups", [])
with db.within(beta): db.set_setting("schedule_groups", [])

print("== turned off, removed or archived while it waits")
wipe(); r = fresh(); db.set_setting("checks_at_once", 1); e = engine(); e.step(T)
within(gamma, jobs.put, "checks", since=1.0)
e.step(T + 61 * M); until(lambda: r.now)
check("(one runs, the others wait)", list(r.now) == [gamma] and len(e.active()) == 5, (r.now, e.active()))
with db.within(acme): db.set_setting("schedule_enabled", False)
orgs.set_archived(beta, True)
gone = db.org_path(delta); orgs.remove(delta)
lines.clear(); e.step(T + 62 * M)
check("all three leave the queue", sorted(e.active()) == [(0, "checks"), (gamma, "checks")], e.active())
check("...the first says nothing of waiting any more", rows(acme)["checks"]["state"] == "")
check("the removed one's file did not come back, and nobody complained", not gone.exists() and not lines, lines)
r.free(0, gamma); e.drain(10); ALL.remove(delta)
orgs.set_archived(beta, False)
with db.within(acme): db.set_setting("schedule_enabled", True)

print("== removed while it runs")
wipe(); r = fresh(); epsilon = orgs.create("Epsilon", "EPS"); dev("sw", epsilon); e = engine(); db.set_setting("checks_at_once", 5); e.step(T)
within(epsilon, jobs.ask, "checks"); e.step(T + M); until(lambda: epsilon in r.now)
gone = db.org_path(epsilon); orgs.remove(epsilon); lines.clear(); r.free(epsilon); r.fail = (epsilon,); e.drain(10)
check("no file, no complaint, the queue goes on", not gone.exists() and not lines and not e.active(), (lines, e.active()))

print("== the program ends in the middle, another takes over")
wipe(); r = fresh(); e = engine(); db.set_setting("checks_at_once", 2); e.step(T); e.step(T + 61 * M); until(lambda: len(r.now) == 2)
first = set(r.now)
check("closing does not wait for the queue", (lambda t: (e.stop(0.3), time.time() - t)[1] < 1)(time.time()))
jobs._busy.clear()                                               # (as in another program)
states = {o: rows(o)["checks"]["state"] for o in [0] + ALL}
check("(it left its marks)", "running" in states.values(), states)
r2 = fresh(); r2.free(0, *ALL); e2 = engine(); joined = e2.step(T + 62 * M); e2.drain(10)
check("the next one runs those cut short and those that had waited", sorted(r2.seen) == sorted([0] + ALL), r2.seen)
check("no file says 'running' for ever", all(rows(o)["checks"]["state"] == "" for o in [0] + ALL))
r.free(0, *ALL); e.drain(5)

print("== Sign out and in again while a job still runs")
wipe(); r = fresh(); e = engine(); db.set_setting("checks_at_once", 10); e.step(T); within(acme, jobs.ask, "checks"); e.step(T + M); until(lambda: acme in r.now)
e.stop(0.1); e2 = engine(); within(acme, jobs.ask, "checks")
check("the new window does not check the same organization at the same time", e2.step(T + 2 * M) == [] and r.seen == [acme], r.seen)
r.free(acme); e.drain(5); e2.step(T + 3 * M); e2.drain(5)

print("== the organization being looked at")
wipe(); r = fresh(); r.free(0, *ALL); took = []; e = engine(here=lambda *a: took.append(a)); db.set_home(acme); e.step(T)
e.step(T + 61 * M); e.drain(5)
check("goes through its section, the others in the background", took == [(acme, "checks", [])] and sorted(r.seen) == sorted([0, beta, gamma]), (took, r.seen))
e.note(acme, "checks", 1, 2); e.step(T + 62 * M)
check("its progress is written down too", (rows(acme)["checks"]["state"], rows(acme)["checks"]["done"]) == ("running", 1), rows(acme)["checks"])
e.ended(acme, "checks", True); e.step(T + 63 * M)
check("...and its end", rows(acme)["checks"]["state"] == "" and rows(acme)["checks"]["good"] == (T + 61 * M).timestamp() and took[1:] == [], (rows(acme)["checks"], took))
took.clear(); e.step(T + 122 * M); e.drain(5); e.ended(acme, "checks", False); e.step(T + 123 * M)
check("a section that was busy: the next time", len(took) == 1 and rows(acme)["checks"]["last"] > rows(acme)["checks"]["good"], (took, rows(acme)["checks"]))
took.clear(); e.step(T + 183 * M); e.drain(5); e.ended(acme, "checks", None); e.step(T + 184 * M)
check("...or as soon as it can", len(took) == 2, took)
e.ended(acme, "checks", None)
db.set_home(0)

print("== one that ends while the schedules are being read")
wipe(); r = fresh(); r.free(0, *ALL); took = []; e = engine(here=lambda *a: took.append(a)); db.set_home(gamma); e.step(T); e.step(T + 61 * M); e.drain(5)
look = e._look
def ends(org, *a):                                               # it ends just before its own file is read, as the last of many
    if org == gamma: e.ended(gamma, "checks", True)
    return look(org, *a)
e._look = ends; n = len(took); e.step(T + 62 * M); e._look = look
check("is not started again by that look (its end is not in the file yet)", len(took) == n == 1, took)
e.step(T + 63 * M); check("...nor by the next", len(took) == 1 and rows(gamma)["checks"]["last"] == (T + 61 * M).timestamp(), took)
real_read = jobs.read
def slow_read():
    got = real_read()
    if db.target() == acme and e.active(): r.free(acme); e.drain(5)          # the job ends between the read and what comes of it
    return got
wipe(); r = fresh(); db.set_home(0); e = engine(); within(acme, jobs.put, "checks", since=1.0); e.step(T); until(lambda: acme in r.now)
r.free(0, beta, gamma); jobs.read = slow_read; again = e.step(T + M); jobs.read = real_read; e.drain(5)
check("one in the background neither", (acme, "checks") not in again and r.seen.count(acme) == 1, (again, r.seen))

print("== a job that ends while 'waiting' is being written")
wipe(); r = fresh(); db.set_setting("checks_at_once", 1); e = engine(); e.step(T)
for o in ALL: within(o, jobs.ask, "checks")
real_waits = e._waits
def slow_waits(kind): r.free(0, *ALL); e.drain(5); real_waits(kind)          # all of them have run by the time this one's mark is written
e._waits = slow_waits; e.step(T + M); e._waits = real_waits; e.drain(5)
check("no file goes on saying 'waiting'", [rows(o)["checks"]["state"] for o in ALL] == [""] * len(ALL) and len(r.seen) == len(ALL), {o: rows(o)["checks"]["state"] for o in ALL})
db.set_setting("checks_at_once", 10)

print("== a write that fails")
wipe(); r = fresh(); r.free(0, *ALL); took = []; db.set_home(acme); e = engine(here=lambda *a: took.append(a)); e.step(T)
real_put = jobs.put
def locked(kind, **k):
    if k.get("state") == "running" and db.target() == acme: raise RuntimeError("database is locked")
    return real_put(kind, **k)
jobs.put = locked; e.step(T + 61 * M); jobs.put = real_put; e.drain(5)
check("(it could not begin)", not took); e.step(T + 62 * M)
check("the organization is tried again at the next look", took == [(acme, "checks", [])], took)
e.ended(acme, "checks", None)
check("one the section could not take does not make the schedules be read over and over", not e._awake.is_set())
db.set_home(0)

print("== scans")
wipe(); db.set_setting("schedule_enabled", False)
real = advisories.scan_all; hold, scanning, most, scanned = threading.Event(), set(), [0], []
def scan_all(devices, on_rows=None, workers=4):
    org = db.target(); scanning.add(org); most[0] = max(most[0], len(scanning)); hold.wait(10); scanning.discard(org); scanned.append(org)
    return [Result(d["name"], "software", "OK", "1", org=d["org"]) for d in devices]
advisories.scan_all = scan_all
db.set_setting("scan_schedule", "daily"); db.set_setting("scan_last", "")
e = engine(hold=lambda: True); e.step(T); check("not while a scan by hand is going", not e.active("scan") and db.get_setting("scan_last") == "")
e = engine(); check("before the first look a scan may be going on", e.scanning())
e.step(T)
check("two at once, the rest wait", until(lambda: len(scanning) == 2) and len(e.active("scan")) == 3 and e.scanning(), (scanning, e.active()))
check("a new round does not start while one goes on", e.step(T + timedelta(days=2)) == [])
done_before = set(); hold.set(); until(lambda: len(scanned) >= 1); e.stop(5)
left = [o for o in (acme, beta, gamma) if rows(o)["scan"]["asked"]]
check("cut short: those not scanned keep their request", len(left) == 3 - len(scanned) and most[0] == 2, (left, scanned))
before = list(scanned); db.set_setting("scan_last", T.strftime("%Y-%m-%d %H:%M:%S"))
e = engine(); e.step(T + M); e.drain(10)
check("the next start goes on with those left, and only those", sorted(scanned[len(before):]) == sorted(left) and not e.scanning(), (scanned, left))
check("each one's rows are in its own file", all(within(o, db.latest_scan_results)[0] for o in (acme, beta, gamma)))
advisories.scan_all = real

print("== a scan round with a file that can't be read")
wipe(); db.set_setting("scan_last", ""); real_devices = scansched.devices
def unreadable():
    if db.target() == acme: raise RuntimeError("file is not a database")
    return real_devices()
scansched.devices = unreadable; asked = scansched.begin(T); scansched.devices = real_devices
check("the organizations after it are asked all the same", asked == [beta, gamma] and rows(gamma)["scan"]["asked"] == 1, asked)
db.set_setting("scan_schedule", "")

print("== no schedule of ours")
wipe(); db.set_setting("schedule_enabled", True); r = fresh(); own = service.owns_schedule; service.owns_schedule = lambda: False
e = engine(); e.step(T); within(acme, jobs.ask, "checks")
check("the program that does not own the schedule starts nothing", e.step(T + 90 * M) == [] and not r.seen)
check("...but knows when the next run is", e.next_at(0, "checks") is not None)
service.owns_schedule = own; r.free(0, *ALL); e.step(T + 91 * M); e.drain(5)
check("it takes over when the other one has gone", acme in r.seen, r.seen)
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
