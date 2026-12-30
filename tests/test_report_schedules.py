# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Which organization's report is due when, who is mailed, and what happens when Toner closes or something fails.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import logging, os, threading, time
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "rsch%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingrsch%d" % int(time.time()))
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
from core import audit, globalreports, notify, orgs, scanreports, schedreports as S, service, trends
from drivers.base import Result
FMT = "%Y-%m-%d %H:%M:%S"
folder = os.path.join(SP, "rs%d" % int(time.time())); os.makedirs(folder)
def dev(name):
    return db.save_device(dict(name=name, vendor="cisco", host="10.0.0.1", port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1,
                               location="", details="", folder_id=None))
NOW = datetime.now().replace(microsecond=0) + timedelta(minutes=1)
mails = []
notify.mail_files = lambda to, subject, body, files: (mails.append((to, subject, body, [os.path.basename(f) for f in files], db.target())), (True, "sent"))[1]
acme, bolt, cold, old = orgs.create("Acme", "ACME"), orgs.create("Bolt", "BOLT"), orgs.create("Cold", "COLD"), orgs.create("Closed", "OLD")
for org, names in ((0, ["hq"]), (acme, ["a-one"]), (bolt, ["b-one"]), (cold, ["c-one"]), (old, ["o-one"])):
    with db.within(org):
        for n in names:
            dev(n)
            if org != cold:
                db.save_run([Result(n, "cpu", "OK", "5%")]); db.save_scan([Result(n, "cisco-sa-x", "WARN", "CVSS 7.8", "x"), Result(n, "Hardening: Telnet", "FAIL", "", "on")])
orgs.set_archived(old, True)
def put(org, **kw):
    with db.within(org):
        for k, v in kw.items(): db.set_setting(k, v)
def last(org, report="trend"):
    with db.within(org): return db.get_setting(f"{report}_last")
def files(): return sorted(os.listdir(folder))
def look(now=NOW, **kw):
    """One look at the schedules: ({(label, file)}, mails), from an empty folder."""
    del mails[:]
    for f in os.listdir(folder): os.remove(os.path.join(folder, f))
    made = S.run(now, said=lambda t: None, **kw)
    return [(l, os.path.basename(p)) for l, p in made], list(mails)
D = f"{NOW:%Y-%m-%d}"

print("== Global's schedule")
put(0, report_folder=folder, trend_schedule="weekly", trend_email="noc@msp.example")
made, sent = look()
check("one summary, mailed to Global's address", made == [("Trend report", f"Toner-trend-{D}.html")] and [(m[0], m[1], m[3]) for m in sent] == [("noc@msp.example", f"Trend report, {NOW - timedelta(days=7):%Y-%m-%d} to {D}", [f"Toner-trend-{D}.html"])], (made, sent))
check("...and not again", look() == ([], []) and look(NOW + timedelta(days=6)) == ([], []))
check("turning the reports per organization on starts nothing before the next round", (put(0, trend_per_org=True), look())[1] == ([], []))

print("== a report per organization, in Global's round")
put(acme, trend_email="it@acme.example")
WEEK = NOW + timedelta(days=7) - timedelta(minutes=5)
put(0, trend_last=(WEEK - timedelta(days=7)).strftime(FMT))
made, sent = look(WEEK); W = f"{WEEK:%Y-%m-%d}"
check("each that has runs gets one, with its code in the name; the archived one and one with nothing do not",
      made == [("Trend report", f"Toner-trend-{W}.html"), ("Trend report", f"Toner-trend-ACME-{W}.html"), ("Trend report", f"Toner-trend-BOLT-{W}.html")] and len(files()) == 3, (made, files()))
check("each is mailed only to an address of its own, never to Global's", [(m[0], m[3][0], m[4]) for m in sent] == [("noc@msp.example", f"Toner-trend-{W}.html", 0), ("it@acme.example", f"Toner-trend-ACME-{W}.html", acme)], sent)
check("...and the mail names the organization", sent[1][1].startswith("Trend report for Acme, ") and "The weekly trend report for Acme from Toner" in sent[1][2], sent[1])
check("the round is over, for the one without runs too", look(WEEK) == ([], []) and last(cold) == WEEK.strftime(FMT))
with db.within(acme): said = [(r["action"], os.path.basename(r["detail"])) for r in audit.recent(5)]
check("its own audit log says so", ("trend report made", f"Toner-trend-ACME-{W}.html") in said, said)
for r in ("vuln_report", "hardening_report"): put(0, **{f"{r}_schedule": "weekly", f"{r}_per_org": True})
made, _s = look(WEEK)
check("the same for the two scan reports", [f for _l, f in made] == [f"Toner-{w}{o}-{W}.html" for w in ("vulnerability", "hardening") for o in ("", "-ACME", "-BOLT")], made)
check("...an organization that was never scanned has none, and is not looked at again and again", last(cold, "vuln_report") == WEEK.strftime(FMT))
for r in ("vuln_report", "hardening_report"): put(0, **{f"{r}_schedule": ""})

print("== a schedule of its own")
with db.within(bolt): db.set_setting("trend_schedule", "monthly", own=True)
for home in (0, acme, bolt):
    db.set_home(home); put(bolt, trend_last="")
    made, sent = look(WEEK)
    check(f"it is followed with {db.org_name(home)} picked", made == [("Trend report", f"Toner-trend-BOLT-{W}.html")], made)
check("...and goes to no address of Global's", sent == [], sent)
put(bolt, trend_email="it@bolt.example", trend_last=""); made, sent = look(WEEK)
check("...but to its own", [(m[0], m[4]) for m in sent] == [("it@bolt.example", bolt)] and "The monthly trend report for Bolt" in sent[0][2], sent)
with db.within(bolt): db.follow_global("trend_email")
db.set_home(0)
NEXT = WEEK + timedelta(days=7); N = f"{NEXT:%Y-%m-%d}"
made, _s = look(NEXT)
check("Global's next round leaves it out", f"Toner-trend-{N}.html" in [f for _l, f in made] and f"Toner-trend-BOLT-{N}.html" not in [f for _l, f in made], made)
put(bolt, trend_schedule="")
check("Off is its own too: none in the round, none later", (put(0, trend_last=""), look(NEXT + timedelta(days=60)))[1][0] and f"Toner-trend-BOLT-{NEXT + timedelta(days=60):%Y-%m-%d}.html" not in files(), files())
with db.within(bolt): db.follow_global("trend_schedule")

print("== cut short, and failures")
logging.getLogger("toner").addHandler(logging.NullHandler()); logging.getLogger("toner").propagate = False
LATER = datetime.now().replace(microsecond=0) + timedelta(minutes=2); L = f"{LATER:%Y-%m-%d}"
LONG = "2020-01-01 00:00:00"
put(0, trend_last=LONG)
real = trends.make
def closes(folder_, kind, now, stop=None):
    path = real(folder_, kind, now, stop)
    if db.target() == acme: S._stopping.set()
    return path
trends.make = closes
made, _s = look(LATER)
check("Toner closes after the first organization: Global's and that one are there", [f for _l, f in made] == [f"Toner-trend-{L}.html", f"Toner-trend-ACME-{L}.html"], made)
trends.make = real; S._stopping.clear()
made, sent = look(LATER + timedelta(minutes=5))
check("the next start makes the rest of the round, and none twice", [f for _l, f in made] == [f"Toner-trend-BOLT-{L}.html"], made)
put(0, trend_last=LONG)
def fails(folder_, kind, now, stop=None):
    if db.target() == acme: raise OSError("the disk is full")
    return real(folder_, kind, now, stop)
trends.make = fails; told = []
S.run(LATER, said=told.append)
check("one that fails is told and stops no other", any("trend report failed: OSError: the disk is full" in t for t in told) and f"Toner-trend-BOLT-{L}.html" in files() and S._left("trend") == [acme], (told, files()))
trends.make = real
check("...it is not tried again at once", look(LATER) == ([], []))
real_time, S.time.monotonic = S.time.monotonic, lambda t=time.monotonic: t() + S.AGAIN + 1
made, _s = look(LATER); S.time.monotonic = real_time
check("...but half an hour later", [f for _l, f in made] == [f"Toner-trend-ACME-{L}.html"], made)

def slow_mail(to, *a): raise SystemExit                    # (the thread ends inside the mail, as when the program does)
def cut(org):
    keep = notify.mail_files
    notify.mail_files = lambda to, *a: slow_mail(to) if db.target() == org else keep(to, *a)
    try: S.run(LATER, said=lambda t: None)
    except SystemExit: pass
    notify.mail_files = keep
put(0, trend_last=LONG); cut(0); had = files()
made, _s = look(LATER)
check("Toner closes while Global's report is being mailed: the organizations still get theirs", f"Toner-trend-{L}.html" in had and [f for _l, f in made] == [f"Toner-trend-ACME-{L}.html", f"Toner-trend-BOLT-{L}.html"], (had, made))
put(0, trend_last=LONG); S._stopping.clear()
trends.make = closes; look(LATER); trends.make = real; S._stopping.clear()      # Global's and Acme's are made; then the clock goes back an hour
back = LATER - timedelta(hours=1)
made, sent = look(back); again = [look(back + timedelta(minutes=n)) for n in range(1, 4)]
check("a clock that goes back makes none twice", [f for _l, f in made] == [f"Toner-trend-BOLT-{back:%Y-%m-%d}.html"] and again == [([], [])] * 3, (made, again))
new = orgs.create("Newcomer", "NEW")
with db.within(new): dev("n-one"); db.save_run([Result("n-one", "cpu", "OK", "5%")])
check("an organization added after a round waits for the next one", look(LATER) == ([], []))
with db.within(new):
    with db.connect() as c: c.execute("DELETE FROM results"); c.execute("DELETE FROM runs")
    db.save_run([Result("n-one", "config backup", "OK", "unchanged")])
put(0, trend_last=LONG)
def archives(folder_, kind, now, stop=None):
    if db.target() == acme: orgs.set_archived(bolt, True)
    return real(folder_, kind, now, stop)
trends.make = archives; made, sent = look(LATER); trends.make = real; orgs.set_archived(bolt, False)
check("one archived during the round gets none, nor one that only had backups", [f for _l, f in made] == [f"Toner-trend-{L}.html", f"Toner-trend-ACME-{L}.html"], made)
check("...and restored it waits for the next round" , look(LATER) == ([], []))
orgs.remove(new); kept = set(db._remember)
put(0, trend_last=LONG); look(LATER)
check("a round leaves no organization's results in memory", set(db._remember) <= kept, len(set(db._remember) - kept))

print("== who makes them, and where")
put(0, trend_last=LONG)
owns, service.owns_schedule = service.owns_schedule, lambda: False
check("nothing while another program has the schedules", look(LATER) == ([], []))
service.owns_schedule = owns
put(0, vuln_report_schedule="weekly", vuln_report_per_org=False, vuln_report_last="")
made, _s = look(LATER, scans=lambda: False)
check("while a scan is due or running its reports wait, the trend's does not", made and all(l == "Trend report" for l, _f in made) and last(0, "vuln_report") == "", made)
made, _s = look(LATER)
check("...and come after it", made == [("Vulnerability report", f"Toner-vulnerability-{L}.html")], made)
put(0, trend_last=LONG)
gate, inside, main = threading.Event(), threading.Event(), threading.get_ident()
where = []
def slow(folder_, kind, now, stop=None):
    where.append(threading.get_ident()); inside.set(); gate.wait(10)
    return real(folder_, kind, now, stop)
trends.make = slow
t = time.monotonic(); S.start(now=LATER); took = time.monotonic() - t
inside.wait(5); S.start(now=LATER)
check("the window only starts them, on another thread", took < .2 and where == [where[0]] and where[0] != main, (took, where))
check("a second look meanwhile makes nothing", S.run(LATER) == [])
gate.set(); check("...and it finishes", S.wait(20) and len(where) == 3, where)
put(0, trend_last=LONG)
gate.clear(); inside.clear(); S.start(now=LATER); inside.wait(5)
threading.Timer(.3, gate.set).start()
check("closing Toner ends it, and Global's report cut short is still due", S.stop(10) and last(0) == LONG and S._left("trend") == [], (last(0), last(acme)))
trends.make = real; S._stopping.clear()
begun, went = threading.Event(), []
class Slow(threading.Thread):                              # the service starts the look on one thread while another stops the service
    def start(self):
        begun.set(); time.sleep(.3); super().start()
class Threads:                                             # `threading` as schedreports sees it, with a thread that is slow to start
    Thread = Slow
    __getattr__ = lambda self, n: getattr(threading, n)
S.threading = Threads(); starter = threading.Thread(target=S.start, kwargs={"now": LATER}); starter.start(); begun.wait(5)
try: went.append(S.stop(10))
except Exception as e: went.append(e)
starter.join(5); S.threading = threading
check("stopping while the look is being started waits for it", went == [True] and S._stopping.is_set() and not S._thread.is_alive(), went)
S.wait(20); S._stopping.clear()
real_gather = globalreports.gather
def removed(*a, **k):
    orgs.remove(cold); return real_gather(*a, **k)
globalreports.gather = removed; put(0, trend_last="2020-01-01 00:00:00")
made, _s = look(LATER + timedelta(minutes=9)); globalreports.gather = real_gather
check("an organization removed meanwhile is simply not there", len(made) == 3 and not S._again, (made, S._again))

print("== Send now, and Settings")
put(0, trend_per_org=True)
del mails[:]
with db.within(0): said = scanreports.send_now("trend", "weekly", "boss@msp.example", LATER)
check("Send now in Global sends the summary alone", said == "Sent to 1 address." and [m[3] for m in mails] == [[f"Toner-trend-{L}.html"]], mails)
with db.within(acme): scanreports.send_now("vuln_report", "", "it@acme.example", LATER)
check("...in an organization its own", mails[-1][3] == [f"Toner-vulnerability-ACME-{L}.html"] and mails[-1][1] == f"Vulnerability report for Acme, {L}", mails[-1])
from PySide6.QtWidgets import QApplication
app = QApplication([])
from ui.settings_pages.appearance import ReportsPage
page = ReportsPage(); page.load()
shown = lambda: [page.form.isRowVisible(page.per_org[r]) for r in S.LABELS]
check("Settings in Global: a switch for each report", shown() == [True] * 3 and page.per_org["trend"].isChecked() and not page.per_org["vuln_report"].isChecked())
page.per_org["hardening_report"].setChecked(False); page.per_org["vuln_report"].setChecked(True); page.save()
check("...that is kept", db.get_setting("vuln_report_per_org") is True and db.get_setting("hardening_report_per_org") is False)
db.set_home(acme); page.load()
check("...and none in an organization, whose saving changes nothing of it", shown() == [False] * 3 and (page.per_org["trend"].setChecked(False), page.save(), db.set_home(0))[0] is None and db.get_setting("trend_per_org") is True)
db.set_home(bolt)
with db.within(bolt): [db.follow_global(f"{r}_{k}") for r in S.LABELS for k in ("schedule", "email")]
put(0, trend_per_org=True, trend_schedule="weekly", trend_email="noc@msp.example", vuln_report_schedule="weekly", vuln_report_per_org=False)
notify.email_channel = lambda: {"type": "email"}
page.load(); box, to = page.schedule["trend"], page.email["trend"]
check("an organization without a schedule of its own: As Global, with what Global makes for it, and no address of Global's", (box.currentText(), page.schedule["vuln_report"].currentText(), to.text()) == ("As Global (Weekly)", "As Global (Off)", ""), (box.currentText(), to.text()))
page.save()
own = lambda: {k for r in S.LABELS for k in (f"{r}_schedule", f"{r}_email") if db.overridden(k)}
check("...saving leaves it so", own() == set() and page.validate() == [], own())
box.setCurrentIndex(box.findData("weekly")); to.setText("noc@msp.example"); page.save(); page.load()
check("its own is kept when Global has the same, the address too", own() == {"trend_schedule", "trend_email"} and box.currentText() == "Weekly" and to.text() == "noc@msp.example", own())
put(bolt, trend_last=""); made, sent = look(LATER + timedelta(hours=2))
check("...and followed", [m[0] for m in sent] == ["noc@msp.example"] and len(made) == 1, (made, sent))
box.setCurrentIndex(box.findData("")); page.save(); page.load()
check("Off of its own is not As Global", box.currentText() == "Off" and own() == {"trend_schedule", "trend_email"})
box.setCurrentIndex(0); to.setText(""); page.save()
check("As Global again", own() == set())
db.set_home(0); page.load()
check("in Global the box has no As Global", page.schedule["trend"].itemText(0) == "Off" and page.schedule["trend"].currentText() == "Weekly" and to.text() == "noc@msp.example")
print(f"\n{ok} passed, {bad} failed")
_sys.stdout.flush(); os._exit(1 if bad else 0)
