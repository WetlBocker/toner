# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Global's reports sum up each organization in a row; an organization's own report covers its own devices.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import html as H, logging, os, re, time
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "grep%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roaminggrep%d" % int(time.time()))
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
from core import globalreports as G, orgs, scanreports, trends
from drivers.base import Result
FMT = "%Y-%m-%d %H:%M:%S"
NOW = datetime.now().replace(microsecond=0) + timedelta(minutes=1)
folder = os.path.join(SP, "greports%d" % int(time.time())); os.makedirs(folder)
def dev(name, **kw):
    return db.save_device({**dict(name=name, vendor="cisco", host="10.0.0.1", port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1,
                                  location="", details="", folder_id=None), **kw})
def run(days_ago, *rows):
    rid = db.save_run([Result(d, "connection" if s == "ERROR" else "cpu", s, "1%") for d, s in rows])
    with db.connect() as c: c.execute("UPDATE runs SET started_at=? WHERE id=?", ((NOW - timedelta(days=days_ago)).strftime(FMT), rid))
def page(path):
    """A report's words, its table rows as lists of cells."""
    src = open(path, encoding="utf-8").read()
    body = re.sub(r"<style.*?</style>", "", src, flags=re.S)
    cells = [[" ".join(H.unescape(re.sub(r"<[^>]+>", " ", c)).split()) for c in re.findall(r"<td.*?</td>", tr, re.S)] for tr in re.findall(r"<tr.*?</tr>", body, re.S)]
    return " ".join(H.unescape(re.sub(r"<[^>]+>", " ", body)).split()), {c[0]: c[1:] for c in cells if c}

print("== without organizations")
dev("hq-fw", shared=1); dev("hq-sw")
run(1, ("hq-fw", "OK"), ("hq-sw", "FAIL"))
check("Global's report is the one of its devices, as before", not G.on() and "hq-sw" in page(trends.make(folder, "weekly", NOW))[0])
db.save_scan([Result("hq-fw", "cisco-sa-hq-1", "FAIL", "CVSS 9.8", "bad")])
check("...the scan's too", "cisco-sa-hq-1" in page(scanreports.make("vuln_report", folder, NOW))[0])

db.save_device({**next(d for d in db.list_devices() if d["name"] == "hq-fw"), "shared": 0})      # (a Shared device is in every organization's report too, as before)

print("== the trend, an organization a row")
acme, bolt, cold, old = orgs.create("Acme", "ACME"), orgs.create("Bolt", "BOLT"), orgs.create("Cold", "COLD"), orgs.create("Closed", "OLD")
with db.within(acme):
    for n in ("a-one", "a-two", "a-gone"): dev(n)
    run(10, ("a-one", "FAIL"), ("a-two", "OK")); run(9, ("a-one", "OK"), ("a-two", "OK"))                       # the week before: 3 of 4
    run(3, ("a-one", "OK"), ("a-two", "OK"), ("a-gone", "FAIL")); run(2, ("a-one", "ERROR"), ("a-two", "OK"))    # this week: 3 of 4 healthy, 3 of 4 reached
    run(1, ("a-one", "OK"), ("a-two", "OK"))                                                                    # and 5 of 6
    db.delete_device(next(d["id"] for d in db.list_devices() if d["name"] == "a-gone"))
with db.within(bolt):
    dev("b-one"); run(1, ("b-one", "OK"))
with db.within(cold): dev("c-one")
with db.within(old): dev("o-one"); run(1, ("o-one", "FAIL"))
orgs.set_archived(old, True)
path = trends.make(folder, "weekly", NOW); words, rows = page(path)
check("one file, named as before", os.path.basename(path) == f"Toner-trend-{NOW:%Y-%m-%d}.html", path)
check("a row for Global's own and for each organization, lowest first, those without runs last", list(rows) == ["Global Its own and Shared devices", "Acme", "Bolt", "Cold"], list(rows))
check("its healthy share, the change, reachable and devices, without a removed device", rows["Acme"] == ["83.3%", "+8.3 points", "83.3%", "2"], rows["Acme"])
check("...nothing to compare with", rows["Bolt"] == ["100.0%", "", "100.0%", "1"], rows["Bolt"])
check("...no runs", rows["Cold"][0] == "No runs", rows["Cold"])
check("the answer adds them up", "Healthy in 77.8% of runs" in words and "Counted over 5 devices of 3 organizations" in words, words[:400])
check("no device is named, and nothing of the archived one", not re.search(r"a-one|a-two|b-one|c-one|o-one|hq-sw|Closed", words), words)
with db.within(acme): path = trends.make(folder, "weekly", NOW); words, _r = page(path)
check("an organization's own has its code in the name, and its devices", os.path.basename(path) == f"Toner-trend-ACME-{NOW:%Y-%m-%d}.html" and "a-one" in words and "b-one" not in words, path)

print("== the scans")
with db.within(cold): check("nothing scanned in an organization: no report of it", scanreports.make("vuln_report", folder, NOW) == "")
rule = lambda d, name, s: Result(d, "Hardening: " + name, s, "", "found")
with db.within(acme):
    db.save_scan([Result("a-one", "Software version", "OK", "17.3", ""), Result("a-one", "cisco-sa-a-1", "FAIL", "CVSS 9.8", "x"), Result("a-one", "cisco-sa-a-2", "WARN", "CVSS 7.8", "x"),
                  Result("a-two", "Software version", "OK", "17.3", ""), Result("a-two", "cisco-sa-a-2", "WARN", "CVSS 7.8", "x"), Result("a-gone", "cisco-sa-a-9", "FAIL", "CVSS 9.8", "x"),
                  rule("a-one", "Telnet", "FAIL"), rule("a-one", "HTTP", "FAIL"), rule("a-one", "Banner", "WARN"), rule("a-two", "Telnet", "OK")])
with db.within(bolt): db.save_scan([Result("b-one", "Software version", "N/A", "", "no version"), Result("b-one", "Hardening", "N/A", "", "no configuration")])
with db.within(old): db.save_scan([Result("o-one", "cisco-sa-o-1", "FAIL", "CVSS 9.8", "x"), rule("o-one", "Telnet", "FAIL")])
words, rows = page(scanreports.make("vuln_report", folder, NOW))
check("vulnerabilities: critical, high, not checked, scanned; most first, never scanned last", list(rows) == ["Acme", "Global Its own and Shared devices", "Bolt", "Cold"]
      and rows["Acme"][:4] == ["1", "1", "0", "2"] and rows["Bolt"][:4] == ["0", "0", "1", "1"] and rows["Cold"][-1] == "Not scanned" and rows["Acme"][4], rows)
check("...the answer", "2 devices in 2 organizations run software with a critical or exploited vulnerability" in words and "4 devices of 3 organizations scanned. 1 device could not be checked." in words, words[:500])
check("...no device or advisory of an organization in it", not re.search(r"a-one|cisco-sa|b-one|Closed", words))
words, rows = page(scanreports.make("hardening_report", folder, NOW))
check("hardening: devices with a serious problem, findings, scanned", rows["Acme"][:4] == ["1", "2", "1", "2"] and rows["Bolt"][:4] == ["0", "0", "0", "1"] and rows["Cold"][-1] == "Not scanned", rows)
check("...the answer", "1 of 2 checked devices has a serious hardening problem" in words and "2 serious findings and 1 moderate one in Acme." in words, words[:500])
with db.within(acme): words, _r = page(scanreports.make("vuln_report", folder, NOW))
check("an organization's own lists its devices, without one that was removed", "a-one" in words and "cisco-sa-a-1" in words and "cisco-sa-a-9" not in words)
check("the numbers of a row are those of that organization's own report", "1 of 2 devices runs software with" in words, words[:300])

print("== trouble")
logging.getLogger("toner").addHandler(logging.NullHandler()); logging.getLogger("toner").propagate = False
real = db.own_availability
def breaks(a, b):
    if db.target() == acme: raise OSError("the disk is gone")
    return real(a, b)
db.own_availability = breaks
rows = G.gather("trend", 7, NOW)
check("one that can't be read keeps its row, without numbers", [(r["name"], bool(r.get("unread"))) for r in rows] == [("Global", False), ("Acme", True), ("Bolt", False), ("Cold", False)], rows)
G.save(G.report("trend", 7, NOW), out := os.path.join(SP, "unread.html")); words = open(out, encoding="utf-8").read()
check("...and the answer and the row say so", "1 organization could not be read." in words and "Could not be read" in words)
real_scan = db.own_scan
def breaks2():
    if db.target() == acme: raise OSError("the disk is gone")
    return real_scan()
db.own_scan = breaks2
for r in ("vuln_report", "hardening_report"):
    G.save(G.report(r, 7, NOW), out); words = open(out, encoding="utf-8").read()
    check(f"...in the {r} too", "1 organization could not be read." in words and "Could not be read" in words)
db.own_scan = real_scan
db.own_availability = real
seen = []
try: G.gather("trend", 7, NOW, stop=lambda: seen.append(1) or len(seen) > 2); check("it stops between two organizations when Toner closes", False)
except G.Stopped: check("it stops between two organizations when Toner closes", len(seen) == 3)
for d in db.list_devices(): db.delete_device(d["id"])
check("Global without devices of its own has no row", [r["name"] for r in G.gather("trend", 7, NOW)] == ["Acme", "Bolt", "Cold"])
for o in (0, acme, bolt):
    with db.within(o), db.connect() as c: c.execute("DELETE FROM scans"); c.execute("DELETE FROM scan_results")
check("nothing scanned anywhere: no report", scanreports.make("hardening_report", folder, NOW) == "")
print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
