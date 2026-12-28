# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The /metrics page of many organizations: each one's part is kept and only put together again when its file has changed.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import logging, os, threading, time
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "metr%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingmetr%d" % int(time.time()))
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
from core import metrics, orgs, service
from drivers.base import Result, SEVERITY
def dev(name):
    return db.save_device(dict(name=name, vendor="cisco", host="10.0.0.1", port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1,
                               location="", details="", folder_id=None))
acme, bolt, old = orgs.create("Acme \"A\"", "ACME"), orgs.create("Bolt", "BOLT"), orgs.create("Closed", "OLD")
FMT = "%Y-%m-%d %H:%M:%S"
for org, names in ((0, ["hq-fw", "edge"]), (acme, ["edge", "a-sw"]), (bolt, ["b-core"]), (old, ["closed-sw"])):
    with db.within(org):
        for n in names: dev(n)
        db.save_run([r for n in names for r in (Result(n, "cpu", "FAIL", "98%", "high", 98.0), Result(n, "uptime", "OK", "3 days"))])
        with db.connect() as c:
            for n in names:
                for i, h in enumerate((50, 30, 1)):          # the first is no change; one two days ago, one an hour ago
                    c.execute("INSERT INTO config_backups(device, taken_at, sha, size, lines, body) VALUES(?,?,?,1,1,?)", (n, (datetime.now() - timedelta(hours=h)).strftime(FMT), f"{n}{i}", b"x"))
orgs.set_archived(old, True)

def by_hand():
    """The page's lines as a full look at every file gives them."""
    out = set()
    with db.everywhere():
        rows, _ = db.latest_results()
        esc = lambda s: s.replace('"', '\\"')
        for r in rows:
            who = f'{{device="{esc(db.label_org(r["device"]))}",check="{r["check_name"]}"}}'
            out.add(f'toner_check_status{who} {SEVERITY[r["status"]]}')
            if r["numeric"] is not None: out.add(f'toner_check_value{who} {r["numeric"]:g}')
        for n, v in db.device_health().items(): out.add(f'toner_device_status{{device="{esc(db.label_org(n))}"}} {SEVERITY[v["status"]]}')
        out.add(f"toner_devices {len(db.list_devices())}")
        out.add(f"toner_last_run_timestamp_seconds {datetime.strptime(db.last_run()['started_at'], FMT).timestamp():.0f}")
        from core import backup
        out.add(f"toner_config_changes_24h {len(backup.recent_changes(24))}")
    return out
lines = lambda: [l for l in metrics.text().splitlines() if not l.startswith("#")]
built = []
real = metrics._make
metrics._make = lambda org: (built.append(org), real(org))[1]
def again():
    del built[:]; got = lines(); return got, list(built)

print("== the page")
got, made = again()
check("it says what a full look at every file says", set(got) == by_hand() and len(got) == len(set(got)), (sorted(set(got) ^ by_hand())[:6]))
check("...from one part per organization, the archived one left out", made == [0, acme, bolt], made)
order = [l.split("{")[0].split(" ")[0] for l in got]
check("a metric's lines stay together", [m for i, m in enumerate(order) if i == 0 or order[i - 1] != m] == ["toner_check_status", "toner_check_value", "toner_device_status", "toner_devices", "toner_last_run_timestamp_seconds", "toner_config_changes_24h"])
heads = [l for l in metrics.text().splitlines() if l.startswith("#")]
check("...each under its own header, once", len(heads) == 12 and len(set(heads)) == 12, heads)
check("the service gives the same page", service.metrics_text() == metrics.text())

print("== only what changed is put together again")
check("nothing changed: nothing", again()[1] == [])
def changed(what, org, do, seen):
    with db.within(org): do()
    got, made = again()
    check(what, made == [org] and seen(got) and set(got) == by_hand(), (made, sorted(set(got) ^ by_hand())[:4]))
changed("a run", acme, lambda: db.save_run([Result("edge", "cpu", "OK", "5%", "", 5.0)]), lambda g: 'toner_check_value{device="edge (Acme \\"A\\")",check="cpu"} 5' in g)
changed("a device added", bolt, lambda: dev("b-two"), lambda g: "toner_devices 6" in g)
changed("a device renamed", bolt, lambda: db.save_device({**next(d for d in db.list_devices() if d["name"] == "b-core"), "name": "b-new"}), lambda g: "toner_devices 6" in g)      # (its results keep the name they were stored under)
changed("a device removed", bolt, lambda: db.delete_device(next(d["id"] for d in db.list_devices() if d["name"] == "b-new")), lambda g: "toner_devices 5" in g)
orgs.update(acme, "Apex", "APEX", "#2f6fed")
got, made = again()
check("an organization renamed", made == [acme] and any("edge (Apex)" in l for l in got) and not any("Acme" in l for l in got), made)
orgs.set_archived(acme, True)
got, made = again()
check("one archived is gone, and the others are as they were", made == [] and not any("Apex" in l for l in got) and set(got) == by_hand(), made)
orgs.set_archived(acme, False)
check("...and back when it is restored", any("Apex" in l for l in again()[0]))

print("== what is counted at each look")
with db.within(bolt), db.connect() as c:
    c.execute("INSERT INTO config_backups(device, taken_at, sha, size, lines, body) VALUES('b-two', ?, 'q', 1, 1, 'x')", ((datetime.now() - timedelta(hours=2)).strftime(FMT),))
    c.execute("INSERT INTO config_backups(device, taken_at, sha, size, lines, body) VALUES('b-two', ?, 'r', 1, 1, 'x')", ((datetime.now() - timedelta(minutes=2)).strftime(FMT),))
got, made = again()
check("a changed configuration counts without a part made again", made == [] and set(got) == by_hand(), (made, [l for l in got if "24h" in l]))
with db.within(bolt), db.connect() as c: c.execute("UPDATE config_backups SET taken_at=? WHERE sha='r'", ((datetime.now() - timedelta(hours=25)).strftime(FMT),))
got, made = again()
check("...and stops counting a day later", made == [] and set(got) == by_hand(), made)

print("== trouble")
logging.getLogger("toner").addHandler(logging.NullHandler()); logging.getLogger("toner").propagate = False
real_make = metrics._make
def breaks(org):
    if org == acme: raise OSError("the disk is gone")
    return real_make(org)
with db.within(acme): db.save_run([Result("edge", "cpu", "OK", "6%", "", 6.0)])
metrics._make = breaks
got = lines()
check("one that can't be read leaves the others", any("b-two" in l or "hq-fw" in l for l in got) and not any("Apex" in l for l in got), got[:3])
metrics._make = real_make
check("...and is there again once it can", any("edge (Apex)" in l for l in lines()))
for org in (0, acme, bolt):
    with db.within(org): db.save_run([Result("x", "cpu", "OK", "6%", "", 6.0)])
del built[:]
slow = metrics._make
metrics._make = lambda org: (time.sleep(.1), slow(org))[1]
pages = []
ts = [threading.Thread(target=lambda: pages.append(metrics.text())) for _ in range(3)]
for t in ts: t.start()
for t in ts: t.join()
check("three readers at once make each part once and get the same page", sorted(built) == [0, acme, bolt] and len(set(pages)) == 1, built)
metrics._make = slow
def midway(org):
    part = real(org)
    if org == bolt and not late: late.append(1); db.save_run([Result("b-two", "cpu", "WARN", "80%", "", 80.0)])
    return part
late = []
with db.within(bolt): db.save_run([Result("b-two", "cpu", "OK", "1%", "", 1.0)])
metrics._make = midway; lines(); metrics._make = real
check("a run stored while a part is made is in the next page", 'toner_check_value{device="b-two (Bolt)",check="cpu"} 80' in lines())
orgs.remove(bolt)
check("a removed organization is gone, and nothing is kept of it", not any("Bolt" in l for l in lines()) and {o for _b, o in metrics._parts} == {0, acme}, metrics._parts.keys())
print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
