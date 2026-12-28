# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# An organization's summary of itself (core/orgsummary.py): the status rules, and that it always equals a full count of its file.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import json, os, time
from datetime import datetime, timedelta, timezone
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "orgsum%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingorgsum%d" % int(time.time()))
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
from core import acks, bulk, orgs, orgsummary as S, service
from drivers.base import Result

WIN, SRV, MAC, LINUX = "Microsoft Windows 11 Pro (build 26100)", "Microsoft Windows Server 2022 Standard (build 20348)", "macOS 15.1", "Ubuntu 24.04 LTS"
def dev(name, vendor="cisco", system="", **more):
    did = db.save_device({**dict(name=name, vendor=vendor, host="10.0.0.1", port=0, platform="agent" if vendor == "windows" else "cisco_ios", username="u", site="default",
                                 verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None), **more})
    if system: db.set_software(db.get_device(did), {"version": system})
    return db.get_device(did)
DOWN, FAIL, WARN, OK = ("connection", "ERROR", "timeout"), ("ha", "FAIL", "not in sync"), ("cpu", "WARN", "88%"), ("cpu", "OK", "5%")
SILENT = ("reachability", "FAIL", "the agent has stopped reporting")
def run(**rows):
    """run(sw1=[DOWN], pc=[OK]): one stored run."""
    return db.save_run([Result(n.replace("_", "-"), c, s, "", m) for n, checks in rows.items() for c, s, m in checks])

print("== PCs and shared equipment")
W = lambda system, vendor="windows", own="": {"vendor": vendor, "sw_version": system, "turns_red": own}
check("Windows PCs and Macs are PCs", S.is_pc(W(WIN)) and S.is_pc(W(MAC)) and S.is_pc(W("Microsoft Windows 10 Enterprise LTSC (build 17763)")))
check("servers, Linux computers and computers never read are not", not any(S.is_pc(W(x)) for x in (SRV, LINUX, "", None, "Microsoft Hyper-V Server 2019", "Microsoft Windows Storage Server 2016")))
check("nor is a switch, whatever its version says", not S.is_pc(W("windows", "cisco")))
check("by itself only shared equipment turns red; the device's own setting wins both ways", S.turns_red(W(SRV)) and not S.turns_red(W(WIN))
      and S.turns_red(W(WIN, own="on")) and not S.turns_red(W("17.9", "cisco", "off")))

print("== the status, line by line")
def state(*rows, checked=True):
    pairs = [(d, {"status": max((p[1] for p in ps), key=["OK", "WARN", "FAIL", "ERROR"].index), "problems": [p for p in ps if p[1] != "OK"]}) for d, ps in rows]
    return S.status_of(pairs, checked), S.tally(pairs)
sw, pc = W("17.9", "cisco"), W(WIN)
for words, rows, want in (
        ("shared equipment down: ERROR", [(sw, [DOWN]), (pc, [OK])], ("ERROR", (1, 0, 0))),
        ("a server whose agent is silent: ERROR", [(W(SRV), [SILENT])], ("ERROR", (1, 0, 0))),
        ("shared equipment with a failing check: FAIL", [(sw, [FAIL, WARN]), (pc, [DOWN])], ("FAIL", (1, 1, 0))),
        ("a check that could not run is a failing one, not a device down", [(sw, [("cpu", "ERROR", "no answer")])], ("FAIL", (0, 1, 0))),
        ("a PC with a failing check: WARN, and counted as failing", [(pc, [FAIL])], ("WARN", (0, 1, 0))),
        ("a warning on anything: WARN", [(pc, [WARN]), (sw, [OK])], ("WARN", (0, 0, 1))),
        ("PCs down, however many: OK, and counted as down", [(pc, [DOWN])] * 40 + [(pc, [SILENT])] * 5 + [(sw, [OK])], ("OK", (45, 0, 0))),
        ("a PC down and another with a warning: WARN", [(pc, [DOWN]), (pc, [WARN])], ("WARN", (1, 0, 1))),
        ("a PC set to turn red, down: ERROR", [(W(WIN, own="on"), [DOWN])], ("ERROR", (1, 0, 0))),
        ("a printer set not to, down: OK", [(W("", "snmp", "off"), [DOWN])], ("OK", (1, 0, 0))),
        ("...and with a failing check: WARN", [(W("", "snmp", "off"), [FAIL])], ("WARN", (0, 1, 0))),
        ("all well: OK", [(sw, [OK])], ("OK", (0, 0, 0)))):
    check(words, state(*rows) == want, state(*rows))
check("no results: Not checked", S.status_of([], False) == "Not checked")
check("everything put aside: OK", S.status_of([], True) == "OK")

acme = orgs.create("Acme Charter", "ACME"); bolt = orgs.create("Bolt Logistics", "BOLT")
def full():
    """The count made the long way, from every device and its results."""
    devs = {d["name"]: d for d in db.list_devices() if d.get("org") == db.target()}
    health = {k: v for k, v in db.device_health().items() if k in devs}
    aside = acks.put_aside_devices(health)
    left = {k: v for k, v in health.items() if k not in aside}
    down = {k for k, v in left.items() if any(c == "connection" and s == "ERROR" or devs[k]["vendor"] == "windows" and c == "reachability" and s == "FAIL" for c, s, _ in v["problems"])}
    fails = {k for k, v in left.items() if v["status"] in ("FAIL", "ERROR")} - down
    pcs = {k for k, d in devs.items() if d["vendor"] == "windows" and (d["sw_version"] or "").startswith(("Microsoft Windows 1", "macOS"))}
    red = {k for k, d in devs.items() if d["turns_red"] == "on" or (d["turns_red"] != "off" and k not in pcs)}
    warns = {k for k, v in left.items() if v["status"] == "WARN"}
    status = "Not checked" if not health else "ERROR" if down & red else "FAIL" if fails & red else "WARN" if fails or warns else "OK"
    last = db.last_run()
    return dict(status=status, down=len(down), failing=len(fails), warned=len(warns), devices=len(devs), enabled=sum(d["enabled"] for d in devs.values()),
                last_run=last["started_at"] if last else "", ok=sum(v["status"] == "OK" for v in health.values()), named={k for k, v in left.items() if v["problems"]})
def same(kept):
    f = full(); named = f.pop("named")
    return {k: kept[k] for k in f} == f and {p["device"] for p in kept["problems"]} <= named and len(kept["problems"]) == min(5, len(named))
steps = 0
def after(words, change, matters=True):
    """`change` is made to a file whose summary matches: it must stop matching (matters), and equal a full count once redone."""
    global steps
    S.update()
    if not S.read()[1]: return check(f"{words}: (matched before)", False)
    change()
    kept, matches = S.read()
    check(f"{words}: {'no longer matches, and is still there to show' if matters else 'still matches'}", matches is not matters and kept is not None)
    S.update()
    kept, matches = S.read()
    check("...redone, it equals a full count", matches and same(kept), (matches, kept, full()))
    steps += 1

print("== a summary equals a full count, after every kind of change")
with db.within(acme):
    check("a new organization has none yet", S.read() == (None, False))
    S.update()
    check("without devices: Not checked, all 0", S.read()[0]["status"] == "Not checked" and S.read()[0]["devices"] == 0 and S.read()[1])
    after("a device added", lambda: dev("fw"))
    sw1, srv, pc1, pc2 = dev("sw1"), dev("srv", "windows", SRV), dev("pc1", "windows", WIN), dev("pc2", "windows", WIN)
    after("a run", lambda: run(fw=[OK], sw1=[FAIL, WARN], srv=[OK], pc1=[DOWN], pc2=[WARN]))
    check("...with the rules above", S.read()[0]["status"] == "FAIL")
    after("a run of some devices", lambda: run(sw1=[OK]))
    after("a backup run", lambda: db.save_run([Result("fw", "config backup", "OK", "", "saved")]))
    after("a device renamed", lambda: db.save_device({**db.get_device(sw1["id"]), "name": "sw-one"}))
    after("...and checked under its new name", lambda: run(sw_one=[FAIL]))
    after("a vendor changed", lambda: db.save_device({**db.get_device(sw1["id"]), "vendor": "juniper"}))
    after("its own setting changed", lambda: db.save_device({**db.get_device(sw1["id"]), "turns_red": "off"}))
    check("...it no longer turns the organization red", S.read()[0]["status"] == "WARN")
    after("the setting changed on several at once", lambda: bulk.apply([db.get_device(sw1["id"]), db.get_device(pc1["id"])], {"turns_red": "on"}))
    check("...now the PC that is down does", S.read()[0]["status"] == "ERROR")
    after("a system version read for the first time", lambda: db.set_software(dev("pc3", "windows"), {"version": WIN}))
    after("...the same one read again", lambda: db.set_software(next(d for d in db.list_devices() if d["name"] == "pc3"), {"version": WIN}), matters=False)
    after("a device turned off", lambda: db.save_device({**db.get_device(pc2["id"]), "enabled": 0}))
    after("details changed", lambda: db.save_device({**db.get_device(pc2["id"]), "details": "front desk", "location": "Hall"}), matters=False)
    after("acknowledged", lambda: acks.put_aside("pc1", [DOWN]))
    check("...and left out", S.read()[0]["status"] == "FAIL" and "pc1" not in [p["device"] for p in S.read()[0]["problems"]])
    after("no longer acknowledged", lambda: acks.clear("pc1"))
    after("snoozed", lambda: acks.put_aside("sw-one", [FAIL], hours=2))
    later = datetime.now() + timedelta(hours=2, minutes=1)
    check("a snooze running out makes it stop matching, with nothing else changed", S.read()[1] and not S.read(later)[1])
    S.update(later)
    check("...and the device counts again", S.read(later)[1] and "sw-one" in [p["device"] for p in S.read()[0]["problems"]])
    acks.put_aside("sw-one", [FAIL])
    run(sw_one=[FAIL, DOWN]); S.update()
    check("a new problem ends an acknowledgement, and working that out does not make it stop matching", S.read()[1] and "sw-one" in [p["device"] for p in S.read()[0]["problems"]])
    after("...the entry itself going", lambda: db.device_health() and acks.put_aside_devices(db.device_health()))
    after("a device deleted", lambda: db.delete_device(srv["id"]))
    S.update()
with db.within(acme): mover = {**db.get_device(pc2["id"]), "org": acme}
with db.within(bolt): S.update()
orgs.move_devices([mover], bolt)
for org, words in ((acme, "moved out"), (bolt, "moved in, with its results")):
    with db.within(org):
        check(f"a device {words}: no longer matches", not S.read()[1])
        S.update(); check("...redone, it equals a full count", S.read()[1] and same(S.read()[0]), (S.read()[0], full()))
with db.within(bolt): check("...and it is there", S.read()[0]["devices"] == 1 and S.read()[0]["warned"] == 1, S.read()[0])
with db.within(acme):
    def wipe():
        with db.connect() as c: c.execute("DELETE FROM runs")
    after("results cleared", wipe)
    check("...Not checked", S.read()[0]["status"] == "Not checked")
S.update()
check("Global's own file has nothing of theirs", S.read()[0]["devices"] == 0 and "sw-one" not in json.dumps(S.read()[0]))

print("== at the same time")
with db.within(acme):
    run(fw=[OK]); real = S.make
    def slow(now=None):
        out = real(now); run(fw=[DOWN]); return out
    S.make = slow; S.update(); S.make = real
    check("a run stored while it was worked out: it does not match", S.read()[0]["status"] == "OK" and not S.read()[1])
    def beaten(now=None):
        out = real(now); run(fw=[WARN]); S.make = real; S.update(); return out
    S.make = beaten; S.update(); S.make = real
    check("another program worked out a newer one meanwhile: that one stays", S.read()[1] and S.read()[0]["status"] == "WARN", S.read())
    with db.connect() as c: c.execute("UPDATE org_summary SET body='{\"v\": 0}'")
    check("one made by other rules counts as none", S.read() == (None, False))
    with db.connect() as c: c.execute("UPDATE org_summary SET body='{oops'")
    check("...and so does an unreadable one", S.read() == (None, False))

with db.within(acme):
    run(fw=[DOWN]); acks.clear("fw"); S.update(); db.get_setting("acks")
    from core.sqldb import sqlite3                           # (the one Toner uses: a second SQLite in one process upsets the locks of the first)
    raw = sqlite3.connect(db.db_path())                      # another program acknowledges it: this one's settings in memory don't know yet
    raw.execute("INSERT INTO settings(key, value) VALUES('acks', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps({"fw": {"sig": {"connection": 3}, "until": "", "at": "2026-12-28 09:00:00", "by": ""}}),)); raw.commit(); raw.close()
    check("(what is kept in memory is behind)", not db.get_setting("acks"))
    S.update()
    check("an acknowledgement made by another program a moment ago is not missed", S.read()[1] and S.read()[0]["status"] == "OK", S.read())
    db._forget_settings(); acks.clear("fw")
gone = orgs.create("Gone Co", "GONE")
def removed(now=None):
    out = real(now); orgs.remove(gone); return out
S.make = removed
try:
    with db.within(gone): S.update()
    said = ""
except Exception as e: said = str(e)
S.make = real
check("an organization removed while it was worked out: its file does not come back", "removed" in said and not db.org_path(gone).exists(), said)

print("== the five worst problems")
with db.within(bolt):
    for n in ("a-pc", "b-pc", "c-pc"): dev(n, "windows", WIN)
    for n in ("edge", "core", "ap", "old"): dev(n)
    dev("agent-srv", "windows", SRV)
    with db.connect() as c:
        heard = datetime.now(timezone.utc) - timedelta(hours=5)
        c.execute("INSERT INTO agent_reports(device, token_hash, received_at) VALUES('agent-srv', 'x', ?)", (heard.isoformat(timespec="seconds"),))
    run(a_pc=[DOWN], b_pc=[FAIL], c_pc=[OK], edge=[DOWN], core=[FAIL, ("cpu", "FAIL", "99%"), WARN], ap=[WARN], old=[OK], agent_srv=[SILENT])
    S.update(); got = S.read()[0]["problems"]
    check("shared equipment down, then failing, a PC failing, warnings", [(p["device"], p["kind"]) for p in got]
          == [("agent-srv", "down"), ("edge", "down"), ("core", "failing"), ("b-pc", "failing"), ("ap", "warning")], got)
    check("...with what is wrong and how much more", (got[2]["check"], got[2]["message"], got[2]["more"]) == ("ha", "not in sync", 2), got[2])
    check("down since its first run without an answer", got[1]["since"] == db.down_since("edge") != "")
    check("a silent agent: since its last report", got[0]["since"] == heard.astimezone().strftime("%Y-%m-%d %H:%M:%S"), got[0]["since"])
    for n in ("edge", "core", "agent-srv"): acks.put_aside(n, [DOWN, FAIL, SILENT, WARN, ("cpu", "FAIL", "")])
    S.update(); got = S.read()[0]["problems"]
    check("a PC that is down comes last", [p["device"] for p in got] == ["b-pc", "ap", "pc2", "a-pc"] and got[-1]["pc"] and not got[-1]["red"], got)
    run(ap=[("log", "WARN", "x" * 5000)]); S.update()
    check("a long message is cut", max(len(p["message"]) for p in S.read()[0]["problems"]) == S.TEXT)

print("== after a run by the service")
def fake(devices, th, on_results=None, workers=1, opts=None): 
    out = [Result(d["name"], "cpu", "OK", "1%") for d in devices]
    for r, d in zip(out, devices): r.device, r.org = db.split_key(d["name"])[0], d["org"]
    return out
service.run_all = fake
with db.within(bolt):
    db.save_device({**next(d for d in db.list_devices() if d["name"] == "pc2"), "enabled": 1})
    service.run_checks(own=True, do_notify=False)
    check("the summary is redone with it", S.read()[1] and S.read()[0]["status"] == "OK" and S.read()[0]["ok"] == S.read()[0]["devices"] == 9, S.read())
    real = S.make
    def broken(now=None): raise RuntimeError("no")
    S.make = broken
    check("...and if that goes wrong, the run still counts", len(service.run_checks(own=True, do_notify=False)) == 9)
    S.make = real
db.set_home(0); service.everywhere(service.run_checks, None, False)
for org in (acme, bolt):
    with db.within(org): check("a run of every organization redoes each one's", S.read()[1] and S.read()[0]["status"] == "OK", S.read())

print("== runs that end together are stored one after another")
import threading, time
from drivers.base import Result
big, small = [Result("pc2", f"c{i}", "OK", "", "") for i in range(db.TURN_FROM)], [Result("pc2", "c0", "OK", "", "")]
done = []                                                    # (bolt only: a second SQLite library opened acme above, in this process)
def store(org, rows, name):
    def go():
        with db.within(org): db.save_run(rows)
        done.append(name)
    t = threading.Thread(target=go); t.start(); return t
held, free = threading.Event(), threading.Event()
def hold():
    with db.in_turn(): held.set(); free.wait(20)
h = threading.Thread(target=hold); h.start(); held.wait(5)
waits, passes = store(bolt, big, "big"), store(bolt, small, "small")
passes.join(4)
check("a small one does not wait for its turn", done == ["small"], done)
with db.within(bolt): db.save_run(big); S.after_run([bolt])
check("...and the window's own thread neither", done == ["small"] and waits.is_alive(), done)
free.set(); waits.join(10); h.join(5)
check("a big one is stored when it is its turn", done == ["small", "big"], done)
keep, db.TURN_WAIT = db.TURN_WAIT, .2
held.clear(); free.clear(); h = threading.Thread(target=hold); h.start(); held.wait(5)
t = store(bolt, big, "late"); t.join(10)
check("...or when the wait has been long enough", done[-1] == "late" and h.is_alive(), done)
free.set(); h.join(5); db.TURN_WAIT = keep

print("== a file from before")
with db.within(acme):
    with db.connect() as c:
        for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'summary%'").fetchall(): c.execute(f"DROP TRIGGER {t}")
        c.execute("DROP TABLE org_summary"); c.execute("ALTER TABLE devices DROP COLUMN turns_red"); c.execute("PRAGMA user_version = 19")
db.init()
with db.within(acme):
    check("the update adds it, empty, to be worked out", S.read() == (None, False) and db.schema_version() == db.SCHEMA_VERSION)
    S.update(); check("...and then it is right", S.read()[1] and same(S.read()[0]))
    after("a device added", lambda: dev("late"))
    with db.connect() as c: c.execute("PRAGMA user_version = 19")
db.init()
with db.within(acme): check("a step taken twice changes nothing", S.read()[1])

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
