# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# With Global picked a list reads Global's own file; what covers every organization asks for it (db.everywhere).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import contextlib, io, json, os, threading, time
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "everyw%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingeveryw%d" % int(time.time()))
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
import cli
from core import acks, agents, audit, backup, custom, fleet, maintenance, orgs, profiles, scanreports, service, sessions, topology, trends
from core.assistant import tools
from drivers.base import Result

def dev(name, **more):
    return db.save_device({**dict(name=name, vendor="cisco", host="10.0.0.1", port=0, platform="cisco_ios", username="u", site="default",
                                  verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None), **more})
acme, bolt, old = orgs.create("Acme Charter", "ACME"), orgs.create("Bolt Logistics", "BOLT"), orgs.create("Closed Co", "OLD")
for org, names in ((0, ["hq-fw", "edge"]), (acme, ["edge", "acme-sw"]), (bolt, ["bolt-core"]), (old, ["closed-sw"])):
    with db.within(org):
        for i, n in enumerate(names):
            dev(n, host=f"10.{org}.0.{i + 1}", tags=f"tag{org}", shared=1 if n == "hq-fw" else 0)
        db.save_run([Result(n, "cpu", "FAIL", "98%", "high", 98.0) for n in names])
        sessions.save({"name": f"s{org}", "kind": "ssh", "host": f"10.{org}.0.1"}) if hasattr(sessions, "save") else None
        audit.log(f"thing {org}", "x")
        db.save_scan([Result(n, "version", "OK", "17.9", "") for n in names])
orgs.set_archived(old, True)

print("== Global reads its own file")
opened = []
real = db.connect
def connect():
    opened.append(db.target()); return real()
db.connect = connect
def files(fn):
    del opened[:]; fn(); return sorted(set(opened))
READS = {"the devices": db.list_devices, "their latest results": db.latest_results, "their health": db.device_health, "the runs": db.list_runs, "the last run": db.last_run,
         "how often each was reached": lambda: db.availability(7), "the week's problems": db.problems, "every check with history": db.device_all_checks, "the latest scan": db.latest_scan_results,
         "the sessions": sessions.list_sessions, "config backups": backup.summary, "config changes": backup.recent_changes, "the computers' summary": fleet.summary,
         "the groups": db.group_labels, "what is put aside": lambda: acks.put_aside_devices(db.device_health()), "maintenance": maintenance.devices_in_maintenance,
         "the agents": agents.overview, "the map": topology.last}
for what, fn in READS.items():
    check(what, set(files(fn)) <= {0}, files(fn))
check("a device of its own has its plain name", [d["key"] for d in db.list_devices()] == ["edge", "hq-fw"], [d["key"] for d in db.list_devices()])
check("Global is not 'everything', though it is picked", db.in_global() and not db.everything() and not db.several())
check("Settings lists say whose each item is", db.above_orgs())

print("== everywhere")
with db.everywhere():
    check("the devices of every organization that is not archived", sorted(d["key"] for d in db.list_devices()) == sorted(["edge", "hq-fw", f"edge@@{acme}", f"acme-sw@@{acme}", f"bolt-core@@{bolt}"]),
          [d["key"] for d in db.list_devices()])
    check("their results, keyed apart", {r["device"] for r in db.latest_results()[0]} == {"edge", "hq-fw", f"edge@@{acme}", f"acme-sw@@{acme}", f"bolt-core@@{bolt}"})
    check("the archived one too when asked", any(d["org"] == old for d in (lambda: [db.including_archived().__enter__(), db.list_devices()][1])()))
    db._local.archived = False
    with db.within(acme):
        check("a within inside it wins: Acme's own and the Shared one", sorted(d["key"] for d in db.list_devices()) == ["acme-sw", "edge", "hq-fw"] and not db.everything(), [d["key"] for d in db.list_devices()])
    check("...and it is back afterwards", db.everything() and db.several() and db.target() == 0)
    other = []
    t = threading.Thread(target=lambda: other.append((db.everything(), files(db.list_devices)))); t.start(); t.join()
    check("another thread does not have it", other == [(False, [0])], other)
check("it ends", not db.everything() and files(db.list_devices) == [0])
try:
    with db.everywhere(): raise KeyError
except KeyError: pass
check("...after an error too", not db.everything())
with db.within(acme):
    with db.everywhere():
        check("inside a within it covers everything", db.everything() and len(db.list_devices()) == 5)
    check("...and the within is back", db.target() == acme and not db.everything())
db.set_home(acme)
with db.whole():
    check("'the whole of what is picked' is Acme alone when Acme is picked", db.target() == acme and not db.everything() and len(db.list_devices()) == 3)
with db.everywhere():
    check("everywhere from an organization writes nothing to it by accident", db.target() == 0 and len(db.list_devices()) == 5)
db.set_home(0)
check("the organizations' numbers, Global's first", db.each_org() == [0, acme, bolt] and db.each_org(archived=True) == [0, acme, bolt, old], db.each_org())

print("== what still covers every organization")
with db.within(acme):
    profiles.save_profile({"name": "acme-ro", "username": "ro"}) if hasattr(profiles, "save_profile") else None
    maintenance.save_window({"name": "acme night", "kind": "weekly", "days": [1], "start_time": "22:00", "end_time": "23:00"})
check("Settings > Maintenance", [w["name"] for w in maintenance.listing()] == ["acme night"] and maintenance.list_windows() == [], maintenance.listing())
with db.whole():
    said = [r["action"] for r in audit.recent(50)]
check("Settings > Audit log", {f"thing {acme}", f"thing {bolt}", "thing 0"} <= set(said) and f"thing {old}" not in said, said)
text = service.metrics_text()
check("the metrics page", "toner_devices 5\n" in text and 'device="edge (Acme Charter)"' in text and 'device="bolt-core (Bolt Logistics)"' in text and 'device="edge",' in text, text[-600:])
folder = os.path.join(SP, "reports%d" % int(time.time())); os.makedirs(folder, exist_ok=True)
now = datetime.now() + timedelta(minutes=1)      # (a run counts from the minute after)
made = trends.make(folder, "weekly", now)
check("the trend report", "bolt-core (Bolt Logistics)" in open(made[0], encoding="utf-8").read())
page = scanreports.make("vuln_report", folder, now)
check("the scan reports", page.endswith("html") and "acme-sw (Acme Charter)" in open(page, encoding="utf-8").read(), page)
def says(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli._run(type("A", (), dict(dict(group=[], json=True, no_notify=True, fail_on="never", metrics_port=0), **args[0])))
    return code, out.getvalue(), err.getvalue()
code, out, err = says(dict(cmd="status"))
check("status on the command line", {r["device"] for r in json.loads(out)} == {"edge", "hq-fw", "edge (Acme Charter)", "acme-sw (Acme Charter)", "bolt-core (Bolt Logistics)"}, out[:300])
asked = []
def run_all(devices, limits, on_results=None, workers=1, opts=None):
    asked.append((db.target(), sorted(d["name"] for d in devices))); return [Result(d["name"], "cpu", "OK", "5%", "", 5.0, org=d["org"]) for d in devices]
keep, service.run_all = service.run_all, run_all
code, out, err = says(dict(cmd="run"))
check("run checks each organization's own devices, one after another", asked == [(0, ["edge", "hq-fw"]), (acme, ["acme-sw", "edge"]), (bolt, ["bolt-core"])] and len(json.loads(out)) == 5, asked)
del asked[:]
code, out, err = says(dict(cmd="run", group=[f"Tag: tag{bolt}"]))
check("...a group only one organization has", asked == [(bolt, ["bolt-core"])] and code == 0, (asked, code, err))
code, out, err = says(dict(cmd="run", group=["Tag: nowhere"]))
check("...and one that nobody has is refused", code == 2 and "Unknown group" in err, err)
service.run_all = keep
with db.within(bolt):
    check("what it found is in the organization's own file", db.device_health()["bolt-core"]["status"] == "OK")

print("== the Assistant's web search")
check("a device of any organization is private", tools.names_network("why does bolt-core reboot") and tools.names_network(f"host 10.{acme}.0.2 down") and tools.names_network("closed-sw manual"))
check("...from inside another organization too", (lambda: [db.within(acme).__enter__(), tools.names_network("bolt-core")][1])()); db._local.org = None
check("so are the organizations' names", tools.names_network("who owns Bolt Logistics?"))
check("other words are not", not tools.names_network("Cisco IOS 17.9 end of support"))

print("== a map kept from when Global had every device")
row = lambda a, b, **k: {"device": a, "remote_name": b, "remote_addr": "", "local_port": "1", "remote_port": "2", "protocol": "LLDP", **k}
db.set_setting("topology_last", {"rows": [row("hq-fw", "edge"), row(f"edge@@{acme}", "acme-sw"), row("x", "y", **{"from": f"edge@@{acme}"})], "l3": [row(f"edge@@{acme}", "z")],
                                 "at": "2026-12-01 10:00:00", "errors": {"hq-fw": "no", f"edge@@{acme}": "no"}})
kept = topology.last()
check("only Global's own rows are left", [r["device"] for r in kept["rows"]] == ["hq-fw"] and kept["l3"] == [] and list(kept["errors"]) == ["hq-fw"] and kept["at"], kept)

print(f"\n{ok} passed, {bad} failed")
raise SystemExit(1 if bad else 0)
