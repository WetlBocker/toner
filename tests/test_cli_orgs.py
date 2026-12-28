# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The command line with organizations: --org, how many run at once, the order of the results, and one that fails.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import contextlib, io, json, os, sys, threading, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "cliorg%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingcliorg%d" % int(time.time()))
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
from core import orgs, service
from drivers.base import Result
def dev(name, tag=""):
    return db.save_device(dict(name=name, vendor="cisco", host="10.0.0.1", port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1,
                               location="", details="", folder_id=None, tags=tag))
ids = [0] + [orgs.create(n, c) for n, c in (("Acme Charter", "ACME"), ("Bolt", "BOLT"), ("Cold Store", "COLD"), ("Delta", "DLT"))]
old = orgs.create("Closed", "OLD")
for org in ids + [old]:
    with db.within(org): dev(f"sw{org}", f"tag{org}")
orgs.set_archived(old, True)
acme, bolt, cold, delta = ids[1:]
lock, now, most, ran, fails = threading.Lock(), [0], [0], [], set()
def fake(devices, limits, on_results=None, workers=1, opts=None):
    org = db.target()
    with lock: now[0] += 1; most[0] = max(most[0], now[0]); ran.append(org)
    time.sleep(.3 - .05 * org)                 # (the first organization takes the longest)
    with lock: now[0] -= 1
    if org in fails: raise RuntimeError("the disk is full")
    return [Result(d["name"], "cpu", "OK", "5%", "", 5.0, org=d["org"]) for d in devices]
service.run_all = fake
def says(*argv):
    out, err = io.StringIO(), io.StringIO(); del ran[:]; most[0] = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try: code = cli.main(list(argv))
        except SystemExit as e: code = e.code
    return code, out.getvalue(), err.getvalue()
devices = lambda out: [r["device"] for r in json.loads(out)]

print("== every organization")
db.set_setting("checks_at_once", 2)
code, out, err = says("run", "--json", "--no-notify")
check("as many at once as Settings says, and no more", most[0] == 2 and sorted(ran) == ids, (most, ran))
want = [db.label_org(db.qualified(f"sw{o}", o)) for o in ids]
check("the results come in the order of the organizations, the archived one left out", code == 0 and devices(out) == [db.label_org(db.qualified(f"sw{o}", o)) for o in db.each_org()] and sorted(want) == sorted(devices(out)), (code, out))
db.set_setting("checks_at_once", 10); says("run", "--json", "--no-notify")
check("...more when it says more", most[0] > 2, most)

print("== --org")
for given, orgs_ in ((["acme charter"], [acme]), (["ACME"], [acme]), (["acme"], [acme]), (["Global"], [0]), (["dlt", "Bolt"], [bolt, delta]), (["ACME", "Acme Charter"], [acme])):
    code, out, err = says("run", "--json", "--no-notify", *(x for g in given for x in ("--org", g)))
    check(f"--org {' and '.join(given)}", code == 0 and sorted(ran) == orgs_, (code, ran, err))
code, out, err = says("run", "--org", "Nope")
check("an unknown one: exit code 2, with those there are", code == 2 and "Unknown organization: Nope" in err and "Acme Charter (ACME)" in err and "Global" in err and "Closed" not in err and not ran, (code, err))
code, out, err = says("status", "--org", "old")
check("an archived one: exit code 2, and why", code == 2 and "Closed is archived" in err, (code, err))
code, out, err = says("run", "--no-notify", "--org", "ACME", "--group", f"Tag: tag{bolt}")
check("a group is looked for in the named organizations only", code == 2 and "Unknown group" in err and f"Tag: tag{acme}" in err and not ran, (code, err))
code, out, err = says("run", "--json", "--no-notify", "--org", "ACME", "--group", f"Tag: tag{acme}")
check("...and found there", code == 0 and ran == [acme])
code, out, err = says("run", "--json", "--no-notify", "--org", "ACME", "--group", "All devices")
check("...All devices is one too", code == 0 and ran == [acme], (code, err))

print("== one that fails")
fails.add(bolt)
code, out, err = says("run", "--json", "--no-notify", "--fail-on", "never")
check("the rest are there, stderr names it, and the exit code is 1", code == 1 and len(devices(out)) == 4 and "Bolt: RuntimeError: the disk is full" in err, (code, out, err))
fails.clear()

print("== status")
code, out, err = says("status", "--json")
check("status has every organization's devices, by name", code == 0 and devices(out) == sorted(want), (code, devices(out)))
code, out, err = says("status", "--org", "ACME", "--org", "bolt")
check("...or the named ones'", code == 0 and "sw1 (Acme Charter)" in out and "sw2 (Bolt)" in out and "sw3" not in out, out)
real, places = db.own_health, []
def own():
    places.append((db.target(), db.everything()))
    if db.target() == cold: raise OSError("file is damaged")
    return real()
db.own_health = own
code, out, err = says("status", "--json"); db.own_health = real
check("it reads one organization's file at a time; one it can't read is told, and is a 1", sorted(p[0] for p in places) == ids and not any(p[1] for p in places) and code == 1 and "Cold Store: OSError: file is damaged" in err and len(devices(out)) == 4, (places, code, err))
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
