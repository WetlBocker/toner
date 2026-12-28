# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Which run holds each device's newest results (db._newest_runs): the same answer as going through every result, on made-up histories.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, random, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "newest%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingnewest%d" % int(time.time()))
from core import db
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

def long_way(c, exclude):
    out = {}
    for device, name, rid in c.execute("SELECT device, check_name, run_id FROM results"):
        if name not in exclude:
            b = device.split(" / ")[0]
            out[b] = max(out.get(b, 0), rid)
    return out
def store(runs):
    with db.connect() as c:
        c.execute("DELETE FROM runs")
        for rows in runs:
            rid = c.execute("INSERT INTO runs(started_at, ok, warn, fail, error) VALUES('2026-12-01 08:00:00', 0, 0, 0, 0)").lastrowid
            c.executemany("INSERT INTO results(run_id, device, check_name, status) VALUES(?,?,?,'OK')", [(rid, d, k) for d, k in rows])
def same(exclude=("config backup",)):
    with db.connect() as c: return db._newest_runs(c, exclude) == long_way(c, exclude)

with db.connect() as c: check("no results at all", db._newest_runs(c, ("config backup",)) == {})
store([[("a", "cpu"), ("b", "cpu")], [("a", "cpu")], [("b", "config backup")]])
with db.connect() as c: got = db._newest_runs(c, ("config backup",))
check("a backup-only run does not count", len(got) == 2 and got["a"] == got["b"] + 1, got)
store([[("ctl", "cpu"), ("ctl / ap 1", "cpu")]] + [[("sw", "cpu")]] * 30 + [[("ctl / ap 2", "cpu")]] + [[("sw", "cpu")]] * 30 + [[("only", "config backup")]])
check("a controller's own devices count for it, and one not checked for 30 runs is found", same())
store([[("a", "cpu")]] + [[("a!", "cpu"), ("a /x", "cpu"), ("a / x", "cpu"), ("a/b", "cpu"), ("ab", "cpu"), ("A", "cpu")]] + [[("z", "cpu")]] * 25)
check("names that only look alike are kept apart", same())
store([[("a", "cpu")], [("a / ", "cpu"), ("a", "config backup")]] + [[("z", "cpu")]] * 25)
check("something behind it without a name counts for it", same())
R = random.Random(7)
names = ["ctl", "ctl / ", "ctl / ap", "ctl / ap / 2", "ctl2", "ctl /", "ctl!", "sw", "SW", "é", "x y", "_%", "'"]
wrong = []
for n in range(150):
    history = [[(d, R.choice(["cpu", "ha", "config backup"])) for d in R.sample(names, R.randint(0, len(names) if R.random() < .3 else 2))] for _ in range(R.choice([1, 3, 19, 20, 21, 45]))]
    store(history)
    if not (same() and same(()) and same(("cpu", "config backup"))): wrong.append(n)
check("150 random histories give the same answer as every result does", wrong == [], wrong)

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
