# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The topology's paths (by the cables, by the routing tables), its history, the discovery on a schedule and the alert when a link is gone.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topohist%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopohist%d" % int(time.time()))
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
from core import l3map, maintenance, notify, orgs, topology, toposched
from core.routing import net, route


def dev(name, vendor="cisco", host=""):
    db.save_device(dict(name=name, vendor=vendor, host=host or f"10.200.0.{len(db.list_devices()) + 1}", port=0, platform="cisco_ios", username="", site="", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None))
def row(device, port, name, rport="p1", up=True, **kw):
    return {"device": device, "from": device, "via": "SSH", "protocol": "LLDP", "local_port": port, "remote_name": name, "remote_port": rport, "remote_addr": "", "remote_desc": "", "local_up": up, "local_speed": "", **kw}
def cable(a, ap, b, bp, up=True): return [row(a, ap, b, bp, up), row(b, bp, a, ap, up)]
def of(device, *rows): return [{"device": device, "from": device, **r} for r in rows]


for n in ("core", "dist", "acc1", "acc2", "lone"):
    dev(n)
dev("edge", host="10.20.0.1"); dev("far", host="10.20.99.2"); dev("nas", "truenas", "10.20.0.9")
walk = lambda rows, a, b, change=(): [(at, to, l["a_port"] if l["a"] == at else l["b_port"], l["b_port"] if l["a"] == at else l["a_port"]) for l, at, to in topology.cables_between([{**l, "change": "gone" if {l["a"], l["b"]} == set(change) else l["change"]} for l in topology.build_graph(rows)[1]], a, b)]

print("== the path by the cables")
RING = cable("acc1", "Gi1", "dist", "Te1") + cable("dist", "Te9", "core", "Te8") + cable("core", "Te2", "acc2", "Gi2") + cable("acc1", "Gi3", "acc2", "Gi4")
check("port by port, the fewest cables", walk(RING, "acc1", "core") == [("acc1", "dist", "Gi1", "Te1"), ("dist", "core", "Te9", "Te8")] or walk(RING, "acc1", "core") == [("acc1", "acc2", "Gi3", "Gi4"), ("acc2", "core", "Gi2", "Te2")], walk(RING, "acc1", "core"))
check("the other way it reads from the other end", [x[0] for x in walk(RING, "acc2", "acc1")] == ["acc2"] and walk(RING, "acc2", "acc1")[0][2:] == ("Gi4", "Gi3"), walk(RING, "acc2", "acc1"))
DOWN = [{**r, "local_up": False} if {r["device"], r["remote_name"]} == {"acc1", "acc2"} else r for r in RING]
check("a longer way that is up is taken before a shorter one that is down", [x[1] for x in walk(DOWN, "acc1", "acc2")] == ["dist", "core", "acc2"], walk(DOWN, "acc1", "acc2"))
check("...and one that is down when there is no other", [x[1] for x in walk(cable("acc1", "Gi1", "dist", "Te1", False), "acc1", "dist")] == ["dist"])
check("a link that is gone carries nothing", [x[1] for x in walk(RING, "acc1", "acc2", ("acc1", "acc2"))] == ["dist", "core", "acc2"])
check("two devices nothing joins have no path, nor has a device to itself", walk(RING, "acc1", "lone") == [] and walk(RING, "acc1", "acc1") == [])

print("== the path by the routing tables")
L3 = of("edge", net("10.20.0.0/24", "10.20.0.1", "Vlan20", "Office"), net("10.20.99.0/30", "10.20.99.1", "Gi1"), net("198.51.100.0/24", "198.51.100.7", "Gi9", role="wan"),
        route("10.20.0.0/24", "", "Vlan20", "Connected"), route("10.20.99.0/30", "", "Gi1", "Connected"), route("10.20.40.0/24", "10.20.99.2", "Gi1", "OSPF", 110, 2), route("0.0.0.0/0", "198.51.100.1", "Gi9", "Static")) \
   + of("far", net("10.20.99.0/30", "10.20.99.2", "Gi1"), net("10.20.40.0/24", "10.20.40.1", "Vlan40"), route("10.20.40.0/24", "", "Vlan40", "Connected"), route("10.20.99.0/30", "", "Gi1", "Connected"), route("0.0.0.0/0", "10.20.99.1", "Gi1", "Static"))
nodes, links = l3map.build(L3); table = l3map.table(L3, [])
between = lambda a, b: l3map.between(table, L3, nodes, a, b)
steps, end, over = between("10.20.0.0/24", "10.20.40.0/24")
check("from one network to another, router by router", [d for d, _r in steps] == ["edge", "far"] and end == "arrives" and {"10.20.0.0/24", "edge", "far", "10.20.40.0/24"} <= over, (steps, end, over))
steps, end, over = between("far", l3map.INTERNET)
check("to the internet over the edge, which leaves to a router nobody asked", [d for d, _r in steps] == ["far", "edge"] and end == "leaves", (steps, end))
steps, end, _o = l3map.between(table, L3, {**nodes, "nas": {}}, "nas", "10.20.40.0/24")
check("a device without a table starts at the router of its network", [d for d, _r in steps] == ["edge", "far"] and end == "arrives", (steps, end))
check("one in no known network has nowhere to start", l3map.between(table, L3, {**nodes, "lone": {}}, "lone", "edge")[:2] == ([], "no table"))

print("== the history")
at = lambda: [t for t, _i in topology.history()]
A = cable("core", "Te2", "acc2", "Gi2"); B = A + cable("core", "Te3", "acc1", "Gi1")
real = topology.datetime
class Clock:
    now_ = datetime(2026, 6, 1, 8, 0, 0)
    @classmethod
    def now(cls): cls.now_ += timedelta(hours=1); return cls.now_
topology.datetime = Clock
check("nothing kept yet", at() == [])
topology.remember(A, L3); topology.remember(A[::-1], L3[::-1]); topology.remember([{**r, "local_up": False} for r in A], L3)
check("a discovery that found the same is not kept again, in whatever order or state", at() == ["2026-06-01 09:00:00"], at())
topology.remember(B, L3); topology.remember(A, L3)
check("one that found something else is, newest first", at() == ["2026-06-01 13:00:00", "2026-06-01 12:00:00", "2026-06-01 09:00:00"], at())
got = topology.from_history("2026-06-01 12:00:00")
check("a kept discovery comes back whole", got == (B, L3), got and len(got[0]))
check("...and one that is not kept does not", topology.from_history("2020-01-01 00:00:00") is None)
for i in range(topology.HISTORY + 5):
    topology.remember(cable("core", f"Te{i}", "acc2", "Gi2"))
check("the last 20 are kept", len(at()) == topology.HISTORY == 20 and at()[0] > at()[-1])
db.set_setting("topology_history", []); db.set_setting("topology_last", {"at": "2026-05-01 08:00:00", "rows": A, "l3": [], "errors": {}})
topology.remember(B)
check("the discovery an older Toner left is the first of the history", at()[-1] == "2026-05-01 08:00:00" and len(at()) == 2, at())

print("== each organization has its own map")
acme = orgs.create("Acme", "ACME"); beta = orgs.create("Beta", "BETA")
with db.within(acme):
    check("an organization that has discovered nothing does not show Global's map", topology.last()["rows"] == [] and topology.history() == [] and topology.top_tier("l2") == set())
    dev("a1"); dev("a2")
with db.within(beta):
    dev("b1"); dev("b2")

print("== on a schedule")
NOW = datetime(2026, 6, 15, 12, 0, 0)
check("off: nothing is due", toposched.due_orgs(NOW) == [])
db.set_setting("topology_schedule", "daily"); db.set_setting("topology_schedule_last", (NOW - timedelta(hours=23)).strftime("%Y-%m-%d %H:%M:%S"))
check("Global's schedule is each organization's, with a last run of its own", toposched.due_orgs(NOW) == [acme, beta], toposched.due_orgs(NOW))
with db.within(beta):
    db.set_setting("topology_schedule", "")
check("...unless it set its own", toposched.due_orgs(NOW) == [acme] and toposched.due_orgs(NOW + timedelta(hours=1)) == [0, acme])
found = {"core": A[:1], "acc2": A[1:], "a1": cable("a1", "p1", "a2", "p2")[:1], "a2": cable("a1", "p1", "a2", "p2")[1:]}
failing, asked = set(), []
def fake(d):
    asked.append(d["name"])
    if d["name"] in failing: raise RuntimeError("no answer")
    return [{k: v for k, v in r.items() if k != "from"} for r in found.get(d["name"], [])], []
topology.discover = fake
sent = []
notify.announce = lambda device, check_, value, message, status="WARN", desktop=None, skip=None: sent.append((device, value, message)) or 1
toposched.run(acme, NOW)
with db.within(acme):
    check("it asks the organization's devices and keeps the map in its file", sorted(asked) == ["a1", "a2"] and len(topology.last()["rows"]) == 2, asked)
check("...once: it is not due again a minute later", toposched.due_orgs(NOW + timedelta(minutes=1)) == [])
found["a1"] = found["a2"] = []
toposched.run(acme, NOW)
check("a lost link says nothing while the alert is off", sent == [], sent)
found.update({"a1": cable("a1", "p1", "a2", "p2")[:1], "a2": cable("a1", "p1", "a2", "p2")[1:]}); toposched.run(acme, NOW)
db.set_setting("topology_alert", True)
found["a1"] = found["a2"] = []
said = toposched.run(acme, NOW)
check("ticked, one alert with both ports", sent == [("a1", "a link is gone", "a1 p1 to a2 p2")] and "1 link(s) gone" in said, (sent, said))
sent.clear(); toposched.run(acme, NOW)
check("...and not again at the next run", sent == [], sent)

db.set_setting("topology_last", {"at": "2026-06-14 08:00:00", "rows": A + [row("core", "Te7", "laptop-7", "eth0")] + [{**r, "device": f"{r['device']}@@{acme}", "from": f"{r['device']}@@{acme}", "remote_name": r["remote_name"]} for r in cable("a1", "p1", "a2", "p2")], "l3": [], "errors": {}})
sent.clear(); asked.clear(); toposched.run(0, NOW)
check("Global's run asks Global's own devices", "a1" not in asked and "core" in asked, asked)
check("...the organizations' links it had from an older Toner are gone from its map", not any("@@" in r["device"] for r in topology.last()["rows"]) and topology.last()["rows"] != [], topology.last()["rows"])
check("an unplugged laptop is not news", sent == [], sent)
failing.update({"core", "acc2"}); toposched.run(0, NOW)
check("devices that do not answer have not lost their links", sent == [], sent)
failing.clear(); found["core"] = found["acc2"] = []
maintenance_was = maintenance.devices_in_maintenance; maintenance.devices_in_maintenance = lambda now=None: {"core": {}, "acc2": {}}
toposched.run(0, NOW)
check("nor is a device in maintenance", sent == [], sent)
maintenance.devices_in_maintenance = maintenance_was
gone = [("core", f"core Te{i} to acc{i}") for i in range(7)]
toposched.alert(gone)
check("many at once are one alert", len(sent) == 1 and sent[0][1] == "7 links are gone" and "Te4" in sent[0][2] and "Te5" not in sent[0][2], sent)
sent.clear()
check("a network and a routing neighbour that went are told too", sorted(w for _d, w in toposched.lost([], [r for r in L3 if r["device"] == "edge" and "40.0" not in str(r.get("dest", "")) and r.get("subnet") != "10.20.0.0/24" and r.get("dest") != "10.20.0.0/24"] + [r for r in L3 if r["device"] == "far"], [], L3)) == ["edge to network Office 10.20.0.0/24"],
      toposched.lost([], [r for r in L3 if r["device"] == "far"], [], L3))
topology.datetime = real

print("== the page")
from PySide6.QtWidgets import QApplication
app = QApplication.instance() or QApplication([])
from ui import topology as page
db.set_setting("topology_history", []); db.set_setting("topology_last", None); db.set_setting("topology_prev", None)
class C2(Clock): now_ = datetime(2026, 7, 1, 8, 0, 0)
topology.datetime = C2
topology.remember(RING, L3); topology.remember(B, L3); topology.remember(A, L3)
topology.datetime = real
P = page.TopologyTab(); P.resize(1400, 900)
check("the discoveries it can be compared with", [P.compare.itemText(i) for i in range(P.compare.count())] == ["The one before", "2026-07-01 10:00", "2026-07-01 09:00"], [P.compare.itemText(i) for i in range(P.compare.count())])
marks = lambda: sorted(tuple(sorted((l["a"], l["b"]))) for l in P.drawn["l2"][1] if l["change"] == "gone")
check("at first, against the one before", marks() == [("acc1", "core")], marks())
P.compare.setCurrentIndex(2); P._compare_with(P.compare.currentData())
check("...against an older one, what went since then", marks() == [("acc1", "acc2"), ("acc1", "dist"), ("core", "dist")] and "2026-07-01 09:00" in P.changes_line.text() and P.compare.currentIndex() == 2, (marks(), P.changes_line.text()))
topology.remember(RING, L3); P.since = None; P._load()
P.select("acc1", "l2")
acts = [b.text() for b in P.l2.card._buttons]
check("a device's card has Path to...", "Path to..." in acts, acts)
P.ask_path("acc1", "l2"); P.select("core", "l2")
card = P.l2.card
check("the next click shows the way there", "acc1" in card.title.text() and "core" in card.title.text() and card.role.text() == "2 links, by the cables", (card.title.text(), card.role.text()))
check("...lit up, the rest faded", P.l2.boxes["acc1"].opacity() == P.l2.boxes["core"].opacity() == 1 and min(b.opacity() for b in P.l2.boxes.values()) < 1, {n: b.opacity() for n, b in P.l2.boxes.items()})
from PySide6.QtGui import QImage, QPainter
def ink(name):
    """How far the drawn tile stands out from an empty map, its name included."""
    box = P.l2.boxes[name].sceneBoundingRect(); im = QImage(int(box.width()), int(box.height()), QImage.Format.Format_RGB32); im.fill(0)
    p = QPainter(im); P.l2.scene().render(p, source=box); p.end()
    px = lambda x, y: im.pixelColor(x, y).lightness()
    seen = [px(x, y) for x in range(im.width()) for y in range(im.height())]
    return max(seen) - min(seen)
dim = next(n for n, b in P.l2.boxes.items() if b.opacity() < 1)
check("...with their names", ink(dim) < ink("acc1") / 2, (ink(dim), ink("acc1")))
P.select("", "l2")
check("a click beside it ends the path", all(b.opacity() == 1 for b in P.l2.boxes.values()) and P.path_from is None)
P.ask_path("10.20.0.0/24", "l3"); P.select("10.20.40.0/24", "l3")
check("on Layer 3 it follows the routing tables", P.l3.card.role.text() == "It arrives, by the routing tables" and P.l3.boxes["far"].opacity() == 1, P.l3.card.role.text())
P.auto.setCurrentIndex(P.auto.findData("weekly")); P.auto_alert.setChecked(True); P._schedule()
check("the schedule is set from the page and counts from the map on it", db.get_setting("topology_schedule") == "weekly" and db.get_setting("topology_alert") is True and not P.auto_alert.isHidden())
P.auto.setCurrentIndex(0); P._schedule()
check("off hides the alert's box", db.get_setting("topology_schedule") == "" and P.auto_alert.isHidden())

print("== from the window")
from ui import scheduler
scheduler._ours = lambda: False
db.set_setting("topology_schedule", "daily"); db.set_setting("topology_schedule_last", "")
scheduler.start_topology(P); check("the window leaves it to the service while that owns the schedule", scheduler.TopologyJob.current is None)
scheduler._ours = lambda: True
was = P.at; asked.clear(); time.sleep(1.1); scheduler.start_topology(P)
job = scheduler.TopologyJob.current; job.wait(20000)
for _ in range(20): app.processEvents(); time.sleep(.01)
check("else it runs on a thread and the page shows the new map", "core" in asked and P.at != was and P.at == topology.last()["at"], (asked, was, P.at))

toposched.run(0); P.reload()
check("one that finds nothing, twice, empties the map", P.l2.boxes == {} and P.table.rowCount() == 0 and "0 link(s)" in P.status.text(), (list(P.l2.boxes), P.status.text()))

print(f"\n{ok} passed, {bad} failed"); sys.exit(1 if bad else 0)
