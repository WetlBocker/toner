# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The topology map says what is so: devices told apart by name, address and organization, a device that did not answer keeps its links,
# a click does not pin the tiles, the search does not narrow the discovery, the zoom and the legend survive a redraw.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topotrust%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopotrust%d" % int(time.time()))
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
from core import topology

def dev(name, vendor="cisco", host="", platform="cisco_ios", **kw):
    db.save_device({**dict(name=name, vendor=vendor, host=host or f"10.200.0.{len(db.list_devices()) + 1}", port=0, platform=platform, username="", site="default",
                           verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None), **kw})
def row(device, port, name, rport="p1", addr="", **kw):
    return {"device": device, "via": "SSH", "protocol": "LLDP", "local_port": port, "remote_name": name, "remote_port": rport, "remote_addr": addr, "remote_desc": "",
            "local_up": True, "local_speed": "", **kw}
pairs = lambda links: sorted((l["a"], l["b"]) for l in links)

print("== which neighbour is which device")
dev("10.0.0.1", host="10.0.0.1"); dev("sw1"); dev("core.nyc.corp", host="10.1.0.1"); dev("core.bos.corp", host="10.2.0.1"); dev("n9k"); dev("dist.corp.local")
nodes, links = topology.build_graph([row("sw1", "Gi1", "10.0.0.7"), row("sw1", "Gi2", "10.0.0.8"), row("sw1", "Gi3", "10.0.0.1")])
check("neighbours named by address are told apart by the whole address", pairs(links) == [("sw1", "10.0.0.1"), ("sw1", "10.0.0.7"), ("sw1", "10.0.0.8")], pairs(links))
check("...and only the one in the inventory is an inventory device", [n for n, i in nodes.items() if i["inventory"]] == ["sw1", "10.0.0.1"], nodes)
nodes, links = topology.build_graph([row("sw1", "Gi1", "core.nyc.corp"), row("sw1", "Gi2", "CORE.BOS.corp.")])
check("the same short name in two domains is two devices, whatever the case or a last dot", pairs(links) == [("sw1", "core.bos.corp"), ("sw1", "core.nyc.corp")], pairs(links))
nodes, links = topology.build_graph([row("sw1", "Gi1", "core", addr="10.2.0.1")])
check("a short name two devices share is settled by the address the neighbour announced", pairs(links) == [("sw1", "core.bos.corp")], pairs(links))
nodes, links = topology.build_graph([row("sw1", "Gi1", "core")])
check("...and with nothing to settle it, stays a neighbour of its own", pairs(links) == [("sw1", "core")] and not nodes["core"]["inventory"], pairs(links))
nodes, links = topology.build_graph([row("sw1", "Gi1", "dist.mgmt.corp.local", addr=next(d["host"] for d in db.list_devices() if d["name"] == "dist.corp.local")), row("sw1", "Gi2", "dist.lab.corp.local", addr="10.99.0.1")])
check("another domain is the same device only at the device's own address", pairs(links) == [("sw1", "dist.corp.local"), ("sw1", "dist.lab.corp.local")], pairs(links))
nodes, links = topology.build_graph([row("sw1", "Gi1", "dist"), row("dist.corp.local", "p1", "SW1.corp.local", "Gi1")])
check("a name with its domain and one without are the same device when only one fits", pairs(links) == [("sw1", "dist.corp.local")] and links[0]["both"], links)
nodes, links = topology.build_graph([row("sw1", "Gi1", "n9k(FDO2134ABCD)", "Ethernet1/1", protocol="CDP"), row("n9k", "Eth1/1", "sw1", "Gi1")])
check("a Nexus that puts its serial number after its name is one device, its cable one link", list(nodes) == ["sw1", "n9k"] and len(links) == 1 and links[0]["both"], (list(nodes), links))
nodes, links = topology.build_graph([row("sw1", "Gi1", "leaf(FDO1)", "Eth1/1", protocol="CDP"), row("sw1", "Gi1", "leaf.corp", "Eth1/1")])
check("a neighbour outside the inventory seen under both its names is one tile", len(nodes) == 2 and len(links) == 1 and links[0]["protocols"] == {"CDP", "LLDP"}, (list(nodes), links))
rows = [row("sw1", "Gi1", "dist", remote_desc="cisco WS-C3850", remote_caps="Router Switch"), row("sw1", "Gi2", "10.0.0.7", remote_desc="Cisco IP Phone 8845"), row("sw1", "Gi3", "10.0.0.8", remote_desc="VMware ESXi")]
nodes, links = topology.build_graph(rows); roles = topology.roles_for(nodes, rows)
check("each tile's role is from what was said about that very neighbour", (roles["dist.corp.local"], roles["10.0.0.7"], roles["10.0.0.8"]) == ("l3switch", "phone", "server"), roles)

print("== what changed since the discovery before")
def changes(before, now):
    n, l = topology.build_graph(now)
    return topology.mark_changes(n, l, topology.build_graph(before)[1])[1]
mesh = lambda bssid: [row("U6 Lite", "apclii0", "U6 Pro", bssid)]
check("a wireless uplink whose radio address changed is the same link", [l["change"] for l in changes(mesh("02:00:00:00:00:01"), mesh("02:00:00:00:00:02"))] == [""])
check("a port that was not known before does not make the link new", [l["change"] for l in changes([row("sw1", "Gi1", "dist", "")], [row("sw1", "Gi1", "dist", "Gi9")])] == [""])
check("a cable moved to another port is still one gone and one new", sorted(l["change"] for l in changes([row("sw1", "Gi1", "dist", "Gi9")], [row("sw1", "Gi1", "dist", "Gi8")])) == ["gone", "new"])

print("== a device that was not asked, or did not answer")
db.set_setting("topology_last", None); db.set_setting("topology_prev", None)
one, two = {**row("sw1", "Gi1", "n9k", "Eth1/1"), "from": "sw1"}, {**row("n9k", "Eth1/9", "leaf", "Eth1"), "from": "n9k"}
back = {**row("n9k", "Eth1/1", "sw1", "Gi1"), "from": "n9k"}
adj = lambda d, ip: {"device": d, "from": d, "protocol": "OSPF", "neighbor": ip, "state": "FULL", "up": True, "interface": "", "as": "", "router_id": ""}
topology.remember([one, two, back], [adj("sw1", "10.9.9.1"), adj("n9k", "10.9.9.2")])
seen = topology.last()["at"]
rows, l3 = topology.keep_unanswered([one], [adj("sw1", "10.9.9.1")], ["sw1"])
check("the rows of a device that gave no answer are kept, with the time they are from", [(r["device"], r["local_port"], r.get("kept")) for r in rows] == [("sw1", "Gi1", None), ("n9k", "Eth1/9", seen), ("n9k", "Eth1/1", seen)], rows)
check("...its routing neighbours too", [(r["device"], r.get("kept")) for r in l3] == [("sw1", None), ("n9k", seen)], l3)
n, l = topology.build_graph(rows); n, l = topology.mark_changes(n, l, topology.build_graph(topology.last()["rows"])[1])
by = {(x["a"], x["b"]): x for x in l}
check("nothing is marked gone, and a link known only from kept rows says so", all(not x["change"] for x in l) and by[("n9k", "leaf")]["kept"] == seen and not by[("sw1", "n9k")]["kept"], l)
topology.remember(rows, l3, {"n9k": "timed out"})
check("the failure is kept with the discovery, so it still shows on the next visit", topology.last()["errors"] == {"n9k": "timed out"})
again, _l3 = topology.keep_unanswered([one], [], ["sw1"])
check("a second silence keeps the first time, not the last", {r.get("kept") for r in again if r["device"] == "n9k"} == {seen}, again)
rows, _l3 = topology.keep_unanswered([], [], ["sw1"])
check("a link the answering end no longer reports is not kept alive by the silent end", [(r["device"], r["local_port"]) for r in rows] == [("n9k", "Eth1/9")], rows)
rows, _l3 = topology.keep_unanswered([one], [], ["sw1", "n9k"])
check("a device that answered without its old neighbour: that link is gone", rows == [one], rows)
db.set_setting("topology_last", {"at": "2026-12-01 10:00:00", "rows": [row("Closet switch", "Port 1", "x"), row("n9k", "Eth1/9", "leaf"), row("removed", "Gi1", "x")], "l3": []})
rows, _l3 = topology.keep_unanswered([], [], [])
check("rows from before Toner noted who they came from: kept for an inventory device, not for a console's own (nobody can say it is silent)", [r["device"] for r in rows] == ["n9k"], rows)

print("== who is asked")
dev("asa", platform="cisco_asa")
check("an ASA is asked, for its routing neighbours", "asa" in [d["name"] for d in topology.devices()])
import drivers
class Conn:
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def enable(self): pass
    def send_command(self, cmd, **k): return {"show ospf neighbor": "10.0.0.2          1   FULL/DR         00:00:35    10.1.1.2        inside\n"}.get(cmd, "")
class Fake:
    DEFAULT_PLATFORM = "cisco_ios"
    def __init__(self, *a): pass
    def connect(self): return Conn()
real, drivers.DRIVERS["cisco"] = drivers.DRIVERS["cisco"], Fake
rows, l3 = topology.discover(next(d for d in db.list_devices() if d["name"] == "asa"))
drivers.DRIVERS["cisco"] = real
check("...and answers with them, and no Layer 2 rows", rows == [] and [(r["device"], r["protocol"], r["neighbor"]) for r in l3] == [("asa", "OSPF", "10.1.1.2")], (rows, l3))

print("== the map")
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QPoint, Qt
from PySide6.QtTest import QTest
app = QApplication([])
import app as A
A.apply_look(app)
import ui.topology as U
db.set_setting("topology_last", None); db.set_setting("topology_prev", None)
rows = [row("sw1", "Gi1", "n9k", "Eth1/1"), row("n9k", "Eth1/1", "sw1", "Gi1"), row("sw1", "Gi2", "dist.corp.local"), row("n9k", "Eth1/9", "leaf", "Eth1")]
topology.remember(rows)
tab = U.TopologyTab(); tab.resize(1300, 800); tab.show()
def pump():
    for _ in range(10): app.processEvents()
pump()
view, vp = tab.l2, tab.l2.viewport()
inside = lambda: all(vp.rect().contains(view.mapFromScene(b.scenePos())) for b in view.boxes.values())
wide = lambda: max(view.mapFromScene(b.scenePos()).x() for b in view.boxes.values()) - min(view.mapFromScene(b.scenePos()).x() for b in view.boxes.values())
check("the last discovery fills the map when the tool opens", inside() and wide() > vp.width() / 5, (wide(), vp.width()))
empty = next(QPoint(x, y) for y in range(20, vp.height() - 80, 15) for x in range(60, vp.width() - 20, 15) if view.itemAt(QPoint(x, y)) is None)
QTest.mouseClick(vp, Qt.MouseButton.LeftButton, pos=empty); pump()
QTest.mouseClick(vp, Qt.MouseButton.LeftButton, pos=view.mapFromScene(view.boxes["sw1"].scenePos())); pump()
check("a click, on the map or on a tile, saves no positions", topology.positions("l2") == {}, topology.positions("l2"))
before = view.current_positions(); tab.layout_mode.set("organic"); pump()
check("...so the other layout still moves the tiles", sum(view.current_positions()[n] != p for n, p in before.items()) >= 3)
tab.layout_mode.set("tiers"); pump(); view.card.hide()
at = view.mapFromScene(view.boxes["leaf"].scenePos())
QTest.mousePress(vp, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, at); QTest.mouseMove(vp, at + QPoint(30, 20)); QTest.mouseMove(vp, at + QPoint(60, 40))
QTest.mouseRelease(vp, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, at + QPoint(60, 40)); pump()
check("a dragged tile is the only one kept where it was put", list(topology.positions("l2")) == ["leaf"], topology.positions("l2"))
tab.toggle_top("n9k", "l2"); pump()
check("Put on the top tier still moves the rest", view.boxes["n9k"].pos().y() < view.boxes["sw1"].pos().y() and list(topology.positions("l2")) == ["leaf"])
tab.toggle_top("n9k", "l2"); tab.relayout(); pump()

view.zoom_in.click(); view.zoom_in.click(); view.zoom_in.click()
zoom, mid = view.transform().m11(), view.mapToScene(vp.rect().center())
tab.short_ports.toggle(); pump()
now = view.mapToScene(vp.rect().center())
check("ticking a box keeps the zoom and the place", abs(view.transform().m11() - zoom) < 0.001 and abs(now.x() - mid.x()) < 3 and abs(now.y() - mid.y()) < 3, (zoom, view.transform().m11(), mid, now))
at = lambda: [view.mapFromScene(b.scenePos()).toTuple() for b in view.boxes.values()]
there = at()
for _ in range(10): tab.redraw(); pump()
check("...to the pixel, however often: the map does not creep", at() == there, (at()[:1], there[:1]))
view.fit(); tab.resize(1000, 640); pump()
check("a map shown whole stays whole when the window changes size", inside() and view.transform().m11() < zoom)
tab.short_ports.toggle(); pump()

keys = lambda: [view.legend_lay.itemAt(i).widget() for i in range(view.legend_lay.count())]
check("the legend is whole after a redraw: every entry shows, inside it", view.legend.height() >= 24 and all(k.isVisible() and view.legend.rect().contains(k.geometry()) for k in keys()), (view.legend.size(), [k.geometry() for k in keys()]))
tab.resize(1700, 800); pump()
check("...on one row when there is room, the last entry too", len({k.y() for k in keys()}) == 1 and keys()[-1].text() == "One-way" and view.legend.rect().contains(keys()[-1].geometry()), [(k.text(), k.geometry()) for k in keys()])
def inks(w):
    img = w.grab().toImage()
    return {img.pixelColor(x, y).name() for x in range(0, 24) for y in range(img.height())}
oneway = next(k for k in keys() if k.text() == "One-way")
check("...and a line's sample is drawn in its colour", U.ONE_WAY.lower() in inks(oneway), inks(oneway))

dev("fw", vendor="fortinet", platform="", host="10.7.7.7"); nodes = {"fw": {"inventory": True, "addr": ""}}
view.draw(nodes, [], {"fw": (0, 0)}, {"fw": "firewall"}, {}, {"show_platform": True, "show_ip": True})
check("with platforms shown, a device that has none on record shows its address", view.boxes["fw"].sub == "10.7.7.7", view.boxes["fw"].sub)

asked = []
class Sig:
    def connect(self, *_a): pass
class Worker:
    def __init__(self, devs, tables): asked.append([d["name"] for d in devs]); self.step = self.done = Sig()
    def start(self): pass
    def isRunning(self): return False
real_worker, U.TopologyWorker = U.TopologyWorker, Worker
tab.find.setText("n9k"); tab.start(); tab.go.setEnabled(True)
check("the search box lights up the map; it does not narrow the discovery", len(asked[0]) == len(topology.devices()) > 3, asked)
tab.find.setText(""); tab.worker = None; U.TopologyWorker = real_worker

topology.remember(rows); tab.total, tab.n, tab.asked = 2, 0, ["sw1", "n9k"]; tab.org = db.home()
tab._done([{**r, "from": r["device"]} for r in rows if r["device"] == "sw1"], [], {"n9k": "timed out"}); pump()
check("a discovery in which a device timed out: nothing gone, the failure and the kept link are told", "gone" not in tab.changes_line.text() and "1 device(s) failed: n9k: timed out" in tab.status.text()
      and any(l["kept"] for l in tab.drawn["l2"][1]) and "not checked since" in next(e for e in view.lines if e.link["kept"]).toolTip(), (tab.changes_line.text(), tab.status.text()))
again = U.TopologyTab()
check("...and are still told on the next visit", "timed out" in again.status.text(), again.status.text())

from ui.toolhome import ToolBook
book = ToolBook(); book.addTab(tab, "Topology"); book.setCurrentIndex(0); book.resize(1300, 420); book.show(); pump(); pump()
area = book.stack.currentWidget()
check("a low window has the whole tool, legend and all: the page does not scroll, the map is less high", area.verticalScrollBar().maximum() == 0
      and area.viewport().rect().contains(view.legend.mapTo(area.viewport(), view.legend.rect().bottomRight())), (area.verticalScrollBar().maximum(), area.viewport().size(), tab.size()))

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
