# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# How the topology's map is drawn: the tree, the lines and labels, the legend, and the files it is saved as.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import io, os, sys, time, zipfile
from xml.dom import minidom
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topodraw%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopodraw%d" % int(time.time()))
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
from core import topodraw, topoexport, topology

link = lambda a, ap, b, bp: {"a": a, "b": b, "a_port": ap, "b_port": bp}
def drawn(links, roles, **kw):
    nodes = dict.fromkeys(n for l in links for n in (l["a"], l["b"]))
    pos, columns = topodraw.tree(nodes, links, roles, **kw)
    return pos, columns, topodraw.elbows(links, pos, [(l["a_port"], l["b_port"]) for l in links], columns)
def segments(runs):
    return [(i, *p, *q) for i, r in enumerate(runs) for p, q in zip(r["points"], r["points"][1:])]
def overlaps(runs):
    """Pairs of lines that run over each other for a stretch."""
    out = []
    segs = segments(runs)
    for n, (i, x1, y1, x2, y2) in enumerate(segs):
        for j, u1, v1, u2, v2 in segs[n + 1:]:
            if i != j and y1 == y2 == v1 == v2 and min(max(x1, x2), max(u1, u2)) - max(min(x1, x2), min(u1, u2)) > 1:
                out.append((i, j))
            if i != j and x1 == x2 == u1 == u2 and min(max(y1, y2), max(v1, v2)) - max(min(y1, y2), min(v1, v2)) > 1:
                out.append((i, j))
    return out

print("== the tree")
L = [link("gw", "eth9", "modem", ""), link("gw", "eth10", "core", "51"), link("core", "Port 27", "vm", "wan"), link("core", "Port 9", "ap1", "eth0"), link("ap1", "", "mesh", "")]
pos, columns, runs = drawn(L, {"gw": "router", "ap1": "ap", "mesh": "ap", "vm": "server"})
rows = sorted({y for _x, y in pos.values()})
check("each device is one row under the one it hangs from, an access point too, and no row is empty", [rows.index(pos[n][1]) for n in ("gw", "modem", "core", "vm", "ap1", "mesh")] == [0, 1, 1, 2, 2, 3] and len(rows) == 4, pos)
check("a parent is over the middle of its children", pos["gw"][0] == (pos["modem"][0] + pos["core"][0]) / 2 and pos["mesh"][0] == pos["ap1"][0])
check("children stand in the order of the parent's ports, 9 before 27", pos["ap1"][0] < pos["vm"][0], pos)
check("the same network gives the same map, whatever order it was read in", topodraw.tree(dict.fromkeys(reversed(list(pos))), L[::-1], {"gw": "router"})[0] == topodraw.tree(dict.fromkeys(pos), L, {"gw": "router"})[0])
wide = topodraw.tree(dict.fromkeys(pos), L, {"gw": "router"}, widths={"ap1": 300})[0]
check("a long name has room before the next tile", wide["vm"][0] - wide["ap1"][0] > 300 + topodraw.TEXT, wide)
two, _c = topodraw.tree(dict.fromkeys("abcde"), [link("a", "", "b", ""), link("c", "", "d", ""), link("c", "", "e", "")], {"a": "router"})
check("parts that are not linked stand side by side, each with its own top", two["a"][1] == two["c"][1] < two["b"][1] == two["d"][1] and two["d"][0] > two["a"][0] and two["b"][0] < two["d"][0], two)
vm = [link("gw", "1", "sw", "1"), link("sw", "27", "esx", ""), {**link("esx", "", "fw", ""), "guest": "vm"}]
on = lambda ls, **k: [topodraw.tree(dict.fromkeys(("gw", "sw", "esx", "fw")), ls, {"gw": "router", "fw": "firewall"}, **k)[0][n][1] for n in ("gw", "sw", "esx", "fw")]
check("a virtual firewall stands under its host, the host under its switch", on(vm) == sorted(on(vm)) and len(set(on(vm))) == 4, on(vm))
check("...on top when its host has no cable, or it is pinned there", on(vm[::2])[3] < on(vm[::2])[2] and on(vm, pinned={"fw"})[3] < on(vm, pinned={"fw"})[2])
check("...or when it is the only one", (lambda p: p["fw"][1] < p["esx"][1])(topodraw.tree(dict.fromkeys(("sw", "esx", "fw")), vm[1:], {"fw": "firewall"})[0]))
check("nothing gives nothing", topodraw.tree({}, [], {}) == ({}, {}) and topodraw.elbows([], {}, []) == [])
chain = [link(f"s{i}", "1", f"s{i + 1}", "2") for i in range(1500)]
check("a very long chain is no trouble", len({y for _x, y in topodraw.tree(dict.fromkeys(f"s{i}" for i in range(1501)), chain, {"s0": "router"})[0].values()}) == 1501)

print("== the lines")
check("lines run upright and level only", all(x1 == x2 or y1 == y2 for _i, x1, y1, x2, y2 in segments(runs)))
check("each starts at its first device and ends at its second", all(abs(r["points"][0][0] - pos[l["a"]][0]) <= 20 and abs(r["points"][-1][0] - pos[l["b"]][0]) <= 20 for r, l in zip(runs, L)))
turned = topodraw.elbows([link("core", "51", "gw", "eth10")], pos, [("51", "eth10")])[0]
check("a link named from below runs from below, its ports at their own ends", turned["points"][0][1] > turned["points"][-1][1] and [t[0] for t in sorted(turned["labels"], key=lambda t: t[2])] == ["eth10", "51"], turned)
D = [link("fw", "1", "c1", "1"), link("fw", "2", "c2", "1"), link("c1", "25", "c2", "25"), link("c1", "26", "c2", "26")] + [link(c, f"1/{i}", f"acc{i}", p) for i in range(1, 6) for c, p in (("c1", "a"), ("c2", "b"))]
pos, columns, runs = drawn(D, {"fw": "firewall"})
check("switches with a cable to each core: no two lines run over each other", not overlaps(runs), [(D[i], D[j]) for i, j in overlaps(runs)])
pair = [r["points"] for r in runs[2:4]]
check("two cables between the same two are two lines, their ports on one label", pair[0] != pair[1] and [t[0] for t in runs[2]["labels"]] == ["25, 26", "25, 26"] and not runs[3]["labels"], runs[2:4])
boxes = [(t[1] - 25 * (1 - t[3]), t[2] - 9, t[1] + 25 * (1 + t[3]), t[2] + 9) for r in runs for t in r["labels"]]
hit = [(a, b) for i, a in enumerate(boxes) for b in boxes[i + 1:] if a[0] < b[2] and a[2] > b[0] and a[1] < b[3] and a[3] > b[1]]
check("no label covers another", not hit, hit)
check("...or a tile", not [(b, n) for b in boxes for n, (x, y) in pos.items() if b[0] < x + 90 and b[2] > x - 20 and b[1] < y + 20 and b[3] > y - 20])

M = [link("sw", f"Gi1/0/{i}", f"cam{i}", "eth0") for i in range(1, 13)] + [link("sw", "Te1", "next", "Te1"), link("next", "1", "leaf", "2")]
pos, columns, runs = drawn(M, {"sw": "router"})
check("many single devices stand in columns of eight", len(columns) == 12 and len(set(columns.values())) == 2 and "next" not in columns and max(x for x, _y in pos.values()) - min(x for x, _y in pos.values()) < 900, columns)
check("...in port order, each with both ports on its line", pos["cam2"][1] < pos["cam10"][1] or columns["cam2"] != columns["cam10"], pos)
check("...and both ports are on the line to each", runs[0]["labels"][0][0] == "Gi1/0/1 ⇄ eth0", runs[0]["labels"])
places = list(pos.values())
check("no two tiles are in one place", len(set(places)) == len(places))

print("== the straight lines of the organic layout")
pos = {"a": (0, 0), "b": (600, 0), "c": (0, 400)}
runs = topodraw.straight([link("a", "", "b", ""), link("b", "", "a", ""), link("a", "", "c", "")], pos, [("Gi1", "Gi2"), ("Gi4", "Gi3"), ("Gi5", "")], {"a": 100})
check("two cables between the same two are side by side, whichever end is named first", abs(runs[0]["points"][0][1] - runs[1]["points"][0][1]) == 9 and runs[0]["points"][0][1] == runs[0]["points"][1][1], runs)
check("a label is past the name it would cover", runs[0]["labels"][0][1] > topodraw.TEXT + 100, runs[0]["labels"])

print("== the map")
from PySide6.QtCore import QCoreApplication, Qt
from PySide6.QtWidgets import QApplication
app = QApplication([])
from ui import theme
from ui import topology as U
for n in ("core", "acc"):
    db.save_device(dict(name=n, vendor="cisco", host="192.0.2.1", port=0, platform="cisco_ios", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None))
db.set_setting("topology_positions", {"l2": {"core": [900, 900]}})
check("places saved for the map as it was drawn before are let go", topology.positions("l2") == {})
topology.save_positions({"core": (1, 2)}, "l2")
check("...those saved since are kept", topology.positions("l2") == {"core": (1.0, 2.0)})
topology.save_positions(None, "l2")
row = lambda d, p, o, q, **kw: {"device": d, "protocol": "LLDP", "local_port": p, "remote_name": o, "remote_port": q, "remote_desc": "", "remote_caps": "", "remote_addr": "", "from": d, **kw}
one = [row("core", "Gi1/0/1", "acc", "Gi1/0/24"), row("acc", "Gi1/0/24", "core", "Gi1/0/1"), row("core", "Gi1/0/2", "00:bb:00:00:00:01", "00:bb:00:00:00:02")]
topology.remember(one)
topology.remember(one + [row("acc", "Gi1/0/3", "cam", "eth0", wireless=False)])
tab = U.TopologyTab(); tab.resize(1300, 800); tab.show()
def pump(): [QCoreApplication.processEvents() for _ in range(6)]
pump()
view = tab.l2
keys = lambda v: [v.legend_lay.itemAt(i).widget().text() for i in range(v.legend_lay.count())]
check("the legend has what is on the map and no more", keys(view) == ["Switch", "Device", "Link", "Neighbour Toner can't ask", "New"] or keys(view) == ["Layer 3 switch", "Switch", "Device", "Link", "Neighbour Toner can't ask", "New"], keys(view))
check("...and on an empty map every line", {"BGP", "OSPF", "EIGRP", "New", "Down", "Gone"} <= set(keys(tab.l3)), keys(tab.l3))
edge = {l.link["b"]: l for l in view.lines}
check("a new link has a colour of its own, not the buttons'", edge["cam"]._pen().color().name().upper() == U.NEW and U.NEW.lower() != str(theme.current().get("accent", "")).lower())
check("a port known by an address only has no label", [t for t, _b in edge["00:bb:00:00:00:01"].labels] == ["Gi1/0/2"], edge["00:bb:00:00:00:01"].labels)
check("the labels lie over every line and under the tiles", all(e.zValue() < e.marks.zValue() < view.boxes["core"].zValue() for e in view.lines))
tile = view.boxes["acc"]
check("the name is beside the tile, not under it", tile.boundingRect().bottom() < 30 and tile.boundingRect().right() > topodraw.TEXT + 20)
before = [tuple(p.toTuple()) for p in edge["acc"].points]
tile.setPos(tile.pos().x() + 200, tile.pos().y() + 40); pump()
after = [tuple(p.toTuple()) for p in edge["acc"].points]
check("a line follows the tile that is dragged", after != before and abs(after[-1][1] - tile.pos().y()) == 20, after)
tab.redraw(); pump()
tab.find.setText("cam"); pump()
check("the search fades a link's labels with it", edge and {e.link["b"]: e.marks.opacity() == e.opacity() for e in view.lines} == dict.fromkeys(("acc", "00:bb:00:00:00:01", "cam"), True))
tab.find.setText(""); pump()

print("== the files")
tiles, links = tab.diagram(view)
check("the files have the lines as drawn: their turns, colours and dashes", all(l["points"] for l in links) and {l["b"]: (l["colour"].upper() == U.NEW, l["dashed"]) for l in links} == {"acc": (False, False), "00:bb:00:00:00:01": (False, True), "cam": (True, True)}, links)
doc = minidom.parseString(topoexport.drawio_xml("Layer 2", tiles, links))
cells = {c.getAttribute("id"): c for c in doc.getElementsByTagName("mxCell")}
points = [len(c.getElementsByTagName("mxPoint")) for c in cells.values() if c.getAttribute("edge") == "1"]
check("draw.io: every turn is there, and the names stand beside the tiles", points == [max(0, len(l["points"]) - 2) for l in links] and all("labelPosition=right" in c.getAttribute("style") for c in cells.values() if c.getAttribute("vertex") == "1" and c.getAttribute("parent") == "1"), points)
where = [float(c.getElementsByTagName("mxGeometry")[0].getAttribute("x")) for c in cells.values() if c.getAttribute("connectable") == "0"]
check("...and the labels along the lines", len(where) == sum(len(l["marks"]) for l in links) and all(-1 <= x <= 1 for x in where), where)
check("a place on a line is counted from its start", (topoexport._along([(0, 0), (0, 10), (10, 10)], 0, 10), topoexport._along([(0, 0), (0, 10)], 3, 0), topoexport._along([(0, 0), (0, 10)], 0, 99)) == (0.0, -1.0, 1.0))
out = dict(links[0], points=[(-50.0, -60.0), *links[0]["points"][1:]])
for name, ls in (("as drawn", links), ("with a line outside the tiles", [out, *links[1:]])):
    page = minidom.parseString(zipfile.ZipFile(io.BytesIO(topoexport.vsdx_bytes("Layer 2", tiles, ls))).read("visio/pages/page1.xml"))
    shapes = page.getElementsByTagName("Shape")
    cell = lambda s, n: next(float(c.getAttribute("V")) for c in s.getElementsByTagName("Cell") if c.getAttribute("N") == n)
    lines = [s for s in shapes if s.getAttribute("NameU").startswith("Link.")]
    check(f"Visio, {name}: a shape per tile, line and label, nothing off the page", len(shapes) == len(tiles) + len(ls) + sum(len(l["marks"]) for l in ls) and all(cell(s, n) > 0 for s in lines for n in ("BeginX", "BeginY", "EndX", "EndY")), len(shapes))
texts = {t.firstChild.data for t in page.getElementsByTagName("Text") if t.firstChild}
check("...with the ports as they are on the map", {"Gi1/0/1", "Gi1/0/24", "Gi1/0/2"} <= texts, texts)

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
