# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The topology's neighbours that gave only an address: who made them, which addresses are one box, wireless links, and which links
# Toner could have seen from both ends.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "toponames%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtoponames%d" % int(time.time()))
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
from core import oui, topology

print("== the maker of an address")
oui.cache_path().write_text("00-AA-11   (hex)\t\tExample Networks Shanghai Co., Ltd.\n00-AA-22   (hex)\t\tSample Systems, Inc\n02-AA-33   (hex)\t\tOld Maker\n", encoding="utf-8")
oui.reload()
check("the short name of the maker", (oui.maker("00:aa:11:00:00:01"), oui.maker("00:aa:22:00:00:01"), oui.maker("00:50:56:00:00:01")) == ("Example Networks Shanghai", "Sample", "VMware"),
      (oui.maker("00:aa:11:00:00:01"), oui.maker("00:aa:22:00:00:01")))
check("an address a box made from its own is its maker's", oui.maker("02:aa:11:00:00:01") == "Example Networks Shanghai")
check("...unless that prefix is somebody's own", oui.maker("02:aa:33:00:00:01") == "Old Maker")
check("an address nobody is known for has no maker", oui.maker("00:bb:00:00:00:01") == "" and oui.maker("02:bb:00:00:00:01") == "")
check("every built-in maker has a name", all(oui.maker(p + "000001") for p in oui.BUILTIN), [p for p in oui.BUILTIN if not oui.maker(p + "000001")])

print("== a console's devices")
GW, SW, AP, MESH = "aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03", "aa:00:00:00:00:04"
line = lambda chassis, port, idx, name, **kw: {"chassis_id": chassis, "port_id": port, "local_port_idx": idx, "local_port_name": name, **kw}
BOX = "00:aa:11:00:00:e2"
DEVICES = [
    {"name": "Gateway", "mac": GW, "ip": "192.0.2.1", "type": "udm", "ethernet_table": [{"mac": GW}, {"mac": "aa:00:00:00:01:01"}],
     "lldp_table": [line(SW, "Port 1", 10, "eth10"), line("02:aa:11:00:00:ee", BOX, 9, "eth9"), line("02:aa:11:00:00:ef", BOX, 9, "eth9")]},
    {"name": "Switch", "mac": SW, "ip": "192.0.2.2", "type": "usw",
     "lldp_table": [line("AA:00:00:00:01:01", "eth10", 1, "Port 1"), line(AP, "eth0", 2, "Port 2"), line("00:50:56:00:00:01", "wan", 3, "Port 3")]},
    {"name": "Office AP", "mac": AP, "ip": "192.0.2.3", "type": "uap", "vap_table": [{"bssid": "ae:00:00:00:00:03"}, "junk"],
     "lldp_table": [line(SW, "Port 2", 0, "eth0")]},
    {"name": "Garage AP", "mac": MESH, "ip": "192.0.2.4", "type": "uap", "uplink": {"type": "wireless", "uplink_mac": AP},
     "lldp_table": [line("ae:00:00:00:00:03", "ae:00:00:00:00:03", 1, "apcli0", is_wired=False)]},
]
rows = topology.parse_unifi(DEVICES, "gw", "192.0.2.1")
far = {(r["device"], r["local_port"]): r for r in rows}
check("a device heard by another of its addresses is that device", far[("Switch", "Port 1")]["remote_name"] == "gw" and far[("Garage AP", "apcli0")]["remote_name"] == "Office AP", rows)
check("a mesh link is wireless, and a radio's address is not a port", far[("Garage AP", "apcli0")]["wireless"] and far[("Garage AP", "apcli0")]["remote_port"] == "", far[("Garage AP", "apcli0")])
back = topology.parse_unifi([dict(DEVICES[2], lldp_table=[line(MESH, "apcli0", 5, "ae:00:00:00:00:03", is_wired=False)]), DEVICES[3]], "gw")
_n, mesh = topology.build_graph(back)
check("...at either end, and the two readings are one link", len(back) == 2 and len(mesh) == 1 and mesh[0]["both"] and {mesh[0]["a_port"], mesh[0]["b_port"]} == {"", "apcli0"}, (back, mesh))
check("a cable is not", not far[("Switch", "Port 2")]["wireless"])
silent = [dict(DEVICES[2]), dict(DEVICES[3], lldp_table=[line(AP, "x", 1, "apcli0")])]
check("a console that does not say how a line runs: the wireless uplink does", [r["wireless"] for r in topology.parse_unifi(silent, "gw") if r["device"] == "Garage AP"] == [True])

print("== the graph")
def save(name, vendor="cisco", host="192.0.2.9", platform="cisco_ios"):
    db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform=platform, username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None))
save("gw", "unifi_network", "192.0.2.1", "")
save("core"); save("access"); save("plug", "windows", "192.0.2.10", "winrm")
real = topology.neighbours_of
asked = [d for d in topology.devices() if d["name"] == "gw"]
found = {}
topology.discover, keep = (lambda dev: (topology.parse_unifi(DEVICES, "gw", "192.0.2.1"), [])), topology.discover
rows, l3, errors = topology.collect(asked)
topology.discover = keep
check("the makers are looked up while the devices are asked", not errors and {r["remote_name"]: r.get("remote_maker") for r in rows if r.get("remote_maker")}
      == {"02:aa:11:00:00:ee": "Example Networks Shanghai", "02:aa:11:00:00:ef": "Example Networks Shanghai", "00:50:56:00:00:01": "VMware"}, (errors, rows))
nodes, links = topology.build_graph(rows)
box = "02:aa:11:00:00:ee"
check("two addresses on one port that name the same port of theirs are one box", box in nodes and "02:aa:11:00:00:ef" not in nodes and sum(box in (l["a"], l["b"]) for l in links) == 1, list(nodes))
check("...which keeps both", nodes[box]["names"] == {box, "02:aa:11:00:00:ef"}, nodes[box])
vms = [dict(r, remote_port=r["remote_name"]) for r in rows if r["remote_name"].startswith("02")]
check("two that name ports of their own stay two", len(topology.build_graph(vms)[0]) == 3, topology.build_graph(vms)[0])
check("a tile goes by its maker, its address under it", topology.caption(box, nodes[box]) == ("Example Networks Shanghai device", box) and topology.caption("sw1.corp", {}) == ("sw1", ""))
check("a line of text has both", topology.label_of(box, nodes) == "Example Networks Shanghai device " + box and topology.label_of("gw", nodes) == "gw")
check("a virtual machine is a server", topology.roles_for(nodes, rows)["00:50:56:00:00:01"] == "server")
by = {frozenset((l["a"], l["b"])): l for l in links}
check("the mesh link is wireless, the cables are not", [sorted(k) for k, l in by.items() if l["wireless"]] == [["Garage AP", "Office AP"]])
check("a neighbour Toner can't ask is not a one-way link", by[frozenset(("gw", box))]["unasked"] and not by[frozenset(("gw", "Switch"))]["unasked"])

one = lambda later: topology.mark_changes(*topology.build_graph(later, topology.one_box(rows + later)), topology.build_graph(rows, topology.one_box(rows + later))[1])[1]
check("a box heard by one of its addresses only is still the same link", not [l for l in one([r for r in rows if r["remote_name"] != box]) if l["change"]],
      [(l["a"], l["b"], l["change"]) for l in one([r for r in rows if r["remote_name"] != box]) if l["change"]])

cdp = lambda device, remote: {"device": device, "protocol": "CDP", "local_port": "Gi1", "remote_name": remote, "remote_port": "Gi2", "remote_desc": "", "remote_caps": "", "remote_addr": ""}
_n, two = topology.build_graph([cdp("core", "access"), cdp("core", "plug")])
check("a device that can report neighbours and did not is one-way; one that can't is not", {l["b"]: l["unasked"] for l in two} == {"access": False, "plug": True}, two)

roles = topology.roles_for(nodes, rows)
shown, drawn = topology.group_endpoints(nodes, links, roles, "group")
check("a mesh access point and the one it hangs on are tiles of their own, and their link is drawn", {"Garage AP", "Office AP"} <= set(shown) and any({l["a"], l["b"]} == {"Garage AP", "Office AP"} for l in drawn), list(shown))
hidden, left = topology.group_endpoints(nodes, links, roles, "hide")
check("hidden, neither is left", not {"Garage AP", "Office AP"} & set(hidden) and all(l["a"] in hidden and l["b"] in hidden for l in left), list(hidden))

print("== the map")
from PySide6.QtWidgets import QApplication
app = QApplication([])
from ui import topology as U
topology.remember(rows + [cdp("core", "access")])
tab = U.TopologyTab()
tab.resize(1200, 700)
tab.show()
app.processEvents()
check("only the link that should have two ends counts as one-way", tab.stat_oneway[1].text() == str(tab.oneway_list.count()) and [tab.oneway_list.item(i).text() for i in range(tab.oneway_list.count())]
      == ["core Gi1 → access"], [tab.oneway_list.item(i).text() for i in range(tab.oneway_list.count())])
check("the others are counted apart", "2 to devices Toner can't ask" in tab.changes_line.text(), tab.changes_line.text())
tile = tab.l2.boxes[box]
check("the tile says who made it, with its address under it", (tile.caption, tile.sub) == ("Example Networks Shanghai device", box), (tile.caption, tile.sub))
tab.select(box, "l2")
card = [tab.l2.card.grid.itemAt(i).widget().text() for i in range(tab.l2.card.grid.count())]
check("its card has every address and the maker", tab.l2.card.title.text() == "Example Networks Shanghai device" and f"{box}, 02:aa:11:00:00:ef" in card and "Example Networks Shanghai" in card, card)
style = {(e.link["a"], e.link["b"]): (e._pen().style(), e._pen().color().name().upper()) for e in tab.l2.lines}
from PySide6.QtCore import Qt
check("one-way is dashed amber, wireless dotted blue, a neighbour that can't be asked dashed in the colour of any link", style[("core", "access")] == (Qt.PenStyle.DashLine, U.ONE_WAY)
      and style[("Garage AP", "Office AP")] == (Qt.PenStyle.DotLine, U.WIRELESS) and style[("gw", box)] == (Qt.PenStyle.DashLine, style[("gw", "Switch")][1]), style)
keys = [tab.l2.legend_lay.itemAt(i).widget().text() for i in range(tab.l2.legend_lay.count())]
check("the legend has wireless when the map does", "Wireless" in keys, keys)
seen = {r[4]: (r[1], r[7]) for r in tab._table_rows()}
check("the Links table tells the two apart, and says wireless", seen["access"] == ("one-way", "") and seen["VMware device 00:50:56:00:00:01"][0] == "one end" and seen["Office AP"][1] == "wireless", seen)
count = lambda f: (tab.links_filter.set(f), tab._fill_table(), tab.table.rowCount())[2]
check("One-way shows the first, One end both", (count("oneway"), count("one")) == (1, 4), (count("oneway"), count("one")))

tab._legends()
keys = [k for k in tab.l2.legend.findChildren(U.LegendKey) if k.isVisible()]
check("a legend made again leaves none of the old entries behind", len(keys) == tab.l2.legend_lay.count(), [k.text() for k in keys])
topology.remember(rows)
tab.reset_view()
app.processEvents()
check("with nothing one-way there is no empty list", tab.oneway_list.count() == 0 and tab.oneway_list.isHidden(), tab.oneway_list.count())

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
