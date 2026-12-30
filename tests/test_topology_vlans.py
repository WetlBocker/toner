# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# VLANs on the topology map (ui/topology.py): links in their VLAN's colour, one VLAN lit up, and links whose two ends do not match.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import csv, os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topovlans%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopovlans%d" % int(time.time()))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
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
from core import macs, topoexport, topology, vlans
def dev(name, host, vendor="cisco"):
    db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""))
M = lambda n: f"aa:00:00:00:00:{n:02x}"
for i, n in enumerate(("core", "sw1", "sw2", "sw3", "sw4")): dev(n, f"192.0.2.{i + 1}")
dev("pve", "192.0.2.20", "proxmox")
def nb(d, p, name, rp, **k): return {"device": d, "from": d, "protocol": "CDP", "local_port": p, "remote_name": name, "remote_port": rp, "remote_desc": "", "remote_addr": "", **k}
def two(a, ap, b, bp, **k): return [nb(a, ap, b, bp, **k), nb(b, bp, a, ap, **k)]
PHONE = dict(remote_desc="Cisco IP Phone 8841", remote_native="10")
L2 = [*two("core", "Gi1/0/1", "sw1", "Gi1/0/1"), *two("core", "Gi1/0/2", "sw2", "Gi1/0/1", local_channel="Po1"), *two("core", "Gi1/0/3", "sw2", "Gi1/0/2", local_channel="Po1"), *two("core", "Gi1/0/4", "sw3", "Gi1/0/1"), *two("core", "Gi1/0/5", "sw4", "Gi1/0/1"),
      nb("sw1", "Gi1/0/11", "phone1", "Port 1", **PHONE), nb("sw1", "Gi1/0/12", "phone2", "Port 1", **PHONE)]
T, A = vlans.trunk, vlans.access
NAMES = {"1": "", "10": "Users", "20": "Voice", "30": "Servers"}
V = [vlans.row([T("Gi1/0/1", "99", "10,20,30"), T("Po1", "1", "10,20"), vlans.port("Gi1/0/2", member="Po1"), vlans.port("Gi1/0/3", member="Po1"), A("Gi1/0/4", "30")], NAMES, device="core"),
     vlans.row([T("Gi1/0/1", "1", "10,20"), A("Gi1/0/11", "10"), A("Gi1/0/12", "20"), A("Gi1/0/20", "20")], NAMES, device="sw1"),
     vlans.row([T("Po1", "1", "10,20"), vlans.port("Gi1/0/1", member="Po1"), vlans.port("Gi1/0/2", member="Po1")], NAMES, device="sw2"), vlans.row([A("Gi1/0/1", "30")], NAMES, device="sw3"), vlans.row(error="login failed", device="sw4"),
     vlans.row([T("eno1", "", "20,30")], {"30": "guests"}, uses=True, device="pve")]
MACS = [{"device": "sw1", **macs.table([(M(5), "Gi1/0/20")], arp={M(5): "192.0.2.20"})}]
L3 = [{**r, "from": r["device"]} for r in V + macs.place(L2, MACS)]
db.set_setting("topology_macs", True)
from PySide6.QtWidgets import QApplication, QLabel
app = QApplication([])
from ui import status as st, topology as U
tab = U.TopologyTab(); tab.resize(1500, 1000); tab.show()
def pump():
    for _ in range(10): app.processEvents()
pump()
view = tab.l2
print("== before there are any")
check("no VLANs were read: there is nothing to choose, and it says how to get them", not tab.vlan_pick.isEnabled() and "Discover" in tab.vlan_pick.toolTip(), tab.vlan_pick.toolTip())
topology.remember(L2, L3); tab._load(); pump()
line = lambda a, b: next(e for e in view.lines if {e.a.name, e.b.name} == {a, b})
colour = lambda a, b: line(a, b)._pen().color().name()
legend = lambda: {view.legend_lay.itemAt(i).widget().text(): view.legend_lay.itemAt(i).widget() for i in range(view.legend_lay.count())}
card = lambda: "\n".join(x.text() for x in view.card.findChildren(QLabel) if x.isVisibleTo(view.card))
def pick(key): tab.vlan_pick.setCurrentIndex(tab.vlan_pick.findData(key)); pump()

print("== links that do not match")
bad_ones = {frozenset((e.a.name, e.b.name)) for e in view.lines if e.flag}
group = next(n for n in view.boxes if "»" in n)
check("each has a mark on its line, whether or not VLANs are shown; a phone's in the tile of its group, a Proxmox seen by its MAC address", bad_ones == {frozenset(("core", "sw1")), frozenset(("sw1", group)), frozenset(("sw1", "pve"))}, bad_ones)
e = line("core", "sw1")
check("...on the line itself, not at a label", e.boundingRect().contains(e.flag) and not any(box.contains(e.flag) for _t, box in e.labels), (e.flag, e.labels))
check("the Checks list them, with what is wrong", sorted(tab.vlan_list.item(i).text() for i in range(tab.vlan_list.count()))[0].startswith("core ⇄ sw1: native VLAN 99 on core, 1 on sw1") and tab.vlan_list.count() == 3 and tab.vlan_list.isVisibleTo(tab), [tab.vlan_list.item(i).text() for i in range(tab.vlan_list.count())])
check("...how many, and which device's VLANs could not be read", "3 links" in tab.vlan_line.text() and "sw4 (login failed)" in tab.vlan_line.text(), tab.vlan_line.text())
check("the legend has the mark", "VLANs don't match" in legend(), list(legend()))
it = next(tab.vlan_list.item(i) for i in range(tab.vlan_list.count()) if tab.vlan_list.item(i).text().startswith("core"))
tab.tab_l3.setChecked(True); tab.vlan_list.itemClicked.emit(it); pump()
check("a click on one opens its card on the Layer 2 map", tab.tab_l2.isChecked() and view.card.isVisibleTo(view) and "core  ⇄  sw1" in card(), card())
check("the card has each end's trunk, its native VLAN and its VLANs by name, and what does not match", "core: Trunk, native 99, VLANs 10 Users, 20 Voice, 30 Servers" in card() and "sw1: Trunk, native 1, VLANs 10 Users, 20 Voice" in card()
      and "VLAN 30 allowed on core, not allowed on sw1" in card(), card())
check("the tooltip too", "native VLAN 99 on core, 1 on sw1" in e.toolTip() and "Trunk, native 99" in e.toolTip(), e.toolTip())
tab.select_link(line("core", "sw2").link, "l2"); pump()
check("two ends that are the same are said once; a Port-Channel's card has them too", card().count("Trunk, native 1") == 1 and "Both ends: Trunk" in card() and "Gi1/0/2" in card() and "Doesn't match" not in card(), card())
tab.select_link(line("core", "sw4").link, "l2"); pump()
check("...with one end read, that one", "core" in card() and "VLANs" not in card(), card())
tab.select("sw4", "l2"); pump(); four = card()
tab.select("sw1", "l2"); pump()
check("a device's card: the VLANs it has, or why they were not read", "10 Users, 20 Voice, 30 Servers" in card() and "login failed" in four, (card(), four))

tab.vlan_list.itemClicked.emit(tab.vlan_list.item(0)); pump()
check("the card that a click opens is of the link that is drawn, so Live keeps it up to date", any(tab.card_link[0] is e.link for e in view.lines))

print("== in colours")
check("as at first the lines are as always", tab.vlan_pick.currentData() is None and colour("core", "sw3") == colour("core", "sw4"))
check("the choice has the VLANs that there are, by name", [tab.vlan_pick.itemText(i) for i in range(tab.vlan_pick.count())] == ["Not shown", "Each in its colour", "1", "10 Users", "20 Voice", "30 Servers", "99"], [tab.vlan_pick.itemText(i) for i in range(tab.vlan_pick.count())])
quiet = colour("core", "sw4"); pick("all")
P = U.VLAN_COLOURS[st.dark()]
check("an access link has its VLAN's colour", colour("core", "sw3") in P and colour("sw1", "pve") not in P and colour("core", "sw3") == tab.vlan_colours["30"], (colour("core", "sw3"), tab.vlan_colours))
check("a trunk is thick and has none of them; one that was not read is thin and faint", colour("core", "sw1") not in P and line("core", "sw1")._pen().widthF() >= 3 and line("core", "sw4")._pen().widthF() < 2 and line("core", "sw4")._pen().color().alphaF() < 0.6)
check("the number is at the port, so no one has to go by the colour", any("30" in t for t in line("core", "sw3").texts()) and not any("30" in t for t in line("core", "sw1").texts()), line("core", "sw3").texts())
names = list(legend())
check("the legend says what is what", "VLAN 30 Servers" in names and "Trunk" in names and "VLANs not read" in names and "Link" not in names, names)
check("a colour belongs to the VLAN: a filter does not hand it to another", (lambda was: (tab.endpoints.set("hide"), tab.redraw(), pump(), tab.vlan_colours == was)[-1])(dict(tab.vlan_colours)), tab.vlan_colours)
tab.endpoints.set("each"); tab.redraw(); pump()
check("each phone in the VLAN of its port", colour("sw1", "phone1") == tab.vlan_colours["10"] and colour("sw1", "phone2") == tab.vlan_colours["20"])
tab.endpoints.set("group"); tab.redraw(); pump()
tiles, links = tab.diagram(view)
out = next(l for l in links if {l["a"], l["b"]} == {"core", "sw3"})
check("saved as a diagram it is as on the screen", out["colour"] == tab.vlan_colours["30"], out)
wrong = next(l for l in links if {l["a"], l["b"]} == {"core", "sw1"})
check("...with the mark of a mismatch, in draw.io and Visio", [m[0] for m in wrong["marks"]][-1] == "!" and topoexport.drawio_xml("Layer 2", tiles, links).count('value="!"') == 3 and topoexport.vsdx_bytes("Layer 2", tiles, links)[:2] == b"PK", wrong["marks"])
many = [str(v) for v in range(100, 112)]
check("more VLANs than colours: the first have them, the rest are one grey", len(set(U.colours_of(many).values())) == len(P) == 7 and list(U.colours_of(many))[:2] == ["100", "101"], U.colours_of(many))

print("== one VLAN")
pick("20")
lit = {frozenset((e.a.name, e.b.name)) for e in view.lines if e._pen().color().alphaF() > 0.9}
check("only the links that carry it: tagged on trunks, untagged on its access ports; a phone's in its group", lit == {frozenset(("core", "sw2")), frozenset(("core", "sw1")), frozenset(("sw1", group)), frozenset(("sw1", "pve"))}, lit)
check("tagged and untagged look different", line("core", "sw2")._pen().widthF() > line("sw1", group)._pen().widthF() and {"VLAN 20 Voice, tagged", "VLAN 20 Voice, untagged"} <= set(legend()), list(legend()))
check("the devices without it fade", view.boxes["sw3"].opacity() < 0.5 and view.boxes["sw2"].opacity() == 1.0 and view.boxes["sw1"].opacity() == 1.0)
tab.find.setText("sw3"); pump(); tab.find.setText(""); pump()
check("...and still do after a search", view.boxes["sw3"].opacity() < 0.5 and view.boxes["sw2"].opacity() == 1.0)
pick("30")
check("one that a trunk has at one end only does not get through", line("core", "sw1")._pen().color().alphaF() < 0.6 and line("core", "sw3")._pen().color().alphaF() > 0.9)
tab._ask_live = lambda: None                                          # nothing here to ask
tab.live.setChecked(True); pump()
check("Live has its own colours: it takes the VLANs' place", tab.vlan_pick.currentData() is None and view.boxes["sw2"].opacity() == 1.0)
pick("all")
check("...and they take its", not tab.live.isChecked() and colour("core", "sw3") in P)
topology.remember(L2, [{**r, "names": {k: v for k, v in r["names"].items() if k != "99"}} if r["kind"] == "vlans" else r for r in L3]); pick("30"); tab._load(); pump()
check("a new discovery keeps the choice", tab.vlan_pick.currentData() == "30" and line("core", "sw3")._pen().color().alphaF() > 0.9)
pick(None)

print("== in the Links table")
rows = {(r[2], r[4]): dict(zip(U.LINK_COLS, r)) for r in tab._table_rows()}
r = rows.get(("core", "sw1")) or rows.get(("sw1", "core"))
check("each end's VLANs and what does not match", {r["VLANs A"], r["VLANs B"]} == {"Trunk, native 99, VLANs 10, 20, 30", "Trunk, native 1, VLANs 10, 20"} and "native VLAN 99 on core" in r["VLAN mismatch"], r)
check("every line has every column", {len(r) for r in tab._table_rows()} == {len(U.LINK_COLS)})
tab.links_filter.set("vlans"); tab._fill_table(); pump()
check("and only those that do not match", tab.table.rowCount() == 2 and tab.links_count.text().startswith("2 of"), tab.links_count.text())
path = os.path.join(SP, "links.csv"); U.QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (path, "")); tab.download_csv()
check("the CSV has them", "VLAN mismatch" in next(csv.reader(open(path, encoding="utf-8-sig"))))

print("== another organization")
tab.rows = []; tab.reset_view(); pump()
topology.remember([], []); tab._load(); pump()
check("no VLANs, nothing to choose", not tab.vlan_pick.isEnabled() and not tab.vlan_list.isVisibleTo(tab) and not tab.vlan_line.text(), tab.vlan_line.text())
check("Live does not ask a Proxmox: it has no ports of its own to read", all(d["key"] != "pve" for d in topology.devices(hosts=False)))
print(f"\n{ok} passed, {bad} failed")
raise SystemExit(1 if bad else 0)
