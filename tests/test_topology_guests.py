# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Virtual machines under their host and Wi-Fi clients under their access point, on the topology page (ui/topology.py, core/guests.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import csv, os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topoguests%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopoguests%d" % int(time.time()))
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
from core import guests, macs, topoexport, topology, vlans
def dev(name, host, vendor="cisco"):
    db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""))
M = lambda n: f"aa:00:00:00:00:{n:02x}"
dev("core", "192.0.2.1"); dev("sw1", "192.0.2.2"); dev("pve", "192.0.2.20", "proxmox"); dev("web", "192.0.2.80", "windows")
def nb(d, p, name, rp, **k): return {"device": d, "from": d, "protocol": "LLDP", "local_port": p, "remote_name": name, "remote_port": rp, "remote_desc": "", "remote_addr": "", **k}
AP = dict(remote_caps="WLAN Access Point")
L2 = [nb("core", "Gi1/0/1", "sw1", "Gi1/0/1"), nb("sw1", "Gi1/0/1", "core", "Gi1/0/1"), nb("sw1", "Gi1/0/11", "lobby-ap", "eth0", **AP), nb("sw1", "Gi1/0/12", "hall-ap", "eth0", **AP), nb("sw1", "Gi1/0/13", "yard-ap", "eth0", **AP)]
G = guests.guest
HELD = [guests.row("pve", "vm", [G("web", [M(1)], "192.0.2.80", "10", port="vmbr0"), G("dns", [M(2)], "192.0.2.81", "20", on=False, port="vmbr0"), G("mail", [M(3)], "192.0.2.82", "20", port="vmbr0"), G("cache", [M(4)], "", "10", what="container", port="vmbr0"), G("bare")]),
        guests.row("lobby-ap", "wifi", [G("Reception tablet", [M(32)], "192.0.2.132", "30", what="client"), G("", [M(33)], "192.0.2.133", "30", what="client")], group="Guest"), guests.row("lobby-ap", "wifi", [G("scanner", [M(34)], "192.0.2.134", "10", what="client")], group="Office"),
        {**guests.row("hall-ap", "wifi", [], error="HTTP 403")}]
V = [vlans.row([vlans.trunk("Gi1/0/20", "1", "10,20")], {"10": "Users", "20": "Servers", "30": "Guests"}, device="sw1"), vlans.row([vlans.trunk("eno1", "", "10,20")], uses=True, device="pve")]
T = [{"device": "sw1", **macs.table([(M(n), "Gi1/0/20") for n in (1, 2, 3, 4)], arp={M(33): "192.0.2.133", M(77): "192.0.2.177"}, on={M(33): "Vlan30", M(77): "Vlan30"})}]
L3 = [{**r, "from": r["device"]} for r in HELD + V + macs.place(L2, T, HELD)]
from PySide6.QtWidgets import QApplication, QLabel, QPushButton
app = QApplication([])
from ui import topology as U
tab = U.TopologyTab(); tab.resize(1500, 1000); tab.show()
def pump():
    for _ in range(10): app.processEvents()
pump()
view = tab.l2
check("virtual machines are shown from the start; Wi-Fi clients are many, and are asked for", tab.show_vms.isChecked() and not tab.show_wifi.isChecked())
topology.remember(L2, L3); tab._load(); pump()
under = lambda host: {e.b.name: e for e in view.lines if e.a.name == host and e.link.get("guest")}
cap = lambda n: view.boxes[n].caption
card = lambda: "\n".join(x.text() for x in view.card.findChildren(QLabel) if x.isVisibleTo(view.card))
legend = lambda: [view.legend_lay.itemAt(i).widget().text() for i in range(view.legend_lay.count())]
rows = lambda **k: [r for r in tab._table_rows() if all(r[U.LINK_COLS.index(c.replace("_", " "))] == v for c, v in k.items())]

print("== virtual machines under their host")
u = under("pve"); group = next(n for n in u if "»" in n)
check("the one in the inventory is itself, the rest one tile with what they are and their VLANs", set(u) == {"web", group} and cap(group) == "3 VMs, 1 container" and view.boxes[group].sub == "VLANs 10, 20", (list(u), cap(group), view.boxes[group].sub))
check("access points are still one tile while Wi-Fi clients are not shown", any("access points" in n for n in view.boxes) and not under("lobby-ap"))
check("the tiles say what they are, and the legend has them", view.boxes[group].role == "vm" and view.boxes["web"].role == "server" and "Virtual machine" in legend() and "Wi-Fi client" not in legend(), legend())
check("the line under the map counts them", "5 virtual machines on 1 host" in tab.changes_line.text() and "Wi-Fi" not in tab.changes_line.text(), tab.changes_line.text())
check("they are no links of the network", tab.stat_links[1].text().startswith("2 +"), tab.stat_links[1].text())
tab.select(group, "l2"); said = card()
check("the card of the tile lists them: address, VLAN, off", "mail 192.0.2.82, VLAN 20" in said and "dns 192.0.2.81, VLAN 20, off" in said and "Virtual machines on pve" in said and "MAC address" not in said, said)
buttons = lambda: {b.text(): b for b in view.card.findChildren(QPushButton) if b.isVisibleTo(view.card)}
check("...and can unfold", "Unfold" in buttons(), list(buttons()))
tab.select("pve", "l2"); check("the host's card counts them", "4 VMs, 1 container, 1 off" in card(), card())
tab.select_link(u["web"].link, "l2"); check("the line's card", "Runs on this host" in card() and "vmbr0" in card() and "10 Users" in card(), card())
check("...and its tip", "runs on this host" in U.link_tip(u["web"].link, "l2", tab.drawn["l2"][0]))
tab.find.setText("mail"); pump(); check("the search finds one inside its tile", view.boxes[group].opacity() == 1 and view.boxes["core"].opacity() < 1); tab.find.setText(""); pump()

print("== each, hidden, unticked")
tab.endpoints.set("each"); pump()
u = under("pve"); check("each has a tile: its name, its address and VLAN, whether it is off", {cap(n): view.boxes[n].sub for n in u} == {"web": "192.0.2.80, VLAN 10", "dns": "192.0.2.81, VLAN 20, off", "mail": "192.0.2.82, VLAN 20", "cache": "VLAN 10", "bare": ""}, {cap(n): view.boxes[n].sub for n in u})
tab.select(M(3), "l2"); said = card(); check("...and a card", "mail" in said and "Virtual machine" in said and "192.0.2.82" in said and M(3) in said and "VLAN" in said, said)
check("...from where it can go into the inventory by its name", any(b.text() == "Add to inventory..." for b in view.card.findChildren(QPushButton) if b.isVisibleTo(view.card)))
got = []; tab.add_device.connect(got.append); tab._add(M(3)); check("by its name and address", got and got[0]["name"] == "mail" and got[0]["host"] == "192.0.2.82", got)
tab.endpoints.set("hide"); pump(); check("hidden endpoints: only the one in the inventory", set(under("pve")) == {"web"}, list(under("pve")))
tab.endpoints.set("group"); tab.show_vms.click(); pump(); check("unticked: none", not under("pve") and db.get_setting("topology_vms") is False and "virtual" not in tab.changes_line.text())
tab.show_vms.click(); pump()

print("== by MAC address")
tab.show_macs.setChecked(True); db.set_setting("topology_macs", True); tab.redraw(); pump()
port = [e.link for e in view.lines if e.link.get("mac")]
check("the switch's port leads to the host, not to '4 devices on Gi1/0/20'", [(l["a"], l["a_port"], l["b"]) for l in port] == [("sw1", "Gi1/0/20", "pve")] and under("pve"), port)
check("an address that only the ARP table has is listed", rows(Seen_from="by ARP") and {r[5] for r in rows(Seen_from="by ARP")} == {"192.0.2.133", "192.0.2.177"}, rows(Seen_from="by ARP"))

print("== Wi-Fi clients under their access point")
tab.show_wifi.click(); pump()
u = under("lobby-ap"); group = next(iter(n for n in u if "»" in n))
check("the access point is a tile of its own, with one for each Wi-Fi name; a client alone is itself", {cap(n) for n in u} == {"2 on Guest", "scanner"} and db.get_setting("topology_wifi") is True, {cap(n) for n in u})
check("...the others are still one tile", any(n.endswith("2 access points") for n in view.boxes), list(view.boxes))
check("a dotted line, as other Wi-Fi", u[group]._pen().color().name().upper() == U.WIRELESS.upper() and "Wi-Fi client" in legend() and "Wireless" in legend(), legend())
check("counted", "3 Wi-Fi clients on 1 access point" in tab.changes_line.text(), tab.changes_line.text())
tab.select(group, "l2"); said = card(); check("the card of a Wi-Fi name", "2 on Guest" in said and "Reception tablet 192.0.2.132, VLAN 30" in said and f"192.0.2.133 {M(33)}, VLAN 30" in said and "Wi-Fi clients on lobby-ap" in said, said)
tab.select("lobby-ap", "l2"); check("the access point's card", "2 on Guest, 1 on Office" in card(), card())
tab.select_link(u[group].link, "l2"); check("the line's card", "On Wi-Fi" in card() and "Guest" in card(), card())
check("one that is shown here is not listed again as known by ARP only", {r[5] for r in rows(Seen_from="by ARP")} == {"192.0.2.177"}, rows(Seen_from="by ARP"))
t = rows(Seen_from="on Wi-Fi"); check("the Links table has each, with its Wi-Fi name and VLAN", sorted((r[2], r[3], r[4], r[5], r[8], r[11]) for r in t) == sorted([("lobby-ap", "Guest", f"Reception tablet {M(32)}", "192.0.2.132", "wireless", "VLAN 30"), ("lobby-ap", "Guest", M(33), "192.0.2.133", "wireless", "VLAN 30"), ("lobby-ap", "Office", f"scanner {M(34)}", "192.0.2.134", "wireless", "VLAN 10")]), t)
t = rows(Seen_from="by its host"); check("...the virtual machines too", sorted((r[2], r[3], r[4], r[5], r[8], r[11]) for r in t) == [("pve", "", "bare", "", "", ""), ("pve", "vmbr0", f"cache {M(4)}", "", "", "VLAN 10"), ("pve", "vmbr0", f"dns {M(2)}", "192.0.2.81", "off", "VLAN 20"), ("pve", "vmbr0", f"mail {M(3)}", "192.0.2.82", "", "VLAN 20"), ("pve", "vmbr0", "web", "192.0.2.80", "", "VLAN 10")], t)
was = int(tab.tab_links.text().split()[-1]), len(tab._table_rows()); tab.show_vms.click(); tab.show_wifi.click(); pump(); now = int(tab.tab_links.text().split()[-1]), len(tab._table_rows()); tab.show_vms.click(); tab.show_wifi.click(); pump()
check("the count on the tab goes with the table's", was[0] - now[0] == was[1] - now[1] == 8, (was, now))
tab.endpoints.set("each"); pump(); tab.select("hall-ap", "l2"); check("why there are none is on the card", "HTTP 403" in card(), card()); tab.endpoints.set("group"); pump()

line = lambda a, n: next(e for e in view.lines if e.a.name == a and e.b.name == n)
check("the network keeps its shape: the switches are on top, what hangs on an access point below it", view.boxes["sw1"].pos().y() < view.boxes["lobby-ap"].pos().y() < view.boxes[group].pos().y(), {n: b.pos().y() for n, b in view.boxes.items()})
check("the line to a client alone says its Wi-Fi name as it is written; a group's tile does already", line("lobby-ap", M(34)).texts() == ("Office", "") and line("lobby-ap", group).texts() == ("", ""), line("lobby-ap", M(34)).texts())
check("each kind has its own sign", len({bytes(str([(p.x, p.y) for p in (U._glyph(r).elementAt(i) for i in range(U._glyph(r).elementCount()))]), "ascii") for r in ("vm", "client", "server", "unknown")}) == 4)

print("== one group unfolded, and folded again from the map")
drawn = lambda: {cap(n) for n in view.boxes}
of = lambda text: next(n for n in view.boxes if cap(n) == text)
menu = lambda n: {label: fn for label, fn in tab.node_actions(n)}
FOLDED = drawn()
check("each of three kinds is one tile", {"3 VMs, 1 container", "2 on Guest", "2 access points"} <= FOLDED, FOLDED)
tab.select(of("3 VMs, 1 container"), "l2"); buttons()["Unfold"].click(); pump()
check("Unfold draws this host's machines, and nothing else changes", drawn() == FOLDED - {"3 VMs, 1 container"} | {"dns", "mail", "cache", "bare"} and tab.endpoints.value() == "group", drawn())
check("the host's card is up, with the way back", view.card.title.text() == "pve" and "Fold 3 VMs, 1 container" in buttons() and view.boxes["pve"].isSelected(), list(buttons()))
tab.redraw(); pump(); check("it stays so when the map is drawn again", "mail" in drawn() and "2 on Guest" in drawn())
tab.select("pve", "l2"); buttons()["Fold 3 VMs, 1 container"].click(); pump()
check("folded again, with the card of its tile up", drawn() == FOLDED and "Virtual machines on pve" in card() and "Unfold" in buttons(), drawn())
tab._open(of("2 on Guest")); pump(); check("a double click unfolds too: this Wi-Fi name only", drawn() == FOLDED - {"2 on Guest"} | {"Reception tablet", cap(M(33))}, drawn())
check("one of them has the way back, on its card and its right-click; a client alone, or another host, has none", "Fold 2 on Guest" in menu(M(32)) and "Fold 2 on Guest" in menu("lobby-ap") and not any(x.startswith("Fold ") for n in (M(34), "pve", "sw1") for x in menu(n)), list(menu(M(32))))
tab.select(M(32), "l2"); check("...the card", "Fold 2 on Guest" in buttons(), list(buttons())); menu(M(32))["Fold 2 on Guest"](); pump(); check("...folds them", drawn() == FOLDED, drawn())
menu(of("2 access points"))["Unfold"](); pump(); check("a switch's endpoints likewise", drawn() == FOLDED - {"2 access points"} | {"hall-ap", "yard-ap"}, drawn())
menu("hall-ap")["Fold 2 access points"](); pump(); check("...and back", drawn() == FOLDED, drawn())
tab.endpoints.set("each"); pump(); every = drawn(); menu("pve")["Fold 3 VMs, 1 container"](); pump()
check("while Endpoints is on Each, one can be folded by itself", drawn() == every - {"dns", "mail", "cache", "bare"} | {"3 VMs, 1 container"} and tab.endpoints.value() == "each", drawn())
menu(of("3 VMs, 1 container"))["Unfold"](); pump(); check("...and unfolded", drawn() == every, drawn())
menu("pve")["Fold 3 VMs, 1 container"](); tab.endpoints.set("group"); pump(); check("the switch goes for all of them again", drawn() == FOLDED, drawn())
menu(of("2 on Guest"))["Unfold"](); tab.endpoints.buttons["group"].click(); pump(); check("...also a click on the choice it is on", drawn() == FOLDED, drawn())
menu(of("2 on Guest"))["Unfold"](); tab.reset_view(); pump(); check("another organization starts with none unfolded", drawn() == FOLDED, drawn())
many = guests.row("lobby-ap", "wifi", [G(f"c{i:03}", [f"aa:00:00:00:01:{i % 256:02x}" if i < 256 else f"aa:00:00:00:02:{i % 256:02x}"], what="client") for i in range(guests.KEEP + 4)], group="Hall")
rest = {}; new, _l = guests.draw([{**many, "guests": [{**g, "is": ""} for g in many["guests"]]}], {"lobby-ap": {}}, "group", but={("lobby-ap", "wifi", "Hall")}, opened=rest)
left = next(n for n, info in new.items() if info.get("group")); check("of more than are kept by name, the tile of the others can fold them all", new[left]["many"] == "4 more" and left in rest["lobby-ap", "wifi", "Hall"][1] and rest["lobby-ap", "wifi", "Hall"][0] == "260 on Hall", (new[left], list(rest)))

print("== VLANs, exports, one end")
tab.vlan_pick.setCurrentIndex(tab.vlan_pick.findData("20")); pump()
g = next(e for n, e in under("pve").items() if "»" in n)
check("a chosen VLAN goes on to the machines that are in it", vlans.has(g.link, "20") and g._pen().color().name().upper() == U.VLAN_COLOURS[U.st.dark()][0].upper(), g._pen().color().name())
check("...and dims the ones that are not", under("pve")["web"].b.opacity() < 1 and g.b.opacity() == 1)
tab.vlan_pick.setCurrentIndex(0); pump()
tiles, links = tab.diagram(view); xml = topoexport.drawio_xml("x", tiles, links)
check("Draw.io has them", "3 VMs, 1 container" in xml and "2 on Guest" in xml)
tab.seen.set("both"); pump(); check("links confirmed from both ends: these are not", not under("pve")); tab.seen.set("all"); pump()
from core import toprates
live = toprates.Readings(); live.now["pve"] = {"up": True, "ports": {"vmbr0": {"up": True, "in": 1.0, "out": 1.0, "speed": 1e9, "new": 0}}}
check("the traffic of a host's bridge is not each machine's", live.link(under("pve")["web"].link) is None)
topology.remember(L2, [r for r in L3 if r["kind"] != "guests"]); tab._load(); pump()
check("a virtual machine that is gone is no alarm: no link is new or gone", not any(e.link["change"] for e in view.lines) and "gone" not in tab.changes_line.text().replace("0 gone", ""), tab.changes_line.text())
db.set_setting("topology_wifi", True); tab.refresh(); check("the boxes come back as they were left", tab.show_wifi.isChecked() and tab.show_vms.isChecked())

print("== a virtual machine heard on the port of its host")
dev("esx", "192.0.2.50", "esxi"); dev("fw", "192.0.2.254", "fortinet")
VM = "00:50:56:98:00:01"
HEARD = [nb("sw1", "Port 27", VM, "wan", remote_chassis=VM, remote_maker="VMware"), nb("fw", "port2", "00:50:56:98:00:02", "eth1")]
ON = [{**guests.row("ESX.example.com", "vm", [G("FortG", [VM], "192.0.2.254", port="VM Network"), G("other", ["00:50:56:98:00:02"], port="VM Network")]), "from": "vc"}]
got = guests.on_host(L2 + HEARD, ON)
check("the switch's port leads to the host, by its name in the inventory, and says no port of it", (got[-2]["device"], got[-2]["local_port"], got[-2]["remote_name"], got[-2]["remote_port"]) == ("sw1", "Port 27", "esx", ""), got[-2])
check("one that another machine on the host hears, and the other neighbours, are left as they were", got[:-2] == L2 and got[-1] == HEARD[1], got[-1])
twice = ON + [guests.row("pve", "vm", [G("copy", [VM])])]
check("an address on two hosts names neither, and without a host's machines nothing changes", guests.on_host(HEARD, twice) == HEARD and guests.on_host(HEARD, []) == HEARD)
topology.remember(L2 + HEARD[:1], ON); topology.remember(L2 + HEARD[:1], ON); tab._load(); pump()
port = [(e.a.name, e.b.name, e.link["a_port"], e.link.get("oneway"), e.link["change"]) for e in view.lines if "esx" in (e.a.name, e.b.name) and not e.link.get("guest")]
check("on the map: a cable from the switch to the host, no alarm, and no 'VMware device'", port == [("sw1", "esx", "Port 27", False, "")] and VM not in view.boxes, (port, list(view.boxes)))
check("...with the machine under its host", "fw" in under("esx"), list(under("esx")))

print("== a device that is in the inventory by its hostname")
dev("vcsa", "vcsa.example.com", "vmware")
VC = [guests.row("esx", "vm", [G("VCSA 8", [M(90)], "192.0.2.55", port="VM Network")])]
DNS = {"vcsa.example.com": "192.0.2.55"}
def lookup(name):
    if name in DNS: return DNS[name]
    raise OSError("no such name")
topology.socket.gethostbyname = lookup
who = lambda: [g["is"] for r in guests.find(VC, {}, [], []) for g in r["guests"]]
check("before its name was looked up, only its name can tell", who() == [""], who())
topology.discover = lambda d, tables=False: ([], VC)
topology.collect([{"name": "vcsa", "key": "vcsa"}], tables=False)
check("a discovery looks the name up: the machine at that address is the device", who() == ["vcsa"], who())
DNS.clear(); topology.collect([], tables=False)
check("with DNS away the address it had stands", who() == ["vcsa"], who())
seen = macs.place([], [{"device": "sw1", **macs.table([(M(90), "Gi1/0/9")], arp={M(90): "192.0.2.55"})}])
check("...a switch that sees it by MAC address knows it too", [x["is"] for r in seen for x in r["seen"]] == ["vcsa"], seen)
_n, l3links = topology.build_l3([{"device": "core", "protocol": "BGP", "neighbor": "192.0.2.55", "up": True}])
check("...and a routing neighbour at that address", [l["b"] for l in l3links] == ["vcsa"], l3links)
topology.remember(L2, VC); tab._load(); pump()
check("on the map: the device itself under its host, and no second tile", "vcsa" in under("esx") and M(90) not in view.boxes, list(view.boxes))
db.save_device({**next(d for d in db.list_devices() if d["key"] == "vcsa"), "host": "192.0.2.56"}); topology.look_up(db.list_devices())
check("one that got an address for its Host is at that one, and the name is let go", who() == [""] and db.get_setting("topology_addresses") == {}, (who(), db.get_setting("topology_addresses")))
check("a name behind a jump host is not this computer's to look up", topology._named({"host": "x.example.com", "jump": '{"device": "j"}'}) == "" and topology._named({"host": "X.example.com", "jump": "{}"}) == "x.example.com" and topology._named({"host": "2001:db8::1"}) == "")

print(f"\n{ok} passed, {bad} failed")
raise SystemExit(1 if bad else 0)
