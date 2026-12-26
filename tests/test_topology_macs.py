# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The topology's devices by MAC address (core/macs.py): the switches' address tables, which port each device is behind, and the map.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import json, os, sys, threading, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topomacs%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopomacs%d" % int(time.time()))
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
from core import macs, snmp, topology
M = lambda n: f"aa:00:00:00:{n >> 8:02x}:{n & 255:02x}"
def dev(name, host, vendor="cisco", **kw): db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None, **kw))

print("== the tables of the show commands")
IOS = """          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 All    0100.0ccc.cccc    STATIC      CPU
  10    aa00.0000.0001    DYNAMIC     Gi1/0/5
  10    0000.0c07.ac0a    DYNAMIC     Gi1/0/6
  10    aa00.0000.0009    STATIC      Vl10
  20    aa00.0000.0002    DYNAMIC     Po10
Total Mac Addresses for this criterion: 5
"""
check("Cisco IOS: devices on ports; not the CPU's, a group's, a shared router address or the switch's own VLAN", macs.parse_table("cisco_ios", IOS) == [(M(1), "Gi1/0/5"), (M(2), "Po10")], macs.parse_table("cisco_ios", IOS))
check("a Catalyst 6500 has other columns", macs.parse_table("cisco_ios", "*  100  aa00.0000.0001   dynamic  Yes          5   Gi3/14\n") == [(M(1), "Gi3/14")])
NX = """Legend: * - primary entry, G - Gateway MAC
   VLAN     MAC Address      Type      age     Secure NTFY Ports
---------+-----------------+--------+---------+------+----+------------------
*   10     aa00.0000.0001   dynamic  0         F      F    Eth1/7
*   10     aa00.0000.0002   dynamic  0         F      F    nve1(192.0.2.9)
G    -     aa00.0000.0003   static   -         F      F    sup-eth1(R)
"""
check("NX-OS: not the tunnel between switches or the supervisor", macs.parse_table("cisco_nxos", NX) == [(M(1), "Eth1/7")], macs.parse_table("cisco_nxos", NX))
check("Arista", macs.parse_table("arista_eos", "  10    aa00.0000.0001    DYNAMIC     Et5        1       0:00:21 ago\n  10    aa00.0000.0002    DYNAMIC     Vx1        1       0:00:21 ago\n") == [(M(1), "Et5")])
check("Juniper: the port without its unit", macs.parse_table("juniper_junos", "   default             aa:00:00:00:00:01   D             -   ge-0/0/12.0            0         0\n") == [(M(1), "ge-0/0/12")])
check("AOS-CX", macs.parse_table("aruba_aoscx", "MAC Address          VLAN     Type                      Port\n--------\naa:00:00:00:00:01    10       dynamic                   1/1/3\naa:00:00:00:00:02    10       evpn                      vxlan1(192.0.2.9)\n") == [(M(1), "1/1/3")])
check("ArubaOS-Switch", macs.parse_table("aruba_osswitch", "  MAC Address       Port    VLAN\n  ----------------- ------- ----\n  aa0000-000001     A4      10\n") == [(M(1), "A4")])
check("MikroTik: not the bridge's own", macs.parse_table("mikrotik_routeros", " 0   DL  mac-address=AA:00:00:00:00:07 interface=bridge bridge=bridge\n 1   D E mac-address=AA:00:00:00:00:01 vid=1 interface=ether4 bridge=bridge on-interface=ether4\n") == [(M(1), "ether4")])
check("ARP: every form of a line with an address of each kind, and its interface", macs.parse_arp("Internet  10.20.0.7   12   aa00.0000.0001  ARPA   Vlan10\nInternet  10.20.0.8   0   Incomplete      ARPA\n 0 DC address=10.20.0.9 mac-address=AA:00:00:00:00:02 interface=bridge\naa:00:00:00:00:03 10.20.0.10   irb.0   none\n") ==
      ({M(1): "10.20.0.7", M(2): "10.20.0.9", M(3): "10.20.0.10"}, {M(1): "Vlan10", M(2): "bridge", M(3): "irb.0"}))
check("...NX-OS, Arista, AOS-CX and ArubaOS-Switch, the last without an interface's name", [macs.parse_arp(x)[1][M(1)] for x in ("10.20.0.7  00:12:30  aa00.0000.0001  Vlan10\n", "10.20.0.7  0:00:21  aa00.0000.0001  Vlan10, Ethernet5\n",
      "10.20.0.7  aa:00:00:00:00:01  vlan10  1/1/3  reachable\n", "  10.20.0.7  aa0000-000001 dynamic 4\n")] == ["Vlan10", "Vlan10", "vlan10", ""])
t = macs.fortinet({"results": [{"ip": "10.20.0.7", "mac": M(1), "interface": "lan"}, {"ip": "10.20.0.8", "mac": "00:00:00:00:00:00", "interface": "lan"}, "junk"]})[0]
check("a FortiGate's ARP table", (t["arp"], t["on"]) == ({M(1): "10.20.0.7"}, {M(1): "lan"}), t)
t = macs.panos(f"<result><entries><entry><status>i</status><ip>10.20.0.8</ip><mac>(incomplete)</mac><interface>ethernet1/1</interface></entry><entry><status>c</status><ip>10.20.0.7</ip><mac>{M(1)}</mac><ttl>9</ttl><interface>ethernet1/2</interface></entry></entries></result>")[0]
check("a Palo Alto's, where an entry without an address does not take the next one's", (t["arp"], t["on"]) == ({M(1): "10.20.0.7"}, {M(1): "ethernet1/2"}), t)
asked = []
def send(c):
    asked.append(c)
    if "arp" in c: raise ValueError("invalid input")
    return IOS
t = macs.from_cli("cisco_ios", send, {"gi1/0/1": "Po10"})
check("a switch without an ARP table still gives the other; only show commands", len(t) == 1 and len(t[0]["seen"]) == 2 and t[0]["members"] and all(c.startswith("show ") for c in asked), asked)
def no(c): raise ValueError("HTTP 500")
check("a table that can't be read says why", macs.from_cli("cisco_ios", no)[0]["error"] == "HTTP 500")
check("a platform without such a table is not asked", macs.from_cli("cisco_asa", no) == [])
check("Juniper's aggregated ports, from its LLDP table", topology.junos_members("Local Interface    Parent Interface    Chassis Id          Port info          System Name\nge-0/0/1.0         ae0.0               aa:00:00:00:00:01   ge-0/0/2           sw2\nge-0/0/3           -                   aa:00:00:00:00:02   1      sw3") == {"ge-0/0/1": "ae0"})

print("== SNMP")
N = snmp.NAMES
class Client:
    def __init__(self, cols, gets=()): self.cols, self.gets = cols, dict(gets)
    def try_column(self, root): return dict(self.cols.get(root, {}))
    def try_get(self, *oids): return {o: self.gets[o] for o in oids if o in self.gets}
    def __enter__(self): return self
    def __exit__(self, *a): pass
six = lambda n: bytes.fromhex(M(n).replace(":", ""))
idx = lambda n: ".".join(str(b) for b in six(n))
IF = {N["ifDescr"]: {"101": "GigabitEthernet1/0/1", "102": "GigabitEthernet1/0/2", "500": "Port-channel1"}, N["ifName"]: {"101": "Gi1/0/1", "102": "Gi1/0/2", "500": "Po1"}, "1.3.6.1.2.1.17.1.4.1.2": {"1": "101", "2": "102", "50": "500"}}
Q = Client({**IF, macs._FDB_Q + ".2": {f"10.{idx(1)}": "1", f"20.{idx(2)}": "2", f"10.{idx(3)}": "0", f"10.{idx(4)}": "1"}, macs._FDB_Q + ".3": {f"10.{idx(1)}": "3", f"10.{idx(4)}": "4"},
            "1.3.6.1.2.1.4.22.1.2": {"102.10.20.0.7": six(1)}, "1.3.6.1.2.1.2.2.1.6": {"101": six(90), "102": b""}, "1.2.840.10006.300.43.1.2.1.1.13": {"101": "500", "102": "0"},
            N["lldpLocPortTable"] + ".1.3": {"1": "Gi1/0/1", "2": "2"}, N["lldpLocPortTable"] + ".1.4": {"1": "Uplink", "2": "To the closet"}}, {"1.3.6.1.2.1.17.1.1.0": six(91)})
t = macs.from_snmp(Q)[0]
check("SNMP: who is on which interface; not its own addresses or a port of 0", t["seen"] == [(M(1), "Gi1/0/1"), (M(2), "Gi1/0/2")], t["seen"])
check("...its ARP table, its own addresses, the aggregated ports", (t["arp"], t["on"], t["own"], t["members"]) == ({M(1): "10.20.0.7"}, {M(1): "Gi1/0/2"}, [M(90), M(91)], {"Gi1/0/1": "Po1"}), t)
check("...and the names LLDP has for its ports", {"Uplink", "GigabitEthernet1/0/1"} <= set(t["aka"]["Gi1/0/1"]) and "To the closet" in t["aka"]["Gi1/0/2"], t["aka"])
opened = []
def in_vlan(v): opened.append(v); return Client({"1.3.6.1.2.1.17.1.4.1.2": {"2": "102"}, macs._FDB_D + ".2": {idx(5): "2"}} if v == "30" else {})
t = macs.from_snmp(Client({**IF, macs._CISCO_VLANS: {"1.1": "1", "1.30": "1", "1.1002": "1"}}), in_vlan)[0]
check("a Cisco is asked for each VLAN's own table", t["seen"] == [(M(5), "Gi1/0/2")] and opened == ["1", "30"], (t["seen"], opened))
made = []
real, snmp.Client = snmp.Client, lambda host, port, creds, **k: made.append(creds) or Client({})
macs.vlan_client("192.0.2.1", 161, snmp.Credentials(community="public"))("30"); snmp.Client = real
check("...with the community as community@vlan", made[0].community == "public@30")
check("nothing there: nothing said", macs.from_snmp(Client({})) == [])

print("== a UniFi console")
GW, SW = M(200), M(201)
UD = [{"name": "Gateway", "mac": GW, "ip": "10.20.0.1", "type": "udm", "ethernet_table": [{"mac": M(202)}], "lldp_table": [{"chassis_id": SW, "port_id": "Port 24", "local_port_idx": 9, "local_port_name": "Port 9"}]},
      {"name": "Closet", "mac": SW, "ip": "10.20.0.2", "type": "usw", "uplink": {"type": "wire", "uplink_mac": GW, "uplink_remote_port": 9}, "lldp_table": [{"chassis_id": GW, "port_id": "Port 9", "local_port_idx": 24, "local_port_name": "Port 24"}]},
      {"name": "Hall AP", "mac": M(203), "ip": "10.20.0.3", "type": "uap", "uplink": {"type": "wire", "uplink_mac": SW, "uplink_remote_port": 3}}, "junk"]
UC = [{"mac": M(1), "hostname": "printer", "ip": "10.20.0.50", "is_wired": True, "sw_mac": SW, "sw_port": 5}, {"mac": M(2), "name": "Phone", "ip": "10.20.0.51", "is_wired": False, "ap_mac": M(203)},
      *({"mac": M(10 + i), "ip": f"10.20.0.{60 + i}", "is_wired": True, "sw_mac": SW, "sw_port": 7} for i in range(8)), {"mac": M(3), "is_wired": True}, "junk"]
rows = topology.parse_unifi(UD, "udm", "10.20.0.1")
tables = macs.unifi(UD, UC, "udm", "10.20.0.1")
check("wired clients are on their switch's port, one on Wi-Fi on none", {t["device"]: len(t["seen"]) for t in tables} == {"udm": 1, "Closet": 10, "Hall AP": 0} and (M(1), "Port 5") in tables[1]["seen"], tables)
dev("udm", "10.20.0.1", "unifi_network"); dev("Closet", "10.20.0.2")
placed = macs.place(rows, tables)
on = {(r["device"], r["port"]): r for r in placed if r["port"]}
check("a port with a neighbour is left out; one device, several, and an access point that does not announce itself", sorted((*k, r["count"]) for k, r in on.items()) == [("Closet", "Port 3", 1), ("Closet", "Port 5", 1), ("Closet", "Port 7", 8)], on)
check("the client's name and address", (on["Closet", "Port 5"]["seen"][0]["name"], on["Closet", "Port 5"]["seen"][0]["addr"]) == ("printer", "10.20.0.50") and on["Closet", "Port 3"]["seen"][0]["is"] == "Hall AP")
check("what is kept can be stored", json.loads(json.dumps(placed)) == placed)

print("== which port a device is on")
for i, n in enumerate("ABC"): dev(f"sw{n}", f"10.30.0.{i + 1}")
dev("nas", "10.30.0.50", "truenas")
SA, SB, SC = M(301), M(302), M(303)
arp = {SA: "10.30.0.1", SB: "10.30.0.2", SC: "10.30.0.3", M(1): "10.30.0.50", M(2): "10.30.0.60"}
def tab_(d, seen, **k): return {"device": d, **macs.table(seen, **k)}
chain = [tab_("swA", [(SB, "Gi1/0/1"), (SC, "Gi1/0/1"), (M(1), "Gi1/0/1"), (M(2), "Gi1/0/9")], arp=arp), tab_("swB", [(SA, "Gi1/0/1"), (SC, "Gi1/0/2"), (M(1), "Gi1/0/2"), (M(2), "Gi1/0/1")]), tab_("swC", [(SA, "Gi1/0/1"), (SB, "Gi1/0/1"), (M(1), "Gi1/0/4"), (M(2), "Gi1/0/1")])]
got = macs.place([], chain)
peers = sorted((r["device"], r["port"], r["peer"], r["peer_port"]) for r in got if r.get("peer"))
check("three switches in a row that announce nothing: each is linked to the next, not to the one after", peers == [("swA", "Gi1/0/1", "swB", "Gi1/0/1"), ("swB", "Gi1/0/1", "swA", "Gi1/0/1"), ("swB", "Gi1/0/2", "swC", "Gi1/0/1"), ("swC", "Gi1/0/1", "swB", "Gi1/0/2")], peers)
check("...and a device is on the port that is its own, known by its address", [(r["device"], r["port"], r["seen"][0]["is"] or r["seen"][0]["addr"]) for r in got if r["seen"]] == [("swA", "Gi1/0/9", "10.30.0.60"), ("swC", "Gi1/0/4", "nas")], got)
nodes, links = macs.add({}, [], got)
check("...two links between three switches, seen from both ends", sorted((l["a"], l["b"], l["both"]) for l in links if l["both"]) == [("swA", "swB", True), ("swB", "swC", True)], links)
cable = lambda a, ap, b, bp: {"device": a, "protocol": "LLDP", "local_port": ap, "remote_name": b, "remote_port": bp, "remote_addr": "", "remote_desc": ""}
got = macs.place([cable("swA", "Uplink", "swB", "Gi1/0/1")], [tab_("swA", [(SB, "Gi1/0/1"), (M(1), "Gi1/0/1"), (M(2), "Gi1/0/9")], arp=arp, aka={"Gi1/0/1": ["Uplink"]}), tab_("swB", [(M(2), "Gi1/0/1"), (M(1), "Gi1/0/8")])])
check("a port with an LLDP neighbour is left out at both ends, by any of its names", sorted((r["device"], r["port"]) for r in got if r["port"]) == [("swA", "Gi1/0/9"), ("swB", "Gi1/0/8")], got)
got = macs.place([cable("swA", "Gi1/0/1", "swB", "Gi1/0/1")], [tab_("swA", [(M(1), "Po1"), (M(2), "Po2"), (M(3), "Po3")], members={"gi1/0/1": "Po1", "gi1/0/2": "Po2"})])
check("a Port-Channel goes by its members' neighbour, and one whose members are not known is left out", [r["port"] for r in got if r["port"]] == ["Po2"], got)
many = macs.place([], [tab_("swA", [(M(1000 + i), "Gi1/0/7") for i in range(100)])])[0]
check("a very full port keeps some by name and the number of all", (len(many["seen"]), many["count"]) == (macs.KEEP, 100))
got = macs.place([], [tab_("swA", [], error="HTTP 500")])
check("a table that was not read is known as such", got == [{"device": "swA", "kind": "macs", "port": "", "seen": [], "count": 0, "error": "HTTP 500"}], got)

print("== only in an ARP table")
arp_ = {M(1): "10.30.0.50", M(2): "10.30.0.60", M(3): "10.30.0.61", SB: "10.30.0.2", M(4): "10.30.0.62"}
got = macs.place([cable("swA", "Gi1/0/1", "phone", "1")], [tab_("swA", [(M(2), "Gi1/0/9"), (M(3), "Gi1/0/1")], arp=arp_, on={m: "Vlan30" for m in arp_}), tab_("swB", [(SA, "Gi1/0/1")], arp={M(3): "10.30.0.61"}, on={M(3): "Vlan31"})])
only = macs.by_arp({}, [], got)
check("kept with the router and its interface: not one that has a port, a switch that was read, or the same one twice; one behind a phone is", [(d, f, x["is"] or x["addr"]) for d, f, x in only] == [("swA", "Vlan30", "nas"), ("swA", "Vlan30", "10.30.0.61"), ("swA", "Vlan30", "10.30.0.62")], only)
check("...nor one that hangs on a cable", [x["mac"] for _d, _f, x in macs.by_arp({"nas": {"names": set()}, "x": {"names": {M(4)}}}, [{"a": "nas", "b": "x", "a_port": "", "b_port": "", "change": ""}], got)] == [M(3)])
check("...and the map gets no tile for them", not {M(1), M(3), M(4), "nas"} & set(macs.add({}, [], got)[0]))
many = macs.place([], [tab_("swA", [], arp={M(2000 + i): "10.40.0.1" for i in range(600)}, on={M(2000 + i): "Vlan40" for i in range(600)})])[0]
check("a very long table keeps some by name and the number of all", (len(many["seen"]), many["count"]) == (macs.KEEP_ARP, 600))

print("== the discovery")
topology.discover, keep = (lambda d, tables=False: (rows, [{"device": t["device"], **t} for t in tables_] if tables else [])), topology.discover
tables_ = tables
_r, l3, _e = topology.collect([{"name": "udm", "key": "udm"}])
check("off, as at first: the address tables are not read", l3 == [])
db.set_setting("topology_macs", True)
_r, l3, errors = topology.collect([{"name": "udm", "key": "udm"}])
topology.discover = keep
check("ticked: they are, and nothing but what is drawn is kept", not errors and {r["kind"] for r in l3} == {"macs"} and all(r["from"] == "udm" for r in l3), l3)
topology.remember(rows, [{**r, "count": 99} for r in l3]); topology.remember(rows, l3)
k = topology.last()
check("only the latest discovery keeps them, and who comes and goes is no change", any(r["kind"] == "macs" for r in k["l3"]) and not k["prev_l3"] and len(topology.history()) == 1 and topology.from_history(topology.history()[0][0])[1] == [])
from core import toposched
check("...and no alert", toposched.lost(rows, [], rows, l3) == [])

print("== the map")
from PySide6.QtWidgets import QApplication, QLabel
app = QApplication([])
from ui import topology as U
tab = U.TopologyTab(); tab.resize(1500, 850); tab.show()
def pump():
    for _ in range(10): app.processEvents()
pump()
view = tab.l2
group = "Closet » Port 7"
said = lambda: {b.caption: b.sub for b in view.boxes.values()}
card = lambda: " | ".join(x.text() for x in view.card.findChildren(QLabel) if x.isVisibleTo(view.card))
check("the box is as it was set, and each is a tile: its name, or how many are on the port", tab.show_macs.isChecked() and said().get("printer") == "10.20.0.50" and said().get("8 devices on Port 7") == "" and "Hall AP" in said(), said())
check("their lines are their own kind, and in the legend", {e._pen().style() for e in view.lines if e.link.get("mac")} == {U.Qt.PenStyle.DashDotLine} and "Seen by MAC address" in [view.legend_lay.itemAt(i).widget().text() for i in range(view.legend_lay.count())])
check("the count says them apart from the cables", "10 seen by MAC address" in tab.changes_line.text() and tab.stat_links[1].text() == "1 + 0" and "1 link(s) between 2 device(s)" in tab.status.text(), (tab.changes_line.text(), tab.stat_links[1].text()))
tab.select(group, "l2"); pump()
check("the card of a port lists its devices", "8 devices on Port 7" in card() and "10.20.0.60" in card() and M(10) in card() and "Show each" not in [b.text() for b in view.card._buttons], card())
tab.select(M(1), "l2"); pump()
check("...and of one device its address, MAC address and that it can be added", "printer" in card() and M(1) in card() and "Add to inventory..." in [b.text() for b in view.card._buttons], card())
tab.select_link(next(e.link for e in view.lines if e.link["b"] == M(1)), "l2"); pump()
check("...and of a line that it is by MAC address", "Seen by MAC address" in card() and "Port 5" in card(), card())
table = [r for r in tab._table_rows() if r[1] == "by MAC address"]
check("the Links table has each device, also of a full port", len(table) == 10 and any(M(12) in r[4] and r[3] == "Port 7" for r in table) and any(r[4:6] == (f"printer {M(1)}", "10.20.0.50") for r in table), table)
tab.find.setText(M(14)); pump()
check("...the address in a column of its own, for a cable's other end too", U.LINK_COLS[5] == "IP address" and [r[5] for r in tab._table_rows() if r[1] == "both ends"] == ["10.20.0.2"], tab._table_rows()[:1])
check("the search finds a device in a group by its MAC address", view.boxes[group].opacity() == 1 and view.boxes[M(1)].opacity() < 1)
tab.find.setText(""); tab.endpoints.set("hide"); pump()
check("Hide leaves out those that are not in the inventory", "printer" not in said() and group not in view.boxes)
tab.endpoints.set("group"); pump()
tab.diagram(view)
tab.show_macs.click(); pump()
check("unticked: the map as it was", set(said()) == {"udm", "Closet"} and db.get_setting("topology_macs") is False and "MAC" not in tab.changes_line.text(), said())
tab.show_macs.click(); tab._apply(rows, got, {}, "2026-01-01 00:00:00", [], []); pump()
by_arp = [r for r in tab._table_rows() if r[1] == "by ARP"]
check("the Links table has those of the ARP table, and the count says so", [r[2:6] for r in by_arp] == [("swA", "Vlan30", "nas", "10.30.0.50"), ("swA", "Vlan30", M(3), "10.30.0.61"), ("swA", "Vlan30", M(4), "10.30.0.62")] and "3 more only in an ARP table" in tab.changes_line.text() and tab.tab_links.text() == f"Links  {len(tab._table_rows())}", (by_arp, tab.changes_line.text(), tab.tab_links.text()))
tab.endpoints.set("hide"); pump()
check("...Hide leaves those that are not in the inventory out", [r[4] for r in tab._table_rows() if r[1] == "by ARP"] == ["nas"])
tab.endpoints.set("group"); tab.show_macs.click(); pump()
check("...and unticked there are none", not [r for r in tab._table_rows() if r[1] == "by ARP"] and "ARP" not in tab.changes_line.text())
print("== ticked after the discovery")
asked, gate = [], threading.Event()
def fake(d, tables=False):
    asked.append((d["key"], tables)); gate.wait(5)
    return (rows if d["key"] == "udm" else []), ([{**t, "device": t["device"]} for t in tables_] if tables and d["key"] == "udm" else [])
real_discover, topology.discover = topology.discover, fake
def ran():
    end = time.time() + 10
    while time.time() < end and (pump() or tab.running() or not tab.go.isEnabled()): time.sleep(.01)
    pump()
gate.set(); one = [d["key"] for d in topology.devices()]
tab._apply(rows, [], {}, "2026-01-01 00:00:00", [], []); tab.show_macs.click(); ran()
check("the box starts a discovery that reads the tables, once", sorted(asked) == sorted((k, True) for k in one) and "printer" in said() and "10 seen by MAC address" in tab.changes_line.text(), (asked, tab.changes_line.text()))
asked.clear(); tab.show_macs.click(); tab.show_macs.click(); ran()
check("...and none when they were read", not asked and "printer" in said(), asked)
check("a device that has no such table was asked too: it is no reason to ask again", {r["device"] for r in tab._tables_read()} >= set(one), tab._tables_read())
tab.show_macs.click(); gate.clear(); tab.start(); pump(); tab.show_macs.click(); gate.set(); ran()
check("ticked while one runs that does not read them: another follows", sorted(asked) == sorted([(k, False) for k in one] + [(k, True) for k in one]) and "printer" in said(), asked)
asked.clear(); tab.show_macs.click(); gate.clear(); tab.start(); pump(); tab.show_macs.click(); tab.show_macs.click(); gate.set(); ran()
check("...not when it is unticked again", all(not t for _k, t in asked) and len(asked) == len(one), asked)
tab.at = ""; asked.clear(); tab.show_macs.click(); pump()
check("before the first discovery the box starts none", not asked and not tab.running())
topology.discover = real_discover
tab._apply(rows, [], {}, "2026-01-01 00:00:00", [], []); pump()
check("ticked, on a discovery that did not read them: it says what to do", "Discover neighbours to read the MAC address tables" in tab.changes_line.text(), tab.changes_line.text())
tab._apply([], l3, {}, "2026-01-01 00:00:00", [], []); pump()
check("a network where nothing announces itself has a map too", "printer" in said())

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
