# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The topology over SNMP: which port a cable is on when its ports carry descriptions, and which device a neighbour is that sends no name.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topoports%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopoports%d" % int(time.time()))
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
from pysnmp.proto.rfc1902 import Gauge32, Integer32, OctetString
from core import macs, snmp, topology, toposched

N, LOC, REM = snmp.NAMES, snmp.NAMES["lldpLocPortTable"], snmp.NAMES["lldpRemEntry"]
CHASSIS, MANAGE = "1.0.8802.1.1.2.1.3.2.0", "1.0.8802.1.1.2.1.4.2.1.3"
S = lambda v: OctetString(v if isinstance(v, bytes) else v.encode())
MAC = {n: bytes([0xAA, 0, 0, 0, 0, i]) for i, n in enumerate(("sw1", "sw2", "sw3"), 1)}
TEXT = {n: m.hex(":") for n, m in MAC.items()}


class Switch:
    """What a switch answers. ports: [(LLDP's number, ifName, description, LLDP's port ID, its kind)]; hears: [(port's index in ports, the switch, its port's index)]."""
    def __init__(self, name, ports, says=True, interfaces=True, first=101):
        self.name, self.ports, self.says, self.tables = name, ports, says, {}
        self.tables[LOC + ".1.2"] = {no: Integer32(kind) for no, _n, _d, _i, kind in ports}
        self.tables[LOC + ".1.3"] = {no: S(i) for no, _n, _d, i, _k in ports}
        self.tables[LOC + ".1.4"] = {no: S(d) for no, _n, d, _i, _k in ports}
        if interfaces:
            at = {str(first + k): p for k, p in enumerate(ports)}
            self.tables.update({N["ifDescr"]: {i: S(p[1].replace("Gi", "GigabitEthernet")) for i, p in at.items()}, N["ifName"]: {i: S(p[1]) for i, p in at.items()},
                                "1.3.6.1.2.1.31.1.1.1.18": {i: S(p[2]) for i, p in at.items()},
                                N["ifOperStatus"]: {i: Integer32(1) for i in at}, N["ifHighSpeed"]: {i: Gauge32(1000) for i in at}})

    def hears(self, *cables, address=None):
        for k, (mine, other, theirs) in enumerate(cables):
            i, p = f"0.{self.ports[mine][0]}.{k + 1}", other.ports[theirs]
            for col, v in ((4, Integer32(4)), (5, S(MAC[other.name])), (6, Integer32(p[4])), (7, S(p[3])), (8, S(p[2])), (9, S(other.name if other.says else ""))):
                self.tables.setdefault(f"{REM}.{col}", {})[i] = v
            if address:
                self.tables.setdefault(MANAGE, {})[f"{i}.1.4.{address}"] = Integer32(2)
        return self

    def try_column(self, root): return dict(self.tables.get(root, {}))
    def try_get(self, *oids): return {o: S(MAC[self.name]) for o in oids if o == CHASSIS}


def rows_of(*switches):
    rows = []
    for s in switches:
        state = topology._port_state(s)
        for r in snmp.neighbors(s):
            up, speed = state.get(topology.short_port(r["local_port"]), (None, ""))
            rows.append({"device": s.name, "local_up": up, "local_speed": speed, **r})
    return rows


def graph(*switches): return topology.build_graph(rows_of(*switches))
def ends(l): return {l["a"]: l["a_port"], l["b"]: l["b_port"]}
def dev(name, host): db.save_device(dict(name=name, vendor="snmp", host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None))


dev("sw1", "192.0.2.1"); dev("sw2", "192.0.2.2"); dev("sw3", "192.0.2.3")
IFNAME, MACID, LOCAL = 5, 3, 7                                         # how LLDP says what a port ID is

print("== ports with a description")
def pair(*cables, says=True, **kw):
    one, two = (Switch(n, [(str(40 + k), p, d[side], p, IFNAME) for k, (p, d) in enumerate(cables)], says, **kw) for side, n in enumerate(("sw1", "sw2")))
    return one.hears(*[(k, two, k) for k in range(len(cables))]), two.hears(*[(k, one, k) for k in range(len(cables))])
nodes, links = graph(*pair(("Gi1/0/49", ("Uplink to sw2", "Uplink to sw1"))))
check("the cable is on the ports, not on their descriptions", len(links) == 1 and ends(links[0]) == {"sw1": "Gi1/0/49", "sw2": "Gi1/0/49"}, links)
check("...with the port's speed", links and links[0]["speed"] == "1 Gbps", links)
check("...and the descriptions kept beside them", links and {links[0]["a"]: links[0]["a_desc"], links[0]["b"]: links[0]["b_desc"]} == {"sw1": "Uplink to sw2", "sw2": "Uplink to sw1"}, links)
_n, links = graph(*pair(("Gi1/0/49", ("Uplink", "Uplink")), ("Gi1/0/50", ("Uplink", "Uplink"))))
check("two cables whose ports have the same description are two", sorted(l["a_port"] for l in links) == ["Gi1/0/49", "Gi1/0/50"], links)
_n, links = graph(*pair(("Gi1/0/49", ("Gi1/0/49", "Gi1/0/49"))))
check("a description that is only the port's name is not said twice", len(links) == 1 and not links[0]["a_desc"] and not links[0]["b_desc"], links)
_n, links = graph(*pair(("Gi1/0/49", ("Uplink to sw2", "Uplink to sw1")), interfaces=False))
check("a switch that lists no interfaces: the ID it calls a port's name", len(links) == 1 and ends(links[0]) == {"sw1": "Gi1/0/49", "sw2": "Gi1/0/49"}, links)

print("== ports whose LLDP ID is not their name")
jun = lambda n, port, no, desc: Switch(n, [(no, port, desc, no, LOCAL)], first=int(no))      # Junos: the ID is the interface's number
one, two = jun("sw1", "ge-0/0/1", "513", "To the closet"), jun("sw2", "ge-0/0/47", "560", "To the core")
_n, links = graph(one.hears((0, two, 0)), two.hears((0, one, 0)))
check("an interface's number: both ends by name, as one link", len(links) == 1 and ends(links[0]) == {"sw1": "ge-0/0/1", "sw2": "ge-0/0/47"} and links[0]["speed"] == "1 Gbps", links)
_n, links = graph(jun("sw1", "ge-0/0/1", "513", "To the closet").hears((0, jun("sw2", "ge-0/0/47", "560", "ge-0/0/47"), 0)))
check("...and heard from one end: the port as the other describes it", ends(links[0]) == {"sw1": "ge-0/0/1", "sw2": "ge-0/0/47"}, links)
host = Switch("sw2", [("2", "eth0", "eth0", MAC["sw2"], MACID)])
_n, links = graph(Switch("sw1", [("1", "Gi1/0/1", "", "Gi1/0/1", IFNAME)]).hears((0, host, 0)))
check("a MAC address: the port's description", ends(links[0]) == {"sw1": "Gi1/0/1", "sw2": "eth0"}, links)

print("== neighbours that send no name")
nodes, links = graph(*pair(("Gi1/0/49", ("Gi1/0/49", "Gi1/0/49")), says=False))
check("two switches that both answered are two tiles and one link", set(nodes) == {"sw1", "sw2"} and len(links) == 1 and links[0]["both"], (list(nodes), links))
quiet = Switch("sw3", [("1", "Gi1/0/1", "", "Gi1/0/1", IFNAME)], says=False)
hub = lambda: Switch("sw1", [("7", "Gi1/0/7", "", "Gi1/0/7", IFNAME)])
nodes, _l = graph(hub().hears((0, quiet, 0), address="192.0.2.3"))
check("one that did not answer is known by the address it is managed at", set(nodes) == {"sw1", "sw3"}, list(nodes))
nodes, _l = graph(hub().hears((0, quiet, 0), address="198.51.100.9"))
check("...and one that is not in the inventory keeps that address", nodes.get(TEXT["sw3"], {}).get("addr") == "198.51.100.9", nodes)
nodes, _l = graph(hub().hears((0, quiet, 0)))
check("...or only its MAC address, when it sends none", set(nodes) == {"sw1", TEXT["sw3"]}, list(nodes))
MAC["sw3"] = MAC["sw2"]                                                 # two machines made from one image
two, three = (Switch(n, [("1", "Gi1/0/1", "", "Gi1/0/1", IFNAME)], says=False) for n in ("sw2", "sw3"))
rows = rows_of(hub().hears((0, two, 0)), two.hears((0, hub(), 0)), three.hears((0, hub(), 0)))
check("an address that two devices call their own names neither", TEXT["sw2"] in topology.build_graph(rows)[0], rows)
MAC["sw3"] = bytes([0xAA, 0, 0, 0, 0, 3])
one, two = pair(("Gi1/0/49", ("", "")))
for r in (rows := rows_of(one, two)):
    r["remote_name"] = {"sw1": "core-old-name.example", "sw2": "access-old-name.example"}[r["remote_name"]]
nodes, links = topology.build_graph(rows)
check("a switch that calls itself something else than the inventory does is one tile", set(nodes) == {"sw1", "sw2"} and len(links) == 1, list(nodes))
cdp = [{"device": "sw1", "protocol": "CDP", "local_port": "GigabitEthernet1/0/49", "remote_name": "access-old-name.example", "remote_port": "GigabitEthernet1/0/49", "remote_desc": "", "remote_addr": ""}]
nodes, links = topology.build_graph(cdp + rows)
check("...also where a protocol gave that name and no address", set(nodes) == {"sw1", "sw2"} and len(links) == 1 and links[0]["protocols"] == {"CDP", "LLDP"}, (list(nodes), links))
both = [dict(r, remote_name="Switch") for r in rows]                      # each calls itself "Switch"
nodes, _l = topology.build_graph(both + [dict(cdp[0], device="sw3", remote_name="Switch")])
check("...but a name that two of them give is neither's", "Switch" in nodes and {"sw1", "sw2", "sw3"} < set(nodes), list(nodes))

print("== the first discovery after the update")
now = rows_of(*pair(("Gi1/0/49", ("Uplink to sw2", "Uplink to sw1")), says=False))
old = [{"device": "sw1", "protocol": "LLDP", "local_port": "Uplink to sw2", "remote_name": TEXT["sw2"], "remote_port": "Uplink to sw1", "remote_desc": "", "remote_addr": ""},
       {"device": "sw2", "protocol": "LLDP", "local_port": "Uplink to sw1", "remote_name": TEXT["sw1"], "remote_port": "Uplink to sw2", "remote_desc": "", "remote_addr": ""}]
check("a link that was known by its description is not gone, so nobody is told so", toposched.lost(now, [], old, []) == [], toposched.lost(now, [], old, []))
boxes = topology.one_box(now + old)
_n, links = topology.mark_changes(*topology.build_graph(now, boxes), topology.build_graph(old, boxes)[1])
check("...nor new", [l["change"] for l in links] == [""], links)

two = Switch("sw2", [("1", "Gi1/0/1", "", "Gi1/0/1", IFNAME)])
at = lambda port: rows_of(Switch("sw1", [("7", port, "Access point", port, IFNAME)]).hears((0, two, 0)))
check("a cable moved between two ports with the same description is still news", len(toposched.lost(at("Gi1/0/8"), [], at("Gi1/0/7"), [])) == 1, toposched.lost(at("Gi1/0/8"), [], at("Gi1/0/7"), []))

print("== a UniFi console and a switch read over SNMP")
dev("console", "192.0.2.9")
seen = [{"mac": "aa:00:00:00:00:10", "name": "Closet", "type": "usw", "ip": "192.0.2.10", "lldp_table": [{"chassis_id": TEXT["sw2"], "port_id": "Gi1/0/1", "local_port_idx": 3, "local_port_name": "Port 3"}]}]
closet = Switch("sw3", [("3", "Port 3", "", "Port 3", IFNAME)], says=False)
MAC["sw3"] = bytes.fromhex("aa0000000010")
rows = topology.parse_unifi(seen, "console") + rows_of(Switch("sw2", [("1", "Gi1/0/1", "", "Gi1/0/1", IFNAME)]).hears((0, closet, 0)))
nodes, links = topology.build_graph(rows)
check("each knows the other by its address alone: two tiles, one link", set(nodes) == {"Closet", "sw2"} and len(links) == 1 and links[0]["both"], (list(nodes), links))

print("== UniFi clients")
SW = [{"mac": "aa:00:00:00:00:10", "name": "Closet", "type": "usw", "ip": "192.0.2.10"}]
client = lambda **kw: macs.unifi(SW, [{"mac": "aa:00:00:00:00:20", "name": "camera", "is_wired": True, "sw_mac": SW[0]["mac"], "sw_port": 3, **kw}], "console", "192.0.2.9")[0]["arp"].get("aa:00:00:00:00:20")
check("the address it has now", client(ip="192.0.2.20", last_ip="192.0.2.99") == "192.0.2.20", client(ip="192.0.2.20", last_ip="192.0.2.99"))
check("a console that says only the last one", client(last_ip="192.0.2.20") == "192.0.2.20", client(last_ip="192.0.2.20"))
check("...or only the one it is always given", client(use_fixedip=True, fixed_ip="192.0.2.21") == "192.0.2.21" and client(use_fixedip=False, fixed_ip="192.0.2.21") is None, client(use_fixedip=True, fixed_ip="192.0.2.21"))

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
