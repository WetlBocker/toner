# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched; the firewall is a stand-in (no network).
# OPNsense on the topology map: its networks, routes, VLANs, neighbours, and the names and addresses of its DHCP and ARP tables (core/opnsense.py).
# The answers have the shape of the controllers in https://github.com/opnsense/core (Interfaces/Api/OverviewController.php, Diagnostics/Api/
# InterfaceController.php, Dnsmasq, Kea and DHCPv4 LeasesController.php) and https://github.com/opnsense/plugins (net-mgmt/lldpd, net/frr).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import json, os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "opnmap%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingopnmap%d" % int(time.time()))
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
import requests
from core import l3map, opnsense, topology
M = lambda n: f"aa:00:00:00:00:{n:02x}"
def face(device, ident, descr, *ips, tag=None, parent=None, **k):
    return {"device": device, "identifier": ident, "description": descr or "Unassigned Interface", "ipv4": [{"ipaddr": ip} if isinstance(ip, str) else ip for ip in ips], "ipv6": [{"ipaddr": "fe80::1/64"}], "macaddr": M(1), "status": "up", "link_type": "static", "gateways": [],
            "vlan_tag": tag, **({"vlan": {"tag": tag, "proto": "802.1q", "pcp": "0", "parent": parent}} if tag else {}), **k}
FACES = {"rows": [face("igb0", "wan", "WAN", "203.0.113.2/29", link_type="dhcp", gateways=["203.0.113.1"], macaddr=M(2)), face("igb1", "lan", "LAN", {"ipaddr": "192.0.2.1/24", "vhid": "1", "status": "MASTER"}, "192.0.2.2/24"),
                  face("vlan01", "opt1", "Guests", "198.51.100.1/24", tag="30", parent="igb1"), face("vlan02", "", "", tag="40", parent="lagg0"), face("lagg0", "", "", laggport={"igb2": ["active"], "igb3": ["active"]}),
                  face("wg0", "opt2", "Phones VPN", "192.0.2.129/25"), face("lo0", "lo0", "Loopback", "127.0.0.1/8")], "total": 7}
arp = lambda ip, n, on, name="", **k: {"mac": M(n), "ip": ip, "intf": on, "intf_description": "", "expired": False, "expires": 700, "permanent": False, "type": "ethernet", "manufacturer": "", "hostname": name, **k}
ARP = [arp("192.0.2.2", 1, "igb1", permanent=True, expires=-1), arp("192.0.2.50", 5, "igb1"), arp("198.51.100.7", 7, "vlan01", "tablet"), arp("192.0.2.9", 9, "igb1", expired=True), arp("192.0.2.60", 5, "igb1", expired=True)]
NOW = int(time.time())
DNSMASQ = {"rows": [{"address": "192.0.2.50", "hwaddr": M(5), "hostname": "*", "expire": NOW + 900}, {"address": "192.0.2.51", "hwaddr": M(5), "hostname": "printer", "expire": NOW + 400}, {"address": "192.0.2.70", "hwaddr": M(10), "hostname": "sleeping", "expire": NOW + 400}, {"address": "192.0.2.71", "hwaddr": M(11), "hostname": "gone", "expire": NOW - 9000}]}
KEA = {"rows": [{"address": "198.51.100.8", "hwaddr": M(8), "hostname": "phone.example.com.", "expire": NOW + 60, "state": 0}]}
ISC = {"rows": [{"address": "192.0.2.80", "mac": M(12), "hostname": "", "descr": "NAS", "type": "static", "state": "active", "ends": ""}, {"address": "192.0.2.81", "mac": M(13), "hostname": "old", "type": "dynamic", "state": "expired", "ends": "2020/01/01 00:00:00"}]}
rt = lambda dest, gw, flags, on, proto="ipv4", **k: {"proto": proto, "destination": dest, "gateway": gw, "flags": flags, "netif": on, "mtu": 1500, **k}
ROUTES = [rt("default", "203.0.113.1", "UGS", "igb0"), rt("192.0.2.0/25", "link#2", "U", "igb1"), rt("192.0.2.2", "link#4", "UHS", "lo0"), rt("10.20.0.0/16", "192.0.2.10", "UGS", "igb1"), rt("10.30.0.0/16", "192.0.2.11", "UG1", "igb1"), rt("10.40.0.0/16", "127.0.0.1", "UGSB", "lo0"),
          rt("127.0.0.1", "link#4", "UH", "lo0"), rt("fe80::%igb1/64", "link#2", "U", "igb1", "ipv6"), {"proto": "ipv4", "destination": "10.50.0.0/16", "gateway": None, "flags": None, "netif": None, "_children": [rt("10.50.0.0/16", "192.0.2.10", "UG1", "igb1"), rt("10.50.0.0/16", "192.0.2.11", "UG1", "igb1")]}]
LLDP = """-------------------------------------------------------------------------------
LLDP neighbors:
-------------------------------------------------------------------------------
Interface:    igb1, via: LLDP, RID: 1, Time: 0 day, 01:02:03
  Chassis:     
    ChassisID:    mac aa:00:00:00:00:f1
    SysName:      sw1.example.com
    SysDescr:     Example Switch, version 1
                  second line: of it
    MgmtIP:       192.0.2.3
    MgmtIP:       fe80::3
    Capability:   Bridge, on
    Capability:   Router, off
  Port:        
    PortID:       ifname Gi1/0/1
    PortDescr:    Uplink to the firewall
    TTL:          120
-------------------------------------------------------------------------------
Interface:    igb2, via: LLDP, RID: 2, Time: 0 day, 00:00:10
  Chassis:     
    ChassisID:    mac aa:00:00:00:00:f2
  Port:        
    PortID:       mac aa:00:00:00:00:f3
    PortDescr:    port 7
-------------------------------------------------------------------------------
"""

print("== networks")
nets = opnsense.networks(FACES)
by = {n["interface"]: n for n in nets}
check("a row for each interface with an address, loopback and link-local aside", [n["interface"] for n in nets] == ["igb0", "igb1", "vlan01", "wg0"] and all(n["kind"] == "net" for n in nets), nets)
check("by the name it has in OPNsense, with its VLAN", by["vlan01"]["name"] == "Guests" and by["vlan01"]["vlan"] == "30" and by["vlan01"]["subnet"] == "198.51.100.0/24" and by["vlan01"]["address"] == "198.51.100.1", by["vlan01"])
check("a pair's shared (CARP) address is not the firewall's own", by["igb1"]["address"] == "192.0.2.2" and by["igb1"]["subnet"] == "192.0.2.0/24", by["igb1"])
check("which one goes to the internet, and which is a VPN", (by["igb0"]["role"], by["wg0"]["role"], by["igb1"]["role"]) == ("wan", "vpn", ""), by)
check("nothing to read is nothing", opnsense.networks(None) == [] and opnsense.networks({"rows": []}) == [] and opnsense.networks([]) == [])

print("== routes")
rs = {(r["dest"], r["via"]): r for r in opnsense.routes(ROUTES)}
check("the default route, static ones and those of a routing daemon", rs["0.0.0.0/0", "203.0.113.1"]["source"] == "Static" and rs["10.20.0.0/16", "192.0.2.10"]["source"] == "Static" and rs["10.30.0.0/16", "192.0.2.11"]["source"] == "Dynamic", list(rs))
check("a network on an interface, and the firewall's own address", rs["192.0.2.0/25", ""]["source"] == "Connected" and rs["192.0.2.2/32", ""]["source"] == "Local", list(rs))
check("two ways to one network", ("10.50.0.0/16", "192.0.2.10") in rs and ("10.50.0.0/16", "192.0.2.11") in rs and rs["10.50.0.0/16", "192.0.2.10"]["interface"] == "igb1")
check("a route to nowhere", rs["10.40.0.0/16", ""]["drop"], rs.get(("10.40.0.0/16", "")))
check("no loopback, no link-local", not any(d.startswith(("127.", "fe80")) for d, _v in rs))
check("nothing to read is nothing", opnsense.routes(None) == [] and opnsense.routes({}) == [])

print("== VLANs")
v = opnsense.carried(FACES)
ports = {p["port"]: p for p in v[0]["ports"]}
check("the port that a VLAN interface is on carries it, and so do the members of a lagg", set(ports) == {"igb1", "lagg0", "igb2", "igb3"} and ports["igb1"]["vlans"] == "30" and ports["lagg0"]["vlans"] == "40" and ports["igb2"]["member"] == "lagg0", ports)
check("with their names, as those in use there", v[0]["names"]["30"] == "Guests" and "40" not in {k for k, n in v[0]["names"].items() if n} and v[0]["uses"], v[0])
check("none is no row", opnsense.carried({"rows": [face("igb1", "lan", "LAN", "192.0.2.1/24")]}) == [] and opnsense.carried(None) == [])

print("== names and addresses")
t = opnsense.addresses(ARP, [DNSMASQ, KEA, ISC], FACES)[0]
check("who is there now, by the ARP table, and on which interface", t["arp"][M(5)] == "192.0.2.50" and t["arp"][M(7)] == "198.51.100.7" and t["on"] == {M(5): "igb1", M(7): "vlan01"}, (t["arp"], t["on"]))
check("the address of a lease that still runs, for one that was not heard from; not of an old one", t["arp"][M(10)] == "192.0.2.70" and t["arp"][M(8)] == "198.51.100.8" and t["arp"][M(12)] == "192.0.2.80" and M(11) not in t["arp"] and M(13) not in t["arp"] and M(9) not in t["arp"], t["arp"])
check("names from Dnsmasq, Kea, ISC and the ARP table; '*' is none; without the point at the end", t["names"] == {M(5): "printer", M(7): "tablet", M(8): "phone.example.com", M(10): "sleeping", M(11): "gone", M(12): "NAS", M(13): "old"}, t["names"])
check("the firewall's own MAC addresses are its own", set(t["own"]) == {M(1), M(2)} and M(1) not in t["arp"], t["own"])
check("answers that are not there", opnsense.addresses(None, [None, None], None)[0]["arp"] == {})

print("== neighbours")
n = opnsense.neighbours({"response": LLDP})
check("the LLDP plugin's neighbours: name, port, address, what it is", len(n) == 2 and (n[0]["local_port"], n[0]["remote_name"], n[0]["remote_port"], n[0]["remote_addr"]) == ("igb1", "sw1.example.com", "Gi1/0/1", "192.0.2.3") and n[0]["remote_desc"].startswith("Example Switch") and n[0]["protocol"] == "LLDP", n)
check("a neighbour without a name goes by its MAC address, a port by its description before a MAC address", n[1]["remote_name"] == "aa:00:00:00:00:f2" and n[1]["remote_port"] == "port 7", n[1])
check("only what it says it is", n[0]["remote_caps"] == "Bridge" , n[0]["remote_caps"])
check("no plugin, no neighbours", opnsense.neighbours(None) == [] and opnsense.neighbours({"response": ""}) == [] and opnsense.neighbours({"response": None}) == [])
BGP = {"response": {"ipv4Unicast": {"routerId": "192.0.2.2", "as": 65001, "peers": {"192.0.2.10": {"remoteAs": 65002, "state": "Established"}, "192.0.2.11": {"remoteAs": 65003, "state": "Active"}}}, "ipv6Unicast": {"peers": {"192.0.2.10": {"remoteAs": 65002, "state": "Established"}}}}}
OSPF = {"rows": [{"neighborid": "10.0.0.9", "converged": "Full", "nbrState": "Full/DR", "ifaceAddress": "192.0.2.12", "ifaceName": "igb1:192.0.2.2"}]}
a = opnsense.adjacencies(BGP, OSPF)
check("the routing plugin's neighbours", [(x["protocol"], x["neighbor"], x["up"], x["as"]) for x in a] == [("BGP", "192.0.2.10", True, "65002"), ("BGP", "192.0.2.11", False, "65003"), ("OSPF", "192.0.2.12", True, "")] and a[2]["interface"] == "igb1" and a[2]["router_id"] == "10.0.0.9", a)
check("...or none", opnsense.adjacencies(None, None) == [] and opnsense.adjacencies({"response": []}, {"response": []}) == [])

print("== a discovery")
db.save_device(dict(name="gate", vendor="opnsense", host="192.0.2.1", port=8443, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""))
db.set_secret(db.secret_name("gate", "main"), "key:secret")
db.save_device(dict(name="sw1.example.com", vendor="cisco", host="192.0.2.3", port=0, platform="", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""))
gate = db.find_device("gate")
ANSWERS = {"/api/interfaces/overview/interfacesInfo": FACES, "/api/diagnostics/interface/getRoutes": ROUTES, "/api/diagnostics/interface/getArp": ARP, "/api/dnsmasq/leases/search": DNSMASQ, "/api/kea/leases4/search": KEA, "/api/dhcpv4/leases/searchLease": ISC,
           "/api/lldpd/service/neighbor": {"response": LLDP}, "/api/quagga/diagnostics/bgpsummary": BGP, "/api/quagga/diagnostics/searchOspfneighbor": OSPF, "/api/diagnostics/interface/getInterfaceNames": {"igb0": "WAN", "igb1": "LAN"}}
CODES, asked = {}, []
class Reply:
    def __init__(self, code, body): self.status_code, self._body, self.content, self.text, self.headers = code, body, b"x", json.dumps(body), {}
    def json(self): return self._body
    def raise_for_status(self):
        if self.status_code >= 400:
            e = requests.HTTPError(f"HTTP {self.status_code}"); e.response = self; raise e
def get(url, **kw):
    path = url.split(":8443", 1)[1].split("?")[0]; asked.append((path, kw.get("auth"), url))
    if CODES.get(path) == "down": raise requests.ConnectionError("no route to host")
    return Reply(CODES.get(path, 200 if path in ANSWERS else 404), ANSWERS.get(path, {"errorMessage": "Endpoint not found"}))
requests.get = get
def run(tables=True, **codes):
    CODES.clear(); CODES.update({k: v for k, v in codes.items()}); asked.clear()
    return topology.discover(gate, tables=tables)
check("it is one of the devices that are asked", "gate" in [d["name"] for d in topology.devices()])
rows, l3 = run()
kinds = {k: [r for r in l3 if r.get("kind") == k] for k in ("net", "route", "vlans", "table", "note")}
check("everything comes with one discovery, over its API with the key", len(rows) == 2 and rows[0]["via"] == "API" and rows[0]["device"] == "gate" and len(kinds["net"]) == 4 and kinds["route"] and len(kinds["vlans"]) == 1 and len(kinds["table"]) == 1 and [r["protocol"] for r in l3 if not r.get("kind")] == ["BGP", "BGP", "OSPF"] and not kinds["note"] and all(a == ("key", "secret") for _p, a, _u in asked), {k: len(v) for k, v in kinds.items()})
check("the address tables are read only when asked for", not any("lease" in p.lower() or "Arp" in p for p, _a, _u in (run(tables=False), asked)[1]))
rows, l3 = run(**{p: 404 for p in ANSWERS if "lldpd" in p or "quagga" in p or "kea" in p or "dhcpv4" in p})
check("plugins and DHCP servers that are not installed are no error", rows == [] and not [r for r in l3 if r.get("error") or r.get("kind") == "note"] and next(r for r in l3 if r.get("kind") == "table")["names"][M(5)] == "printer")
rows, l3 = run(**{"/api/interfaces/overview/interfacesInfo": 404})
check("a version without the interface overview: its networks from the routes", [(r["subnet"], r["address"], r["name"]) for r in l3 if r.get("kind") == "net"] == [("192.0.2.0/25", "192.0.2.2", "LAN")], [r for r in l3 if r.get("kind") == "net"])
rows, l3 = run(**{"/api/interfaces/overview/interfacesInfo": 403, "/api/diagnostics/interface/getArp": 403})
check("what the key's user may not read is said, and the rest is there", len(rows) == 2 and any("may not read" in r["text"] for r in l3 if r.get("kind") == "note") and "may not read" in next(r for r in l3 if r.get("kind") == "table")["error"], [r for r in l3 if r.get("kind") in ("note", "table")])
def fails(**codes):
    try: run(**codes)
    except Exception as e: return str(e)
    return ""
check("a wrong key, or a firewall that does not answer, is an error of the device", "rejected the key" in fails(**{p: 401 for p in ANSWERS}) and "no route" in fails(**{p: "down" for p in ANSWERS}), fails(**{p: 401 for p in ANSWERS}))

print("== on the map")
CODES.clear()
topology.remember([{**r, "from": "gate"} for r in run()[0]], [])
nodes, links = topology.build_graph([{**r, "from": "gate"} for r in run()[0]])
one = next(l for l in links if {l["a"], l["b"]} == {"gate", "sw1.example.com"})
check("its cable to a switch, which is the inventory's", nodes["sw1.example.com"]["inventory"] and topology.roles_for(nodes, [])["gate"] == "firewall", nodes.keys())
seen = [{"device": "sw1.example.com", "from": "sw1.example.com", "protocol": "LLDP", "local_port": "Gi1/0/1", "remote_name": "gate", "remote_port": "igb1", "remote_desc": "", "remote_addr": ""}]
_n, links = topology.build_graph(seen)
topology_marked = topology.build_graph(seen)[1][0]
check("without the LLDP plugin it cannot tell of its neighbours: a link that only the switch saw is not one-way", topology_marked["unasked"] and not topology_marked["oneway"], topology_marked)
l3 = [{**r, "from": "gate"} for r in run()[1]]
nodes3, links3 = l3map.build(l3)
check("its networks and the internet are on the Layer 3 map", any(i.get("title") == "Guests" for i in nodes3.values()) and l3map.INTERNET in nodes3, [i.get("title") for i in nodes3.values()])
sw = [{"device": "sw1.example.com", **topology.macs.table([(M(5), "Gi1/0/5"), (M(10), "Gi1/0/6"), (M(1), "Gi1/0/1")])}]
placed = topology.macs.place([], [{"device": "gate", **{k: v for k, v in r.items() if k != "device"}} for r in l3 if r.get("kind") == "table"] + sw)
at = {r["port"]: r["seen"][0] for r in placed if r["device"] == "sw1.example.com" and r.get("seen")}
check("a device that a switch knows by its MAC address alone gets the name and address that the firewall knows", (at["Gi1/0/5"]["name"], at["Gi1/0/5"]["addr"]) == ("printer", "192.0.2.50") and at["Gi1/0/6"]["name"] == "sleeping", at)
check("...and the firewall itself is on its port", at["Gi1/0/1"]["is"] == "gate", at.get("Gi1/0/1"))
print(f"{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
