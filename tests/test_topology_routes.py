# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Networks and routes of the topology's Layer 3: what each kind of device says of them, on replies as those devices give them (made-up
# addresses).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "toporoutes%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtoporoutes%d" % int(time.time()))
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
from core import routing as R

short = lambda rows: [(r["dest"], r["via"], r["interface"], r["source"]) for r in rows if r["kind"] == "route"]
nets = lambda rows: [(r["subnet"], r["address"], r["name"], r["vlan"], r["role"]) for r in rows if r["kind"] == "net"]

print("== Cisco IOS")
IOS = """Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
Gateway of last resort is 192.0.2.1 to network 0.0.0.0

S*    0.0.0.0/0 [1/0] via 192.0.2.1
      10.0.0.0/8 is variably subnetted, 7 subnets, 3 masks
C        10.20.10.0/24 is directly connected, Vlan10
L        10.20.10.1/32 is directly connected, Vlan10
O IA     10.20.40.0/24 [110/2] via 10.20.99.2, 1w2d, GigabitEthernet0/1
                       [110/2] via 10.20.98.2, 00:12:01, GigabitEthernet0/2
O E2     10.20.50.0/24
           [110/20] via 10.20.99.2, 1w2d, GigabitEthernet0/1
D        10.20.0.0/16 is a summary, 3d04h, Null0
B        10.30.0.0/16 [20/0] via 198.51.100.9 (RED), 2w1d
      172.16.0.0/24 is subnetted, 2 subnets
D EX     172.16.7.0 [170/3072] via 10.20.99.2, 5d01h, GigabitEthernet0/1
S        172.16.8.0 is directly connected, Tunnel1
C     192.0.2.0/30 is directly connected, GigabitEthernet0/0
L     192.0.2.2/32 is directly connected, GigabitEthernet0/0
"""
rows = R.parse_ios(IOS)
check("every kind of line is read: a default, a connected one, two next hops, a wrapped line, a mask given by the line above", short(rows) == [
    ("0.0.0.0/0", "192.0.2.1", "", "Static"), ("10.20.10.0/24", "", "Vlan10", "Connected"), ("10.20.10.1/32", "", "Vlan10", "Local"),
    ("10.20.40.0/24", "10.20.99.2", "GigabitEthernet0/1", "OSPF"), ("10.20.40.0/24", "10.20.98.2", "GigabitEthernet0/2", "OSPF"),
    ("10.20.50.0/24", "10.20.99.2", "GigabitEthernet0/1", "OSPF"), ("10.20.0.0/16", "", "Null0", "EIGRP"), ("10.30.0.0/16", "198.51.100.9", "", "BGP"),
    ("172.16.7.0/24", "10.20.99.2", "GigabitEthernet0/1", "EIGRP"), ("172.16.8.0/24", "", "Tunnel1", "Static"),
    ("192.0.2.0/30", "", "GigabitEthernet0/0", "Connected"), ("192.0.2.2/32", "", "GigabitEthernet0/0", "Local")], short(rows))
check("distance and metric come along, and a route to Null0 goes nowhere", (rows[3]["distance"], rows[3]["metric"], rows[6]["drop"], rows[3]["drop"]) == ("110", "2", True, False), rows[3])
VLANS = """VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Gi0/3
10   Users floor 2                    active    Gi0/4, Gi0/5
20   VLAN0020                         active
"""
check("a VLAN's own name is read; one that repeats the number is none", R.parse_vlans(VLANS) == {"10": "Users floor 2"}, R.parse_vlans(VLANS))
asked = []
say = {"show ip route": IOS, "show vlan brief": VLANS, "show ip route summary": "Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)\nTotal           3           9           0           960         99999\n"}
got = R.from_cli("cisco_ios", lambda c: asked.append(c) or say.get(c, "% Invalid input"))
check("the networks are its connected routes, with its own address, the VLAN and the VLAN's name",
      nets(got) == [("10.20.10.0/24", "10.20.10.1", "Users floor 2", "10", ""), ("192.0.2.0/30", "192.0.2.2", "", "", "")], nets(got))
check("it is asked only to show", all(c.startswith("show ") for c in asked) and all(c.split()[0] in ("show", "/ip") for p in R.COMMANDS for c in (R.COMMANDS[p], *R.SHORT.get(p, ()))), asked)
asked.clear()
say = {"show ip route summary": "Total           12          940000      0           1           1\n", "show ip route connected": "C        10.20.10.0/24 is directly connected, Vlan10\n",
       "show ip route static": "S*    0.0.0.0/0 [1/0] via 192.0.2.1\n"}
got = R.from_cli("cisco_ios", lambda c: asked.append(c) or say.get(c, ""))
check("a router with the internet's routes is not asked for them all, and says so", "show ip route" not in asked and len(short(got)) == 2 and got[-1]["kind"] == "note" and str(R.LIMIT) in got[-1]["text"], (asked, got))


def boom(_c): raise OSError("gone")


check("a device that answers nothing gives nothing", R.from_cli("cisco_ios", boom) == [] and R.from_cli("hp_procurve", boom) == [] and R.parse_ios("") == [])

print("== Cisco ASA, NX-OS, Arista")
ASA = """Gateway of last resort is 192.0.2.1 to network 0.0.0.0

S*       0.0.0.0 0.0.0.0 [1/0] via 192.0.2.1, outside
C        10.20.10.0 255.255.255.0 is directly connected, inside
L        10.20.10.1 255.255.255.255 is directly connected, inside
V        10.77.0.0 255.255.0.0 connected by VPN (advertised), outside
O        10.20.60.0 255.255.255.0
           [110/11] via 10.20.10.2, 3d04h, inside
"""
rows = R.parse_ios(ASA)
check("ASA: masks written out, and a VPN's routes", short(rows) == [("0.0.0.0/0", "192.0.2.1", "outside", "Static"), ("10.20.10.0/24", "", "inside", "Connected"), ("10.20.10.1/32", "", "inside", "Local"),
      ("10.77.0.0/16", "", "outside", "VPN"), ("10.20.60.0/24", "10.20.10.2", "inside", "OSPF")], short(rows))
NX = """IP Route Table for VRF "default"
'*' denotes best ucast next-hop
0.0.0.0/0, ubest/mbest: 1/0
    *via 10.20.99.1, [1/0], 5w2d, static
10.20.30.0/24, ubest/mbest: 1/0, attached
    *via 10.20.30.2, Vlan30, [0/0], 5w2d, direct
10.20.30.2/32, ubest/mbest: 1/0, attached
    *via 10.20.30.2, Vlan30, [0/0], 5w2d, local
10.20.30.7/32, ubest/mbest: 1/0, attached
    *via 10.20.30.7, Vlan30, [250/0], 5w2d, am
10.20.70.0/24, ubest/mbest: 2/0
    *via 10.20.99.1, Eth1/1, [110/41], 1d02h, ospf-1, intra
    *via 10.20.98.1%default, Eth1/2, [110/41], 1d02h, ospf-1, intra
10.90.0.0/16, ubest/mbest: 1/0
    *via Null0, [1/0], 2w0d, static
"""
rows = R.parse_nxos(NX)
check("NX-OS: next hops on lines of their own; an ARP entry is no route", short(rows) == [("0.0.0.0/0", "10.20.99.1", "", "Static"), ("10.20.30.0/24", "", "Vlan30", "Connected"),
      ("10.20.30.2/32", "", "Vlan30", "Local"), ("10.20.70.0/24", "10.20.99.1", "Eth1/1", "OSPF"), ("10.20.70.0/24", "10.20.98.1", "Eth1/2", "OSPF"), ("10.90.0.0/16", "", "Null0", "Static")] and rows[-1]["drop"], short(rows))
EOS = """VRF: default
Codes: C - connected, S - static, K - kernel,
       O - OSPF, IA - OSPF inter area
Gateway of last resort:
 S        0.0.0.0/0 [1/0] via 10.20.99.1, Ethernet1

 C        10.20.80.0/24 is directly connected, Vlan80
 B E      10.44.0.0/16 [200/0] via 10.20.99.1, Ethernet1
                                  via 10.20.98.1, Ethernet2
"""
got = R.from_cli("arista_eos", lambda c: {"show ip route": EOS, "show ip interface brief": "Interface  IP Address      Status  Protocol  MTU\nVlan80     10.20.80.1/24   up      up   1500\n"}.get(c, ""))
check("Arista: its own address is from the interface list", nets(got) == [("10.20.80.0/24", "10.20.80.1", "", "80", "")] and short(got)[2:] == [("10.44.0.0/16", "10.20.99.1", "Ethernet1", "BGP"),
      ("10.44.0.0/16", "10.20.98.1", "Ethernet2", "BGP")], got)

print("== Juniper, MikroTik")
JUN = """
inet.0: 6 destinations, 6 routes (6 active, 0 holddown, 0 hidden)
+ = Active Route, - = Last Active, * = Both

0.0.0.0/0          *[Static/5] 4w2d 01:00:00
                    > to 192.0.2.1 via ge-0/0/0.0
10.20.10.0/24      *[Direct/0] 4w2d 01:00:00
                    > via irb.10
10.20.10.1/32      *[Local/0] 4w2d 01:00:00
                      Local via irb.10
10.20.70.0/24      *[OSPF/10] 1d 02:00:00, metric 2
                    > to 10.20.99.1 via ge-0/0/1.0
                      to 10.20.98.1 via ge-0/0/2.0
10.90.0.0/16       *[Static/5] 4w2d 01:00:00
                      Discard
"""
got = R.from_cli("juniper_junos", lambda c: JUN if c.startswith("show route table inet.0 active-path |") else "")
check("Juniper", short(got) == [("0.0.0.0/0", "192.0.2.1", "ge-0/0/0.0", "Static"), ("10.20.10.0/24", "", "irb.10", "Connected"), ("10.20.10.1/32", "", "irb.10", "Local"),
      ("10.20.70.0/24", "10.20.99.1", "ge-0/0/1.0", "OSPF"), ("10.20.70.0/24", "10.20.98.1", "ge-0/0/2.0", "OSPF"), ("10.90.0.0/16", "", "", "Static")]
      and nets(got) == [("10.20.10.0/24", "10.20.10.1", "", "", "")] and got[-1]["drop"], got)
ROS = """Flags: D - DYNAMIC; A - ACTIVE; c - CONNECT, s - STATIC, d - DHCP, o - OSPF
 0  As  comment=to the branch dst-address=10.60.0.0/16 routing-table=main gateway=10.20.99.2 immediate-gw=10.20.99.2%ether2 distance=1 scope=30 target-scope=10
    DAd  dst-address=0.0.0.0/0 routing-table=main gateway=192.0.2.1 immediate-gw=192.0.2.1%ether1 distance=1 scope=30
    DAc  dst-address=10.20.10.0/24 routing-table=main gateway=bridge immediate-gw=bridge distance=0 scope=10
    DAo  dst-address=10.20.70.0/24 routing-table=main gateway=10.20.99.2%ether2 immediate-gw=10.20.99.2%ether2 distance=110
 1  Xs   dst-address=10.61.0.0/16 routing-table=main gateway=10.20.99.2 distance=1
 2   s   dst-address=10.62.0.0/16 routing-table=main gateway=10.20.77.2 distance=1
 3  As   dst-address=0.0.0.0/0 routing-table=guests gateway=10.20.99.9 immediate-gw=10.20.99.9%ether2 distance=1
"""
got = R.from_cli("mikrotik_routeros", lambda c: {"/ip route print terse": ROS, "/ip address print terse": " 0   address=10.20.10.1/24 network=10.20.10.0 interface=bridge actual-interface=bridge\n"}.get(c, ""))
check("MikroTik: flags say where a route is from; a disabled one is left out", short(got) == [("10.60.0.0/16", "10.20.99.2", "ether2", "Static"), ("0.0.0.0/0", "192.0.2.1", "ether1", "DHCP"),
      ("10.20.10.0/24", "", "bridge", "Connected"), ("10.20.70.0/24", "10.20.99.2", "ether2", "OSPF"), ("10.62.0.0/16", "10.20.77.2", "", "Static"), ("0.0.0.0/0", "10.20.99.9", "ether2", "Static")], short(got))
check("...one it does not use, and one of another table, say so", [r["used"] for r in got[1:]] == [True, True, True, True, False, True] and got[-1]["table"] == "guests" and got[1]["table"] == "", got)
check("...and its address is the network's", nets(got) == [("10.20.10.0/24", "10.20.10.1", "", "", "")], nets(got))
six = "Flags: X - disabled, A - active, D - dynamic, C - connect, S - static\n 0 A S  dst-address=0.0.0.0/0 gateway=192.0.2.1 gateway-status=192.0.2.1 reachable via  ether1 distance=1 scope=30\n 1 ADC  dst-address=10.20.10.0/24 pref-src=10.20.10.1 gateway=bridge distance=0 scope=10\n 2 A SB dst-address=10.90.0.0/16 type=blackhole distance=1\n"
check("RouterOS 6 writes them otherwise", [(r["dest"], r["source"], r["used"], r["drop"]) for r in R.parse_routeros(six)] == [("0.0.0.0/0", "Static", True, False), ("10.20.10.0/24", "Connected", True, False), ("10.90.0.0/16", "Static", True, True)], R.parse_routeros(six))

print("== FortiGate, Palo Alto")
got = R.fortinet_networks({"results": {"wan1": {"name": "wan1", "ip": "192.0.2.2", "mask": 30, "link": True}, "lan": {"name": "lan", "alias": "Office", "ip": "10.20.10.1", "mask": 24}, "dmz": {"name": "dmz", "ip": "0.0.0.0", "mask": 0},
                                       "tun1": {"name": "tun1", "ip": "10.20.200.1", "mask": 24, "type": "tunnel"}}})
check("FortiGate: interfaces with an address; the internet's and a tunnel's are told apart", nets(got) == [("192.0.2.0/30", "192.0.2.2", "", "", "wan"), ("10.20.10.0/24", "10.20.10.1", "Office", "", ""), ("10.20.200.0/24", "10.20.200.1", "", "", "vpn")], nets(got))
got = R.fortinet_routes({"results": [{"ip_version": 4, "type": "static", "ip_mask": "0.0.0.0/0", "distance": 10, "metric": 0, "gateway": "192.0.2.1", "interface": "wan1"},
                                     {"type": "connect", "ip_mask": "10.20.10.0/24", "gateway": "0.0.0.0", "interface": "lan"}, {"type": "bgp", "ip_mask": "10.9.0.0/16", "gateway": "10.20.10.9", "interface": "lan", "vrf": 3}]})
check("...its routes, of the main one of its tables", short(got) == [("0.0.0.0/0", "192.0.2.1", "wan1", "Static"), ("10.20.10.0/24", "", "lan", "Connected")], got)
PAN = """<response status="success"><result><flags>flags: A:active</flags>
<entry><virtual-router>default</virtual-router><destination>0.0.0.0/0</destination><nexthop>192.0.2.1</nexthop><metric>10</metric><flags>A S </flags><age/><interface>ethernet1/1</interface></entry>
<entry><virtual-router>default</virtual-router><destination>10.20.10.0/24</destination><nexthop>10.20.10.1</nexthop><metric>0</metric><flags>A C </flags><interface>ethernet1/2.10</interface></entry>
<entry><virtual-router>default</virtual-router><destination>10.20.10.1/32</destination><nexthop>0.0.0.0</nexthop><metric>0</metric><flags>A H </flags><interface/></entry>
<entry><virtual-router>default</virtual-router><destination>10.20.70.0/24</destination><nexthop>10.20.10.9</nexthop><metric>20</metric><flags>  Oi</flags><interface>ethernet1/2.10</interface></entry></result></response>"""
got = R.panos_routes(PAN)
check("Palo Alto: routes with their flags", short(got) == [("0.0.0.0/0", "192.0.2.1", "ethernet1/1", "Static"), ("10.20.10.0/24", "", "ethernet1/2.10", "Connected"), ("10.20.10.1/32", "", "", "Local"),
      ("10.20.70.0/24", "10.20.10.9", "ethernet1/2.10", "OSPF")] and [r["used"] for r in got] == [True, True, True, False], got)
got = R.panos_networks("<response status='success'><result><ifnet><entry><name>ethernet1/2.10</name><zone>trust</zone><tag>10</tag><ip>10.20.10.1/24</ip></entry><entry><name>tunnel.1</name><zone>vpn</zone><tag>0</tag><ip>N/A</ip></entry></ifnet></result></response>")
check("...and interfaces with zone and tag", nets(got) == [("10.20.10.0/24", "10.20.10.1", "trust", "10", "")] and R.panos_networks("not xml") == [], got)

print("== SNMP")


class Client:
    def __init__(self, tables, scalars): self.t, self.s = tables, scalars
    def try_column(self, oid): return dict(self.t.get(oid, {}))
    def try_get(self, *oids): return {o: self.s[o] for o in oids if o in self.s}


FWD = {"1.3.6.1.2.1.4.1.0": 1}
base = {"1.3.6.1.2.1.4.20.1.3": {"10.20.10.1": "255.255.255.0", "192.0.2.2": "255.255.255.252", "127.0.0.1": "255.0.0.0"}, "1.3.6.1.2.1.4.20.1.2": {"10.20.10.1": 10, "192.0.2.2": 1, "127.0.0.1": 9},
        "1.3.6.1.2.1.31.1.1.1.1": {"1": "Gi0/0", "10": "Vl10"}, "1.3.6.1.2.1.31.1.1.1.18": {"10": "Users"}}
T = "1.3.6.1.2.1.4.24.7.1."
new = {T + "7": {"1.4.0.0.0.0.0.2.0.0.1.4.192.0.2.1": 1, "1.4.10.20.10.0.24.2.0.0.0.0": 10, "1.4.10.20.10.1.32.3.0.0.10.1.4.0.0.0.0": 10, "1.4.10.20.70.0.24.2.0.0.1.4.10.20.10.9": 10, "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.0.64.2.0.0.0.0": 1},
       T + "9": {"1.4.0.0.0.0.0.2.0.0.1.4.192.0.2.1": 3, "1.4.10.20.10.0.24.2.0.0.0.0": 2, "1.4.10.20.10.1.32.3.0.0.10.1.4.0.0.0.0": 2, "1.4.10.20.70.0.24.2.0.0.1.4.10.20.10.9": 13}}
got = R.from_snmp(Client({**base, **new}, FWD))
want = [("0.0.0.0/0", "192.0.2.1", "Gi0/0", "Static"), ("10.20.10.0/24", "", "Vl10", "Connected"), ("10.20.10.1/32", "", "Vl10", "Local"), ("10.20.70.0/24", "10.20.10.9", "Vl10", "OSPF")]
check("addresses with the interface, its description and its VLAN", nets(got) == [("10.20.10.0/24", "10.20.10.1", "Users", "10", ""), ("192.0.2.0/30", "192.0.2.2", "", "", "")], nets(got))
check("the newer routing table", short(got) == want, short(got))
T = "1.3.6.1.2.1.4.24.4.1."
mid = {T + "5": {"0.0.0.0.0.0.0.0.0.192.0.2.1": 1, "10.20.10.0.255.255.255.0.0.0.0.0.0": 10, "10.20.10.1.255.255.255.255.0.0.0.0.0": 10, "10.20.70.0.255.255.255.0.0.10.20.10.9": 10},
       T + "7": {"0.0.0.0.0.0.0.0.0.192.0.2.1": 3, "10.20.10.0.255.255.255.0.0.0.0.0.0": 2, "10.20.10.1.255.255.255.255.0.0.0.0.0": 2, "10.20.70.0.255.255.255.0.0.10.20.10.9": 13}}
got = R.from_snmp(Client({**base, **mid}, FWD))
check("...the one before it", short(got) == want, short(got))
T = "1.3.6.1.2.1.4.21.1."
old = {T + "11": {"0.0.0.0": "0.0.0.0", "10.20.70.0": "255.255.255.0"}, T + "7": {"0.0.0.0": "192.0.2.1", "10.20.70.0": "10.20.10.9"}, T + "2": {"0.0.0.0": 1, "10.20.70.0": 10}, T + "9": {"0.0.0.0": 3, "10.20.70.0": 13}}
got = R.from_snmp(Client({**base, **old}, FWD))
check("...and the oldest", short(got) == [want[0], want[3]], short(got))
check("a device that does not route has no networks of its own", R.from_snmp(Client({**base, **new}, {"1.3.6.1.2.1.4.1.0": 2})) == [] and R.from_snmp(Client({**base, **new}, {})) == [])
got = R.from_snmp(Client({**base, **new}, {**FWD, "1.3.6.1.2.1.4.24.6.0": 940000}))
check("a table of the whole internet is not read, and that is said", short(got) == [] and len(nets(got)) == 2 and got[-1]["kind"] == "note", got)

print("== UniFi")
UU = lambda n: f"0000000{n}-1111-4222-8333-444444444444"
CONF = [{"_id": "a1", "external_id": UU(1), "name": "Office", "purpose": "corporate", "ip_subnet": "10.20.0.1/22", "vlan_enabled": False, "vlan": "", "enabled": True},
        {"_id": "a2", "external_id": UU(2), "name": "Cameras", "purpose": "corporate", "ip_subnet": "10.20.10.1/24", "vlan_enabled": True, "vlan": 10, "enabled": True},
        {"_id": "a3", "external_id": UU(3), "name": "Fiber", "purpose": "wan", "x_wan_password": "hunter2", "wan_type": "pppoe"},
        {"_id": "a4", "external_id": UU(4), "name": "To the branch", "purpose": "site-vpn", "x_ipsec_pre_shared_key": "hunter2", "enabled": True},
        {"_id": "a5", "external_id": UU(5), "name": "Old", "purpose": "corporate", "ip_subnet": "10.99.0.1/24", "enabled": False},
        {"_id": "a6", "name": "Labs", "purpose": "corporate", "ip_subnet": "10.20.30.1/24", "vlan": 30, "vlan_enabled": True, "gateway_type": "switch", "gateway_device": "02:00:00:00:00:22"},
        {"_id": "a7", "name": "Only a VLAN", "purpose": "vlan-only", "vlan": 77}]
LIVE = {"items": [
    {"destination": "10.20.0.0/22", "nexthops": [{"in_use": True, "interface": UU(1), "weight": 1}], "origin": "Kernel", "scope": 253, "type": "unicast"},
    {"destination": "10.20.10.0/24", "nexthops": [{"in_use": True, "interface": UU(9), "weight": 1}], "origin": "Kernel", "scope": 253, "type": "unicast"},
    {"destination": "0.0.0.0/0", "nexthops": [{"in_use": True, "weight": 1}], "origin": "PBR", "scope": 0, "table": 251, "type": "blackhole"},
    {"destination": "198.51.100.0/24", "nexthops": [{"in_use": True, "interface": UU(3), "weight": 1}], "origin": "Kernel", "scope": 253, "type": "unicast"},
    {"destination": "0.0.0.0/0", "distance": 200, "nexthops": [{"gateway": "198.51.100.1", "in_use": True, "interface": UU(3), "weight": 1}], "origin": "DHCP", "scope": 0, "table": UU(3), "type": "unicast"},
    {"destination": "10.255.0.2/32", "nexthops": [{"in_use": True, "interface": UU(4), "weight": 1}], "origin": "VPN", "scope": 253, "type": "unicast"},
    {"destination": "172.16.5.0/24", "distance": 20, "nexthops": [{"gateway": "10.255.0.2", "in_use": True, "interface": UU(4), "weight": 1}], "origin": "OSPF", "scope": 0, "type": "unicast"},
    {"destination": "172.16.9.0/24", "nexthops": [{"gateway": "10.20.0.9", "in_use": True, "interface": UU(8), "weight": 1}], "origin": "Static", "scope": 0, "type": "unicast"}], "truncated": False}
GW = {"type": "udm", "mac": "02:00:00:00:00:11", "name": "gw", "wan1": {"ip": "198.51.100.7", "netmask": "255.255.255.0", "gateway": "198.51.100.1", "up": True}, "wan2": {"up": False}}
from core import topology as T
WHO = T.unifi_routers([GW, {"type": "usw", "mac": "02:00:00:00:00:22", "name": "Core switch"}], "console")


def answers(say):
    def get(path):
        v = say.get(path)
        if v is None:
            raise ValueError(f"this API key may not read {path} (HTTP 401)")
        return v
    return get


got = R.unifi(answers({"s/default/rest/networkconf": CONF}), answers({"site/default/routes": LIVE}), "default", WHO)
check("the networks by name, the internet port under its own name, a VPN without addresses; not a disabled one, not a bare VLAN", nets(got) == [
    ("10.20.0.0/22", "10.20.0.1", "Office", "", ""), ("10.20.10.0/24", "10.20.10.1", "Cameras", "10", ""), ("", "", "To the branch", "", "vpn"),
    ("10.20.30.0/24", "10.20.30.1", "Labs", "30", ""), ("198.51.100.0/24", "198.51.100.7", "Fiber", "", "wan")], nets(got))
tunnels = [{"name": "By IPsec", "purpose": "site-vpn", "ipsec_tunnel_ip_enabled": True, "ipsec_tunnel_ip": "10.255.7.1/30"}, {"name": "Switched off", "purpose": "site-vpn", "ipsec_tunnel_ip_enabled": False, "ipsec_tunnel_ip": "10.255.8.1/30"},
           {"name": "By OpenVPN", "purpose": "site-vpn", "openvpn_local_address": "10.255.9.1"}, {"name": "Odd", "purpose": "site-vpn", "openvpn_local_address": "gw.example"}]
check("a VPN's own tunnel address, where the console has one", nets(R.unifi_networks(tunnels)[0]) == [("", "10.255.7.1", "By IPsec", "", "vpn"), ("", "", "Switched off", "", "vpn"), ("", "10.255.9.1", "By OpenVPN", "", "vpn"), ("", "", "Odd", "", "vpn")], nets(R.unifi_networks(tunnels)[0]))
check("a network that a switch routes is that switch's", {r["name"]: r["device"] for r in got if r["kind"] == "net"} == {"Office": "console", "Cameras": "console", "To the branch": "console", "Labs": "Core switch", "Fiber": "console"})
check("the live routes, each with the network's name for its interface: by its id, else by what is connected there, never the bare id", short(got) == [
    ("10.20.0.0/22", "", "Office", "Connected"), ("10.20.10.0/24", "", "Cameras", "Connected"), ("0.0.0.0/0", "", "", "Policy"), ("198.51.100.0/24", "", "Fiber", "Connected"),
    ("0.0.0.0/0", "198.51.100.1", "Fiber", "DHCP"), ("10.255.0.2/32", "", "To the branch", "VPN"), ("172.16.5.0/24", "10.255.0.2", "To the branch", "OSPF"), ("172.16.9.0/24", "10.20.0.9", "", "Static")], short(got))
check("a policy's table keeps its number; an internet port's is the main one", [r["table"] for r in got if r["kind"] == "route" and r["dest"] == "0.0.0.0/0"] == ["251", ""])
check("no key or password of the network list is kept", "hunter2" not in repr(got))
old = [{"pfx": "0.0.0.0/0", "nh": [{"t": "S>*", "via": "198.51.100.1", "intf": "eth4"}], "type": "S"}, {"pfx": "10.20.0.0/22", "nh": [{"t": "C>*", "intf": "br0"}], "type": "C>*"}]
got = R.unifi(answers({"s/default/rest/networkconf": CONF, "s/default/stat/routing": old}), answers({}), "default", WHO)
check("an older console's table is read too", short(got) == [("0.0.0.0/0", "198.51.100.1", "eth4", "Static"), ("10.20.0.0/22", "", "br0", "Connected")] and not [r for r in got if r["kind"] == "note"], got)
got = R.unifi(answers({"s/default/rest/networkconf": CONF, "s/default/stat/routing": [], "s/default/rest/routing": [
    {"type": "static-route", "enabled": True, "static-route_network": "172.16.9.0/24", "static-route_type": "nexthop-route", "static-route_nexthop": "10.20.0.9", "static-route_distance": 1},
    {"type": "static-route", "enabled": False, "static-route_network": "172.16.8.0/24", "static-route_nexthop": "10.20.0.9"}]}), answers({}), "default", WHO)
check("without a live table: the static routes that are set, and the way out from the internet port", short(got) == [("172.16.9.0/24", "10.20.0.9", "", "Static"), ("0.0.0.0/0", "198.51.100.1", "WAN1", "DHCP")], short(got))
check("...and why", [r["text"] for r in got if r["kind"] == "note"] == ["live routing table not read: this API key may not read site/default/routes (HTTP 401)"], [r for r in got if r["kind"] == "note"])
got = R.unifi(answers({}), answers({}), "default", WHO)
check("a console that refuses it all: its internet port, and two notes", len(nets(got)) == 1 and sum(r["kind"] == "note" for r in got) == 2 and all(r["device"] == "console" for r in got), got)
check("a console without a gateway routes nothing", T.unifi_routers([{"type": "usw", "mac": "02:00:00:00:00:22"}], "console") == {})

print("== asking a firewall")
import requests
from core import profiles
profiles.secret = lambda d, kind="main": "the-token"
calls = []


class Resp:
    def __init__(self, body, code=200): self.body, self.status_code, self.text = body, code, body if isinstance(body, str) else ""
    def json(self): return self.body
    def raise_for_status(self):
        if self.status_code >= 400:
            e = requests.HTTPError(f"{self.status_code} for url https://10.20.10.1/secret-path"); e.response = self
            raise e


def ask(url, params=None, headers=None, **kw):
    calls.append((url.split("/api/")[1], (params or {}).get("cmd", "")))
    if "system/interface" in url: return Resp({"results": {"lan": {"name": "lan", "ip": "10.20.10.1", "mask": 24}}})
    if "router/ipv4" in url: return Resp({}, 403)
    if "routing><route>" in calls[-1][1]: return Resp(PAN)
    return Resp("<response/>" if params else {"results": []})


requests.get = ask
base_dev = dict(name="fw", vendor="fortinet", host="10.20.10.1", port=0, platform="", username="", site="", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None)
_l2, l3 = T.discover(base_dev)
check("a FortiGate's networks are read; the table its token may not see is a note, without the address asked", nets(l3) == [("10.20.10.0/24", "10.20.10.1", "", "", "")] and [r["text"] for r in l3 if r["kind"] == "note"] == ["networks and routes not read: HTTP 403"], l3)
_l2, l3 = T.discover({**base_dev, "vendor": "paloalto"})
check("a Palo Alto is asked with show commands only", len(short(l3)) == 4 and all(c.startswith("<show>") for _u, c in calls if c) and {r["device"] for r in l3} == {"fw"}, calls)

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
