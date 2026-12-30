# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# VLANs on the topology map (core/vlans.py): what each vendor's answer says of a port, and whether the two ends of a link agree.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import json, os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "vlans%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingvlans%d" % int(time.time()))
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
from core import snmp, topology, vlans
def dev(name, host, vendor="cisco", **kw):
    db.save_device({**dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""), **kw})
def short(ports): return {p["port"]: (p["mode"], p["native"], p["vlans"], p["voice"], p["member"]) for p in ports}

print("== lists")
check("a list and its ranges", vlans.numbers("1,10,20-22") == {1, 10, 20, 21, 22} and vlans.ranges({1, 10, 20, 21, 22}) == "1,10,20-22")
check("two in a row are two, words are nothing", vlans.ranges({10, 11}) == "10,11" and vlans.numbers("none") == set() and vlans.numbers("10 (Users2)") == {10})
check("1-4094 is all", vlans.ranges(vlans.numbers("1-4094")) == "all")

print("== show commands")
IOS = """Name: Gi1/0/1
Switchport: Enabled
Administrative Mode: trunk
Operational Mode: trunk (member of bundle Po12)
Administrative Trunking Encapsulation: dot1q
Negotiation of Trunking: On
Access Mode VLAN: 1 (default)
Trunking Native Mode VLAN: 99 (Native)
Administrative Native VLAN tagging: enabled
Voice VLAN: none
Trunking VLANs Enabled: 10,20,30-33,
     40,50
Pruning VLANs Enabled: 2-1001

Name: Gi1/0/2
Switchport: Enabled
Administrative Mode: static access
Operational Mode: static access
Access Mode VLAN: 10 (Users)
Trunking Native Mode VLAN: 1 (default)
Voice VLAN: 110 (Voice)
Trunking VLANs Enabled: ALL

Name: Gi1/0/3
Switchport: Enabled
Administrative Mode: trunk
Operational Mode: down
Trunking Native Mode VLAN: 1 (default)
Voice VLAN: none
Trunking VLANs Enabled: ALL

Name: Gi1/0/4
Switchport: Disabled

Name: Gi1/0/5
Switchport: Enabled
Administrative Mode: dynamic auto
Operational Mode: down
Access Mode VLAN: 1 (default)

Name: Gi1/0/6
Switchport: Enabled
Administrative Mode: tunnel
Operational Mode: tunnel
Access Mode VLAN: 500 (Customer)
"""
got = short(vlans.parse_switchport(IOS))
check("Cisco: a trunk with its native VLAN, a list over two lines, the Port-Channel", got["Gi1/0/1"] == ("trunk", "99", "10,20,30-33,40,50", "", "Po12"), got.get("Gi1/0/1"))
check("...an access port with its voice VLAN", got["Gi1/0/2"] == ("access", "10", "10", "110", ""), got.get("Gi1/0/2"))
check("...a trunk that is down, with all VLANs", got["Gi1/0/3"] == ("trunk", "1", "all", "", ""), got.get("Gi1/0/3"))
check("...a routed port is left out; one that has not decided and a tunnel are neither", "Gi1/0/4" not in got and got["Gi1/0/5"][0] == "" and got["Gi1/0/6"][:3] == ("", "", ""), got)
NX = "Name: Ethernet1/1\n  Switchport: Enabled\n  Switchport Monitor: Not enabled\n  Operational Mode: trunk\n  Access Mode VLAN: 1 (default)\n  Trunking Native Mode VLAN: 1 (default)\n  Trunking VLANs Allowed: 1-4094\n  Voice VLAN: none\n"
check("NX-OS says Allowed", short(vlans.parse_switchport(NX)) == {"Ethernet1/1": ("trunk", "1", "all", "", "")}, short(vlans.parse_switchport(NX)))
EOS = "Name: Et1\nSwitchport: Enabled\nAdministrative Mode: trunk\nOperational Mode: trunk\nMAC Address Learning: enabled\nAccess Mode VLAN: 1 (default)\nTrunking Native Mode VLAN: 5 (inactive)\nAdministrative Native VLAN tagging: disabled\nTrunking VLANs Enabled: 10-12\nStatic Trunk Groups:\n\n"
check("Arista", short(vlans.parse_switchport(EOS)) == {"Et1": ("trunk", "5", "10-12", "", "")}, short(vlans.parse_switchport(EOS)))
VB = "VLAN Name                             Status    Ports\n---- -------------------------------- --------- -------------------------------\n1    default                          active    Gi1/0/9\n10   Users                            active    Gi1/0/2\n                                                Gi1/0/3\n20   VLAN0020                         active    \n30   Guest WiFi                       suspended\n1002 fddi-default                     act/unsup \n"
check("the VLANs a Cisco has, with their names", vlans.parse_names(VB) == {"1": "", "10": "Users", "20": "", "30": "Guest WiFi", "1002": "fddi-default"}, vlans.parse_names(VB))

EX = """Interface    State  VLAN members        Tag   Tagging  Blocking
ge-0/0/0.0   up     Users               10    untagged unblocked
ge-0/0/1.0   up     Users               10    tagged   unblocked
                    Voice               20    tagged   unblocked
                    Native              99    untagged unblocked
ae0.0        up     Users               10    tagged   unblocked
ge-0/0/5.0   down   default                   untagged unblocked
"""
ports, names = vlans.parse_junos(EX)
check("Juniper EX", {k: v[:3] for k, v in short(ports).items()} == {"ge-0/0/0": ("access", "10", "10"), "ge-0/0/1": ("trunk", "99", "10,20,99"), "ae0": ("trunk", "", "10"), "ge-0/0/5": ("access", "", "")} and names == {"10": "Users", "20": "Voice", "99": "Native"}, (short(ports), names))
ELS = """Routing Instance Name : default-switch
Logical Interface flags (DL - disable learning, AD - packet action drop,
                         LH - MAC limit hit, DN - interface down )

Logical          Vlan          TAG     MAC         STP         Logical           Tagging
interface        members               limit       state       interface flags
ge-0/0/0.0                             65535                                     untagged
                 employee-vlan 10      65535       Forwarding                    untagged
xe-0/0/1.0                             65535                                     tagged
                 employee-vlan 10      65535       Forwarding                    tagged
                 v20           20      65535       Discarding                    tagged
                 default       1       65535       Forwarding                    untagged
xe-0/0/2.0                             65535                                     tagged
                 default       1       65535       Forwarding                    untagged
"""
ports, names = vlans.parse_junos(ELS)
check("Juniper with Enhanced Layer 2: a port's VLANs are under it; a trunk with the native VLAN alone is one", {k: v[:3] for k, v in short(ports).items()} ==
      {"ge-0/0/0": ("access", "10", "10"), "xe-0/0/1": ("trunk", "1", "1,10,20"), "xe-0/0/2": ("trunk", "1", "1")} and names == {"10": "employee-vlan", "20": "", "1": ""}, (short(ports), names))

CX = """Interface 1/1/1 is up
 Admin state is up
 Link state: up for 3 days (since Mon Jan 05 10:00:00 UTC 2026)
 Description: Uplink
 Hardware: Ethernet, MAC Address: aa:00:00:00:00:01
 MTU 1500
 VLAN Mode: native-untagged
 Native VLAN: 1
 Allowed VLAN List: 1,10,20,
                    30-32
 Rate collection interval: 300 seconds

Interface 1/1/2 is up
 VLAN Mode: access
 Access VLAN: 10

Interface 1/1/3 is up
 Description: member
Aggregate lag10 is up
 Aggregated-interfaces : 1/1/3 1/1/4
 VLAN Mode: native-tagged
 Native VLAN: 99
 Allowed VLAN List: 10

Interface vlan10 is up
 IPv4 address 192.0.2.1/24
"""
got = short(vlans.parse_aoscx(CX))
check("AOS-CX: trunk, access, a LAG whose native VLAN is tagged, and its members", got == {"1/1/1": ("trunk", "1", "1,10,20,30-32", "", ""), "1/1/2": ("access", "10", "10", "", ""),
      "lag10": ("trunk", "", "10,99", "", ""), "1/1/3": ("", "", "", "", "lag10"), "1/1/4": ("", "", "", "", "lag10")}, got)
PV = """ Status and Counters - VLAN Information - for ports 1

  Port name: Uplink
  VLAN ID Name                 | Status     Voice Jumbo Mode
  ------- -------------------- + ---------- ----- ----- --------
  1       DEFAULT_VLAN         | Port-based No    No    Untagged
  10      Users                | Port-based No    No    Tagged
  20      Voice Phones         | Port-based Yes   No    Tagged

 Status and Counters - VLAN Information - for ports 2

  VLAN ID Name                 | Status     Voice Jumbo Mode
  ------- -------------------- + ---------- ----- ----- --------
  10      Users                | Port-based No    No    Untagged

 Status and Counters - VLAN Information - for ports Trk1

  VLAN ID Name                 | Status     Voice Jumbo Mode
  ------- -------------------- + ---------- ----- ----- --------
  10      Users                | Port-based No    No    Tagged
"""
TR = "\n Load Balancing Method:  L3-based (default)\n\n  Port | Name                             Type       | Group  Type    \n  ---- + -------------------------------- ---------- + ------ --------\n  23   | To core                          100/1000T  | Trk1   LACP    \n  24   |                                  100/1000T  | Trk1   LACP    \n"
def answers(d):
    def send(c):
        asked.append(c)
        if c not in d: raise ValueError("invalid input")
        return d[c]
    return send
asked = []
r = vlans.from_cli("aruba_osswitch", answers({"show vlans ports all detail": PV, "show trunks": TR, "show vlans": "  VLAN ID Name                 | Status     Voice Jumbo\n  ------- + \n  1       DEFAULT_VLAN         | Port-based No    No\n  10      Users                | Port-based No    No\n"}))[0]
check("ArubaOS-Switch, with its trunk groups", short(r["ports"]) == {"1": ("trunk", "1", "1,10,20", "", ""), "2": ("access", "10", "10", "", ""), "Trk1": ("trunk", "", "10", "", ""), "23": ("", "", "", "", "Trk1"), "24": ("", "", "", "", "Trk1")}
      and r["names"] == {"1": "", "10": "Users"}, r)
ROS = {"/interface bridge vlan print terse without-paging": " 0   bridge=bridge1 vlan-ids=10,20-21 tagged=bridge1,ether1 untagged=\"\" current-tagged=bridge1,ether1 current-untagged=\"\"\n 1   bridge=bridge1 vlan-ids=30 tagged=ether1 untagged=ether3\n 2 D bridge=bridge1 vlan-ids=1 current-tagged=\"\" current-untagged=bridge1,ether1,ether2\n 3 X bridge=bridge1 vlan-ids=99 tagged=ether1\n 4   bridge=plain vlan-ids=5 tagged=ether9\n",
       "/interface bridge port print terse without-paging": " 0     interface=ether1 bridge=bridge1 pvid=1\n 1     interface=ether2 bridge=bridge1 pvid=1\n 2     interface=ether3 bridge=bridge1 pvid=30\n 3 I   interface=ether4 bridge=bridge1 pvid=20\n 4     interface=ether9 bridge=plain pvid=1\n",
       "/interface bridge print terse without-paging": " 0 R name=bridge1 vlan-filtering=yes\n 1 R name=plain vlan-filtering=no\n",
       "/interface vlan print terse without-paging": " 0 R name=Users vlan-id=10 interface=bridge1\n 1 R name=ISP vlan-id=835 interface=sfp1\n 2 R name=TV vlan-id=836 interface=sfp1\n",
       "/interface bonding print terse without-paging": " 0 R name=bond1 slaves=ether5,ether6 mode=802.3ad\n"}
r = vlans.from_cli("mikrotik_routeros", answers(ROS))[0]
check("MikroTik: a bridge with VLAN filtering, VLAN interfaces on a port, bonds; not a bridge that passes everything", short(r["ports"]) ==
      {"ether1": ("trunk", "1", "1,10,20,21,30", "", ""), "ether2": ("access", "1", "1", "", ""), "ether3": ("access", "30", "30", "", ""), "ether4": ("access", "20", "20", "", ""), "sfp1": ("trunk", "", "835,836", "", ""),
       "ether5": ("", "", "", "", "bond1"), "ether6": ("", "", "", "", "bond1")} and r["names"]["10"] == "Users", r)
asked = []
r = vlans.from_cli("cisco_xe", answers({"show interfaces switchport": IOS, "show vlan brief": VB}), {"gi1/0/2": "Po3"})[0]
check("over a session: only show commands, the VLANs it has, and the Port-Channels already read", all(c.startswith("show ") for c in asked) and r["names"]["10"] == "Users" and short(r["ports"])["Gi1/0/2"][4] == "Po3" and not r["uses"], (asked, r["names"]))
check("a router that does not know the command says nothing", vlans.from_cli("cisco_ios", answers({"show interfaces switchport": "% Invalid input detected at '^' marker."})) == [])
check("a command that fails says why", vlans.from_cli("cisco_ios", answers({}))[0]["error"] == "invalid input")
check("an ASA is not asked", vlans.from_cli("cisco_asa", answers({})) == [])
check("what is kept can be stored", json.loads(json.dumps(r)) == r)

print("== SNMP")
N = snmp.NAMES
class Client:
    def __init__(self, cols): self.cols = cols
    def try_column(self, root): return dict(self.cols.get(root, {}))
    def try_get(self, *oids): return {}
def bitmap(found, first=0, size=128):
    b = bytearray(size)
    for n in found: b[(n - first) // 8] |= 0x80 >> (n - first) % 8
    return bytes(b)
IF = {N["ifDescr"]: {"1": "GigabitEthernet1/0/1", "2": "GigabitEthernet1/0/2", "3": "GigabitEthernet1/0/3", "50": "Port-channel5"}, N["ifName"]: {"1": "Gi1/0/1", "2": "Gi1/0/2", "3": "Gi1/0/3", "50": "Po5"}}
T, V = vlans._VTP + ".6.1.1.", vlans._MEMBERSHIP
full = {4: bitmap(range(1024)), 17: bitmap(range(1024)), 18: bitmap(range(1024)), 19: bitmap(range(1023))}
C = {**IF, T + "14": {"1": "1", "2": "2", "50": "1"}, T + "5": {"1": "99", "50": "1"}, T + "4": {"1": bitmap([10, 20]), "50": full[4]}, T + "17": {"1": bitmap([2000], 1024), "50": full[17]}, T + "18": {"50": full[18]}, T + "19": {"50": full[19]},
     V + ".2.2.1.2": {"2": "10"}, V + ".5.1.1.1": {"2": "4096"}, vlans._VTP + ".3.1.1.4": {"1.1": "default", "1.10": "Users", "1.20": "VLAN0020"}, "1.2.840.10006.300.43.1.2.1.1.13": {"1": "50", "2": "0"}}
r = vlans.from_snmp(Client(C))[0]
check("a Cisco: its trunks' bitmaps, the native VLAN, access VLANs, the Port-Channel, the names", short(r["ports"]) == {"Gi1/0/1": ("trunk", "99", "10,20,2000", "", "Po5"), "Po5": ("trunk", "1", "all", "", ""), "Gi1/0/2": ("access", "10", "10", "", "")}
      and r["names"] == {"1": "", "10": "Users", "20": ""}, r)
check("...a port goes by its long name too", next(p for p in r["ports"] if p["port"] == "Gi1/0/1")["aka"] == ["GigabitEthernet1/0/1"])
Q = vlans._Q
P = {**IF, "1.3.6.1.2.1.17.1.4.1.2": {"1": "1", "2": "2", "3": "3"}, Q + ".5.1.1": {"1": "1", "2": "10", "3": "1"}, Q + ".2.1.4": {"0.1": bitmap([1], 1, 4), "0.10": bitmap([1, 2], 1, 4), "0.20": bitmap([1], 1, 4)},
     Q + ".2.1.5": {"0.1": bitmap([1], 1, 4), "0.10": bitmap([2], 1, 4)}, Q + ".3.1.1": {"1": "DEFAULT_VLAN", "10": "Users", "20": "Voice", "30": "Spare"}}
r = vlans.from_snmp(Client(P))[0]
check("any other switch, by the standard tables", short(r["ports"]) == {"Gi1/0/1": ("trunk", "1", "1,10,20", "", ""), "Gi1/0/2": ("access", "10", "10", "", "")} and r["names"] == {"1": "", "10": "Users", "20": "Voice", "30": "Spare"}, r)
S = {k: v for k, v in P.items() if k not in (Q + ".2.1.4", Q + ".2.1.5")}
S.update({Q + ".3.1.2": {"10": bitmap([1, 2], 1, 4)}, Q + ".3.1.4": {"10": bitmap([2], 1, 4)}})
check("...one that only lists what is set", short(vlans.from_snmp(Client(S))[0]["ports"]) == {"Gi1/0/1": ("trunk", "", "10", "", ""), "Gi1/0/2": ("access", "10", "10", "", "")}, short(vlans.from_snmp(Client(S))[0]["ports"]))
J = {**P, vlans._JUNOS_TAGS[1]: {"1": "1", "10": "110", "20": "120"}}
J[Q + ".5.1.1"] = {"1": "1", "2": "10"}
check("a Juniper numbers its VLANs its own way", short(vlans.from_snmp(Client(J))[0]["ports"]) == {"Gi1/0/1": ("trunk", "1", "1,110,120", "", ""), "Gi1/0/2": ("access", "110", "110", "", "")}, short(vlans.from_snmp(Client(J))[0]["ports"]))
check("a device without VLANs says nothing", vlans.from_snmp(Client(IF)) == [])

print("== UniFi")
NETS = [{"_id": "n1", "name": "Default", "purpose": "corporate"}, {"_id": "n10", "name": "Users", "purpose": "corporate", "vlan": 10, "vlan_enabled": True}, {"_id": "n20", "name": "Cameras", "purpose": "vlan-only", "vlan": "20", "vlan_enabled": True},
        {"_id": "w", "name": "WAN", "purpose": "wan", "vlan": 7}, "junk"]
FORMS = [{"_id": "all", "name": "All", "forward": "all", "native_networkconf_id": "n1", "tagged_vlan_mgmt": "auto"}, {"_id": "cam", "forward": "native", "native_networkconf_id": "n20", "tagged_vlan_mgmt": "block_all"}, {"_id": "off", "forward": "disabled"}]
M = lambda n: f"aa:00:00:00:00:{n:02x}"
UD = [{"name": "Gateway", "mac": M(1), "ip": "192.0.2.1", "type": "udm", "port_table": [{"port_idx": 1, "name": "Port 1", "portconf_id": "all"}]},
      {"name": "Closet", "mac": M(2), "type": "usw", "lldp_table": [{"local_port_idx": 1, "local_port_name": "Port 1"}, {"local_port_idx": 6, "local_port_name": "eth5"}],
       "port_table": [{"port_idx": i, "name": f"Port {i}", "portconf_id": "all"} for i in range(1, 10)],
       "port_overrides": [{"port_idx": 2, "portconf_id": "cam"}, {"port_idx": 3, "native_networkconf_id": "n10", "tagged_vlan_mgmt": "custom", "excluded_networkconf_ids": ["n20"], "forward": "customize"}, {"port_idx": 4, "portconf_id": "off"},
                          {"port_idx": 5, "native_networkconf_id": "n10", "tagged_vlan_mgmt": "block_all", "voice_networkconf_id": "n20"}, {"port_idx": 6, "native_networkconf_id": "", "tagged_vlan_mgmt": "auto"},
                          {"port_idx": 8, "aggregate_members": [8, 9], "op_mode": "aggregate", "native_networkconf_id": "n10", "tagged_vlan_mgmt": "auto"}]}, "junk"]
rows = vlans.unifi(UD, NETS, FORMS, "udm", "192.0.2.1")
got = {r["device"]: short(r["ports"]) for r in rows}
check("the gateway is the console's entry", got["udm"] == {"Port 1": ("trunk", "1", "all", "", "")}, got.get("udm"))
c = {k: v[:4] for k, v in got["Closet"].items()}
check("a profile that passes everything; one that blocks tagged traffic", c["Port 1"] == ("trunk", "1", "all", "") and c["Port 2"] == ("access", "20", "20", ""), c)
check("what is set on the port itself comes first: some VLANs left out, a voice network, no native network", c["Port 3"] == ("trunk", "10", "1,10", "") and c["Port 5"] == ("access", "10", "10", "20") and c["eth5"] == ("trunk", "", "all", ""), c)
check("a port that is off is left out; an aggregate's ports are as its first", "Port 4" not in c and c["Port 8"] == c["Port 9"] == ("trunk", "10", "all", ""), c)
check("the networks' names, not the internet's", rows[0]["names"] == {"1": "Default", "10": "Users", "20": "Cameras"}, rows[0]["names"])
check("a console that lists no networks gives none", vlans.unifi(UD, [], FORMS, "udm") == [])

print("== firewalls")
F = {"results": [{"name": "port1", "type": "physical"}, {"name": "Users", "type": "vlan", "vlanid": 10, "interface": "lag1"}, {"name": "vlan20", "type": "vlan", "vlanid": 20, "interface": "lag1"}, {"name": "lag1", "type": "aggregate", "member": [{"interface-name": "port3"}, {"interface-name": "port4"}]},
                 {"name": "DMZ", "type": "vlan", "vlanid": 30, "interface": "port1"}, {"name": "port9", "vlanid": 0, "type": "physical"}, "junk"]}
r = vlans.fortinet(F)[0]
check("a FortiGate: the VLAN interfaces on their ports, an aggregate and its members", short(r["ports"]) == {"lag1": ("trunk", "", "10,20", "", ""), "port1": ("trunk", "", "30", "", ""), "port3": ("", "", "", "", "lag1"), "port4": ("", "", "", "", "lag1")}
      and r["uses"] and r["names"] == {"10": "Users", "20": "", "30": "DMZ"}, r)
LOG = "<response status='success'><result><ifnet><entry><name>ethernet1/1</name><zone>untrust</zone><tag>0</tag></entry><entry><name>ae1.10</name><zone>users</zone><tag>10</tag></entry><entry><name>ae1.20</name><zone/><tag>20</tag></entry></ifnet></result></response>"
ETH = "<response status='success'><result><ethernet><entry name='ethernet1/3'><aggregate-group>ae1</aggregate-group></entry><entry name='ethernet1/1'><layer3><units><entry name='ethernet1/1.5'><tag>5</tag></entry></units></layer3></entry></ethernet></result></response>"
r = vlans.panos(LOG, ETH)[0]
check("a Palo Alto: subinterfaces with a tag, and the ports of the aggregate", short(r["ports"]) == {"ae1": ("trunk", "", "10,20", "", ""), "ethernet1/3": ("", "", "", "", "ae1")} and r["names"]["10"] == "users", r)
check("...without its configuration the tags are still there; without tags nothing is", short(vlans.panos(LOG)[0]["ports"]) == {"ae1": ("trunk", "", "10,20", "", "")} and vlans.panos("<x/>") == [] and vlans.fortinet({"results": []}) == [])

print("== Proxmox")
PX = {"/nodes": [{"node": "pve1"}, {"node": "pve2"}, {"node": "pve3"}], "/cluster/status": [{"type": "cluster", "name": "lab"}, {"type": "node", "name": "pve1", "ip": "192.0.2.11", "local": 1}, {"type": "node", "name": "pve2", "ip": "192.0.2.12", "local": 0}],
      "/cluster/sdn/zones": [{"zone": "z", "type": "vlan", "bridge": "vmbr0"}, {"zone": "vx", "type": "vxlan"}], "/cluster/sdn/vnets": [{"vnet": "lab", "zone": "z", "tag": 60, "alias": "Lab"}, {"vnet": "far", "zone": "vx", "tag": 5000}],
      "/cluster/resources?type=vm": [{"type": "qemu", "vmid": 100, "node": "pve1"}, {"type": "lxc", "vmid": 101, "node": "pve1"}, {"type": "qemu", "vmid": 102, "node": "pve2"}, {"type": "qemu", "vmid": 900, "node": "pve1", "template": 1}, {"type": "qemu", "vmid": 103, "node": "pve1"}],
      "/nodes/pve1/qemu/100/config": {"net0": "virtio=AA:00:00:00:00:10,bridge=vmbr0,firewall=1,tag=20", "net1": "virtio=AA:00:00:00:00:11,bridge=vmbr0,trunks=30;40-41", "name": "web"},
      "/nodes/pve1/lxc/101/config": {"net0": "name=eth0,bridge=lab,hwaddr=AA:00:00:00:00:12,ip=dhcp", "net1": "name=eth1,bridge=vmbr1"}, "/nodes/pve2/qemu/102/config": {"net0": "virtio=AA:00:00:00:00:13,bridge=vmbr0"},
      "/nodes/pve1/network": [{"iface": "eno1", "type": "eth"}, {"iface": "eno2", "type": "eth"}, {"iface": "eno3", "type": "eth"}, {"iface": "bond0", "type": "bond", "slaves": "eno1 eno2"}, {"iface": "vmbr0", "type": "bridge", "bridge_ports": "bond0", "bridge_vlan_aware": 1},
                              {"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno3.70"}, {"iface": "vmbr0.50", "type": "vlan", "comments": "Management\n"}, {"iface": "store", "type": "vlan", "vlan-raw-device": "eno3", "vlan-id": "80"}],
      "/nodes/pve2/network": [{"iface": "eno1", "type": "OVSPort"}, {"iface": "vmbr0", "type": "OVSBridge", "ovs_ports": "eno1 mgmt"}, {"iface": "mgmt", "type": "OVSIntPort", "ovs_bridge": "vmbr0", "ovs_tag": 50}]}
def px(path):
    if path not in PX: raise ValueError("HTTP 500")
    return PX[path]
rows = {r["device"]: r for r in vlans.proxmox(px, "lab-pve", {"192.0.2.12": "node-two"})}
check("the guests' tags and trunks, a VLAN network, the node's own: on the ports of the bond", {k: v[2] for k, v in short(rows["lab-pve"]["ports"]).items()} == {"bond0": "20,30,40,41,50,60", "eno1": "", "eno2": "", "eno3": "70,80"}
      and short(rows["lab-pve"]["ports"])["eno1"][4] == "bond0", short(rows["lab-pve"]["ports"]))
check("...with names where Proxmox has them", rows["lab-pve"]["names"].get("50") == "Management" and rows["lab-pve"]["names"].get("60") == "Lab", rows["lab-pve"]["names"])
check("another node goes by its address in the inventory; Open vSwitch", {k: v[2] for k, v in short(rows["node-two"]["ports"]).items()} == {"eno1": "50"}, rows.get("node-two"))
check("guests and nodes that could not be read are told", "1 guests" in rows["lab-pve"]["error"] and rows["pve3"]["error"] == "HTTP 500", {k: r["error"] for k, r in rows.items()})

print("== do the two ends agree")
T = lambda native, carried: vlans.trunk("x", native, carried)
A = lambda v: vlans.access("x", v)
has = {str(v): "" for v in (1, 10, 20, 30, 99)}
def cmp(a, b, **k): return vlans.compare(a, b, a_name="sw1", b_name="sw2", **k)
check("the same: nothing to say", cmp(T("1", "10,20"), T("1", "10,20")) == [] and cmp(A("10"), A("10")) == [])
check("another native VLAN", cmp(T("1", "10"), T("99", "10")) == ["native VLAN 1 on sw1, 99 on sw2"], cmp(T("1", "10"), T("99", "10")))
check("a VLAN at one end only, either way", cmp(T("1", "10,20,30"), T("1", "10,40")) == ["VLANs 20, 30 allowed on sw1, not allowed on sw2", "VLAN 40 allowed on sw2, not allowed on sw1"], cmp(T("1", "10,20,30"), T("1", "10,40")))
check("...not one that the switch does not have", cmp(T("1", "10-50"), T("1", "10,20"), a_has=has, b_has=has) == ["VLAN 30 allowed on sw1, not allowed on sw2"], cmp(T("1", "10-50"), T("1", "10,20"), a_has=has, b_has=has))
check("all against a list: the VLANs that are there, without VLAN 1", cmp(T("99", "all"), T("99", "10,20"), a_has=has) == ["VLAN 30 allowed on sw1, not allowed on sw2"], cmp(T("99", "all"), T("99", "10,20"), a_has=has))
check("...when they are not known, nothing is made up", cmp(T("1", "all"), T("1", "10")) == [])
check("the native VLAN need not be in the list", cmp(T("99", "10,99"), T("99", "10")) == [])
check("a trunk against an access port, whichever end", cmp(T("1", "10"), A("10")) == ["sw1 is a trunk, sw2 an access port in VLAN 10"] and cmp(A("10"), T("1", "10")) == ["sw2 is a trunk, sw1 an access port in VLAN 10"])
check("access ports in two VLANs", cmp(A("10"), A("20")) == ["access VLAN 10 on sw1, 20 on sw2"])
check("a trunk without a native VLAN is not a mismatch with one that has it", cmp(T("", "10"), T("1", "10")) == [])
check("a host or firewall: what it uses has to be allowed, what it does not use is no matter", cmp(T("1", "10,20"), T("", "20,30"), b_uses=True) == ["VLAN 30 used on sw2, not allowed on sw1"] and cmp(T("1", "all"), T("", "20,30"), b_uses=True, a_has=has) == [])
check("a port that is neither, or was not read", cmp(vlans.port("x"), T("1", "10")) == [] and cmp(None, A("10")) == [])

print("== on the links of a discovery")
dev("sw1", "192.0.2.21"); dev("sw2", "192.0.2.22"); dev("pve", "192.0.2.23", "proxmox"); dev("old", "192.0.2.24")
nb = lambda d, p, name, rp, **k: {"device": d, "from": d, "protocol": "CDP", "local_port": p, "remote_name": name, "remote_port": rp, "remote_desc": "", "remote_addr": "", **k}
L2 = [nb("sw1", "GigabitEthernet1/0/1", "sw2.corp.example", "Gi1/0/1", local_channel="Po1", remote_native="99"), nb("sw1", "GigabitEthernet1/0/5", "old", "Fa0/1", remote_native="1"), nb("sw1", "GigabitEthernet1/0/6", "esx9.corp.example", "vmnic0"),
      nb("sw1", "GigabitEthernet1/0/7", "phone7", "Port 1", remote_native="10")]
L3 = [vlans.row([vlans.trunk("Po1", "1", "10,20"), vlans.port("Gi1/0/1", member="Po1"), vlans.trunk("Gi1/0/5", "99", "all"), vlans.access("Gi1/0/6", "10"), vlans.access("Gi1/0/7", "10"), vlans.access("Gi1/0/8", "10")], {"1": "", "10": "Users", "20": "", "99": ""}, device="sw1"),
      vlans.row([vlans.trunk("Gi1/0/1", "99", "10,20", aka=("GigabitEthernet1/0/1",))], {"10": "users-lan", "20": "Voice"}, device="sw2"), vlans.row([vlans.trunk("vmnic0", "", "30")], {"30": "Prod"}, uses=True, device="esx9"),
      vlans.row([vlans.trunk("bond0", "", "10,40"), vlans.port("eno1", member="bond0")], {"10": "guests"}, uses=True, device="pve")]
nodes, links = topology.build_graph(L2)
vlans.on_links(links, L3, nodes)
by = {l["b"].split(".")[0]: l for l in links}
check("a port of a Port-Channel has the channel's VLANs; the other end by its long name", by["sw2"]["a_vlans"]["vlans"] == "10,20" and by["sw2"]["b_vlans"]["native"] == "99" and by["sw2"]["mismatch"] == ["native VLAN 1 on sw1, 99 on sw2"], by["sw2"])
check("a neighbour that was not read still said its native VLAN over CDP", by["old"]["mismatch"] == ["native VLAN 99 on sw1, 1 on old"], by["old"]["mismatch"])
check("...which is no mismatch when it is the same", by["phone7"]["mismatch"] == [])
check("a host outside the inventory, by the name its neighbour gave it", by["esx9"]["mismatch"] == ["esx9.corp.example is a trunk, sw1 an access port in VLAN 10"], by["esx9"])
check("of all, a link has the VLANs that are there", by["old"]["a_vlans"]["carries"] == "1,10,20,99", by["old"]["a_vlans"])
mac = [{"a": "sw1", "b": "pve", "a_port": "Gi1/0/8", "b_port": "", "change": "", "mac": True}]
vlans.on_links(mac, L3, nodes)
check("a host seen by its MAC address: its only way out", mac[0]["b_vlans"]["vlans"] == "10,40" and len(mac[0]["mismatch"]) == 1, mac[0])
check("a VLAN's name is what most switches call it", vlans.names_of(L3) == {"10": "Users", "20": "Voice", "30": "Prod"}, vlans.names_of(L3))
check("which links carry a VLAN, and how", [(vlans.has(by["sw2"], "20"), vlans.has(by["old"], "99"), vlans.has(by["old"], "77"), vlans.has(by["sw2"], "30"))] == [("tagged", "untagged", "", "")], [vlans.has(l, "99") for l in links])
check("what a link is", [vlans.main(by[n]) for n in ("sw2", "phone7")] == [("trunk", ""), ("access", "10")] and vlans.main({}) == ("", ""))
names = vlans.names_of(L3)
check("in words", vlans.words(by["phone7"]["a_vlans"], names) == "Access, VLAN 10 Users" and vlans.words(by["sw2"]["a_vlans"], names) == "Trunk, native 1, VLANs 10, 20" and vlans.words(by["sw2"]["a_vlans"], names, long=True) == "Trunk, native 1, VLANs 10 Users, 20 Voice"
      and vlans.words(by["old"]["a_vlans"]) == "Trunk, native 99, all VLANs" and vlans.words(None) == "", vlans.words(by["sw2"]["a_vlans"], names, long=True))
gone = [{**by["sw2"], "change": "gone"}]
check("a link that is gone has no mismatch", vlans.on_links(gone, L3, nodes)[0]["mismatch"] == [])

print("== read in a discovery")
CDP = "-------------------------\nDevice ID: sw2.corp.example\nEntry address(es): \n  IP address: 192.0.2.22\nPlatform: cisco WS-C3850,  Capabilities: Switch IGMP \nInterface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet1/0/1\nHoldtime : 140 sec\n\nNative VLAN: 99\nDuplex: full\n"
check("CDP's native VLAN from the command line", topology.parse("cisco_ios", "show cdp neighbors detail", CDP)[0].get("remote_native") == "99", topology.parse("cisco_ios", "show cdp neighbors detail", CDP))
c = N["cdpCacheEntry"]
S = Client({c + ".6": {"1.1": "sw2"}, c + ".7": {"1.1": "Gi1/0/1"}, c + ".11": {"1.1": "99"}, N["ifDescr"]: {"1": "Gi1/0/1"}})
check("...and over SNMP", snmp.neighbors(S)[0].get("remote_native") == "99", snmp.neighbors(S))
keys = lambda **k: {d["key"] for d in topology.devices(**k)}
check("Proxmox is asked, but is no device that reports neighbours", "pve" in keys() and "pve" not in keys(hosts=False))
nodes, links = topology.build_graph([nb("sw1", "Gi1/0/9", "pve", "eno1")])
check("...so a link to it is not one-way", links[0]["unasked"] and not links[0]["oneway"])
_n, adj = topology.build_l3([{"device": "sw1", "protocol": "BGP", "neighbor": "192.0.2.23", "state": "Established", "up": True, "interface": "", "as": "65001", "router_id": ""}, vlans.row(device="pve")])
check("...nor is an adjacency with it, though its VLANs were read", adj and adj[0]["unasked"], adj)
from drivers import DRIVERS
class Proxmox:
    def __init__(self, dev, th, opts): self.dev = dev
    def data(self, path): return px(path)
real, DRIVERS["proxmox"] = DRIVERS["proxmox"], Proxmox
rows, l3 = topology.discover(db.find_device("pve")); DRIVERS["proxmox"] = real
check("a Proxmox entry gives its VLANs", rows == [] and {r["device"] for r in l3} == {"pve", "pve2", "pve3"} and l3[0]["kind"] == "vlans", l3)
L3 = [{**r, "from": r["device"]} for r in L3]
topology.remember(L2, L3); topology.remember(L2, L3)
check("they are kept with the latest discovery, not with each of the older ones", len([r for r in topology.last()["l3"] if r["kind"] == "vlans"]) == 4 and not topology.last()["prev_l3"] and topology.from_history(topology.last()["at"])[1] == [])
rows, l3 = topology.keep_unanswered([], [], ["sw2"])
check("...and stay when a device does not answer, as last read", {r["device"] for r in l3} == {"sw1", "pve"} and all(r["kept"] for r in l3), l3)
import requests
class Resp:
    status_code = 200
    def __init__(self, js=None, text=""): self.js, self.text = js, text
    def raise_for_status(self): pass
    def json(self): return self.js
def forti(url, **k):
    sent.append((url, k)); return Resp(F if "cmdb/system/interface" in url else {"results": []})
def panos(url, params=None, **k):
    sent.append((url, params)); return Resp(text=ETH if "xpath" in params else LOG if "logical" in params["cmd"] else "<response/>")
real_get, sent = requests.get, []
dev("fw", "192.0.2.31", "fortinet"); dev("pa", "192.0.2.32", "paloalto")
requests.get = forti; l3 = topology.discover(db.find_device("fw"))[1]
check("a FortiGate's discovery has its VLANs, asked by reading only", [short(r["ports"])["port3"][4] for r in l3 if r["kind"] == "vlans"] == ["lag1"] and all(k["hooks"] for _u, k in sent), l3)
requests.get = panos; l3 = topology.discover(db.find_device("pa"))[1]
check("a Palo Alto's too: its configuration is shown, never set", [short(r["ports"])["ethernet1/3"][4] for r in l3 if r["kind"] == "vlans"] == ["ae1"] and {(p["type"], p.get("action")) for _u, p in sent if isinstance(p, dict) and "type" in p} == {("op", None), ("config", "show")}, l3)
def refuses(url, **k):
    if "cmdb" in url: raise ValueError("HTTP 403")
    return Resp({"results": []})
requests.get = refuses; l3 = topology.discover(db.find_device("fw"))[1]; requests.get = real_get
check("a key that may not read them costs nothing else, and is told", [r["error"] for r in l3 if r["kind"] == "vlans"] == ["HTTP 403"], l3)

print(f"\n{ok} passed, {bad} failed")
raise SystemExit(1 if bad else 0)
