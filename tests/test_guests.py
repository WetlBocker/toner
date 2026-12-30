# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# What hangs on a device without a cable: a host's virtual machines (core/guests.py) and an access point's Wi-Fi clients (core/wificlients.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "guests%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingguests%d" % int(time.time()))
from core import db
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
import keyring
keyring.get_password = lambda s, u: "p"
from core import guests, macs, topology, vlans, wificlients as wifi
def dev(name, host, vendor="cisco", **k):
    db.save_device(dict(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""), **k))
M = lambda n: f"aa:00:00:00:00:{n:02x}"
dotted = lambda m: ".".join(str(int(x, 16)) for x in m.split(":"))
cisco = lambda m: ".".join(m.replace(":", "")[i:i + 4] for i in (0, 4, 8))
one = lambda rows, **k: next((r for r in rows if all(r[x] == v for x, v in k.items())), None)
facts = lambda r: [(g["name"], g["macs"], g["addr"], g["vlans"], g["on"], g["what"], g["port"]) for g in r["guests"]]

print("== Proxmox")
PX = {"/nodes": [{"node": "pve1"}, {"node": "pve2"}], "/cluster/status": [{"type": "node", "name": "pve1", "ip": "192.0.2.11", "local": 1}, {"type": "node", "name": "pve2", "ip": "192.0.2.12", "local": 0}],
      "/cluster/sdn/zones": [{"zone": "z", "type": "vlan", "bridge": "vmbr0"}], "/cluster/sdn/vnets": [{"vnet": "lab", "zone": "z", "tag": 60}],
      "/cluster/resources?type=vm": [{"type": "qemu", "vmid": 100, "node": "pve1", "name": "web", "status": "running"}, {"type": "lxc", "vmid": 101, "node": "pve1", "name": "dns", "status": "stopped"}, {"type": "qemu", "vmid": 102, "node": "pve2", "name": "db", "status": "running"},
                                     {"type": "qemu", "vmid": 900, "node": "pve1", "name": "template", "template": 1}, {"type": "qemu", "vmid": 103, "node": "pve1", "status": "running"}],
      "/nodes/pve1/qemu/100/config": {"net0": "virtio=AA:00:00:00:00:10,bridge=vmbr0,firewall=1,tag=20", "net1": "e1000=AA:00:00:00:00:11,bridge=vmbr1,trunks=30;40-41", "ipconfig0": "ip=192.0.2.80/24,gw=192.0.2.1"},
      "/nodes/pve1/lxc/101/config": {"net0": "name=eth0,bridge=lab,hwaddr=AA:00:00:00:00:12,ip=192.0.2.81/24,type=veth"}, "/nodes/pve2/qemu/102/config": {"net0": "virtio=AA:00:00:00:00:13,bridge=vmbr0", "ipconfig0": "ip=dhcp"},
      "/nodes/pve1/network": [{"iface": "eno1", "type": "eth"}, {"iface": "vmbr0", "type": "bridge", "bridge_ports": "eno1"}], "/nodes/pve2/network": [{"iface": "eno1", "type": "eth"}]}
def px(path):
    if path not in PX: raise ValueError("HTTP 500")
    return PX[path]
found = []
vlans.proxmox(px, "lab-pve", {"192.0.2.12": "node-two"}, found)
check("each node has its own, templates left out; a node goes by what the map calls it", {r["device"]: sorted(g["name"] for g in r["guests"]) for r in found} == {"lab-pve": ["103", "dns", "web"], "node-two": ["db"]}, found)
by = {g[0]: g for r in found for g in facts(r)}
check("a virtual machine: its network cards, the address that is set, its VLANs, its bridges", by["web"] == ("web", [M(16), M(17)], "192.0.2.80", "20,30,40,41", True, "vm", "vmbr0, vmbr1"), by["web"])
check("a container that is off, on a VLAN network", by["dns"] == ("dns", [M(18)], "192.0.2.81", "60", False, "container", "lab"), by["dns"])
check("an address by DHCP is none; one whose settings can't be read is still there", by["db"][2] == "" and by["103"] == ("103", [], "", "", True, "vm", ""), by)
check("all are counted, and what they are", [(r["kind"], r["of"], r["count"]) for r in found] == [("guests", "vm", 3), ("guests", "vm", 1)], found)

print("== Wi-Fi: UniFi")
UD = [{"name": "Gateway", "mac": M(1), "ip": "192.0.2.1", "type": "udm"}, {"name": "Lobby AP", "mac": M(3), "ip": "192.0.2.3", "type": "uap"}, "junk"]
NETS = [{"_id": "n20", "name": "Guests", "vlan": 20}, {"_id": "n1", "name": "Default"}]
STA = [{"mac": M(32).upper(), "hostname": "phone", "name": "Ann's phone", "ip": "192.0.2.132", "is_wired": False, "ap_mac": M(3), "essid": "Guest", "network_id": "n20"}, {"mac": M(33), "last_ip": "192.0.2.133", "ap_mac": M(3).upper(), "essid": "Office", "vlan": 30},
       {"mac": M(34), "is_wired": True, "sw_mac": M(1), "sw_port": 1}, {"mac": M(35), "ap_mac": M(1), "essid": "Office"}, {"mac": M(36), "ap_mac": M(99), "essid": "Office"}, "junk"]
rows = wifi.rows(wifi.unifi(UD, STA, NETS, "udm", "192.0.2.1"))
g = one(rows, device="Lobby AP", group="Guest")
check("a client under its access point and Wi-Fi name, by the name it was given, in its network's VLAN", g and facts(g) == [("Ann's phone", [M(32)], "192.0.2.132", "20", True, "client", "")], rows)
check("each Wi-Fi name apart; a gateway with Wi-Fi is the entry; wired ones, and an unknown access point's, left out", {(r["device"], r["group"], r["count"]) for r in rows} == {("Lobby AP", "Guest", 1), ("Lobby AP", "Office", 1), ("udm", "Office", 1)} and one(rows, device="Lobby AP", group="Office")["guests"][0]["vlans"] == "30", rows)
check("the access point's address and MAC address come along", (g["addr"], g["mac"]) == ("192.0.2.3", M(3)), g)

print("== Wi-Fi: Fortinet")
F = {"results": [{"mac": M(40), "ip": "192.0.2.140", "wtp_name": "3rd Floor", "wtp_id": "FP221E0000000000", "wtp_ip": "192.0.2.4", "ssid": "Corp", "vap_name": "corp-vap", "vlan_id": 21, "host": "laptop", "user": "ann"}, {"mac": M(41), "ip": "0.0.0.0", "wtp_name": "3rd Floor", "vap_name": "corp-vap", "vlan_id": 0, "host": "", "user": "bob"}, "junk"]}
rows = wifi.rows(wifi.fortinet(F))
check("a FortiGate's FortiAPs", {(r["device"], r["group"]): facts(r) for r in rows} == {("3rd Floor", "Corp"): [("laptop", [M(40)], "192.0.2.140", "21", True, "client", "")], ("3rd Floor", "corp-vap"): [("bob", [M(41)], "", "", True, "client", "")]} and rows[0]["addr"] == "192.0.2.4", rows)

print("== Wi-Fi: Meraki and Mist")
asked = []
MK = {"/organizations/7/networks": [{"id": "N1", "name": "HQ", "productTypes": ["appliance", "wireless"]}, {"id": "N2", "productTypes": ["switch"]}],
      "/organizations/7/devices": [{"serial": "Q2", "name": "Hall AP", "mac": M(5), "lanIp": "192.0.2.5", "model": "MR46"}],
      "/networks/N1/clients": [{"mac": M(50), "description": "tablet", "ip": "192.0.2.150", "vlan": "40", "ssid": "Staff", "recentDeviceSerial": "Q2", "recentDeviceName": "Hall AP", "recentDeviceConnection": "Wireless", "status": "Online"}, {"mac": M(51), "ssid": None, "recentDeviceSerial": "Q2", "recentDeviceConnection": "Wired"}]}
def meraki(path, params=None): asked.append((path, params)); return MK[path]
rows = wifi.rows(wifi.meraki(meraki, 7))
check("Meraki: who is online now, on its networks with Wi-Fi", [(r["device"], r["group"], r["addr"], r["mac"], facts(r)) for r in rows] == [("Hall AP", "Staff", "192.0.2.5", M(5), [("tablet", [M(50)], "192.0.2.150", "40", True, "client", "")])] and [p for p, _k in asked if "clients" in p] == ["/networks/N1/clients"], rows)
check("...it does not ask for a month of them", asked[-1][1].get("statuses[]") == "Online" and asked[-1][1].get("timespan", 1e9) <= 86400, asked[-1])
MI = {"/api/v1/orgs/o/stats/devices": [{"type": "ap", "name": "Dock AP", "mac": M(6).replace(":", ""), "site_id": "s1", "ip": "192.0.2.6"}, {"type": "switch", "site_id": "s2"}],
      "/api/v1/sites/s1/stats/clients": [{"mac": M(60).replace(":", ""), "hostname": "scanner", "ip": "192.0.2.160", "ssid": "WMS", "ap_mac": M(6).replace(":", ""), "vlan_id": "50"}]}
asked = []
def mist(path, params=None): asked.append((path, params)); return MI[path]
rows = wifi.rows(wifi.mist(mist, "o"))
check("Mist: each site that has access points", [(r["device"], r["group"], facts(r)) for r in rows] == [("Dock AP", "WMS", [("scanner", [M(60)], "192.0.2.160", "50", True, "client", "")])] and [p for p, _k in asked if "sites" in p] == ["/api/v1/sites/s1/stats/clients"], (rows, asked))

print("== Wi-Fi: a Cisco controller")
SAID = {"show wireless client summary": f"""Number of Clients: 2

MAC Address    AP Name                                        Type ID   State             Protocol Method     Role
-------------------------------------------------------------------------------------------------------------------------
{cisco(M(70))} b80-72-cap16                                 WLAN 17   Run               11ac     Dot1x      Local
{cisco(M(71))} b80-32-cap4                                  WLAN 19   Webauth Pending   11n(2.4) MAB        Local

Number of Excluded Clients: 1

MAC Address    AP Name                          Type ID   State              Protocol Method
------------------------------------------------------------------------------------------------
{cisco(M(72))} b80-61-cap20                   WLAN 17   Excluded           11ac     Dot1x
""", "show wlan summary": """Number of WLANs: 2

ID   Profile Name                     SSID                             Status Security
----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
17   corp_Global                      Corp Wi-Fi                      UP     [WPA2][802.1x][FT + 802.1x][AES],[FT Enabled]
19   guest_Global                     guest                           UP     [open],MAC Filtering
""", "show device-tracking database": f"""Binding Table has 2 entries, 2 dynamic (limit 200000)
    Network Layer Address                   Link Layer Address Interface  vlan  prlvl age    state     Time left
DH4 192.0.2.170                             {cisco(M(70))}     capwap_90000004  70   0024  60s     REACHABLE  250 s
ND  FE80::1                                 {cisco(M(70))}     capwap_90000004  70   0005  60s     REACHABLE  250 s
"""}
ran = []
def send(cmd): ran.append(cmd); return SAID.get(cmd, "% Invalid input detected at '^' marker.")
rows = wifi.rows(wifi.from_cli("cisco_xe", send, "wlc"))
check("a Catalyst 9800: the clients it let in, the WLAN's name with a space, address and VLAN", {(r["device"], r["group"]): facts(r) for r in rows} == {("b80-72-cap16", "Corp Wi-Fi"): [("", [M(70)], "192.0.2.170", "70", True, "client", "")], ("b80-32-cap4", "guest"): [("", [M(71)], "", "", True, "client", "")]}, rows)
ran.clear(); SAID.clear()
check("a switch is asked once, and has none", wifi.from_cli("cisco_xe", send, "sw") == [] and len(ran) == 1 and wifi.from_cli("cisco_nxos", send, "sw") == [] and len(ran) == 1, ran)
class Client:
    def __init__(self, cols, oid): self.cols, self.oid = cols, oid
    def try_column(self, root): return dict(self.cols.get(root, {}))
    def try_get(self, *oids): return {o: self.oid for o in oids if o.endswith("1.1.2.0")}
raw = lambda m: bytes.fromhex(m.replace(":", ""))
S, A = "1.3.6.1.4.1.14179.2.1.4.1", "1.3.6.1.4.1.14179.2.2.1.1"
AIR = {S + ".2": {dotted(M(73)): bytes([192, 0, 2, 173])}, S + ".3": {dotted(M(73)): "ann"}, S + ".4": {dotted(M(73)): raw(M(7)), dotted(M(74)): raw(M(9))}, S + ".7": {dotted(M(73)): "SAP", dotted(M(74)): "SAP"}, S + ".29": {dotted(M(73)): "183"}, A + ".3": {dotted(M(7)): "APC-013"}}
rows = wifi.rows(wifi.from_snmp(Client(AIR, "1.3.6.1.4.1.9.1.2861"), "wlc"))
check("a Cisco controller over SNMP, old or new", [(r["device"], r["group"], facts(r)) for r in rows] == [("APC-013", "SAP", [("ann", [M(73)], "192.0.2.173", "183", True, "client", "")]), (M(9), "SAP", [("", [M(74)], "", "", True, "client", "")])], rows)
check("...a device of another make is not asked for it", wifi.from_snmp(Client(AIR, "1.3.6.1.4.1.2636.1.1"), "x") == [])

print("== Wi-Fi: Aruba and Ruckus")
C, P, W = "1.3.6.1.4.1.14823.2.3.3.1.2.4.1", "1.3.6.1.4.1.14823.2.3.3.1.2.1.1", "1.3.6.1.4.1.14823.2.3.3.1.2.3.1"
IAP = {C + ".2": {dotted(M(80)): raw(M(88))}, C + ".3": {dotted(M(80)): "192.0.2.180"}, C + ".4": {dotted(M(80)): "192.0.2.8"}, C + ".5": {dotted(M(80)): "printer"}, P + ".2": {dotted(M(8)): "instant-1"}, P + ".3": {dotted(M(8)): "192.0.2.8"},
       W + ".3": {dotted(M(8)) + ".0": "Shop"}, W + ".4": {dotted(M(8)) + ".0": raw(M(88))}}
rows = wifi.rows(wifi.from_snmp(Client(IAP, "1.3.6.1.4.1.14823.1.2.59"), "iap"))
check("Aruba Instant: the Wi-Fi name by the radio that the client is on", [(r["device"], r["group"], r["addr"], r["mac"], facts(r)) for r in rows] == [("instant-1", "Shop", "192.0.2.8", M(8), [("printer", [M(80)], "192.0.2.180", "", True, "client", "")])], rows)
U, T = "1.3.6.1.4.1.14823.2.2.1.4.1.2.1", "1.3.6.1.4.1.14823.2.2.1.5.2.2.1.1"
key = dotted(M(81)) + ".192.0.2.181"
MOB = {U + ".3": {key: "bob"}, U + ".10": {key: "AP-205"}, U + ".22": {key: "81"}, T + ".12": {dotted(M(81)): "Campus"}, T + ".7": {dotted(M(81)): "81"}}
rows = wifi.rows(wifi.from_snmp(Client(MOB, "1.3.6.1.4.1.14823.1.1.32"), "md"))
check("an Aruba controller: users with an access point", [(r["device"], r["group"], facts(r)) for r in rows] == [("AP-205", "Campus", [("bob", [M(81)], "192.0.2.181", "81", True, "client", "")])], rows)
Z, ZA = "1.3.6.1.4.1.25053.1.2.2.1.1.3.1.1", "1.3.6.1.4.1.25053.1.2.2.1.1.2.1.1"
ZD = {Z + ".2": {dotted(M(82)): raw(M(4))}, Z + ".4": {dotted(M(82)): "Yard"}, Z + ".5": {dotted(M(82)): ""}, Z + ".8": {dotted(M(82)): "192.0.2.182"}, Z + ".30": {dotted(M(82)): "1"}, ZA + ".2": {dotted(M(4)): "Yard AP"}, ZA + ".10": {dotted(M(4)): "192.0.2.4"}}
rows = wifi.rows(wifi.from_snmp(Client(ZD, "1.3.6.1.4.1.25053.3.1.5.15"), "zd"))
check("a Ruckus ZoneDirector; its VLAN 1 is 'not set'", [(r["device"], r["group"], facts(r)) for r in rows] == [("Yard AP", "Yard", [("", [M(82)], "192.0.2.182", "", True, "client", "")])], rows)

print("== Wi-Fi: MikroTik")
def ros(answers): return lambda cmd: answers.get(cmd, "bad command name wifi (line 1 column 12)")
NEW = {"/interface wifi registration-table print terse without-paging": f' 0 A interface=wifi1 ssid=Home mac-address={M(90).upper()} uptime=43s auth-type=wpa3-psk band=5ghz-ax vlan-id=90 dhcp-hostname=tv dhcp-address=192.0.2.190\n 1 A interface=cap-wifi1-guest ssid="Home guest" mac-address={M(91).upper()} uptime=3s',
       "/interface wifi print terse without-paging": ' 0 M name=wifi1 default-name=wifi1\n 1 M name=cap-wifi1 radio-mac=AA:00:00:00:00:0A\n 2   name=cap-wifi1-guest master-interface=cap-wifi1', "/interface wifi radio print terse without-paging": ' 0 L radio-mac=AA:00:00:00:00:0B interface=wifi1\n 1   cap="Barn AP@192.0.2.9%bridge" radio-mac=AA:00:00:00:00:0A interface=cap-wifi1',
       "/ip dhcp-server lease print terse without-paging": f' 0 D address=192.0.2.191 mac-address={M(91).upper()} host-name="cow cam" status=bound'}
rows = wifi.rows(wifi.from_cli("mikrotik_routeros", ros(NEW), "router"))
check("its own radios are the router's; a CAP's are the CAP's, a second Wi-Fi name's too", {(r["device"], r["group"]): facts(r) for r in rows} == {("router", "Home"): [("tv", [M(90)], "192.0.2.190", "90", True, "client", "")], ("Barn AP", "Home guest"): [("cow cam", [M(91)], "192.0.2.191", "", True, "client", "")]}, rows)
OLD = {"/interface wireless registration-table print terse without-paging": f' 0 interface=wlan1 mac-address={M(92).upper()} ap=no last-ip=192.0.2.192\n 1 interface=wlan1 mac-address={M(94).upper()} ap=yes', "/interface wireless print terse without-paging": "0 R name=wlan1 mode=ap-bridge ssid=ExampleSSID area=",
       "/caps-man registration-table print terse without-paging": f' 0 interface=cap7 ssid=Farm mac-address={M(93).upper()} last-ip=192.0.2.193', "/caps-man radio print terse without-paging": ' 0  P radio-mac=AA:00:00:00:00:0C remote-cap-name="CAP-1" remote-cap-identity="Shed" interface=cap7'}
rows = wifi.rows(wifi.from_cli("mikrotik_routeros", ros(OLD), "router"))
check("the older package and CAPsMAN; a bridge to another access point is no client", {(r["device"], r["group"]): facts(r)[0][:3] for r in rows} == {("router", "ExampleSSID"): ("", [M(92)], "192.0.2.192"), ("Shed", "Farm"): ("", [M(93)], "192.0.2.193")} and all(r["count"] == 1 for r in rows), rows)
check("no Wi-Fi at all", wifi.from_cli("mikrotik_routeros", ros({}), "router") == [])

print("== a great many")
many = wifi.rows([wifi.client("ap", ssid="x", mac=f"aa:00:00:00:{i // 256:02x}:{i % 256:02x}") for i in range(1, guests.KEEP + 11)])
check("the first are kept by name, the rest counted", len(many) == 1 and many[0]["count"] == guests.KEEP + 10 and len(many[0]["guests"]) == guests.KEEP)

print("== on the map")
dev("sw1", "192.0.2.21"); dev("lab-pve", "192.0.2.11", "proxmox"); dev("web", "192.0.2.80", "windows"); dev("hall-switch", "192.0.2.22")
nb = lambda d, p, name, rp, **k: {"device": d, "from": d, "protocol": "LLDP", "local_port": p, "remote_name": name, "remote_port": rp, "remote_desc": "", "remote_addr": "", **k}
L2 = [nb("sw1", "Gi1/0/1", "hall-switch", "1"), nb("sw1", "Gi1/0/2", "lobby-ap.corp.example", "eth0", remote_caps="WLAN Access Point"), nb("sw1", "Gi1/0/3", "Meraki MR46", "0", remote_chassis=M(5)), nb("sw1", "Gi1/0/4", "lone-ap", "eth0", remote_caps="WLAN Access Point")]
VM = [guests.guest("web", [M(16)], "192.0.2.80", "20", port="vmbr0"), guests.guest("dns", [M(18)], "192.0.2.81", "60", on=False, what="container"), guests.guest("mail", [M(19)], "", "20"), guests.guest("bare")]
L3 = [guests.row("lab-pve", "vm", VM), guests.row("Lobby-AP", "wifi", [guests.guest("phone", [M(32)], "192.0.2.132", "30", what="client"), guests.guest("", [M(33)], "", "30", what="client")], group="Office"),
      guests.row("Hall AP", "wifi", [guests.guest("tablet", [M(50)], what="client")], group="Staff", mac=M(5)), guests.row("Attic AP", "wifi", [guests.guest("tv", [M(51)], what="client")], group="Home")]
nodes, links = topology.build_graph(L2)
found = guests.find(L3, nodes, links, L2)
check("a host is the tile it already has: by its name without the domain, or by the MAC address it announced", [r["device"] for r in found] == ["lab-pve", "lobby-ap.corp.example", "Meraki MR46", "Attic AP"], [r["device"] for r in found])
check("a guest that is in the inventory is that device", [g["is"] for g in found[0]["guests"]] == ["web", "", "", ""], found[0]["guests"])
new, lines = guests.draw(found, nodes, "group", ("vm", "wifi"))
to = {l["b"]: l for l in lines}
l = next(l for l in lines if l["a"] == "lab-pve" and new[l["b"]].get("group"))
check("grouped: one in the inventory is itself, the others are one tile that says what they are", to["web"]["a"] == "lab-pve" and new["web"]["inventory"] and new[l["b"]]["many"] == "2 VMs, 1 container" and new[l["b"]]["count"] == 3 and new[l["b"]]["role"] == "vm", new)
check("...its VLANs on the line, so a chosen VLAN lights up", vlans.has(to["web"], "20") and vlans.has(l, "60") and vlans.has(l, "20") and not vlans.has(l, "30") and l["guest"] == "vm" and not l["wireless"], l)
w = next(x for x in lines if x["a"] == "lobby-ap.corp.example")
check("Wi-Fi clients are one tile for each access point and Wi-Fi name", new[w["b"]]["many"] == "2 on Office" and new[w["b"]]["role"] == "client" and w["wireless"] and w["guest"] == "wifi", new[w["b"]])
check("one alone is itself, by its MAC address", to[M(50)]["a"] == "Meraki MR46" and new[M(50)]["said"] == "tablet" and topology.caption(M(50), new[M(50)])[0] == "tablet", new.get(M(50)))
check("a host that is on no cable is drawn too", new["lab-pve"]["inventory"] and not new["Attic AP"]["inventory"] and new["Attic AP"]["role"] == "ap" and new["lab-pve"]["role"] == "server")
new, lines = guests.draw(found, nodes, "each", ("vm", "wifi"))
check("each: one tile for each, with the bridge or the Wi-Fi name at the host's end", len(lines) == 8 and {l["a_port"] for l in lines if l["guest"] == "wifi"} == {"Office", "Staff", "Home"} and next(l for l in lines if l["b"] == "web")["a_port"] == "vmbr0", [(l["a"], l["b"], l["a_port"]) for l in lines])
check("...one with no network card is there by its name", "bare" in new and new["bare"]["said"] == "bare")
new, lines = guests.draw(found, nodes, "hide", ("vm", "wifi"))
check("hidden: only what is in the inventory", [l["b"] for l in lines] == ["web"], lines)
new, lines = guests.draw(found, nodes, "group", ("wifi",))
check("one kind without the other", {l["guest"] for l in lines} == {"wifi"} and "lab-pve" not in new)
gn, gl = topology.group_endpoints(nodes, links, topology.roles_for(nodes, L2), "group")
check("access points are folded into one tile...", "lone-ap" not in gn and "lobby-ap.corp.example" not in gn, set(gn))
gn, gl = topology.group_endpoints(nodes, links, topology.roles_for(nodes, L2), "group", keep={r["device"] for r in found})
check("...unless something hangs on them", "lobby-ap.corp.example" in gn, set(gn))

print("== and by MAC address")
T = [{"device": "sw1", **macs.table([(M(16), "Gi1/0/9"), (M(18), "Gi1/0/9"), (M(19), "Gi1/0/9"), (M(32), "Gi1/0/2")], arp={M(19): "192.0.2.83", M(33): "192.0.2.133"}, on={M(19): "Vlan20", M(33): "Vlan30"}, names={M(33): "watch"})}]
placed = macs.place(L2, T, L3)
on = one([r for r in placed if r["port"]], port="Gi1/0/9")
check("a port that sees a host's virtual machines leads to that host, not to '3 devices'", on["count"] == 1 and [x["is"] for x in on["seen"]] == ["lab-pve"] and len([r for r in placed if r["port"]]) == 1, on)
n2, l2 = macs.add(nodes, links, placed)
check("...and is drawn as one", [(l["a"], l["a_port"], l["b"]) for l in l2] == [("sw1", "Gi1/0/9", "lab-pve")] and "" not in n2["lab-pve"]["names"], (n2, l2))
arp = one([r for r in placed if r.get("arp")], on="Vlan30")
check("in the ARP list each is still itself", arp and [(x["mac"], x["is"]) for x in arp["seen"]] == [(M(33), "")], placed)
guests.fill(L3, T)
check("names and addresses that only the tables have are filled in", {g["name"]: g["addr"] for r in L3[:2] for g in r["guests"]} == {"web": "192.0.2.80", "dns": "192.0.2.81", "mail": "192.0.2.83", "bare": "", "phone": "192.0.2.132", "watch": "192.0.2.133"}, L3[:2])

print("== in a discovery")
L3 = [{**r, "from": "lab-pve"} for r in L3]
topology.remember(L2, L3); topology.remember(L2, L3)
check("they are kept with the latest discovery, not with each of the older ones: people come and go", len(topology.last()["l3"]) == 4 and topology.last()["prev_l3"] == [] and topology.from_history(topology.last()["at"])[1] == [])
_r, l3 = topology.keep_unanswered([], [], ["sw1"])
check("a host that does not answer keeps its own, as last read", {r["device"] for r in l3} == {"lab-pve", "Lobby-AP", "Hall AP", "Attic AP"} and all(r["kept"] for r in l3))
_n, adj = topology.build_l3([{"device": "sw1", "protocol": "BGP", "neighbor": "192.0.2.11", "state": "Established", "up": True, "interface": "", "as": "65001", "router_id": ""}, *L3])
check("having guests is not having a routing table", adj and adj[0]["unasked"], adj)
dev("clouds", "api.example.test", "meraki", site="7"); dev("mist", "api.example.test", "mist", site="o")
check("Meraki and Mist are asked, but report no neighbours", {"clouds", "mist"} <= {d["key"] for d in topology.devices()} and not {"clouds", "mist"} & {d["key"] for d in topology.devices(hosts=False)})
from drivers import DRIVERS
real = {k: DRIVERS[k] for k in ("proxmox", "meraki", "mist")}
class Fake:
    def __init__(self, dev, th, opts): self.dev, self._session = dev, None
    def data(self, path): return px(path)
    def _get(self, path, params=None): return meraki(path, params)
    def _org(self): return {"id": 7}
    def get(self, path, optional=False, params=None): return mist(path, params)
    def org(self): return "o"
    def close(self): pass
for k in real: DRIVERS[k] = Fake
got = {k: topology.discover(db.find_device(k)) for k in ("lab-pve", "clouds", "mist")}
DRIVERS.update(real)
check("each gives its guests in a discovery", {k: sorted({(r["of"], r["device"]) for r in v[1] if r["kind"] == "guests"}) for k, v in got.items()} == {"lab-pve": [("vm", "lab-pve"), ("vm", "pve2")], "clouds": [("wifi", "Hall AP")], "mist": [("wifi", "Dock AP")]}, got)

import requests
class Resp:
    text = ""
    def __init__(self, code, js): self.status_code, self.js = code, js
    def raise_for_status(self):
        if self.status_code >= 400: raise requests.HTTPError(f"HTTP {self.status_code}", response=self)
    def json(self): return self.js
dev("fw", "192.0.2.30", "fortinet"); answer = [200, F]
real_get, requests.get = requests.get, lambda url, **k: Resp(*answer) if "wifi/client" in url else Resp(200, {"results": []})
of = lambda: [(r["device"], r["count"], r.get("error", "")) for r in topology.discover(db.find_device("fw"))[1] if r["kind"] == "guests"]
check("a FortiGate gives its own", of() == [("3rd Floor", 1, ""), ("3rd Floor", 1, "")], of())
answer[:] = [403, None]; check("...a key that may not read them says so; the rest is there", of() == [("fw", 0, "HTTP 403")], of())
answer[:] = [404, None]; check("...a firewall that runs no access points has nothing to say", of() == [], of())
requests.get = real_get
check("a row that only says why not is no host on the map", guests.find([{**guests.row("fw", "wifi", []), "error": "HTTP 403"}], nodes, links, L2) == [])

print(f"\n{ok} passed, {bad} failed")
raise SystemExit(1 if bad else 0)
