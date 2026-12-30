# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Two devices on one address, and an address outside its network, from what a discovery read (core/addresses.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "addresses%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingaddresses%d" % int(time.time()))
from core import db
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from core import addresses, guests, macs, routing, topology, vlans
def dev(name, host, vendor="cisco", **k):
    db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags="", **k))
M = lambda n: f"aa:00:00:00:00:{n:02x}"
for n, h in (("core", "192.0.2.1"), ("fw", "192.0.2.254"), ("sw1", "192.0.2.2"), ("pve", "192.0.2.20"), ("web", "192.0.2.80"), ("branch", "203.0.113.1")): dev(n, h)
def nb(d, p, name, rp, **k): return {"device": d, "from": d, "protocol": "LLDP", "local_port": p, "remote_name": name, "remote_port": rp, "remote_desc": "", "remote_addr": "", **k}
CABLES = [nb("core", "Gi1/0/1", "sw1", "Gi1/0/1"), nb("core", "Gi1/0/2", "fw", "port1"), nb("core", "Gi1/0/3", "pve", "eno1")]
net = lambda d, subnet, addr, face, vlan="", **k: {**routing.net(subnet, addr, face, vlan=vlan, **k), "device": d, "from": d}
seen = lambda n, addr="", name="", is_="": {"mac": M(n), "name": name, "addr": addr, "is": is_, "maker": ""}
on = lambda d, port, *xs, **k: {"device": d, "from": d, "kind": "macs", "port": port, "seen": list(xs), "count": len(xs), **k}
G = guests.guest
def run(l3=(), l2=CABLES):
    l3 = [{"from": r["device"], **r} for r in l3]
    nodes, links = topology.build_graph(list(l2))
    more, lines = macs.add(nodes, links, l3)
    held = guests.find(l3, {**more, **nodes}, links, list(l2))
    everyone = {**more, **nodes}
    for some in (links, lines): vlans.on_links(some, l3, everyone)
    return addresses.check(everyone, links + lines, l3, held, topology.roles_for(everyone, list(l2)))
said = lambda *a, **k: [p["text"] for p in run(*a, **k)[0]]
CORE = [net("core", "192.0.2.0/25", "192.0.2.1", "Vlan10", "10"), net("core", "198.51.100.0/24", "198.51.100.1", "Vlan20", "20")]

print("== two devices on one address")
check("a network where all is well has nothing to say, and counts what it looked at", run(CORE)[0] == [] and run(CORE)[1] == 7, run(CORE))
found, _n = run(CORE + [on("sw1", "Gi1/0/5", seen(5, "192.0.2.50", "printer")), on("sw1", "Gi1/0/9", seen(9, "192.0.2.50"))])
check("two MAC addresses with one IP address: which, and where each is", len(found) == 1 and found[0]["kind"] == "same" and "192.0.2.50" in found[0]["text"] and "printer" in found[0]["text"] and M(9) in found[0]["text"] and "sw1 Gi1/0/5" in found[0]["text"] and "sw1 Gi1/0/9" in found[0]["text"], found)
check("...and the tiles that they are on the map", set(found[0]["names"]) == {M(5), M(9)}, found[0]["names"])
check("an address of the inventory that two answer for", "web" in said([on("sw1", "Gi1/0/5", seen(5, "192.0.2.80", is_="web")), on("sw1", "Gi1/0/9", seen(9, "192.0.2.80", is_="web"))])[0])
check("the same address at another place, which no cable leads to, is another network's", said([on("sw1", "Gi1/0/5", seen(5, "192.0.2.50")), on("branch", "Gi1/0/9", seen(9, "192.0.2.50"))]) == [])
check("a router pair's shared MAC address is no second device", said([on("sw1", "Gi1/0/5", seen(5, "192.0.2.50")), on("core", "", {**seen(9, "192.0.2.50"), "mac": "00:00:5e:00:01:0a"}, arp=True, on="Vlan10")]) == [])
check("nor is a phone that changed its MAC address", said([on("sw1", "Gi1/0/5", seen(5, "192.0.2.50", "Ann's phone")), on("sw1", "Gi1/0/9", seen(9, "192.0.2.50", "Ann's phone"))]) == [])
vm = guests.row("pve", "vm", [G("db", [M(40), M(41)], "192.0.2.50", "10")])
check("a virtual machine with the address of something else", "db" in said([{**vm, "device": "pve"}, on("sw1", "Gi1/0/5", seen(5, "192.0.2.50", "printer"))])[0])
check("...and one with two cards is one", said([{**vm, "device": "pve"}, on("core", "", seen(41, "192.0.2.50"), arp=True, on="Vlan10")]) == [])
check("a machine that is off uses no address", said([guests.row("pve", "vm", [G("old", [M(40)], "192.0.2.50", on=False)]), on("sw1", "Gi1/0/5", seen(5, "192.0.2.50"))]) == [])
two = said(CORE + [net("fw", "192.0.2.0/25", "192.0.2.1", "port2", "10")])
check("two routers with one address", len(two) == 1 and "core" in two[0] and "fw" in two[0] and "192.0.2.1" in two[0], two)
many = said(CORE + [net("fw", "192.0.2.0/25", "192.0.2.1", "port2", "10"), net("fw", "198.51.100.0/24", "198.51.100.1", "port3", "20")])
check("...is one line for all they share, which may be on purpose", len(many) == 1 and "198.51.100.1" in many[0] and "on purpose" in many[0], many)
check("a router somewhere else can have it too", said(CORE + [net("branch", "192.0.2.0/25", "192.0.2.1", "Vlan10", "10")]) == [])
check("a tunnel's address or a single one (a loopback) says nothing", said(CORE + [net("core", "192.0.2.200/32", "192.0.2.200", "Loopback0"), net("fw", "192.0.2.200/32", "192.0.2.200", "Loopback0"), net("core", "192.0.2.128/30", "192.0.2.129", "Tunnel1"), net("fw", "192.0.2.128/30", "192.0.2.129", "Tunnel1")]) == [])
check("what is kept from an earlier discovery is not held against what is there now", said([on("sw1", "Gi1/0/5", seen(5, "192.0.2.50"), kept="2026-01-01"), on("sw1", "Gi1/0/9", seen(9, "192.0.2.50"))]) == [])
dev("web-old", "192.0.2.80")
found = run()[0]
check("two devices of the inventory at one address", [p["names"] for p in found] == [["web", "web-old"]] and "web and web-old" in found[0]["text"], found)
db.save_device(dict(next(d for d in db.list_devices() if d["name"] == "web-old"), jump="bastion"))
check("...but not when one is reached through another device: it is another network's", run()[0] == [], run()[0])
db.save_device(dict(next(d for d in db.list_devices() if d["name"] == "web-old"), jump="", host="192.0.2.81"))

print("== an address outside its network")
port = lambda *ps: vlans.row(list(ps), device="sw1")
A = lambda p, v, **k: vlans.access(p, v, **k)
out = run(CORE + [port(A("Gi1/0/5", "20")), on("sw1", "Gi1/0/5", seen(5, "192.0.2.50", "printer"))])[0]
check("a device on a port of another VLAN's network", len(out) == 1 and out[0]["kind"] == "outside" and all(x in out[0]["text"] for x in ("printer", "192.0.2.50", "VLAN 20", "198.51.100.0/24")) and out[0]["names"] == [M(5)], out)
check("one in its VLAN's network is fine", said(CORE + [port(A("Gi1/0/5", "10")), on("sw1", "Gi1/0/5", seen(5, "192.0.2.50"))]) == [])
check("so is a phone in the port's voice VLAN", said(CORE + [port(A("Gi1/0/5", "10", voice="20")), on("sw1", "Gi1/0/5", seen(5, "198.51.100.50"))]) == [])
check("a VLAN whose network no router told says nothing", said(CORE + [port(A("Gi1/0/5", "30")), on("sw1", "Gi1/0/5", seen(5, "192.0.2.50"))]) == [])
check("nor does a trunk", said(CORE + [port(vlans.trunk("Gi1/0/5", "20", "20")), on("sw1", "Gi1/0/5", seen(5, "192.0.2.50"))]) == [])
check("a VLAN of the same number somewhere else is another", said([net("branch", "203.0.113.0/24", "203.0.113.1", "Vlan20", "20"), port(A("Gi1/0/5", "20")), on("sw1", "Gi1/0/5", seen(5, "192.0.2.50"))]) == [])
check("each of several devices on one port", len(said(CORE + [port(A("Gi1/0/5", "20")), on("sw1", "Gi1/0/5", seen(5, "192.0.2.50"), seen(6, "198.51.100.6"), seen(7, "192.0.2.51"))])) == 2)
o = said(CORE + [guests.row("pve", "vm", [G("db", [M(40)], "192.0.2.50", "20"), G("ok", [M(41)], "198.51.100.41", "20"), G("two", [M(42)], "192.0.2.52", "10,20")])])
check("a virtual machine tagged for another VLAN", len(o) == 1 and "db" in o[0] and "VLAN 20" in o[0], o)
check("a second network of a VLAN counts", said(CORE + [net("core", "192.0.2.128/26", "192.0.2.129", "Vlan20", "20"), port(A("Gi1/0/5", "20")), on("sw1", "Gi1/0/5", seen(5, "192.0.2.150"))]) == [])
o = said(CORE + [on("core", "", seen(5, "203.0.113.9"), arp=True, on="Vlan10")])
check("a device that a router met on an interface of another network", len(o) == 1 and "Vlan10" in o[0] and "203.0.113.9" in o[0], o)
o = said(CORE + [on("sw1", "Gi1/0/5", seen(5, "169.254.7.7", "printer"))])
check("an address that a device gave itself: no DHCP server answered", len(o) == 1 and "printer" in o[0] and "DHCP" in o[0], o)
o = run([net("core", "192.0.2.128/30", "192.0.2.129", "GigabitEthernet1/0/2"), net("fw", "192.0.2.132/30", "192.0.2.133", "port1")])[0]
check("the two ends of a cable between routers, in different networks", len(o) == 1 and "192.0.2.128/30" in o[0]["text"] and "192.0.2.132/30" in o[0]["text"] and o[0]["link"] and set(o[0]["names"]) == {"core", "fw"}, o)
check("...in the same one", said([net("core", "192.0.2.128/30", "192.0.2.129", "GigabitEthernet1/0/2"), net("fw", "192.0.2.128/30", "192.0.2.130", "port1")]) == [])
o = said(CORE + [net("fw", "192.0.2.0/24", "192.0.2.254", "port2", "10")])
check("a VLAN that two routers have with another mask", len(o) == 1 and "192.0.2.0/25" in o[0] and "192.0.2.0/24" in o[0] and "VLAN 10" in o[0], o)
check("a line for each, however many ways it was read", len(said(CORE + [port(A("Gi1/0/5", "20")), on("sw1", "Gi1/0/5", seen(5, "192.0.2.50")), on("core", "", seen(5, "192.0.2.50"), arp=True, on="Vlan20")])) == 1)
check("nothing read, nothing counted but the inventory's own", run((), ()) [0] == [])
print(f"{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
