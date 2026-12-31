# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The topology's Layer 3 map: networks, the internet, VPNs, next hops and what is behind them, the routing tables, the way to an address, and
# what changed since the discovery before. Made-up addresses.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topol3%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopol3%d" % int(time.time()))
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
from core import l3map, topodraw, topology, toposched
from core.routing import net, note, route


def dev(name, vendor="cisco", host=""):
    db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None))


def of(device, *rows): return [{"device": device, "from": device, **r} for r in rows]
def adj(device, neighbor, protocol="OSPF", state="FULL", **kw): return {"device": device, "from": device, "protocol": protocol, "neighbor": neighbor, "state": state, "up": True, "interface": "", "as": "", "router_id": "", **kw}


C, S = "Connected", "Static"
dev("edge", host="10.20.0.1"); dev("core", host="10.20.99.2"); dev("printer", "hpe", "10.20.10.30"); dev("nas", "truenas", "10.20.10.9")
EDGE = of("edge", net("10.20.0.0/22", "10.20.0.1", "Office", "Office"), net("10.20.10.0/24", "10.20.10.1", "Vlan10", "Cameras"), net("2001:db8:0:10::/64", "2001:db8:0:10::1", "Vlan10"),
          net("10.20.99.0/30", "10.20.99.1", "Gi1"), net("198.51.100.0/24", "198.51.100.7", "Fiber", "Fiber", role="wan"), net("", "", "To the branch", "To the branch", role="vpn"),
          net("10.20.0.1/32", "10.20.0.1", "Lo0"),
          route("0.0.0.0/0", "198.51.100.1", "Fiber", "DHCP"), route("10.20.0.0/22", "", "Office", C), route("10.20.10.0/24", "", "Vlan10", C), route("10.20.99.0/30", "", "Gi1", C),
          route("10.20.40.0/24", "10.20.99.2", "Gi1", "OSPF", 110, 2), route("172.16.5.0/24", "10.255.0.2", "To the branch", "OSPF"), route("172.16.9.0/24", "10.20.0.9", "Office", S),
          route("10.255.0.2/32", "", "To the branch", "VPN"), route("0.0.0.0/0", "10.20.0.77", "Office", "Policy", table="201"), route("10.90.0.0/16", "", "", S, drop=True))
CORE = of("core", net("10.20.99.0/30", "10.20.99.2", "Gi1"), net("10.20.10.0/24", "10.20.10.2", "Vlan10"), net("10.20.40.0/24", "10.20.40.1", "Vlan40"),
          route("0.0.0.0/0", "10.20.99.1", "Gi1", S), route("10.20.40.0/24", "", "Vlan40", C), route("10.20.10.0/24", "", "Vlan10", C), route("10.20.99.0/30", "", "Gi1", C))
rows = EDGE + CORE + [adj("edge", "10.20.99.2"), adj("core", "10.20.99.1")]
ends = lambda links: sorted((l["a"], l["b"], l["label"], l["far"]) for l in links if l.get("net"))

print("== the map")
nodes, links = l3map.build(rows)
check("the internet, each network once with every router in it, a VPN, a next hop and what is behind it", ends(links) == [
    ("10.20.0.0/22", "10.20.0.9", "", "10.20.0.9"), ("10.20.0.9", "172.16.9.0/24", "Static", ""), ("VPN To the branch (edge)", "172.16.5.0/24", "OSPF", ""),
    ("core", "10.20.10.0/24", "10.20.10.2", ""), ("core", "10.20.40.0/24", "10.20.40.1", ""), ("edge", "10.20.0.0/22", "10.20.0.1", ""), ("edge", "10.20.10.0/24", "10.20.10.1", ""),
    ("edge", "Internet", "198.51.100.7", ""), ("edge", "VPN To the branch (edge)", "", "")], ends(links))
check("a cable between two routers is their routing line, not a network: each router is one tile, by whichever of its addresses", [(l["a"], l["b"], l["protocol"], l["both"]) for l in links if not l.get("net")] == [("edge", "core", "OSPF", True)]
      and "10.20.99.0/30" not in nodes and "10.20.99.2" not in nodes, sorted(nodes))
check("a tile says what it is", {n: (i["role"], i["title"]) for n, i in nodes.items() if i.get("net")} == {"10.20.0.0/22": ("network", "Office"), "10.20.10.0/24": ("network", "Cameras"), "10.20.40.0/24": ("network", "VLAN 40"),
      "Internet": ("internet", "Internet"), "VPN To the branch (edge)": ("vpn", "To the branch"), "172.16.5.0/24": ("remote", "172.16.5.0/24"), "172.16.9.0/24": ("remote", "172.16.9.0/24")}, nodes)
tun = lambda name: l3map.build(of("edge", net("10.9.0.0/24", "10.9.0.1", name), route("10.77.0.0/16", "10.9.0.2", name, "OSPF")))
check("a tunnel is a VPN on every make, by its interface's name, with what is behind it", all(tun(n)[0]["10.9.0.0/24"]["role"] == "vpn" and ("10.9.0.0/24", "10.77.0.0/16") in [(l["a"], l["b"]) for l in tun(n)[1]]
      for n in ("Tunnel0", "Tu12", "st0.1", "gr-0/0/0.0", "wg0", "wireguard1", "tun0", "vti64", "gre-tunnel1", "ovpn-out1", "Virtual-Access2")))
check("...and other interfaces are not", all(net("10.9.0.0/24", "10.9.0.1", n)["role"] == "" for n in ("Vlan10", "Gi1/0/1", "ge-0/0/0.0", "green-lan", "turing0", "", "bridge1", "port1")))
check("a tunnel that borrows its address is one too", [(l["b"], l["net"]) for l in l3map.build(of("edge", net("10.9.0.1/32", "10.9.0.1", "Tunnel5")))[1]] == [("VPN Tunnel5 (edge)", True)])
check("the network's IPv6 addresses are on its own tile", nodes["10.20.10.0/24"]["also"] == ["2001:db8:0:10::/64"] and nodes["10.20.10.0/24"]["vlan"] == "10" and len(nodes["10.20.10.0/24"]["routers"]) == 2, nodes["10.20.10.0/24"])
check("roles come from the tiles", topology.roles_for(nodes)["Internet"] == "internet" and topology.roles_for(nodes)["10.20.0.0/22"] == "network")
check("a network's name in a line of text", topology.label_of("10.20.0.0/22", nodes) == "Office 10.20.0.0/22" and topology.label_of("172.16.5.0/24", nodes) == "172.16.5.0/24" and topology.caption("Internet", nodes["Internet"])[0] == "Internet")
nodes, links = l3map.build([r for r in rows if r.get("kind")])
check("without a routing protocol the cable is a line with both addresses", ("edge", "core", "10.20.99.1", "10.20.99.2") in ends(links), ends(links))
plain = [adj("edge", "10.20.99.2"), adj("edge", "203.0.113.9", "BGP", "Established")]
check("without networks it is the map of adjacencies as before", l3map.build(plain) == topology.build_l3(plain), l3map.build(plain))

many = of("edge", net("10.20.99.0/30", "10.20.99.1", "Gi1"), *[route(f"10.{i}.0.0/16", "10.20.99.2", "Gi1", "BGP") for i in range(30, 60)])
nodes, links = l3map.build(many)
big = [n for n, i in nodes.items() if i.get("holds")]
check("many networks behind one router are one tile that knows them", len(big) == 1 and nodes[big[0]]["title"] == "30 networks" and nodes[big[0]]["holds"][:2] == ["10.30.0.0/16", "10.31.0.0/16"] and len(nodes) == 3, nodes)
two = of("edge", net("192.168.1.0/24", "192.168.1.1", "lan")) + of("core", net("192.168.1.0/24", "192.168.1.1", "lan"))
nodes, _l = l3map.build(two)
check("two sites that use the same network each for themselves have a tile each", sorted(n for n, i in nodes.items() if i.get("net")) == ["192.168.1.0/24", "192.168.1.0/24 (edge)"] or len([1 for i in nodes.values() if i.get("net")]) == 2, nodes)
nodes, _l = l3map.build(two, {}, [{"a": "edge", "b": "sw"}, {"a": "sw", "b": "core"}])
check("...two routers of one site that share the gateway's address have one", len([1 for i in nodes.values() if i.get("net")]) == 1, nodes)
nodes, links = l3map.build(of("core", net("198.51.100.0/29", "198.51.100.2", "Gi0"), route("0.0.0.0/0", "8.8.8.8", "Gi0", S)) + of("edge", net("10.0.0.0/24", "10.0.0.2", "Gi0"), route("0.0.0.0/0", "10.0.0.1", "Gi0", S)))
check("a public gateway is the internet; a private one nobody knows is a router in that network", ("core", "Internet", "Gi0", "") in ends(links) and ("10.0.0.0/24", "10.0.0.1", "", "10.0.0.1") in ends(links), ends(links))
kept = l3map.build([{**r, "kept": "2026-12-01 10:00:00"} for r in CORE] + EDGE)[1]
check("what is from an earlier discovery is marked", {l["a"]: bool(l["kept"]) for l in kept if l["b"] == "10.20.10.0/24"} == {"core": True, "edge": False}, kept)
nodes, links = l3map.build([adj("edge", "10.1.1.2", router_id="10.9.9.9"), adj("edge", "10.1.2.2", router_id="10.9.9.9")])
check("an outside router met on two links is one tile", sorted(nodes) == ["10.1.1.2", "edge"], nodes)

hsrp = [r for d, last_ in (("core", 2), ("edge", 3)) for r in of(d, *[net(f"10.50.{v}.0/24", f"10.50.{v}.{last_}", f"Vlan{v}") for v in range(1, 13)])]
nodes, links = l3map.build(hsrp)
pos, columns = topodraw.tree(nodes, links, topology.roles_for(nodes))
runs = topodraw.elbows(links, pos, [(l["label"], l["far"]) for l in links], columns)
check("the networks two routers share hang from both in columns, each with both addresses", len(columns) == 12 and len(set(columns.values())) == 2 and [t[0] for r in runs for t in r["labels"]].count("10.50.7.3, 10.50.7.2") == 1 and pos["core"][1] == pos["edge"][1]
      and sum(len(r["labels"]) for r in runs) == 12, (columns, [r["labels"] for r in runs]))

print("== what is in a network")
got = l3map.devices_in("10.20.10.0/24", {"cam1": {"addr": "10.20.10.55"}, "x": {"addr": ""}, "far": {"addr": "10.20.11.1"}})
check("the inventory's devices and the neighbours with an address in it", got == [("10.20.10.9", "nas"), ("10.20.10.30", "printer"), ("10.20.10.55", "cam1")], got)

print("== changes")
less = [r for r in EDGE if "10.20.10.0/24" not in (r.get("subnet"), r.get("dest"))] + of("edge", net("10.20.77.0/24", "10.20.77.1", "Vlan77"), route("10.20.77.0/24", "", "Vlan77", C))


def compare(now, before):
    a, b = l3map.build(now), l3map.build(before)
    return l3map.mark_changes(*a, now, *b, before)


nodes, links = compare(EDGE, less)
check("a network that is new, and one that went", sorted((l["a"], l["b"], l["change"]) for l in links if l["change"]) == [("edge", "10.20.10.0/24", "new"), ("edge", "10.20.77.0/24", "gone")] and nodes["10.20.77.0/24"]["title"] == "VLAN 77", links)
check("nothing is new when the discovery before did not read networks", not [l for l in compare(rows, plain[:1])[1] if l["change"]], compare(rows, plain[:1])[1])
check("...nor gone when this one could not", not [l for l in compare(plain[:1] + of("edge", note("not read")), rows[:1] + plain[:1])[1] if l["change"]])

print("== a VPN between two devices on the map")
dev("Houston", "unifi", "172.16.10.1"); dev("Edge2", "unifi", "10.60.0.1"); dev("twin.nyc", host="10.61.0.1"); dev("twin.bos", host="10.62.0.1")
site = lambda name, lan, *vpns: of(name, net(lan + ".0/24", lan + ".1", "LAN", "LAN"), *[net("", "", v, v, role="vpn") for v in vpns])
vpns = lambda links: [(l["a"], l["b"], l["label"], l["far"], l["names"]) for l in links if l.get("vpn")]
locks = lambda nodes: sorted(i["title"] for i in nodes.values() if i.get("role") == "vpn")
HOU, EDGE2 = site("Houston", "172.16.10", "Edge2.example.net"), site("Edge2", "10.60.0", "houston")
nodes, links = l3map.build(HOU + site("Edge2", "10.60.0"))
check("a VPN named after a device on the map is a line to it, not a tile of its own; the name may have a domain", (vpns(links), locks(nodes)) == ([("Houston", "Edge2", "VPN", "", {"Houston": ["Edge2.example.net"]})], []), (vpns(links), nodes))
nodes, links = l3map.build(HOU + EDGE2)
check("...one line when both ends tell of it, with each end's name for it", (vpns(links), locks(nodes)) == ([("Houston", "Edge2", "VPN", "", {"Houston": ["Edge2.example.net"], "Edge2": ["houston"]})], []), (vpns(links), nodes))
nodes, links = l3map.build(HOU + site("Edge2", "10.60.0", "SD-WAN hub"))
check("...a VPN with another name keeps its tile", (len(vpns(links)), locks(nodes)) == (1, ["SD-WAN hub"]), (vpns(links), locks(nodes)))
check("a device that told of no networks is not taken for the other end: it may only have the same name", [locks(l3map.build(r)[0]) for r in (HOU, site("Houston", "172.16.10", "printer"))] == [["Edge2.example.net"], ["printer"]])
check("...nor one of two that the name fits, nor the router itself", [locks(l3map.build(site("Houston", "172.16.10", v) + site("twin.nyc", "10.61.0"))[0]) for v in ("twin", "Houston")] == [["twin"], ["Houston"]])
nodes, links = l3map.build(HOU + site("Edge2", "10.60.0") + of("Houston", route("10.60.0.0/24", "10.255.0.1", "Edge2.example.net", "OSPF"), route("10.63.0.0/16", "10.255.0.1", "Edge2.example.net", "OSPF")))
check("...nor another organization's", locks(l3map.build(site("Houston@@3", "172.16.10", "Edge2") + site("Edge2", "10.60.0"))[0]) == ["Edge2"])
check("what is behind it is for the other end to tell", sorted(n for n, i in nodes.items() if i.get("net")) == ["10.60.0.0/24", "172.16.10.0/24"], sorted(nodes))
changed = lambda now, before: [(l["a"], l["b"], l["change"]) for l in compare(now, before)[1] if l["change"]]
BARE = site("Houston", "172.16.10") + site("Edge2", "10.60.0")
check("a VPN line is new, and gone", (changed(HOU + site("Edge2", "10.60.0"), BARE), changed(BARE, HOU + site("Edge2", "10.60.0"))) == ([("Houston", "Edge2", "new")], [("Houston", "Edge2", "gone")]))
check("...but not while one end still tells of it", (changed(HOU + EDGE2, site("Houston", "172.16.10") + EDGE2), changed(site("Houston", "172.16.10") + EDGE2, HOU + EDGE2)) == ([], []), (changed(HOU + EDGE2, site("Houston", "172.16.10") + EDGE2), changed(site("Houston", "172.16.10") + EDGE2, HOU + EDGE2)))
check("an alert says what is gone", toposched.lost([], BARE, [], HOU + EDGE2) == [("Houston", "VPN between Houston and Edge2")], toposched.lost([], BARE, [], HOU + EDGE2))

print("== ...over the internet")
wan = lambda name, *ports: of(name, *[net(f"{ip.rsplit('.', 1)[0]}.0/24" if ip else "", ip, port, port, role="wan") for port, ip in ports])
HW, EW = HOU + wan("Houston", ("Internet 2", ""), ("Internet 1", "203.0.113.7")), EDGE2 + wan("Edge2", ("Fiber", "198.51.100.9"))
HR = of("Houston", route("10.255.0.1/32", "", "Edge2.example.net", "VPN"), route("10.60.0.0/24", "10.255.0.1", "Edge2.example.net", "OSPF"), route("10.99.0.5/32", "", "Edge2.example.net", "OSPF"))
ER = of("Edge2", route("10.255.0.2/32", "", "houston", "VPN"))
over = lambda links: [(l["a"], l["label"], l["far"], [(v["a"], v["b"], v["names"], v["tunnel"]) for v in l["vpns"]]) for l in links if l.get("vpns")]
nodes, links = l3map.build(HW + EW + HR + ER)
said = ("Houston", "Edge2", {"Houston": ["Edge2.example.net"], "Edge2": ["houston"]}, {"Houston": ["10.255.0.2"], "Edge2": ["10.255.0.1"]})
check("the VPN is on each end's line to the internet, the one with an address, with the tunnel address that the other end sends to", (vpns(links), locks(nodes), over(links)) == ([], [], [("Houston", "203.0.113.7", "VPN", [said]), ("Edge2", "198.51.100.9", "VPN", [said])]), (vpns(links), over(links)))
two_up = HOU + wan("Houston", ("Spare", "192.0.2.7"), ("Main", "203.0.113.7")) + of("Houston", route("0.0.0.0/0", "192.0.2.1", "Spare", S, 200), route("0.0.0.0/0", "203.0.113.1", "Main", S, 1))
check("...of two such lines, the one the default route prefers", [x[:2] for x in over(l3map.build(two_up + EW)[1])] == [("Houston", "203.0.113.7"), ("Edge2", "198.51.100.9")], over(l3map.build(two_up + EW)[1]))
check("...a line of its own when one end has no line to the internet", (len(vpns(l3map.build(HW + EDGE2)[1])), over(l3map.build(HW + EDGE2)[1])) == (1, []))
OWN = of("Houston", net("172.16.10.0/24", "172.16.10.1", "LAN"), net("", "10.255.7.2", "Edge2", "Edge2", role="vpn"))
check("a router's own tunnel address, where it tells it", next(l for l in l3map.build(OWN + EDGE2)[1] if l.get("vpn"))["tunnel"] == {"Houston": ["10.255.7.2"]})
NOVPN = [r for r in HW + EW if r.get("role") != "vpn"]
check("a VPN that went is a line that is gone, and an alert", (changed(NOVPN, HW + EW), toposched.lost([], NOVPN, [], HW + EW)) == ([("Houston", "Edge2", "gone")], [("Houston", "VPN between Houston and Edge2")]), changed(NOVPN, HW + EW))
nodes, links = compare(HW + EW, NOVPN)
check("...one that is new is new, not the line to the internet", ([l["change"] for l in links if l.get("vpns")], {v["change"] for l in links for v in l.get("vpns", ())}) == (["", ""], {"new"}), links)
check("...and an internet line that comes back does not make it new, nor gone", (changed(HW + EW, HW + EDGE2), changed(HW + EDGE2, HW + EW)) == ([("Edge2", "Internet", "new")], [("Edge2", "Internet", "gone")]), (changed(HW + EW, HW + EDGE2), changed(HW + EDGE2, HW + EW)))

print("== the routing tables")
table = l3map.table(rows)
mine = [(r["dest"], r["next"], r["source"], r["table"]) for r in table if r["device"] == "edge"]
check("a router's routes in order of address, the policy's after them", mine[:3] == [("0.0.0.0/0", "198.51.100.1", "DHCP", ""), ("10.20.0.0/22", "connected", C, ""), ("10.20.0.1/32", "connected", C, "")] and mine[-1] == ("0.0.0.0/0", "10.20.0.77", "Policy", "201"), mine)
check("a route to nowhere says so, one over a VPN names it", ("10.90.0.0/16", "nowhere", S, "") in mine and ("10.255.0.2/32", "To the branch", "VPN", "") in mine, mine)
twice = l3map.table(of("edge", route("10.7.0.0/16", "10.0.0.1", "a", "OSPF"), route("10.7.0.0/16", "10.0.0.2", "b", "OSPF")))
check("two next hops of one destination are one line", [(r["next"], r["interface"]) for r in twice] == [("10.0.0.1, 10.0.0.2", "a, b")], twice)
check("a network without a table is there as connected", [(r["dest"], r["source"]) for r in l3map.table(of("edge", net("10.5.0.0/24", "10.5.0.1", "x")))] == [("10.5.0.0/24", C)])
was = [r if r.get("dest") != "10.20.40.0/24" or r["device"] != "edge" else {**r, "via": "10.20.99.9"} for r in rows if r.get("dest") != "172.16.9.0/24"] + of("edge", route("10.66.0.0/16", "10.20.99.2", "Gi1", S))
change = {(r["device"], r["dest"]): r["change"] for r in l3map.table(rows, was) if r["change"]}
check("new, gone, and a next hop that is another", change == {("edge", "172.16.9.0/24"): "new", ("edge", "10.66.0.0/16"): "gone", ("edge", "10.20.40.0/24"): "was 10.20.99.9"}, change)
check("a device whose table was not read before has nothing new", not [r for r in l3map.table(rows, plain) if r["change"]])

print("== the way to an address")
check("the most exact route of the main table", l3map.best(table, "edge", "10.20.40.7")["dest"] == "10.20.40.0/24" and l3map.best(table, "edge", "10.20.0.200")["dest"] == "10.20.0.0/22" and l3map.best(table, "edge", "8.8.8.8")["next"] == "198.51.100.1")
check("no route, or no address", l3map.best(l3map.table(of("a", route("10.0.0.0/8", "10.1.1.1", "", S))), "a", "172.16.0.1") is None and l3map.best(table, "edge", "nonsense") is None)
walk = lambda start, to, t=table, r=rows: (lambda steps, end: ([d for d, _r in steps], end))(*l3map.way(t, r, start, to))
check("from router to router until it is there", walk("edge", "10.20.40.7") == (["edge", "core"], "arrives"), walk("edge", "10.20.40.7"))
check("...out to the internet, over the router that has the way", walk("core", "8.8.8.8") == (["core", "edge"], "leaves"), walk("core", "8.8.8.8"))
check("...to nowhere", walk("core", "10.90.1.1") == (["core", "edge"], "dropped"))
ring = of("edge", net("10.20.99.0/30", "10.20.99.1", "a"), route("0.0.0.0/0", "10.20.99.2", "a", S)) + of("core", net("10.20.99.0/30", "10.20.99.2", "a"), route("0.0.0.0/0", "10.20.99.1", "a", S))
check("two routers that send it to each other are a loop", walk("edge", "8.8.8.8", l3map.table(ring), ring) == (["edge", "core"], "loop"))
check("a router without the route", walk("edge", "172.31.0.1", l3map.table(of("edge", route("10.0.0.0/8", "10.1.1.1", "", S))), []) == (["edge"], "no route"))

print("== the page")
from PySide6.QtWidgets import QApplication, QFileDialog
app = QApplication([])
from ui import topology as TU
topology.remember([], less); topology.remember([], rows + of("core", note("BGP routes left out")))
tab = TU.TopologyTab(); tab.resize(1400, 800)
view = tab.l3
check("the map has the networks, round and in their own colours", {n for n, it in view.boxes.items() if it.role in topology.NET_ROLES} == {"Internet", "10.20.0.0/22", "10.20.10.0/24", "10.20.40.0/24", "VPN To the branch (edge)", "172.16.5.0/24", "172.16.9.0/24", "10.20.77.0/24"}, sorted(view.boxes))
check("...with the VLAN and the addresses under the name", (view.boxes["10.20.10.0/24"].caption, view.boxes["10.20.10.0/24"].sub) == ("Cameras", "VLAN 10, 10.20.10.0/24") and view.boxes["172.16.9.0/24"].sub == "", view.boxes["10.20.10.0/24"].sub)
check("the internet is on top", min(view.boxes, key=lambda n: view.boxes[n].pos().y()) == "Internet")
check("a line has the router's address at the router's end", {e.texts() for e in view.lines if "10.20.10.0/24" in (e.a.name, e.b.name)} == {("10.20.10.1", ""), ("10.20.10.2", "")})
keys = [view.legend_lay.itemAt(i).widget().text() for i in range(view.legend_lay.count())]
check("the legend says what the new tiles are", {"Internet", "Network", "VPN", "Network behind another router"} <= set(keys), keys)
facts = lambda: {tab.l3.card.grid.itemAtPosition(i, 0).widget().text(): tab.l3.card.grid.itemAtPosition(i, 1).widget().text() for i in range(tab.l3.card.grid.rowCount()) if tab.l3.card.grid.itemAtPosition(i, 0)}
tab.select("10.20.10.0/24", "l3")
check("a click on a network lists its routers and the devices in it", facts() == {"VLAN": "10", "Addresses": "10.20.10.0/24, 2001:db8:0:10::/64", "Routers": "edge 10.20.10.1, core 10.20.10.2", "2 devices": "nas (10.20.10.9), printer (10.20.10.30)"}, facts())
check("...and offers nothing that is for devices", [b.text() for b in tab.l3.card._buttons] == ["Path to...", "Put on the top tier"] and [a for a, _f in tab.node_actions("Internet", "l3")] == ["Details..."], [b.text() for b in tab.l3.card._buttons])
opened = []; tab.open_device.connect(opened.append); tab._open("10.20.10.0/24")
check("...nor does a double-click open one", opened == [])
tab.select("core", "l3")
check("a router's card has its addresses, how many routes, and what was not read", facts()["Its addresses"].startswith("10.20.10.2 (Vlan10), 10.20.40.1") and facts()["Routes"] == "4" and facts()["Not read"] == "BGP routes left out", facts())
tab.select_link(next(e.link for e in view.lines if e.link["b"] == "10.20.0.0/22"), "l3")
check("a line's card", facts() == {"Address": "10.20.0.1", "Interface": "Office"}, facts())
tab.find.setText("10.20.10.77")
check("Find with a whole address lights the network it is in", view.boxes["10.20.10.0/24"].opacity() == 1.0 and view.boxes["172.16.9.0/24"].opacity() < 0.5)
tab.find.clear()
check("networks are not counted as devices or links", tab.stat_links[1].text() == "0 + 1" and tab.stat_devices[1].text() == "3" and tab.table.rowCount() == 1 and "5 network(s)" in tab.status.text(), (tab.stat_links[1].text(), tab.stat_devices[1].text(), tab.status.text()))
tiles, lines = tab.diagram(view)
check("a saved diagram has them too", len(tiles) == len(view.boxes) and ("10.20.10.1", "") in {(l["label_a"], l["label_b"]) for l in lines})
tab.show_nets.setChecked(False)
check("without the networks it is the routing neighbours", sorted(view.boxes) == ["core", "edge"], sorted(view.boxes))
tab.show_nets.setChecked(True)

cells = lambda col: [tab.routes.item(i, col).text() for i in range(tab.routes.rowCount())]
tab.show_routes("edge")
check("a router's routes, from its card", tab.stack.currentIndex() == 3 and tab.tab_routes.isChecked() and set(cells(0)) == {"edge"} and cells(1)[0] == "default (0.0.0.0/0)", cells(1))
check("...with the network's name, who the next hop is, and what changed", "Cameras" in cells(2) and "10.20.99.2 (core)" in cells(3) and "new" in cells(9) and "gone" in cells(9), (cells(2), cells(3), cells(9)))
check("...another table by its number", cells(8)[-1] == "201" and cells(8)[0] == "main", cells(8))
tab.route_find.setText("10.20.40.7")
check("a whole address: the route taken, and the way", cells(1) == ["10.20.40.0/24"] and tab.way.text().startswith("To 10.20.40.7: edge sends it to core, core delivers it on 10.20.40.0/24 (Vlan40)."), tab.way.text())
tab.router.setCurrentIndex(0)
check("...of every router", cells(0) == ["core", "edge"], cells(0))
tab.route_find.setText("ospf branch")
check("anything else: the lines that have it", cells(1) == ["172.16.5.0/24"], cells(1))
where = os.path.join(SP, "routes.csv"); QFileDialog.getSaveFileName = staticmethod(lambda *a: (where, ""))
tab.download_routes()
check("the CSV is what is shown", open(where, encoding="utf-8").read().splitlines()[1:] == ["edge,172.16.5.0/24,,10.255.0.2,To the branch,OSPF,,,main,"], open(where, encoding="utf-8").read())
tab.route_find.setText("")
topology.remember([], []); topology.remember([], []); tab.reset_view()
check("another organization has none of it", tab.routes.rowCount() == 0 and tab.route_rows == [] and tab.router.count() == 1, tab.routes.rowCount())

topology.remember([], []); topology.remember([], HOU + EDGE2); tab.reset_view()
lines = [e for e in tab.l3.lines if e.link.get("vpn")]
check("the page draws the VPN as one line in the VPN's colour, and says so in the legend", len(lines) == 1 and lines[0].texts() == ("VPN", "") and lines[0]._pen().color().name() == TU.VPN_LINE[TU.st.dark()].lower()
      and "VPN between two devices" in [view.legend_lay.itemAt(i).widget().text() for i in range(view.legend_lay.count())], [e.texts() for e in lines])
tab.select_link(lines[0].link, "l3")
check("...its card has each end's name for it", (tab.l3.card.role.text(), facts()) == ("VPN", {"Tunnel IPs": "not told by these devices", "VPN name": "Edge2.example.net on Houston\nhouston on Edge2"}), (tab.l3.card.role.text(), facts()))
check("...as has its tip", lines[0].toolTip().split("\n") == ["Houston  <->  Edge2", "VPN: Edge2.example.net on Houston", "VPN: houston on Edge2"], lines[0].toolTip())
topology.remember([], []); topology.remember([], HW + EW + HR + ER); tab.reset_view()
lines = {e.a.name: e for e in tab.l3.lines if e.link.get("vpns")}
check("over the internet: the line keeps its public address and is marked VPN, in the VPN's colour; the port without an address is a plain line", {n: e.texts() for n, e in lines.items()} == {"Houston": ("203.0.113.7", "VPN"), "Edge2": ("198.51.100.9", "VPN")}
      and {e._pen().color().name() for e in lines.values()} == {TU.VPN_LINE[TU.st.dark()].lower()} and len([e for e in tab.l3.lines if e.b.name == "Internet"]) == 3, {n: e.texts() for n, e in lines.items()})
from PySide6.QtCore import QPointF
box = next(b for text, b in lines["Houston"].labels if text == "VPN") if lines["Houston"].labels else None
hit = lambda q: next(i for i in tab.l3.scene().items(q) if isinstance(i, TU.EdgeItem)).link.get("vpns")
bend = lines["Houston"].points[1:3]
check("...beside another internet line, a click on its label or where the two run together is one on the VPN", box is not None and hit(box.center()) and hit(QPointF((bend[0].x() + bend[1].x()) / 2, bend[0].y())), (box, bend))
tab.select_link(lines["Houston"].link, "l3")
check("...a click shows its tunnel addresses", (tab.l3.card.role.text(), facts()) == ("VPN to Edge2, over the internet", {"WAN IP": "203.0.113.7", "Interface": "Internet 1", "Tunnel IPs": "10.255.0.2 on Houston\n10.255.0.1 on Edge2", "VPN name": "Edge2.example.net on Houston\nhouston on Edge2"}), (tab.l3.card.role.text(), facts()))
check("...the tip says where it goes", lines["Edge2"].toolTip().split("\n")[1:] == ["Fiber", "VPN to Houston"], lines["Edge2"].toolTip())
tab.select("Houston", "l3")
check("...and so does the device's card", "203.0.113.7, VPN to Edge2" in tab.l3.card.links.text(), tab.l3.card.links.text())

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
