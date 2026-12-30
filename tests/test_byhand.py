# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# What a person adds to the topology map (core/byhand.py), and folders and locations as one tile (core/fold.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "byhand%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingbyhand%d" % int(time.time()))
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
from core import byhand, fold, l3map, topology, toprates, vlans
def dev(name, host, folder="", location="", vendor="cisco"):
    db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location=location, notes="", tags="", folder_id=db.ensure_folder_path(folder)))
for args in (("core", "192.0.2.1", "HQ"), ("hq-sw1", "192.0.2.2", "HQ/Floor 1", "Paris"), ("hq-sw2", "192.0.2.3", "HQ/Floor 2", "Paris"), ("br-fw", "192.0.2.9", "Branch", "Lyon", "fortinet"), ("br-sw", "192.0.2.10", "Branch", "Lyon"), ("lab", "192.0.2.20")): dev(*args)
def nb(d, p, name, rp, **k): return {"device": d, "from": d, "protocol": "LLDP", "local_port": p, "remote_name": name, "remote_port": rp, "remote_desc": "", "remote_addr": "", **k}
def both(a, p, b, q): return [nb(a, p, b, q), nb(b, q, a, p)]
L2 = both("core", "Gi1/0/1", "hq-sw1", "Gi1/0/48") + both("core", "Gi1/0/2", "hq-sw2", "Gi1/0/48") + both("core", "Gi1/0/3", "br-fw", "port1") + both("core", "Gi1/0/4", "br-fw", "port2") + both("br-fw", "port3", "br-sw", "Gi1/0/1") \
    + [nb("br-sw", "Gi1/0/5", "SEP00112233AABB", "Port 1", remote_caps="Phone"), nb("core", "Gi1/0/9", "isp-router", "Gi0/0", remote_caps="Router"), nb("hq-sw1", "Gi1/0/20", "printer", "")]
nodes, links = topology.build_graph(L2)
roles = topology.roles_for(nodes, L2)
for l in links: l["change"] = ""
draw = lambda hand, n=nodes, l=links, **k: byhand.draw(hand, n, l, **k)

print("== links added by hand")
one = byhand.save_link({"a": "lab", "b": "Annex switch", "a_port": " Gi0/1 ", "b_port": "", "text": "Dark fibre to the annex"})
check("it is kept, tidied, with a number of its own", byhand.kept()["links"] == [{"a": "lab", "b": "Annex switch", "a_port": "Gi0/1", "b_port": "", "text": "Dark fibre to the annex", "wireless": False, "id": one}], byhand.kept())
def refuses(**k):
    try: byhand.save_link({"a": "", "b": "", **k})
    except ValueError as e: return str(e)
check("an end is missing, or both are one: it says so", "both ends" in refuses(a="lab") and "same device" in refuses(a="lab", b="LAB"))
topology.remember(L2, []); topology.remember(L2[:4], [])
check("discoveries leave it alone", len(byhand.kept()["links"]) == 1)
more, out = draw(byhand.kept()["links"])
mine = [l for l in out if l.get("own")]
check("neither end is on the map yet: both get a tile, the device with its address", set(more) == {"lab", "Annex switch"} and more["lab"]["inventory"] and more["lab"]["addr"] == "192.0.2.20" and not more["Annex switch"]["inventory"], more)
check("the line has its ports and is not new, gone, or seen from an end", len(mine) == 1 and mine[0]["a_port"] == "Gi0/1" and not mine[0]["change"] and not mine[0]["both"] and not mine[0].get("oneway"), mine)
check("the discovery's own links are as they were", [l for l in out if not l.get("own")] == links and not any("hand" in l for l in links))
L = lambda **k: {"id": 9, "a_port": "", "b_port": "", "text": "x", "wireless": False, **k}
def found(**k):
    _m, out = draw([L(**k)]); return [(l["a_port"], l["b_port"]) for l in out if l.get("hand") and not l.get("own")]
check("a link that a discovery finds later is that link, not a second line", found(a="core", b="hq-sw1", a_port="GigabitEthernet1/0/1") == [("Gi1/0/1", "Gi1/0/48")] and found(a="hq-sw1", b="core") == [("Gi1/0/1", "Gi1/0/48")], found(a="hq-sw1", b="core"))
check("...at the ports that were given, whichever end was first", found(a="br-fw", b="core", a_port="port2") == [("Gi1/0/4", "port2")], found(a="br-fw", b="core", a_port="port2"))
check("another port is another cable", found(a="core", b="hq-sw1", a_port="Gi1/0/30") == [])
check("a neighbour goes by its name, with or without the domain", {l["a"] for l in draw([L(a="Printer.corp.example", b="lab")])[1] if l.get("own")} == {"printer"}, [l["a"] for l in draw([L(a="Printer.corp.example", b="lab")])[1] if l.get("own")])
check("the filter leaves out what has no end in it, and hidden tiles stay hidden", not any(l.get("own") for l in draw([L(a="lab", b="x")], keep={"core"})[1]) and not any(l.get("own") for l in draw([L(a="printer", b="x")], hidden={"printer"})[1]))
group = {"sw » 2 IP phones": {"inventory": False, "addr": "", "group": True, "members": ["SEP00112233AABB", "other"], "role": "phone", "count": 2}, "lab": nodes["core"]}
check("one that is in a tile of several: the line goes to that tile", [l["a"] for l in draw([L(a="SEP00112233AABB", b="lab")], group, [])[1]] == ["sw » 2 IP phones"])
byhand.rename("lab", "lab-1"); check("a device that is renamed keeps its links", byhand.kept()["links"][0]["a"] == "lab-1"); byhand.rename("lab-1", "lab")

print("== notes")
n1 = byhand.note_on("core", " Replace in 2027 "); byhand.note_on("core", "Replace in 2028")
check("one note for a tile: the second replaces it", [(n["on"], n["text"], n["id"]) for n in byhand.kept()["notes"]] == [("core", "Replace in 2028", n1)], byhand.kept()["notes"])
n2 = byhand.save_note({"layer": "l2", "x": 10.0, "y": 20.0, "text": "Building B"})
check("numbers are not used twice", len({one, n1, n2}) == 3)
check("which tile has which", byhand.notes_on(byhand.kept()["notes"], nodes) == {"core": "Replace in 2028"})
byhand.note_on("core", ""); check("an empty one is taken away", [n["id"] for n in byhand.kept()["notes"]] == [n2])
byhand.remove(n2); byhand.remove(one); check("nothing left: nothing is kept", byhand.kept() == {"links": [], "notes": []} and db.get_setting("topology_byhand") is None)
check("each organization has its own, and they stay with this installation", {"topology_byhand", "topology_folded"} <= db.ORG_LOCAL & db.NOT_PORTABLE)

print("== folders and locations as one tile")
devs = db.list_devices()
check("what can be folded: folders with those in them, and locations, with how many devices", dict(fold.choices(devs)) == {"Folder: Branch": 2, "Folder: HQ": 3, "Folder: HQ/Floor 1": 1, "Folder: HQ/Floor 2": 1, "Location: Lyon": 2, "Location: Paris": 2}, fold.choices(devs))
N, K = fold.draw(nodes, links, ["Folder: Branch"], devs, roles)
tile = "Folder » Branch"
check("the folder's devices are one tile, with the phone that hangs from them", set(nodes) - set(N) == {"br-fw", "br-sw", "SEP00112233AABB"} and N[tile]["count"] == 2 and N[tile]["members"] == ["br-fw", "br-sw"] and N[tile]["sub"] == "2 devices", N.get(tile))
line = next(l for l in K if tile in (l["a"], l["b"]))
check("its two cables to the core are one line that has both, links inside it are not drawn", len(K) == len(links) - 3 and line["count"] == 2 and [(l["a"], l["a_port"], l["b_in"], l["b_port"]) for l in line["folded"]] == [("core", "Gi1/0/3", "br-fw", "port1"), ("core", "Gi1/0/4", "br-fw", "port2")], line)
check("the lists that were given are as they were", "br-fw" in nodes and not any(k in l for l in links for k in ("a_in", "b_in")))
check("it is called by its name", topology.label_of(tile, N) == "Branch" and topology.caption(tile, N[tile]) == ("Branch", ""))
N, K = fold.draw(nodes, links, ["Folder: HQ", "Folder: HQ/Floor 1", "Folder: Branch"], devs, roles)
check("a folder in a folded one is in it; somebody else's router stays", set(N) == {"Folder » HQ", tile, "isp-router"}, set(N))
isp = next(l for l in K if "isp-router" in (l["a"], l["b"]))
check("a single link keeps its ports, and says of which device", isp["a_in"] == "core" and isp["a_port"] == "Gi1/0/9" and not isp.get("folded"), isp)
N, K = fold.draw(nodes, links, ["Location: Paris"], devs, roles)
P = "Location » Paris"
line = next(l for l in K if P in (l["a"], l["b"]))
check("a location too: the ends are on the same side in every part", "core" in N and [(l[s], l.get(f"{s}_in")) for l in line["folded"] for s in "ab"] == [(line["a"], line["folded"][0].get("a_in")), (line["b"], line["folded"][0].get("b_in")), (line["a"], line["folded"][1].get("a_in")), (line["b"], line["folded"][1].get("b_in"))] and "printer" not in N, line["folded"])
more, all_ = draw([L(a="br-sw", b="Provider"), L(a="br-sw", b="core", text="Radio link", wireless=True)])
N, K = fold.draw({**nodes, **more}, all_, ["Folder: Branch"], devs, roles)
check("what was added by hand stays on the map, linked to the tile", "Provider" in N and any({l["a"], l["b"]} == {tile, "Provider"} for l in K) and next(l for l in K if l.get("folded"))["count"] == 3)
check("nothing folded, or nothing on the map in it: the map as it was", fold.draw(nodes, links, [], devs, roles) == (nodes, links) and fold.draw(nodes, links, ["Folder: Gone"], devs, roles) == (nodes, links))
check("which tile a device is on", fold.where("br-sw", N) == tile and fold.where("core", N) == "core" and fold.where("x", N) is None)
fold.set_folded(["Folder: Gone"]); fold.set_one("Folder: HQ", True); check("a folder that is gone is forgotten", fold.folded() == ["Folder: HQ"]); fold.set_one("Folder: HQ", False); check("unfolded", fold.folded() == [] and db.get_setting("topology_folded") is None)

print("== a folded tile's line: turned ends, VLANs, Live")
t = fold._turned({"a": "x", "b": "y", "a_port": "1", "b_port": "2", "a_in": "dx", "a_vlans": {"mode": "access"}, "members": [("1", "2")], "interface": "Vlan5"})
check("told from its other end", t == {"a": "y", "b": "x", "a_port": "2", "b_port": "1", "b_in": "dx", "b_vlans": {"mode": "access"}, "members": [("2", "1")], "interface": "Vlan5", "of": "dx"}, t)
carry = [dict(l, **{"a_vlans": {**vlans.trunk("x", "1", v), "carries": v}}) for l, v in zip(links, ["10", "20", "30", "40", "50", "60", "70", "80"])]
N, K = fold.draw(nodes, carry, ["Folder: Branch"], devs, roles)
line = next(l for l in K if l.get("folded"))
some = [v for v in ("30", "40") if vlans.has(line, v)]
check("it carries what any of its cables carries", some == ["30", "40"] and not vlans.has(line, "10") and vlans.main(line) == ("trunk", ""), some)
R = toprates.Readings.__new__(toprates.Readings)
R._end = lambda d, names: {("br-fw", "port1"): [{"up": True, "speed": 1e9, "in": 1e8, "out": 1e7, "new": 0}], ("br-fw", "port2"): [{"up": True, "speed": 1e9, "in": 8e8, "out": 1e7, "new": 0}]}.get((d, names[0]), [])
check("Live shows the fullest of them, read from the device itself", round(R.link(line)["util"]) == 80 and not R.link(line)["down"], R.link(line))

print("== the Layer 3 map")
n3 = {"core": {"inventory": True, "addr": ""}, "br-fw": {"inventory": True, "addr": ""}, "203.0.113.1": {"inventory": False, "addr": "203.0.113.1"}, "198.51.100.0/24": {"net": True, "inventory": False, "role": "network", "subnet": "198.51.100.0/24", "title": "198.51.100.0/24"},
      "10.9.0.0/24": {"net": True, "inventory": False, "role": "network", "subnet": "10.9.0.0/24", "title": "10.9.0.0/24"}, l3map.INTERNET: {"net": True, "inventory": False, "role": "internet", "subnet": "", "title": "Internet"}}
e3 = lambda a, b, p="", **k: {"a": a, "b": b, "protocol": p, "protocols": {p}, "state": "", "change": "", "down": False, "both": False, "rows": [], "interface": "", "as": "", **k}
k3 = [e3("core", "br-fw", "OSPF"), e3("br-fw", "203.0.113.1", "BGP"), e3("core", "198.51.100.0/24", net=True, label="198.51.100.1", far=""), e3("br-fw", "198.51.100.0/24", net=True, label="198.51.100.2", far=""), e3("br-fw", "10.9.0.0/24", net=True, label="10.9.0.1", far=""), e3("br-fw", l3map.INTERNET, net=True, label="", far="")]
N, K = fold.draw(n3, k3, ["Folder: Branch"], devs, {}, "l3")
check("a network of its own is in the tile; one it shares, a neighbour and the internet stay", set(n3) - set(N) == {"br-fw", "10.9.0.0/24"} and len(K) == 5, set(N))

print(f"\n{ok} passed, {bad} failed")
raise SystemExit(1 if bad else 0)
