"""The Layer 3 map and the questions asked of it, from what core/routing.py read: a tile per network with a line to each router in it, the
internet, VPNs, the routers that routes point to and the networks behind them; the routing tables side by side; and the way to an address.
Works on the kept Layer 3 rows; asks no device. A tile of a network has 'net': True, 'role' (topology.NET_ROLES), 'title' and 'subnet'."""
import ipaddress

from core import topology

INTERNET = "Internet"
FEW = 6                              # more networks than this behind one router are one tile
HERE = ("Connected", "Local")


def _net(subnet):
    try:
        return ipaddress.ip_network(subnet)
    except ValueError:
        return None


def _ip(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def is_address(text):
    return _ip(text) is not None


def holds(subnet, address):
    """An address is in a network, both as text."""
    n, ip = _net(subnet), _ip(address)
    return n is not None and ip is not None and n.version == ip.version and ip in n


def is_route(r):
    return r.get("kind") == "route"


def main(r):
    """A route that is in use, in the main table."""
    return is_route(r) and r["used"] and not r["table"]


def everyone(l3rows, l2nodes=None):
    """{address: the device that has it}: of the inventory, of the networks the routers told of, and as neighbours announced them."""
    out = {info["addr"]: n for n, info in (l2nodes or {}).items() if info.get("addr")}
    out.update(topology.own_addresses(l3rows))
    out.update(topology.host_addresses(topology.db.list_devices()))
    return out


def _parts(l2links):
    """{device: a number for the part of the network it is cabled to}"""
    part = {}
    for l in l2links or ():
        a, b = part.setdefault(l["a"], l["a"]), part.setdefault(l["b"], l["b"])
        if a != b:
            part = {n: a if p == b else p for n, p in part.items()}
    return part


def build(l3rows, l2nodes=None, l2links=()):
    """(nodes, links) of the Layer 3 map. The adjacency links are topology.build_l3's; the others have 'net': True, 'label' and 'far' (what is
    written at each end: a router's address in the network, or how a route was learned), 'of' (the device that told of it) and 'dest' (what it told of), for mark_changes.
    A VPN between two devices has 'vpn': True, 'names' {device: [what it calls the VPN]} and 'tunnel' {device: [its addresses in it]} too. Where
    both have a line to the internet it is no line of its own: those two have it in 'vpns'."""
    nodes, links = topology.build_l3(l3rows, l2nodes)
    nodes, links = dict(nodes), list(links)
    keys, who, part = {d["key"] for d in topology.db.list_devices()}, everyone(l3rows, l2nodes), _parts(l2links)
    nets = [(i, r) for i, r in enumerate(l3rows) if r.get("kind") == "net"]
    routes = [(i, r) for i, r in enumerate(l3rows) if main(r) and not r["drop"]]
    asked = {r["device"] for _i, r in nets + routes}
    met = {l3rows[i]["neighbor"]: (l["b"] if l["a"] == l3rows[i]["device"] else l["a"]) for l in links for i in l["rows"]}      # an outside router by any address it was met on
    find = lambda ip: who.get(ip) or met.get(ip)

    def device(name, addr=""):
        nodes.setdefault(name, {"inventory": name in keys, "addr": addr})
        return name

    def tile(key, role, title, subnet="", vlan=""):
        nodes.setdefault(key, {"inventory": False, "net": True, "role": role, "title": title, "subnet": subnet, "addr": subnet, "vlan": vlan, "routers": [], "also": [], "holds": []})
        return key

    def line(a, b, i, label="", dest="", far=""):
        r = l3rows[i]
        same = next((l for l in links if l.get("net") and l["a"] == a and l["b"] == b and (l["label"], l["far"]) == (label, far)), None)
        if same:
            same["rows"].append(i)
            return
        links.append({"a": a, "b": b, "net": True, "label": label, "far": far, "of": r["device"], "dest": dest, "protocol": "", "protocols": set(), "state": "", "up": True, "as": "",
                      "interface": r.get("interface", ""), "a_port": r.get("interface", ""), "b_port": "", "rows": [i], "both": True, "unasked": False, "oneway": False,
                      "change": "", "down": False, "speed": "", "kept": ""})

    for n in sorted(asked):
        device(n)
    ways = [(i, r) for i, r in routes if r["dest"] == "0.0.0.0/0"]
    inside = lambda ip, n: ip is not None and n is not None and ip.version == n.version and ip in n

    def outward(r):
        """This network is a way to the internet: its default route goes to a gateway there that no known device is."""
        n, hops = _net(r["subnet"]), [w["via"] for _i, w in ways if w["device"] == r["device"]]
        hops = [v for v in hops if v and inside(_ip(v), n)]
        if any(find(v) for v in hops):
            return False
        return r["role"] == "wan" or any(_ip(v).is_global for v in hops)

    # ---- the internet
    wan, out = [], set()
    for i, r in nets:
        if outward(r):
            wan.append(r)
            out.add((r["device"], r["interface"]))
            line(r["device"], tile(INTERNET, "internet", INTERNET), i, r["address"] or r["name"], "0.0.0.0/0")
    for i, r in ways:                                                  # a line that is dialled, or a next hop in no network that was told of
        ip = _ip(r["via"])
        faces = [n for _j, n in nets if n["device"] == r["device"] and (n["interface"] == r["interface"] or inside(ip, _net(n["subnet"])))]
        if (r["device"], r["interface"]) not in out and not find(r["via"]) and not any(n in wan or n["role"] == "vpn" for n in faces) and (ip.is_global if ip else not faces):
            out.add((r["device"], r["interface"]))
            line(r["device"], tile(INTERNET, "internet", INTERNET), i, r["interface"], "0.0.0.0/0")

    # ---- the networks: one tile for one subnet, unless two routers that are not cabled together use it each for its own
    groups, first = {}, {}
    for i, r in nets:
        n = _net(r["subnet"])
        if n is None or n.num_addresses == 1 or r in wan:
            continue
        if n.version == 6 and any(o["device"] == r["device"] and o["interface"] == r["interface"] and "." in o["subnet"] for _j, o in nets):
            first.setdefault((r["device"], r["interface"]), []).append(r["subnet"])
            continue
        clash = next((o for _j, o in nets if o["device"] != r["device"] and o["subnet"] == r["subnet"] and r["address"] and o["address"] == r["address"]
                      and (part.get(o["device"]) is None or part.get(o["device"]) != part.get(r["device"]))), None)
        groups.setdefault(f"{r['subnet']} ({topology.db.label(r['device'])})" if clash else r["subnet"], []).append((i, r))
    hops = {}                                                          # network -> {an address in it that routes or neighbours name: the row that does}
    near = {}
    for key, rows in groups.items():
        for _i, r in rows:
            near.setdefault(r["device"], []).append((key, _net(r["subnet"])))
    seen = set()
    for i, r in enumerate(l3rows):
        said = (r["device"], (r["via"] if main(r) else r.get("neighbor") if not r.get("kind") else "") or "")
        ip = _ip(said[1]) if said not in seen else None                # thousands of routes have the same few next hops
        seen.add(said)
        if ip is not None:
            for key, n in near.get(r["device"], ()):
                if inside(ip, n):
                    hops.setdefault(key, {}).setdefault(str(ip), i)
    where = {}                                                         # (device, interface) -> the tile of the network there
    for key, rows in groups.items():
        r0 = rows[0][1]
        here = {r["device"] for _i, r in rows}
        far = {}                                                       # routers in it that did not tell of it themselves
        for ip, i in hops.get(key, {}).items():
            n = find(ip) or ip
            if n not in here:
                far.setdefault(n, (ip, i))
        size = _net(r0["subnet"]).num_addresses
        if size <= 8 and len(here) + len(far) == 2:                    # a cable between two routers, not a network of its own
            i, r = rows[0]
            other, there, j = next(((o["device"], o["address"], i2) for i2, o in rows if o["device"] != r["device"]), None) or (*[(n, *v) for n, v in far.items()][0],)
            if not any({l["a"], l["b"]} == {r["device"], other} for l in links):
                line(device(r["device"]), device(other, there), i, r["address"], r["subnet"], there)
                if j != i and l3rows[j].get("kind") == "net":
                    links[-1]["rows"].append(j)
            continue
        names = sorted({r["name"] for _i, r in rows if r["name"]}, key=lambda x: (-len(x), x))
        vlan = next((r["vlan"] for _i, r in rows if r["vlan"]), "")
        role = "vpn" if any(r["role"] == "vpn" for _i, r in rows) else "network"
        tile(key, role, names[0] if names else f"VLAN {vlan}" if vlan else r0["interface"] if len(here) == 1 and r0["interface"] else r0["subnet"], r0["subnet"], vlan)
        for i, r in rows:
            where[r["device"], r["interface"]] = key
            nodes[key]["routers"].append((r["device"], r["address"], r["interface"]))
            nodes[key]["also"] += [x for x in first.get((r["device"], r["interface"]), ()) if x not in nodes[key]["also"]]
            line(r["device"], key, i, r["address"], r["subnet"])
        for n, (ip, i) in far.items():
            line(key, device(n, ip), i, far=ip)

    # ---- VPNs that have a name and no addresses, and the networks behind routers that were not asked
    over_vpn = set()                                                   # (device, interface) of a VPN to a router on the map
    called, peers = topology.Names(topology.db.list_devices()), {}
    for n in asked - keys:
        called.add(n, n, "", topology.db.split_key(n)[1])

    def far_end(r):
        """The router on the map that this VPN is named after, if any: UniFi names an SD-WAN's after the gateway it goes to. No router says
        which device is at the other end."""
        org = topology.db.split_key(r["device"])[1]
        n = called.find(r["name"], org=org) if r["name"] else None
        return n if n in asked and n != r["device"] and topology.db.split_key(n)[1] == org else None

    for i, r in nets:
        if r["role"] == "vpn" and (r["device"], r["interface"]) not in where and (not r["subnet"] or _net(r["subnet"]) is None or _net(r["subnet"]).num_addresses == 1):
            other = far_end(r)
            if other:                                                  # one line, whichever of the two tells of it
                l = peers.get(frozenset((r["device"], other)))
                if l:
                    l["rows"].append(i)
                else:
                    line(r["device"], other, i, "VPN", r["subnet"] or r["name"])
                    l = peers[frozenset((r["device"], other))] = links[-1]
                    l.update(vpn=True, names={})
                l["names"].setdefault(r["device"], []).append(r["name"])
                over_vpn.add((r["device"], r["interface"]))
                continue
            key = where[r["device"], r["interface"]] = tile(f"VPN {r['name'] or r['interface']} ({topology.db.label(r['device'])})", "vpn", r["name"] or r["interface"], r["subnet"])
            line(r["device"], key, i, r["address"], r["subnet"] or r["name"])
    behind, shown = {}, {info["subnet"] for info in nodes.values() if info.get("net")} | {r["subnet"] for r in wan}
    for i, r in routes:
        n = _net(r["dest"])
        if n is None or n.version == 6 or n.prefixlen in (0, 32) or r["source"] in HERE or r["dest"] in shown:
            continue
        over, hop = where.get((r["device"], r["interface"])), find(r["via"]) or r["via"]
        if over and nodes[over]["role"] == "vpn":
            base = over
        elif (r["device"], r["interface"]) in over_vpn:                # the router at its other end says itself what is behind it
            continue
        elif not hop:
            base = r["device"]
        elif hop in asked or (r["device"], r["interface"]) in out:     # that router says itself what is behind it; the internet's networks are the internet
            continue
        else:
            if hop not in nodes:                                       # a next hop in no network the router told of
                line(r["device"], device(hop, r["via"]), i, r["source"])
            base = hop
        behind.setdefault(base, {}).setdefault(r["dest"], []).append(i)
    for base, dests in behind.items():
        if len(dests) > FEW:
            key = tile(f"{len(dests)} networks behind {base}", "remote", f"{len(dests)} networks")
            nodes[key]["holds"] = sorted(dests, key=lambda d: _net(d))
            line(base, key, next(iter(dests.values()))[0], ", ".join(sorted({l3rows[i]["source"] for x in dests.values() for i in x})), "")
            continue
        for d, x in dests.items():
            line(base, tile(d, "remote", d, d), x[0], l3rows[x[0]]["source"], d)
            links[-1]["rows"] += [i for i in x[1:] if i not in links[-1]["rows"]]
    for l in links:
        l["kept"] = topology._kept(l3rows, l) if l["rows"] else l["kept"]

    # ---- a VPN between two devices that both have a line to the internet goes over those
    first = {}
    for _i, r in sorted(ways, key=lambda w: int(w[1]["distance"]) if str(w[1]["distance"]).isdigit() else 0):
        first.setdefault(r["device"], r["interface"])

    def outside(d):
        """A device's line to the internet: one with an address before one without, then the one its default route takes. Which of several a VPN takes is not told."""
        own = [l for l in links if l.get("net") and l["a"] == d and l["b"] == INTERNET]
        return min(own, key=lambda l: (not is_address(l["label"]), l["interface"] != first.get(d)), default=None)

    for l in peers.values():
        l["tunnel"] = _tunnel(l, l3rows)
        ends = [outside(l["a"]), outside(l["b"])]
        if all(ends):
            links.remove(l)
            for e in ends:
                e["far"] = "VPN"
                e.setdefault("vpns", []).append(l)
                links.remove(e)                                        # the first of the lines between two tiles has the labels of all: this one
                links.insert(next((i for i, x in enumerate(links) if (x["a"], x["b"]) == (e["a"], e["b"])), len(links)), e)
    return nodes, links


def _tunnel(l, l3rows):
    """{device: [its addresses in the VPN]}: what it says itself, and what the other end sends to over it."""
    out = {}
    for r in (l3rows[i] for i in l["rows"]):
        me, other = r["device"], l["b"] if r["device"] == l["a"] else l["a"]
        over = [x for x in l3rows if main(x) and x["device"] == me and x["interface"] == r["interface"]]
        hosts = lambda source: [x["dest"].split("/")[0] for x in over if x["source"] == source and x["dest"].endswith("/32")]
        for who, found in ((me, [r["address"], *hosts("Local")]), (other, [*(x["via"] for x in over), *hosts("VPN")])):
            for ip in found:
                if is_address(ip) and ip not in out.setdefault(who, []):
                    out[who].append(ip)
    return {d: out[d] for d in (l["a"], l["b"]) if out.get(d)}


def vpns_between(links):
    """The VPNs between two devices on the map, once each: lines of their own, and those on lines to the internet."""
    return list({id(v): v for l in links for v in ([l] if l.get("vpn") else l.get("vpns", ()))}.values())


def _told(l3rows):
    """({(device, what it told of)}, {the devices that told of networks or routes, and of which})"""
    dests, knows = set(), set()
    for r in l3rows:
        if r.get("kind") in ("net", "route"):
            knows.add((r["device"], r["kind"]))
            if r["kind"] == "net":
                dests |= {(r["device"], r["subnet"] or r["name"])} | ({(r["device"], "0.0.0.0/0")} if r["role"] == "wan" else set())
            elif main(r):
                dests.add((r["device"], r["dest"]))
    return dests, knows


def mark_changes(nodes, links, l3rows, prev_nodes, prev_links, prev_rows):
    """topology.mark_l3_changes, for the networks too: one that a device tells of now and did not before is 'new', the other way 'gone'. A
    device that told of no networks in one of the two discoveries (an older Toner, a table it did not give) says nothing about change."""
    plain = [l for l in links if not l.get("net")]
    nodes, plain = topology.mark_l3_changes(nodes, plain, [l for l in prev_links if not l.get("net")])
    lines = [l for l in links if l.get("net")]
    (now, knows), (before, knew) = _told(l3rows), _told(prev_rows)
    kind = lambda l, rows: rows[l["rows"][0]].get("kind")
    vpns, had = ({frozenset((l["a"], l["b"])) for l in vpns_between(ls)} for ls in (links, prev_links))      # one line for both ends: it is there while one tells of it
    same = lambda l, there: l.get("vpn") and frozenset((l["a"], l["b"])) in there
    on_lines = lambda ls: [v for v in vpns_between(ls) if not any(v is l for l in ls)]
    for l in lines + on_lines(links):
        what = (l["of"], l["dest"])
        l["change"] = "new" if l["dest"] and l["rows"] and what not in before and (l["of"], kind(l, l3rows)) in knew and not same(l, had) else ""
    for l in prev_links + on_lines(prev_links):
        what = (l.get("of"), l.get("dest"))
        if l.get("net") and l["dest"] and l["rows"] and what not in now and (l["of"], kind(l, prev_rows)) in knows and not same(l, vpns):
            lines.append({**l, "rows": [], "change": "gone", "kept": ""})
            for n in (l["a"], l["b"]):
                nodes.setdefault(n, prev_nodes[n])
    return nodes, plain + lines


def devices_in(subnet, l2nodes=None):
    """[(address, device)] of the inventory and of the Layer 2 discovery with an address in this network, in order of address."""
    n, out = _net(subnet), {}
    for name, info in (l2nodes or {}).items():
        out[info.get("addr") or ""] = name
    out.update(topology.host_addresses(topology.db.list_devices()))
    found = [(_ip(a), name) for a, name in out.items() if _ip(a) is not None]
    return [(str(a), name) for a, name in sorted((x for x in found if n is not None and x[0].version == n.version and x[0] in n), key=lambda x: x[0])]


# ---------------------------------------------------------------- the routing tables
def table(l3rows, prev_rows=()):
    """The routes of every device, with 'next' (all next hops of one destination together) and 'change': new, gone, or what the next hop was.
    A network whose device gave no table is there as connected."""
    def gather(rows):
        out = {}
        has = {(r["device"], r["dest"]) for r in rows if is_route(r)}
        for r in rows:
            if r.get("kind") == "net" and r["subnet"] and (r["device"], r["subnet"]) not in has:
                r = {"kind": "route", "device": r["device"], "dest": r["subnet"], "via": "", "interface": r["name"] or r["interface"], "source": "Connected", "distance": "", "metric": "",
                     "table": "", "used": True, "drop": False, "kept": r.get("kept", "")}
            if is_route(r):
                out.setdefault((r["device"], r["dest"], r["table"], r["used"]), []).append(r)
        return out

    now, before = gather(l3rows), gather(prev_rows)
    knows, knew = ({r["device"] for r in rows if is_route(r)} for rows in (l3rows, prev_rows))
    hops = lambda rows: sorted({(r["via"], r["interface"]) for r in rows})
    said = lambda rows: ", ".join(dict.fromkeys("nowhere" if r["drop"] else r["via"] or "connected" if r["via"] or r["source"] in HERE else r["interface"] or "connected" for r in rows))
    out = []
    for k, rows in now.items():
        old = before.get(k)
        change = "" if k[0] not in knew else "new" if old is None else f"was {said(old)}" if [h[0] for h in hops(old)] != [h[0] for h in hops(rows)] else ""
        out.append({**rows[0], "next": said(rows), "interface": ", ".join(dict.fromkeys(r["interface"] for r in rows if r["interface"])), "change": change})
    for k, rows in before.items():
        if k not in now and k[0] in knows:
            out.append({**rows[0], "next": said(rows), "used": False, "change": "gone"})
    size = lambda r: (lambda n: (n.version, int(n.network_address), n.prefixlen) if n else (9, 0, 0))(_net(r["dest"]))
    return sorted(out, key=lambda r: (topology.db.label(r["device"]).lower(), r["table"], size(r)))


def best(rows, device, address):
    """The route a device takes to an address: of its main table, the most exact, as a row of table(); None when it has none."""
    ip, found = _ip(address), None
    for r in rows:
        n = _net(r["dest"]) if r["device"] == device and r["used"] and not r["table"] else None
        if ip is not None and n is not None and n.version == ip.version and ip in n and (found is None or n.prefixlen > _net(found["dest"]).prefixlen):
            found = r
    return found


def between(rows, l3rows, nodes, a, b, l2nodes=None):
    """The way from one tile of the map to another by the routing tables: ([(router, the route it takes)], how it ends, the tiles it runs over);
    ([], why not, set()) when there is none to follow. From a network it starts at that network's first router."""
    info, to = nodes.get(a) or {}, nodes.get(b) or {}
    has = {r["device"] for r in rows if r["used"]}
    start = next((d for d in ([d for d, _a, _i in info["routers"]] if info.get("net") else [a]) if d in has), None)
    if start is None:                                                  # a device with no table: over the router of the network it is in
        who = everyone(l3rows, l2nodes)
        own = [ip for ip, n in who.items() if n == a]
        near = next((n for n, i in nodes.items() if i.get("net") and any(holds(i["subnet"], ip) for ip in own)), None)
        start = next((d for d, _a, _i in (nodes[near]["routers"] if near else ()) if d in has), None)
        if start is None:
            return [], "no table", set()
    if b == INTERNET:
        address = "1.1.1.1"
    elif to.get("net"):
        n = _net(to["subnet"])
        address = str(n.network_address) if n else ""
    else:
        address = next((ip for ip, n in everyone(l3rows, l2nodes).items() if n == b), to.get("addr") or "")
    if not is_address(address):
        return [], "no address", set()
    steps, end = way(rows, l3rows, start, address, l2nodes)
    over = {a, b} | {d for d, _r in steps}
    for d, r in steps:                                                 # the network each next hop is in, and the one it arrives on
        hop = r["via"].split(", ")[0] if r else ""
        for n, i in nodes.items():
            if i.get("net") and any(d == q for q, _a, _i in i["routers"]) and (holds(i["subnet"], hop) if hop else end == "arrives" and r is not None and i["subnet"] == r["dest"]):
                over.add(n)
    return steps, end, over


def way(rows, l3rows, start, address, l2nodes=None):
    """[(device, the route it takes)] from one device to an address, each next hop asked in turn as far as they are known, and how it ends:
    'arrives', 'leaves' (to a next hop whose table is not known), 'dropped', 'no route' or 'loop'."""
    who, steps, at = everyone(l3rows, l2nodes), [], start
    while True:
        r = best(rows, at, address)
        steps.append((at, r))
        if r is None:
            return steps, "no route"
        if r["drop"]:
            return steps, "dropped"
        if r["source"] in HERE:
            return steps, "arrives"
        then = who.get(r["via"])
        if then is None or not any(x["device"] == then for x in rows):
            return steps, "leaves"
        if any(then == d for d, _r in steps):
            return steps, "loop"
        at = then
