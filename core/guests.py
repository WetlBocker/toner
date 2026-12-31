"""What hangs on a device of the topology map without a cable of its own: the virtual machines and containers of a host (Proxmox VE, vCenter) and
the Wi-Fi clients of an access point (core/wificlients.py). A reader gives a row for each host, or for each Wi-Fi name of an access point, kept with
the topology's Layer 3 rows: {'kind': 'guests', 'device': the host, 'of': 'vm' or 'wifi', 'group': the Wi-Fi name, 'addr' and 'mac': the host's own,
where they were told, 'guests': [guest()], 'count'}, or with an 'error' and none of them: why they were not read. find() says which tile of the map each host is, draw() makes the tiles and lines."""
import re

from core import db, macs, vlans

KEEP = 256                           # of a host, or a Wi-Fi name of an access point, with more than this, this many are kept by name; the rest are counted
KINDS = ("vm", "wifi")
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", re.I)


def guest(name, macs_=(), addr="", carried="", on=True, what="vm", port=""):
    """One of them. `carried`: the VLANs it is in, as text ('20', '20,30-32'); `what`: 'vm', 'container' or 'client'; `port`: what it is plugged into on its host, a bridge or a port group."""
    addr = str(addr or "").split("/")[0].strip()
    return {"name": str(name or "").strip(), "macs": [m for m in dict.fromkeys(macs.clean(x) for x in macs_) if m], "addr": "" if addr in ("0.0.0.0", "::", "dhcp", "auto", "manual") else addr,
            "vlans": str(carried or ""), "on": bool(on), "what": what, "port": port}


def row(host, of, found, group="", addr="", mac="", error=""):
    order = lambda g: (not g["name"], g["name"].lower(), g["macs"])
    return {"kind": "guests", "device": host, "of": of, "group": group, "addr": addr or "", "mac": macs.clean(mac) if mac else "", "guests": sorted(found, key=order)[:KEEP], "count": len(found), **({"error": error} if error else {})}


# ---------------------------------------------------------------- what the readers share
def proxmox(g, config, vnets):
    """A guest of a Proxmox cluster, by its line in the cluster's list and its own settings (None where they were not read). `vnets`: {a network: (its bridge, its VLAN, ...)}."""
    cards, tags, bridges, addrs = [], set(), [], []
    for k, v in sorted((config or {}).items()):
        said = dict(x.split("=", 1) for x in str(v).split(",") if "=" in x)
        if re.match(r"^net\d+$", str(k)):
            cards += [m for m in said.values() if _MAC.match(m)]                      # a container's is 'hwaddr', a machine's goes by its card's model
            bridge = said.get("bridge", "")
            tag = said.get("tag") or (vnets[bridge][1] if bridge in vnets else "")
            tags |= vlans.numbers(said.get("trunks", "").replace(";", ",")) | vlans.numbers(str(tag or ""))
            bridges += [bridge] if bridge and bridge not in bridges else []
        if re.match(r"^(?:net|ipconfig)\d+$", str(k)) and "." in said.get("ip", ""):
            addrs.append(said["ip"])
    return guest(g.get("name") or g["vmid"], cards, addrs[0] if addrs else "", vlans.ranges(tags), g.get("status") == "running", "container" if g.get("type") == "lxc" else "vm", ", ".join(bridges))


def fill(l3rows, tables):
    """Names and addresses that the guests' own host does not know, from the address tables that were read (core/macs.py)."""
    names, arp = {}, {}
    for t in tables:
        for have, more in ((names, t["names"]), (arp, t["arp"])):
            have.update({m: x for m, x in more.items() if m not in have})
    for r in l3rows:
        for g in r["guests"] if r.get("kind") == "guests" else ():
            for key, known in (("name", names), ("addr", arp)):
                g[key] = g[key] or next((known[m] for m in g["macs"] if known.get(m)), "")


# ---------------------------------------------------------------- on the map
def tiles(nodes, links, rows):
    """which(row) -> the tile that a row's host is on the map: by its name, with or without the domain, else by the MAC address or the IP
    address it told; a host that is not on the map keeps its name. `rows`: the Layer 2 rows that the graph is of."""
    from core import topology
    inv, others, by_mac, by_addr = topology.Names(db.list_devices()), topology.Names(), {}, {}
    for n, info in nodes.items():
        if info.get("group") or info.get("net"):
            continue
        for said in {n, *(info.get("names") or ())}:
            if _MAC.match(said):
                by_mac.setdefault(said.lower(), n)
            elif not info.get("inventory"):
                others.add(said, n, info.get("addr") or "")
        if info.get("addr"):
            by_addr.setdefault(info["addr"], n)
    for l in links:
        for i in l.get("rows") or ():
            r = rows[i] if i < len(rows) else {}
            if _MAC.match(r.get("remote_chassis") or ""):                              # an access point can announce its model for a name
                here = l["a"] == r["device"] or topology._key(r["device"]) in (nodes[l["a"]].get("names") or ())
                by_mac.setdefault(r["remote_chassis"].lower(), l["b"] if here else l["a"])
    keys = {d["key"] for d in db.list_devices()} | set(nodes)

    def which(r):
        n = r["device"]
        return n if n in keys else inv.find(n, r.get("addr") or "") or others.find(n, r.get("addr") or "") or by_mac.get(r.get("mac") or "-") or by_addr.get(r.get("addr") or "-") or n
    return which


def find(l3rows, nodes, links, rows):
    """The rows of guests with the tile that each host is, and for each guest 'is': the inventory's device that it is, or ''. A Wi-Fi client is one by its address only: people name their phones as they like."""
    from core import topology
    devs = db.list_devices()
    which, inv, hosts = tiles(nodes, links, rows), topology.Names(devs), {}
    for addr, key in topology.host_addresses(devs):
        hosts.setdefault(addr, key)
    out = []
    for r in l3rows:
        if r.get("kind") != "guests" or not r["count"]:
            continue
        host = which(r)
        known = lambda g: hosts.get(g["addr"] or "-") or (inv.find(g["name"], g["addr"]) if g["what"] != "client" and g["name"] else "") or ""
        held = [{**g, "is": k if (k := known(g)) != host else ""} for g in r["guests"]]
        out.append({**r, "device": host, "guests": sorted(held, key=lambda g: not g["is"])})
    return out


def on_host(rows, l3rows):
    """The Layer 2 rows, with a neighbour that is a virtual machine, known only by a MAC address of its own, turned into the host it runs on.
    A virtual firewall announces itself (LLDP) through its host's virtual switch, so the switch hears it on the port that the host is plugged
    into: that is the host's cable. Which of its ports the host has there is not told. Heard on the host itself, or by another machine on it, it is left as it was."""
    from core import topology
    named = lambda r: (r.get("remote_name") or "").lower()
    if not any(r.get("kind") == "guests" and r["of"] == "vm" for r in l3rows) or not any(_MAC.match(named(r)) for r in rows):
        return rows
    homes, inside = {}, {}                                                 # {a card's address: its hosts}, {host: itself and the inventory's devices that run on it}
    for r in find(l3rows, *topology.build_graph(rows), rows):
        for g in r["guests"] if r["of"] == "vm" else ():
            inside.setdefault(r["device"], {r["device"]}).add(g["is"])
            for m in g["macs"]:
                homes.setdefault(m, set()).add(r["device"])
    out = []
    for r in rows:
        at = homes.get(named(r), ())
        host = next(iter(at)) if len(at) == 1 else ""                      # an address on two hosts (a copied machine) names neither
        out.append({**r, "remote_name": host, "remote_caps": "host", "by_guest": named(r), **dict.fromkeys(("remote_port", "remote_port_id", "remote_port_desc", "remote_chassis", "remote_desc", "remote_addr", "remote_maker", "remote_native"), "")}
                   if host and r["device"] not in inside[host] else r)
    return out


def _carried(g):
    """The VLANs of a guest as a port has them (core/vlans.py), for the line to it."""
    have = vlans.numbers(g["vlans"])
    p = vlans.trunk("", "", g["vlans"]) if len(have) > 1 else vlans.access("", next(iter(have))) if have else None
    return {**p, "carries": p["vlans"]} if p else None


def vlan_words(guests):
    """'VLAN 20', 'VLANs 20, 30' of some guests, or '' where none was told."""
    have = set().union(*(vlans.numbers(g["vlans"]) for g in guests)) if guests else set()
    return f"VLAN{'s' if len(have) > 1 else ''} {vlans.ranges(have).replace(',', ', ')}" if have else ""


def how_many(r):
    """A host's guests in words: '6 VMs, 2 containers', '12 on Office'."""
    n = r["count"]
    if r["of"] == "wifi":
        return f"{n} on {r['group']}" if r["group"] else f"{n} on Wi-Fi"
    boxes = sum(g["what"] == "container" for g in r["guests"])
    few = lambda k, word: [f"{k} {word}{'s' if k != 1 else ''}"] if k else []
    return ", ".join(few(n - boxes, "VM") + few(boxes, "container"))


def draw(found, nodes, mode="group", kinds=KINDS, among=None, but=(), opened=None):
    """({name: info}, [link]) to draw beside a graph whose tiles are `nodes`: the guests that find() gave, one tile for each host or Wi-Fi name ('group'),
    each its own ('each'), or only those that are in the inventory ('hide'), which always are their own. `among`: the inventory's devices that the
    map is narrowed to: a host that is one of them with all it has, and those of the others' guests that are. `but` and `opened`: as in topology.group_endpoints, a group being (host, 'vm' or 'wifi', Wi-Fi name)."""
    from core import topology
    keys = {d["key"] for d in db.list_devices()}
    new, out = {}, []
    for r in found:
        if r["of"] not in kinds:
            continue
        host, here = r["device"], lambda n: n in nodes or n in new
        some = r["guests"] if among is None or r["device"] in among else [g for g in r["guests"] if g["is"] in among]
        left = r["count"] - len(r["guests"]) if some is r["guests"] else 0
        key, loose = (host, r["of"], r["group"]), [g for g in some if not g["is"]]
        each = mode != "hide" and (mode == "each") != (key in but)
        own = [g for g in some if g["is"] or each]
        rest = loose if mode != "hide" and not each else []
        members = opened.setdefault(key, (how_many({**r, "guests": loose, "count": len(loose) + left}), set()))[1] if each and loose and len(loose) + left > 1 and opened is not None else set()
        if len(rest) + (left if mode != "hide" else 0) == 1 and rest:
            own, rest = own + rest, []
        if mode == "hide" and host not in keys and not here(host) or not own and not rest and not (left and mode != "hide"):
            continue
        if not here(host):
            new[host] = {"inventory": host in keys, "addr": r["addr"], "names": {topology._key(host)}, "role": "ap" if r["of"] == "wifi" else "server", "said": None if host in keys else host}
        line = {"a": host, "b_port": "", "a_channel": "", "b_channel": "", "protocols": set(), "rows": [], "down": False, "speed": "", "change": "", "both": False, "unasked": False, "oneway": False,
                "kept": r.get("kept") or "", "guest": r["of"], "wireless": r["of"] == "wifi", "b_vlans": None, "mismatch": []}
        role = "client" if r["of"] == "wifi" else "vm"
        for g in own:
            name = g["is"] or next(iter(g["macs"]), "") or g["name"] or "?"
            if not g["is"] and not g["macs"] and here(name):
                name = f"{name} ({host})"
            if not here(name):
                new[name] = {"inventory": name in keys, "addr": g["addr"], "names": {topology._key(name), *g["macs"]}, "said": g["name"], "maker": macs.oui.maker(name) if role == "client" and _MAC.match(name) else "",
                             "role": role, "guest": g, "sub": ", ".join(x for x in (vlan_words([g]), "" if g["on"] else "off") if x)}
            if not g["is"]:
                members.add(name)
            out.append({**line, "b": name, "a_port": g["port"] or r["group"], "a_vlans": _carried(g)})
        n = len(rest) + left if mode != "hide" else 0
        if n:
            name = f"{host} » {r['group'] or ('Wi-Fi' if r['of'] == 'wifi' else 'virtual machines')}"
            members.add(name)                                                          # the tile of those that are only counted
            seen = [{"mac": next(iter(g["macs"]), ""), "name": g["name"], "addr": g["addr"], "maker": "", "is": g["is"], "guest": g} for g in rest]
            new[name] = {"inventory": False, "addr": "", "group": True, "set": key if loose else None, "guests": r["of"], "on": r["group"], "role": role, "count": n, "members": [g["name"] or next(iter(g["macs"]), "") for g in rest], "seen": seen,
                         "many": how_many({**r, "guests": rest, "count": n}) if rest else f"{n} more", "sub": vlan_words(rest)}
            out.append({**line, "b": name, "a_port": "", "a_vlans": None, "under": [{"a_vlans": _carried(g)} for g in rest]})
    return new, out
