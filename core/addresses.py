"""What is wrong with the addresses that a topology discovery read: two devices on one IP address, and an address that is not in the network
of the VLAN, interface or cable it is on. From the kept rows alone; asks no device. The same address in two places that no cable joins is no
mistake: many sites have a 192.168.1.1."""
import ipaddress
import re

from core import db, l3map, topology, vlans

# addresses that several devices answer with on purpose: VRRP, HSRP, GLBP and Arista's shared gateway
_SHARED = re.compile(r"^(?:00:00:5e:00:0[12]:|00:00:0c:07:ac:|00:00:0c:9f:f|00:05:73:a0:|00:07:b4:00:|00:1c:73:00:00:99)", re.I)
_ENDS = ("router", "firewall", "l3switch", "switch", "wlc")            # have addresses in several networks


def _ip(text):
    try:
        return ipaddress.ip_address((text or "").strip())
    except ValueError:
        return None


def _list(names, most=6):
    names = list(names)
    if len(names) > most:
        return ", ".join(names[:most]) + f" and {len(names) - most} more"
    return " and ".join([", ".join(names[:-1]), names[-1]] if len(names) > 1 else names)


def check(nodes, links, l3rows, held=(), roles=None):
    """([problem], how many addresses were looked at). A problem: {'kind': 'same' or 'outside', 'text', 'names': the devices it is about, 'link': the
    cable, or None, 'near': the devices they were seen on, for one that has no tile}. `nodes` and `links`: the Layer 2 map with the devices seen by MAC address, with the ports' VLANs; `held`: guests.find()'s rows."""
    rows, held, roles = [r for r in l3rows if not r.get("kept")], [r for r in held if not r.get("kept")], roles or {}
    links = [l for l in links if l.get("change") != "gone" and not l.get("kept")]
    site = _sites([(l["a"], l["b"]) for l in links] + [(r["device"], g["is"]) for r in held for g in r["guests"] if g["is"]])
    called = lambda n: topology.label_of(n, nodes)
    devices, nets = db.list_devices(), [r for r in rows if r.get("kind") == "net" and r["role"] != "vpn" and l3map._net(r["subnet"]) and l3map._net(r["subnet"]).prefixlen < l3map._net(r["subnet"]).max_prefixlen]
    located = _located(rows, held, called)
    out = _inventory(devices) + _routers(nets, devices, site) + _twice(located, nodes, site) + _ends(nets, links, called) + _masks(nets, site) + _outside(nets, located, links, nodes, devices, roles, site, called)
    looked = {(site(r["device"]), r["address"]) for r in nets if r["address"]} | {(site(x["at"]), x["addr"]) for x in located} | {(site(d["key"]), d["host"].strip()) for d in devices if _ip(d.get("host"))}
    return list({(p["text"], *p["names"]): p for p in out}.values()), len(looked)


def _sites(pairs):
    """site(device): the same for all that cables join, directly or through others."""
    up = {}

    def site(n):
        while up.get(n, n) != n:
            up[n] = n = up.get(up[n], up[n])
        return n
    for a, b in pairs:
        up[site(a)] = site(b)
    return site


def _problem(kind, text, names, link=None, near=()):
    return {"kind": kind, "text": text, "names": list(names), "link": link, "near": list(dict.fromkeys(near))}


def _located(rows, held, called):
    """The devices that were seen with a MAC and an IP address: {'mac' and 'also': its addresses, 'addr', 'name', 'is', 'at': on which device, 'where': in words, 'vlan', 'face': the router's interface}."""
    out = []
    for r in rows:
        if r.get("kind") == "macs":
            for x in r["seen"]:
                if x["mac"] and _ip(x["addr"]):
                    face = r["on"] if r.get("arp") else ""
                    out.append({"mac": x["mac"], "also": [x["mac"]], "addr": x["addr"], "name": x["name"], "is": x["is"], "at": r["device"], "where": f"on {db.label(r['device'])} {face or r['port']}".strip(), "vlan": "", "face": face, "port": r["port"]})
    for r in held:
        for g in r["guests"]:
            if g["on"] and _ip(g["addr"]):
                tag = vlans.numbers(g["vlans"])
                out.append({"mac": next(iter(g["macs"]), ""), "also": g["macs"], "addr": g["addr"], "name": g["name"], "is": g["is"], "at": r["device"], "where": f"on {called(r['device'])}" + (f" ({r['group']})" if r["group"] else ""),
                            "vlan": str(next(iter(tag))) if len(tag) == 1 else "", "face": "", "port": ""})
    return out


def _who(x):
    return db.label(x["is"]) if x["is"] else x["name"] or x["mac"]


# ---------------------------------------------------------------- one address, two devices
def _inventory(devices):
    at = {}
    for d in devices:
        if _ip(d.get("host")):
            at.setdefault((d["host"].strip(), d.get("org"), d.get("jump") or ""), []).append(d["key"])
    return [_problem("same", f"{_list(map(db.label, sorted(ks)))} have the same address in the inventory: {ip}", sorted(ks)) for (ip, _org, _jump), ks in sorted(at.items(), key=lambda kv: kv[1]) if len(ks) > 1]


def _routers(nets, devices, site):
    """Interfaces of different devices with one address; a line for each set of devices, as a pair can share all its gateways."""
    host, at, share = {d["key"]: (d.get("host") or "").strip() for d in devices}, {}, {}
    for r in nets:
        if r["address"]:
            at.setdefault((site(r["device"]), r["address"]), set()).add(r["device"])
    for (_site, ip), who in at.items():
        if len({host.get(n) or n for n in who}) > 1:                   # one device that is in the inventory twice is one
            share.setdefault(tuple(sorted(who)), []).append(ip)
    return [_problem("same", f"{_list(map(db.label, who))} have the same address: {_list(sorted(ips, key=lambda x: (_ip(x).version, _ip(x))), 4)}. A pair can share one on purpose", who) for who, ips in sorted(share.items())]


def _twice(located, nodes, site):
    """MAC addresses of different devices with one IP address."""
    by, first = {}, {}
    for x in sorted(located, key=lambda x: -len(x["also"])):           # a machine with several cards is one, whichever of them is seen
        for m in x["also"]:
            first.setdefault(m, x["also"][0])
    for x in located:
        if x["mac"] and not _SHARED.match(x["mac"]):
            by.setdefault((site(x["at"]), x["addr"]), {}).setdefault(first[x["mac"]], x)
    out = []
    for (_site, ip), found in sorted(by.items(), key=lambda kv: (_ip(kv[0][1]).version, _ip(kv[0][1]))):
        names = [x["name"].lower() for x in found.values()]
        if len(found) < 2 or all(names) and len(set(names)) == 1:      # a phone that changes its MAC address is still one
            continue
        known = next((x["is"] for x in found.values() if x["is"]), "")
        each = [f"{x['name'] + ' ' if x['name'] else ''}{m} {x['where']}" for m, x in found.items()]
        out.append(_problem("same", f"{ip}{f' ({db.label(known)})' if known else ''} is used by {len(found)} devices: {_list(each, 4)}", dict.fromkeys(n for m, x in found.items() for n in (m, x["is"]) if n in nodes), near=[x["at"] for x in found.values()]))
    return out


# ---------------------------------------------------------------- an address outside its network
def _ends(nets, links, called):
    """A cable between two routed ports whose networks are not the same."""
    on = {}
    for r in nets:
        on.setdefault((r["device"], topology.short_port(r["interface"])), {})[r["subnet"]] = r["address"]
    out = []
    for l in links:
        ends = [next((on[k] for p in (l.get(f"{s}_channel"), l.get(f"{s}_port")) if p and (k := (l[s], topology.short_port(p))) in on), None) for s in "ab"]
        if all(ends) and not set(ends[0]) & set(ends[1]):
            say = [f"{called(l[s])} {l[f'{s}_port']} is in {_list(sorted(e), 3)}" for s, e in zip("ab", ends)]
            out.append(_problem("outside", f"The two ends of a cable are in different networks: {say[0]}, {say[1]}", (l["a"], l["b"]), l))
    return out


def _masks(nets, site):
    """One VLAN whose routers don't agree how large its network is."""
    by = {}
    for r in nets:
        if r["vlan"]:
            by.setdefault((site(r["device"]), r["vlan"]), {}).setdefault(r["subnet"], []).append(r["device"])
    out = []
    for (_site, vlan), found in sorted(by.items()):
        some = sorted(found, key=lambda s: (l3map._net(s).version, l3map._net(s)))
        for a, b in zip(some, some[1:]):
            if l3map._net(a).version == l3map._net(b).version and l3map._net(a).overlaps(l3map._net(b)):
                out.append(_problem("outside", f"VLAN {vlan} is {a} on {_list(map(db.label, sorted(set(found[a]))))} but {b} on {_list(map(db.label, sorted(set(found[b]))))}", sorted({*found[a], *found[b]})))
    return out


def _outside(nets, located, links, nodes, devices, roles, site, called):
    of_vlan, of_face, routers = {}, {}, {r["device"] for r in nets}
    for r in nets:
        of_face.setdefault((r["device"], topology.short_port(r["interface"])), set()).add(r["subnet"])
        if r["vlan"]:
            of_vlan.setdefault((site(r["device"]), str(r["vlan"])), set()).add(r["subnet"])
    out, done = [], set()

    def test(who, addr, names, at, tags):
        """`tags`: the VLANs it can be in here; each has to have a network that is known."""
        have = [of_vlan.get((site(at), v)) for v in tags]
        if not tags or not all(have) or (addr, who) in done or any(l3map.holds(n, addr) for some in have for n in some):
            return
        done.add((addr, who))
        out.append(_problem("outside", f"{who} has {addr} but is in {'VLAN ' + tags[0] if len(tags) == 1 else 'VLANs ' + _list(tags)}, which is {_list(sorted(set().union(*have)), 3)}", [n for n in names if n in nodes], near=[at]))

    cables, host, tagged = {}, {d["key"]: (d.get("host") or "").strip() for d in devices}, {}
    for l in links:
        for n in (l["a"], l["b"]):
            cables[n] = cables.get(n, 0) + 1
    for l in links:
        for s, o in ("ab", "ba"):
            p, far = l.get(f"{s}_vlans"), l[o]
            if not p or p["mode"] != "access" or not p["native"]:
                continue
            tags = list(dict.fromkeys(x for x in (p["native"], p["voice"]) if x))
            tagged[l[s], topology.short_port(l[f"{s}_port"])] = tags
            addr = host.get(far) or (nodes.get(far) or {}).get("addr") or ""
            if cables[far] == 1 and far not in routers and roles.get(far) not in _ENDS and _ip(addr) and not (nodes.get(far) or {}).get("seen"):
                test(called(far) if far in host else (nodes[far].get("said") or called(far)), addr, [far], l[s], tags)
    for x in located:
        who, names = _who(x), [x["is"], x["mac"]]
        if _ip(x["addr"]).is_link_local and _ip(x["addr"]).version == 4:
            if not x["face"] and (x["addr"], who) not in done:
                done.add((x["addr"], who))
                out.append(_problem("outside", f"{who} {x['where']} has {x['addr']}, an address it gave itself: no DHCP server answered it", [n for n in names if n in nodes], near=[x["at"]]))
            continue
        if x["is"] in routers:
            continue
        test(who, x["addr"], names, x["at"], [x["vlan"]] if x["vlan"] else tagged.get((x["at"], topology.short_port(x["port"])), []) if x["port"] else [])
        nets_here = of_face.get((x["at"], topology.short_port(x["face"]))) if x["face"] else None
        if nets_here and (x["addr"], who) not in done and not any(l3map.holds(n, x["addr"]) for n in nets_here):
            done.add((x["addr"], who))
            out.append(_problem("outside", f"{who} has {x['addr']} but was met on {db.label(x['at'])} {x['face']}, which is {_list(sorted(nets_here), 3)}", [n for n in names if n in nodes], near=[x["at"]]))
    return out
