"""A folder or a location of the inventory as one tile on the topology map: its devices, and what hangs from nothing else, are in the tile, and its
links to the rest go to it. What is folded is kept for each organization in the setting topology_folded, as group labels: 'Folder: HQ/Floor 2', 'Location: Paris'."""
from core import db

SETTING = "topology_folded"
KINDS = ("Folder", "Location")
_SIDES = ("port", "channel", "vlans", "desc", "in")


def folded():
    return [x for x in db.get_setting(SETTING) or [] if isinstance(x, str) and x.partition(": ")[0] in KINDS]


def set_folded(labels):
    db.set_setting(SETTING, sorted(set(labels)) or None)


def set_one(label, on):
    """Fold or unfold one. A folder that has gone or has another name now is forgotten."""
    there = {x for x, _n in choices(db.list_devices())}
    set_folded((set(folded()) & there) | {label} if on else (set(folded()) & there) - {label})


def choices(devs):
    """[(a folder or location that these devices are in, how many of them)]; a folder has those in its subfolders too."""
    paths, count = db.folder_paths(), {}
    for d in devs:
        path = paths.get(d.get("folder_id")) or ""
        here = ["/".join(path.split("/")[:i]) for i in range(1, path.count("/") + 2)] if path else []
        for x in [f"Folder: {p}" for p in here] + ([f"Location: {d['location']}"] if d.get("location") else []):
            count[x] = count.get(x, 0) + 1
    return sorted(count.items(), key=lambda x: (KINDS.index(x[0].partition(": ")[0]), x[0].lower(), x[0]))


def tile_of(label):
    """What the tile of a folded group goes by: after ' » ' stands what it is called."""
    return label.replace(": ", " » ", 1)


def _turned(l):
    """The same link, told from its other end."""
    out = dict(l, a=l["b"], b=l["a"])
    for f in _SIDES:
        for s, t in ("ab", "ba"):
            out.pop(f"{s}_{f}", None)
            if f"{t}_{f}" in l:
                out[f"{s}_{f}"] = l[f"{t}_{f}"]
    if l.get("members"):
        out["members"] = [(q, p) for p, q in l["members"]]
    if l.get("interface"):
        out.setdefault("of", l.get("a_in") or l["a"])                          # whose interface it is
    return out


def _into(nodes, links, labels, devs, roles, layer):
    """{node: the label it is folded into}."""
    order = sorted(labels, key=lambda x: (KINDS.index(x.partition(": ")[0]), x.count("/"), x.lower()))      # a folder goes with the one that it is in
    by, out = {d["key"]: d for d in devs}, {}
    for n in nodes:
        label = next((x for x in order if db.in_group(by[n], x)), None) if n in by else None
        if label:
            out[n] = label
    # what is not in the inventory goes with the devices it hangs from, when they are all in one fold: phones, networks, a neighbour. What stays: the internet,
    # somebody else's router (every neighbour on Layer 3), and what a person put on the map
    stays = lambda n, info: info.get("own") or (roles.get(n) in ("router", "firewall") if layer == "l2" else not info.get("net") or info.get("role") == "internet")
    loose = {n for n, info in nodes.items() if n not in by and not stays(n, info)}
    near = {}
    for l in links:
        near.setdefault(l["a"], set()).add(l["b"])
        near.setdefault(l["b"], set()).add(l["a"])
    done = set()
    for n in sorted(loose):
        if n in done:
            continue
        part, stack, touched = {n}, [n], set()
        while stack:
            for m in near.get(stack.pop(), ()):
                if m in loose:
                    if m not in part:
                        part.add(m)
                        stack.append(m)
                else:
                    touched.add(out.get(m))
        done |= part
        if len(touched) == 1 and None not in touched:
            out.update(dict.fromkeys(part, touched.pop()))
    return out


def _together(parts):
    """Several links between the same two tiles as one line, which has them: 'folded'. What is said of it holds for them all, but what is wrong with one is said."""
    first, same = parts[0], lambda k: parts[0].get(k) if len({str(p.get(k) or "") for p in parts}) == 1 else ""
    return {"a": first["a"], "b": first["b"], "a_port": "", "b_port": "", "a_channel": "", "b_channel": "", "protocols": set().union(*(p.get("protocols") or () for p in parts)),
            "rows": [r for p in parts for r in p.get("rows") or ()], "folded": parts, "under": parts, "count": len(parts), "speed": same("speed") or "", "change": same("change") or "",
            "down": any(p.get("down") for p in parts), "both": all(p.get("both") for p in parts), "oneway": any(p.get("oneway") for p in parts), "unasked": all(p.get("unasked") for p in parts),
            "kept": same("kept") or "", "wireless": all(p.get("wireless") for p in parts), "mac": all(p.get("mac") for p in parts), "own": all(p.get("own") for p in parts),
            "mismatch": list(dict.fromkeys(x for p in parts for x in p.get("mismatch") or ())), **({"protocol": first["protocol"], "state": same("state") or "", "as": same("as") or ""} if "protocol" in first else {})}


def draw(nodes, links, labels, devs, roles, layer="l2"):
    """(nodes, links) with these folders and locations each as one tile. A tile has 'fold' (its label), 'members' and 'count', the inventory's devices in it."""
    into = _into(nodes, links, labels, devs, roles, layer) if labels else {}
    if not into:
        return nodes, links
    keys, out = {d["key"] for d in devs}, {n: info for n, info in nodes.items() if n not in into}
    for label in sorted(set(into.values())):
        inside = [n for n in nodes if into.get(n) == label]
        mine = [n for n in inside if n in keys]
        out[tile_of(label)] = {"inventory": False, "addr": "", "group": True, "fold": label, "role": "folded", "members": mine, "inside": inside, "count": len(mine), "names": set(),
                               "sub": f"{len(mine)} device{'s' if len(mine) != 1 else ''}"}
    lines, between = [], {}
    for l in links:
        a, b = into.get(l["a"]), into.get(l["b"])
        if a and a == b:
            continue
        if a or b:
            l = dict(l, a=tile_of(a) if a else l["a"], b=tile_of(b) if b else l["b"], **({"a_in": l["a"]} if a else {}), **({"b_in": l["b"]} if b else {}))
        k = (frozenset((l["a"], l["b"])), l.get("protocol") or "", bool(l.get("net")))
        if a or b:
            between.setdefault(k, []).append(l)
        else:
            lines.append(l)
    for parts in between.values():
        if len(parts) > 1:
            parts = [l if l["a"] == parts[0]["a"] else _turned(l) for l in parts]
        lines.append(parts[0] if len(parts) == 1 or parts[0].get("net") else _together(parts))
        lines += parts[1:] if parts[0].get("net") else []                                    # a network's lines say an address each
    return out, lines


def where(name, nodes):
    """The tile that a device is on: its own, or that of the group it is folded into; None when it is not on the map."""
    return name if name in nodes else next((n for n, info in nodes.items() if info.get("fold") and name in info["inside"]), None)
