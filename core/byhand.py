"""What a person adds to the topology map: links that no device tells of (a dark fibre, an unmanaged switch, a provider's box) and notes. A
discovery neither changes nor removes them. Each organization has its own, in the setting topology_byhand: {'links': [...], 'notes': [...]}.
A link: 'id', 'a' and 'b' (what the tile goes by, or a name of your own for what no discovery finds), 'a_port', 'b_port', 'text', 'wireless'.
A note: 'id', 'text', and either 'on' (the tile it is about) or 'layer', 'x' and 'y' (where it stands on that map)."""
from core import db, topology

SETTING = "topology_byhand"
LONGEST = 500                                                              # a note's or a link's text


def kept():
    """{'links': [...], 'notes': [...]}, both always there."""
    k = db.get_setting(SETTING)
    k = k if isinstance(k, dict) else {}
    return {"links": [dict(x) for x in k.get("links") or []], "notes": [dict(x) for x in k.get("notes") or []]}


def _keep(k):
    db.set_setting(SETTING, k if k["links"] or k["notes"] else None)


def _put(kind, item):
    """Add an item, or change the one with its id; the id."""
    k = kept()
    item = dict(item)
    item["text"] = (item.get("text") or "").strip()[:LONGEST]
    if not item.get("id"):
        item["id"] = max([x["id"] for of in k.values() for x in of] or [0]) + 1
    k[kind] = [x for x in k[kind] if x["id"] != item["id"]] + [item]
    _keep(k)
    return item["id"]


def save_link(link):
    """Keep a link; its id. ValueError when an end is missing or both are the same."""
    link = {**link, **{f: (link.get(f) or "").strip() for f in ("a", "b", "a_port", "b_port")}}
    if not link["a"] or not link["b"]:
        raise ValueError("A link needs a device at both ends.")
    if topology._key(link["a"]) == topology._key(link["b"]):
        raise ValueError("The two ends are the same device.")
    return _put("links", {**link, "wireless": bool(link.get("wireless"))})


def save_note(note):
    """Keep a note that stands on the map by itself; one without text is taken away."""
    if not (note.get("text") or "").strip():
        remove(note.get("id"))
        return None
    return _put("notes", note)


def note_on(name, text):
    """The note about a tile; '' takes it away."""
    old = next((n for n in kept()["notes"] if n.get("on") == name), {})
    return save_note({**old, "on": name, "text": text})


def remove(id_):
    k = kept()
    _keep({kind: [x for x in of if x["id"] != id_] for kind, of in k.items()})


def rename(old, new):
    """A device of the inventory has another name: what was added to it stays with it."""
    k = kept()
    for x in k["links"]:
        x.update({s: new for s in "ab" if x[s] == old})
    for x in k["notes"]:
        if x.get("on") == old:
            x["on"] = new
    if k != kept():
        _keep(k)


def _finder(nodes):
    """name -> the tile it means now, or None: a neighbour that was linked by hand may since have been added to the inventory, or said its name."""
    named, inside = {}, {}
    for n, info in nodes.items():
        named.setdefault(topology._key(n), n)
        for x in info.get("names") or ():
            named.setdefault(topology._key(x), n)
        for x in info.get("members") or ():                                # a tile of several: phones, virtual machines, devices on one port
            inside.setdefault(topology._key(x), n)
        for x in info.get("seen") or ():
            inside.update({topology._key(y): n for y in (x["is"], x["mac"]) if y})
    tiles = topology.Names()
    for n, info in nodes.items():
        if not info.get("group"):
            tiles.add(n, n, info.get("addr") or "")
    return lambda name: name if name in nodes else named.get(topology._key(name)) or inside.get(topology._key(name)) or tiles.find(name)


def _same(hand, link, a):
    """A link that a discovery found is the one that was added: its ends are, and the ports where the person gave them. a: the tile of the hand's A."""
    s, t = ("a", "b") if link["a"] == a else ("b", "a")
    i = "ab".index(s)
    pairs = [(m[i], m[1 - i]) for m in link.get("members") or ()] + [(link.get(f"{s}_port"), link.get(f"{t}_port")), (link.get(f"{s}_channel"), link.get(f"{t}_channel"))]
    return any(topology._same_port(hand["a_port"], p) and topology._same_port(hand["b_port"], q) for p, q in pairs if p or q or not (hand["a_port"] or hand["b_port"]))


def draw(links, nodes, drawn, known=None, keep=None, hidden=()):
    """(the tiles to add, all links to draw): `drawn` with the links that were added by hand. One that a discovery has found is that link, which then has what
    was written: 'hand'. `known`: what is known of devices that have no tile; `keep`: the devices of the filter (None: no filter); `hidden`: tiles left out."""
    inv, more, out = {d["key"]: d for d in db.list_devices()}, {}, list(drawn)
    find, known = _finder(nodes), known or {}
    for h in links:
        a, b = (find(h[s]) or h[s] for s in "ab")
        if a == b or {a, b} & set(hidden) or keep is not None and not {a, b} & set(keep):
            continue
        i = next((i for i, l in enumerate(out) if {l["a"], l["b"]} == {a, b} and not l.get("own") and l["change"] != "gone" and _same(h, l, a)), None)
        if i is not None:
            out[i] = {**out[i], "hand": h}
            continue
        for n in (a, b):
            if n not in nodes and n not in more:
                dev = inv.get(n)
                more[n] = dict(known.get(n) or {"inventory": n in inv, "addr": (dev or {}).get("host") or "", "names": {topology._key(n)}, "maker": "", "own": dev is None})
        out.append({"a": a, "b": b, "a_port": h["a_port"], "b_port": h["b_port"], "a_channel": "", "b_channel": "", "protocols": set(), "rows": [], "down": False,
                    "speed": "", "change": "", "both": False, "wireless": h["wireless"], "own": True, "hand": h})
    return more, out


def notes_on(notes, nodes):
    """{tile: the text of its note}."""
    if not any(n.get("on") for n in notes):
        return {}
    find, out = _finder(nodes), {}
    for n in notes:
        if n.get("on") and (at := find(n["on"])) and not (nodes[at].get("group") and at != n["on"]):       # a note about one phone is not about all of them
            out[at] = f"{out[at]}\n{n['text']}" if at in out else n["text"]
    return out
