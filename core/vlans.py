"""Which VLANs each port carries, and whether the two ends of a link agree. Read only, from show commands, SNMP, a UniFi console, a FortiGate,
a Palo Alto firewall and Proxmox (VMware: core/vsphere.py). A reader gives a row per device, kept with the topology's Layer 3 rows:
{'kind': 'vlans', 'device', 'ports', 'names': {number: name, '' where it has none} of the VLANs it has, 'uses', 'error'}. A port:
{'port', 'aka': its other names, 'mode': 'trunk', 'access' or '' (neither, or not known), 'native': the VLAN that is untagged on it, 'vlans':
'10,20-30' or 'all' (of a trunk, the native one among them where it is allowed), 'voice', 'member': the aggregated port it is in}.
'uses': a firewall's or a host's row, that lists the VLANs in use on it: what else the switch sends there it ignores."""
import re

from core import quiet, snmp

ALL = "all"
MOST = 4000                          # a list of this many is "all": 1-4094 is what several vendors write for it
RESERVED = {1, 1002, 1003, 1004, 1005}      # there on every Cisco, and seldom on purpose
MOST_GUESTS = 1000                   # a Proxmox cluster with more is read in part: a request for each


# ---------------------------------------------------------------- lists of VLANs
def numbers(text):
    """'10,20-30' as a set of numbers. Words in it ('all', 'none') are nothing."""
    out = set()
    for a, b in re.findall(r"(?<![\w.])(\d{1,4})(?:\s*(?:-|\.\.)\s*(\d{1,4}))?(?![\w.])", str(text or "")):
        out |= set(range(int(a), int(b or a) + 1))
    return {n for n in out if 0 < n < 4095}


def ranges(found):
    """A set of numbers as '10,20-22'; 'all' for (nearly) every number."""
    found = sorted(found)
    if len(found) >= MOST:
        return ALL
    out = []
    for n in found:
        if out and out[-1][1] == n - 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ",".join(str(a) if a == b else f"{a}-{b}" if b > a + 1 else f"{a},{b}" for a, b in out)


def _number(text):
    m = re.match(r"\s*(\d{1,4})\b", str(text if text is not None else ""))
    return str(int(m.group(1))) if m and 0 < int(m.group(1)) < 4095 else ""


def _named(vlan, name):
    """A VLAN's name, or '' when it only repeats the number or is the default one's."""
    return "" if re.match(rf"^(?:(?:vlan|vl|v)?[-_ .]?0*{vlan}|default(?:[-_ ]vlan(?:[-_ ]?1)?)?)$", name or "", re.I) else name or ""


def port(name, mode="", native="", vlans="", voice="", member="", aka=()):
    return {"port": name, "mode": mode, "native": _number(native), "vlans": vlans, "voice": _number(voice), "member": member or "", "aka": sorted({a for a in aka if a and a != name})}


def trunk(name, native="", vlans="", **more):
    return port(name, "trunk", native, vlans, **more)


def access(name, vlan, **more):
    return port(name, "access", vlan, _number(vlan), **more)


def _by_tags(name, tagged, untagged, pvid="", **more):
    """A port from the VLANs that are tagged on it and those that are not."""
    native = str(next(iter(untagged))) if len(untagged) == 1 else pvid if _number(pvid) and int(pvid) in untagged else ""
    return trunk(name, native, ranges(tagged | untagged), **more) if tagged else access(name, native, **more)


def row(ports=(), names=None, uses=False, error="", **more):
    return {"kind": "vlans", "ports": list(ports), "names": {str(k): v for k, v in (names or {}).items()}, "uses": uses, "error": error, **more}


# ---------------------------------------------------------------- show commands
COMMANDS = {"cisco_ios": "show interfaces switchport", "cisco_xe": "show interfaces switchport", "cisco_nxos": "show interface switchport", "arista_eos": "show interfaces switchport",
            "juniper_junos": "show ethernet-switching interface | no-more", "aruba_aoscx": "show interface", "aruba_osswitch": "show vlans ports all detail",
            "mikrotik_routeros": "/interface bridge vlan print terse without-paging"}
NAMES = {"cisco_ios": "show vlan brief", "cisco_xe": "show vlan brief", "cisco_nxos": "show vlan brief", "arista_eos": "show vlan brief", "aruba_aoscx": "show vlan", "aruba_osswitch": "show vlans"}
_ROS = {what: f"/interface {what} print terse without-paging" for what in ("bridge", "bridge port", "vlan", "bonding")}
_PAIR = re.compile(r'([\w.-]+)=("[^"]*"|\S*)')
_JUNOS_PORT = re.compile(r"^([a-z]+-?[\d/:]+)\.\d+\s*(.*)$")


def parse_names(text):
    """{VLAN: name} of a table that starts its lines with the number and the name; a name that only repeats the number is none."""
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d{1,4})\s+(\S.*?)\s*(?:\|.*|\s(?:active|act/\S+|suspended|sus/\S+|sus|up|down)\b.*|\sPort-based\b.*)$", line, re.I)
        if m and _number(m.group(1)):
            out[_number(m.group(1))] = _named(_number(m.group(1)), m.group(2).strip())
    return out


def parse_switchport(text):
    """`show interfaces switchport` of IOS, IOS XE, NX-OS and Arista: a block per port. A list of VLANs may go on over more lines."""
    out, p, last = [], {}, ""

    def flush():
        if not p.get("name") or p.get("switchport", "").lower().startswith("dis"):
            return
        said = lambda k: p.get(k, "").lower()
        now, member = said("operational mode"), re.search(r"member of bundle (\S+?)\)", p.get("operational mode", ""), re.I)
        mode = now if re.search("trunk|access|tunnel", now) else said("administrative mode")
        more = {"voice": p.get("voice vlan", ""), "member": member.group(1) if member else ""}
        if "tunnel" in mode or "private" in mode:                      # what the customer sends is inside: no VLAN of its own to compare
            out.append(port(p["name"], **more))
        elif "trunk" in mode:
            allowed = p.get("trunking vlans enabled") or p.get("trunking vlans allowed") or ""
            out.append(trunk(p["name"], p.get("trunking native mode vlan", ""), ALL if allowed.strip().lower() == ALL else ranges(numbers(allowed)), **more))
        elif "access" in mode:
            out.append(access(p["name"], p.get("access mode vlan", ""), **more))
        else:
            out.append(port(p["name"], **more))
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([A-Za-z][A-Za-z -]*?)\s*:\s*(.*?)\s*$", line)
        if m:
            last = m.group(1).lower()
            if last == "name":
                flush()
                p = {}
            p.setdefault(last, m.group(2))
        elif last.startswith("trunking vlans") and re.match(r"^\s*[\d,\s-]+$", line):
            p[last] += line.strip()
    flush()
    return out


def parse_junos(text):
    """(ports, {VLAN: name}) of `show ethernet-switching interface(s)`: a line per VLAN, the first of a port with its name, or (ELS) under it."""
    found, names, now = {}, {}, None
    for line in (text or "").splitlines():
        m = _JUNOS_PORT.match(line)
        if m:
            now, rest = found.setdefault(m.group(1), {"tagged": set(), "untagged": set(), "trunk": False}), m.group(2)
            rest = re.sub(r"^(?:up|down)\s+", "", rest)
        elif now is not None and line[:1].isspace() and line.strip():
            rest = line.strip()
        else:
            now = now if not line.strip() else None
            continue
        m = re.match(r"^([A-Za-z_]\S*)\s+(\d{1,4})\s+(?:.*\s)?(tagged|untagged)\b", rest)
        if m and _number(m.group(2)):
            now[m.group(3)].add(int(m.group(2)))
            names[m.group(2)] = _named(m.group(2), m.group(1).rstrip("*"))
        elif re.search(r"(?:^|\s)tagged\s*$", rest):                   # ELS says what the port itself is
            now["trunk"] = True
    out = []
    for name, f in found.items():
        p = _by_tags(name, f["tagged"], f["untagged"])
        out.append({**p, "mode": "trunk", "vlans": ranges(f["untagged"])} if f["trunk"] and not f["tagged"] else p)
    return out, names


def parse_aoscx(text):
    """`show interface` of AOS-CX. A port of a LAG has no VLANs of its own: the LAG has them."""
    out, member, p = [], {}, {}

    def flush():
        mode = p.get("vlan mode", "").lower()
        if mode == "access":
            out.append(access(p["name"], p.get("access vlan", "")))
        elif mode:
            allowed, native = p.get("allowed vlan list", ""), p.get("native vlan", "")
            tagged = mode == "native-tagged"                           # then no VLAN is untagged on it
            out.append(trunk(p["name"], "" if tagged else native, ALL if allowed.strip().lower() == ALL else ranges(numbers(allowed) | (numbers(native) if tagged else set()))))
    last = ""
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(?:Interface|Aggregate)\s+(\S+)\s+is\b", line)
        if m:
            flush()
            p, last = {"name": m.group(1)}, ""
            continue
        m = re.match(r"^\s*([A-Za-z][\w -]*?)\s*:\s*(.*?)\s*$", line)
        if m and p:
            last = m.group(1).lower()
            p.setdefault(last, m.group(2))
            if last == "aggregated-interfaces":
                member.update({x: p["name"] for x in re.findall(r"\d+/\d+/\d+(?::\d+)?", m.group(2))})
        elif last == "allowed vlan list" and re.match(r"^\s*[\d,\s-]+$", line) and line.strip():
            p[last] += "," + line.strip().strip(",")
        else:
            last = ""
    flush()
    return out + [port(x, member=lag) for x, lag in member.items() if x not in {q["port"] for q in out}]


def parse_procurve(text):
    """`show vlans ports all detail` of ArubaOS-Switch: a table of VLANs per port."""
    out, name, tags = [], "", None

    def flush():
        if name and tags and (tags["tagged"] or tags["untagged"]):
            out.append(_by_tags(name, tags["tagged"], tags["untagged"]))
    for line in (text or "").splitlines():
        m = re.search(r"VLAN Information\s*-\s*for ports?\s+(\S+)", line, re.I)
        if m:
            flush()
            name, tags = m.group(1), {"tagged": set(), "untagged": set()}
            continue
        m = re.match(r"^\s*(\d{1,4})\s+\S.*\s(tagged|untagged)\s*$", line, re.I)
        if m and tags is not None and _number(m.group(1)):
            tags[m.group(2).lower()].add(int(m.group(1)))
    flush()
    return out


def parse_trunks(text):
    """{port: its trunk group} of ArubaOS-Switch's `show trunks`."""
    return {m.group(1): m.group(2) for m in re.finditer(r"^\s+(\S+)\s+\|.*\|\s+((?:Trk|Dyn)\S*)\s", text or "", re.M | re.I)}


def _terse(text):
    """The lines of a RouterOS `print terse`, without what is disabled: [{name: value}]."""
    out = []
    for line in (text or "").splitlines():
        pairs = {k: v.strip('"') for k, v in _PAIR.findall(line)}
        flags = re.match(r"^\s*\d+\s+([A-Z ]*)\s", line)
        if pairs and not (flags and "X" in flags.group(1)) and pairs.get("disabled") != "yes":
            out.append(pairs)
    return out


def routeros(vlan, ports, bridges, faces, bonds):
    """(ports, {VLAN: name}) from the five RouterOS lists. A bridge without VLAN filtering passes everything on and has no VLANs to list; a VLAN
    interface on a port is one that the router itself uses."""
    filters = {b["name"] for b in bridges if b.get("name") and b.get("vlan-filtering") == "yes"}
    members = {s: b["name"] for b in bonds if b.get("name") for s in b.get("slaves", "").split(",") if s}
    names = {_number(f.get("vlan-id")): f.get("name", "") for f in faces if _number(f.get("vlan-id"))}
    tags = {p["interface"]: (set(), set(), p.get("pvid") or "1") for p in ports if p.get("interface") and p.get("bridge") in filters}
    for v in vlan:
        if v.get("bridge") not in filters:
            continue
        ids = numbers(v.get("vlan-ids") or v.get("vlan-id"))
        for n in ids:
            names.setdefault(str(n), v.get("comment", ""))
        for field, at in (("tagged", 0), ("current-tagged", 0), ("untagged", 1), ("current-untagged", 1)):
            for name in filter(None, v.get(field, "").split(",")):
                if name in tags:
                    tags[name][at].update(ids)
    out = []
    for name, (tagged, untagged, pvid) in tags.items():
        out.append(_by_tags(name, tagged - untagged, untagged or ({int(pvid)} if _number(pvid) and not tagged else set()), pvid))
    on = {}
    for f in faces:
        if f.get("interface") and f["interface"] not in tags and f["interface"] not in {b.get("name") for b in bridges} and _number(f.get("vlan-id")):
            on.setdefault(f["interface"], set()).add(int(f["vlan-id"]))
    out += [trunk(name, "", ranges(ids)) for name, ids in on.items()]
    return out + [port(s, member=b) for s, b in members.items() if s not in {p["port"] for p in out}], {k: v for k, v in names.items() if k}


def from_cli(platform, send, members=None):
    """Over a session that is open. `send(command)` returns what it answers, or raises; `members`: {port, short: its Port-Channel}, where it was read."""
    if platform not in COMMANDS:
        return []

    def ask(command):
        try:
            return send(command) or ""
        except Exception:                                              # a command this one does not have
            quiet.ignored()
            return ""
    try:
        said = send(COMMANDS[platform])
    except Exception as e:
        return [row(error=_why(e))]
    names = parse_names(ask(NAMES[platform])) if platform in NAMES and (said or "").strip() else {}
    if platform == "juniper_junos":
        ports, names = parse_junos(said)
    elif platform == "aruba_aoscx":
        ports = parse_aoscx(said)
    elif platform == "aruba_osswitch":
        ports, groups = parse_procurve(said), parse_trunks(ask("show trunks"))
        have = {p["port"] for p in ports}
        ports += [port(x, member=g) for x, g in groups.items() if x not in have]
    elif platform == "mikrotik_routeros":
        ports, names = routeros(_terse(said), *(_terse(ask(_ROS[what])) for what in ("bridge port", "bridge", "vlan", "bonding")))
    else:
        ports = parse_switchport(said)
    if members:
        from core import topology
        ports = [{**p, "member": p["member"] or members.get(topology.short_port(p["port"]), "")} for p in ports]
    return [row(ports, names)] if ports else []


def _why(e):
    from core import routing
    return routing.quiet_error(e)


# ---------------------------------------------------------------- SNMP
_Q = "1.3.6.1.2.1.17.7.1.4"                                               # Q-BRIDGE-MIB, dot1qVlan: the standard tables
_VTP = "1.3.6.1.4.1.9.9.46.1"                                             # CISCO-VTP-MIB
_MEMBERSHIP = "1.3.6.1.4.1.9.9.68.1"                                      # CISCO-VLAN-MEMBERSHIP-MIB
_JUNOS_TAGS = ("1.3.6.1.4.1.2636.3.48.1.3.1.1.3", "1.3.6.1.4.1.2636.3.40.1.5.1.5.1.5")      # jnxL2aldVlanTag, jnxExVlanTag: a Juniper's own number of a VLAN -> the VLAN


def _bits(raw, first):
    """The numbers of the bits that are set, the highest of the first byte being `first`."""
    try:
        b = bytes(raw)
    except (TypeError, ValueError):
        return set()
    return {first + i * 8 + j for i, x in enumerate(b) for j in range(8) if x & (0x80 >> j)}


def from_snmp(client):
    """A Cisco's own tables where it has them, else the standard ones."""
    column = client.try_column
    text = lambda oid: {i: snmp.text_of(x) for i, x in column(oid).items()}
    status, own = text(_VTP + ".6.1.1.14"), text(_MEMBERSHIP + ".2.2.1.2")
    cisco = bool(status or own)
    pvid = {} if cisco else text(_Q + ".5.1.1")
    if not cisco and not pvid:
        return []
    descr, name = text(snmp.NAMES["ifDescr"]), text(snmp.NAMES["ifName"])
    called = {i: name.get(i) or descr.get(i) or "" for i in {*descr, *name}}
    lag = {i: called.get(to, "") for i, to in text("1.2.840.10006.300.43.1.2.1.1.13").items() if to != i}      # dot3adAggPortAttachedAggID
    more = lambda i: {"aka": (descr.get(i, ""),), "member": lag.get(i, "")}
    if cisco:
        ports, names = _cisco(column, text, status, own, called, more), {i.split(".")[-1]: n for i, n in text(_VTP + ".3.1.1.4").items()}
    else:
        ports, names = _standard(column, text, pvid, called, more)
    names = {k: _named(k, n) for k, n in names.items()}
    return [row(ports, names)] if ports else []


def _cisco(column, text, status, own, called, more):
    allowed = [column(f"{_VTP}.6.1.1.{c}") for c in (4, 17, 18, 19)]      # vlanTrunkPortVlansEnabled and its 2k, 3k and 4k
    native, voice = text(_VTP + ".6.1.1.5"), text(_MEMBERSHIP + ".5.1.1.1")
    out = []
    for i in {*status, *own}:
        if not called.get(i):
            continue
        if status.get(i) == "1":
            found = {n for at, table in enumerate(allowed) for n in _bits(table.get(i, b""), at * 1024)}
            whole = len(found) >= 1000 and not any(allowed[1:])           # an old one knows the first 1024 only
            out.append(trunk(called[i], native.get(i, ""), ALL if whole else ranges({n for n in found if 0 < n < 4095}), **more(i)))
        elif own.get(i):
            out.append(access(called[i], own[i], voice=voice.get(i, "") if _number(voice.get(i)) else "", **more(i)))
    return out


def _standard(column, text, pvid, called, more):
    face = text("1.3.6.1.2.1.17.1.4.1.2")                                 # the bridge's port -> the interface's number
    ours = next((t for t in map(text, _JUNOS_TAGS) if t), {})
    vlan = lambda index: ours.get(index.split(".")[-1], index.split(".")[-1])
    egress, plain = column(_Q + ".2.1.4"), column(_Q + ".2.1.5")          # what is so now, by <time>.<vlan>; else what is set, by <vlan>
    if not egress:
        egress, plain = column(_Q + ".3.1.2"), column(_Q + ".3.1.4")
    names = {vlan(i): n for i, n in text(_Q + ".3.1.1").items()}
    tagged, untagged = {}, {}
    for i, raw in egress.items():
        v, bare = _number(vlan(i)), _bits(plain.get(i, b""), 1)
        if not v:
            continue
        names.setdefault(v, "")
        for p in _bits(raw, 1):
            (untagged if p in bare else tagged).setdefault(str(p), set()).add(int(v))
    out = []
    for p, default in pvid.items():
        i = face.get(p, p)
        if called.get(i) and (tagged.get(p) or untagged.get(p)):
            out.append(_by_tags(called[i], tagged.get(p, set()), untagged.get(p, set()), vlan(default), **more(i)))
    return out, {k: n for k, n in names.items() if _number(k)}


# ---------------------------------------------------------------- UniFi
def unifi(devices, networks, profiles, entry, host=""):
    """The ports of a console's switches and gateway. `networks`: its rest/networkconf, `profiles`: its rest/portconf. What is set on the port comes
    before the port's profile; a network without a VLAN number is VLAN 1, the untagged one."""
    from drivers.unifi import own_device
    devices = [d for d in devices or [] if isinstance(d, dict)]
    me, nets, forms = own_device(devices, host), {}, {str(p.get("_id")): p for p in profiles or [] if isinstance(p, dict)}
    for n in networks or []:
        if isinstance(n, dict) and n.get("_id") and n.get("enabled") is not False and str(n.get("purpose") or "").lower() in ("corporate", "guest", "vlan-only"):
            vlan = _number(n.get("vlan")) if n.get("vlan_enabled", True) else ""
            nets[str(n["_id"])] = (int(vlan or 1), str(n.get("name") or ""))
    if not nets:
        return []
    names = {str(v): name for v, name in nets.values()}
    default = next((i for i, (v, _n) in nets.items() if v == 1), "")
    out = []
    for d in devices:
        said = {x.get("local_port_idx"): str(x["local_port_name"]) for x in d.get("lldp_table") or [] if isinstance(x, dict) and x.get("local_port_name")}
        over = {o.get("port_idx"): o for o in d.get("port_overrides") or [] if isinstance(o, dict)}
        ports, groups = [], {}
        for p in d.get("port_table") or []:
            if not isinstance(p, dict) or p.get("port_idx") is None:
                continue
            no = p["port_idx"]
            o = over.get(no) or {}
            form = forms.get(str(o.get("portconf_id") or p.get("portconf_id") or "")) or {}
            get = lambda k: next((x[k] for x in (o, form, p) if x.get(k) not in (None, "")), None)
            forward = str(get("forward") or "").lower()
            if forward == "disabled" or "mirror" in (o.get("op_mode"), p.get("op_mode")):
                continue
            name = said.get(no) or f"Port {no}"
            more = {"aka": (f"Port {no}", str(p.get("name") or ""), str(p.get("ifname") or "")), "voice": str(nets.get(str(get("voice_networkconf_id")), ("",))[0])}
            for x in [no, *(o.get("aggregate_members") or [])] if o.get("aggregate_members") else ():
                groups[x] = no
            native = next((x["native_networkconf_id"] for x in (o, form, p) if "native_networkconf_id" in x), default)      # there and empty: none
            native = str(nets[str(native)][0]) if str(native) in nets else ""
            how = str(get("tagged_vlan_mgmt") or {"native": "block_all", "customize": "custom"}.get(forward, "auto")).lower()
            if how == "block_all":
                ports.append(access(name, native, **more))
                continue
            some = {nets[str(i)][0] for i in get("tagged_networkconf_ids") or [] if str(i) in nets}
            less = {nets[str(i)][0] for i in get("excluded_networkconf_ids") or [] if str(i) in nets}
            mine = {int(native)} if native else set()
            if how == "auto":
                ports.append(trunk(name, native, ALL, **more))
                continue
            tagged = some if some or not less else {v for v, _n in nets.values()} - less
            ports.append(trunk(name, native, ranges(tagged | mine), **more) if tagged - mine else access(name, native, **more))
        for x, first in groups.items():                                    # the ports of an aggregate are set on its first one
            lead = next((q for q in ports if f"Port {first}" in (q["port"], *q["aka"])), None)
            at = next((i for i, q in enumerate(ports) if f"Port {x}" in (q["port"], *q["aka"])), None)
            if lead and at is not None and x != first:
                ports[at] = {**lead, "port": ports[at]["port"], "aka": ports[at]["aka"]}
        who = entry if d is me else str(d.get("name") or d.get("hostname") or d.get("mac") or "")
        if ports and who:
            out.append(row(ports, names, device=who))
    return out


# ---------------------------------------------------------------- firewalls
def fortinet(body):
    """The VLAN interfaces of a FortiGate on the ports that carry them: its cmdb/system/interface."""
    faces = {str(i["name"]): i for i in (body.get("results") if isinstance(body, dict) else body) or [] if isinstance(i, dict) and i.get("name")}
    on, names, member = {}, {}, {}
    for n, i in faces.items():
        if str(i.get("type") or "").lower() == "vlan" or _number(i.get("vlanid")) and i.get("interface"):
            v = _number(i.get("vlanid"))
            if v and i.get("interface"):
                on.setdefault(str(i["interface"]), set()).add(int(v))
                names.setdefault(v, str(i.get("alias") or "") or _named(v, n))
        elif str(i.get("type") or "").lower() in ("aggregate", "redundant", "hard-switch", "switch", "vdom-link"):
            for m in i.get("member") or []:
                m = m.get("interface-name") or m.get("name") if isinstance(m, dict) else m
                if m:
                    member[str(m)] = n
    return [row(_with_members(on, member), names, uses=True)] if on else []


def _with_members(on, member):
    """The ports of {port: the VLANs in use on it}, and the physical ones in {port: the group it is in} whose group has VLANs."""
    return [trunk(p, "", ranges(v)) for p, v in on.items()] + [port(m, member=to) for m, to in member.items() if to in on and m not in on]


def panos(logical, ethernet=""):
    """A Palo Alto's subinterfaces with a tag: `show interface logical`, and network/interface/ethernet of its configuration for the ports that
    are in an aggregate group."""
    from core import routing
    on, names, member = {}, {}, {}
    root = routing._xml(logical)
    for e in root.iter("entry") if root is not None else ():
        name, v = (e.findtext("name") or "").strip(), _number((e.findtext("tag") or "").strip())
        if "." in name and v:
            on.setdefault(name.rsplit(".", 1)[0], set()).add(int(v))
            names.setdefault(v, (e.findtext("zone") or "").strip())
    root = routing._xml(ethernet)
    for e in root.iter("entry") if root is not None else ():
        if e.get("name") and (e.findtext("aggregate-group") or "").strip():
            member[e.get("name")] = e.findtext("aggregate-group").strip()
    return [row(_with_members(on, member), names, uses=True)] if on else []


# ---------------------------------------------------------------- Proxmox
def proxmox(data, entry, hosts=None, found=None):
    """The VLANs that the guests and the nodes of a Proxmox cluster use, on each node's network ports. `data(path)`: the answer's data, or
    raises; `hosts`: {address: the inventory's device there}. The entry stands for the node that answers. `found`: a list that the guests themselves
    are put in, a row for each node (core/guests.py)."""
    def maybe(path):
        try:
            return data(path) or []
        except Exception:
            quiet.ignored()
            return []
    status = [n for n in maybe("/cluster/status") if isinstance(n, dict) and n.get("type") == "node"]
    nodes = [n for n in data("/nodes") or [] if isinstance(n, dict) and n.get("node")]
    here = {str(n.get("name")): n for n in status}
    called = lambda n: entry if len(nodes) == 1 or here.get(n, {}).get("local") else (hosts or {}).get(str(here.get(n, {}).get("ip") or "")) or n
    zones = {str(z.get("zone")): str(z.get("bridge") or "") for z in maybe("/cluster/sdn/zones") if isinstance(z, dict) and z.get("type") == "vlan"}
    vnets = {str(v.get("vnet")): (zones[str(v.get("zone"))], _number(v.get("tag")), str(v.get("alias") or v.get("vnet"))) for v in maybe("/cluster/sdn/vnets") if isinstance(v, dict) and str(v.get("zone")) in zones}
    guests = [g for g in maybe("/cluster/resources?type=vm") if isinstance(g, dict) and not g.get("template") and g.get("vmid") and g.get("type") in ("qemu", "lxc")]
    names, used, missed = {v: name for _b, v, name in vnets.values() if v}, {}, max(0, len(guests) - MOST_GUESTS)
    held = {str(n["node"]): {} for n in nodes}
    for g in guests:
        held.setdefault(str(g.get("node")), {})[g["vmid"]] = (g, None)
    for g in guests[:MOST_GUESTS]:                                         # {node: {bridge: the VLANs that its guests use there}}
        try:
            conf = data(f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/config") or {}
        except Exception:
            quiet.ignored()
            missed += 1
            continue
        held[str(g["node"])][g["vmid"]] = (g, conf)
        for k, v in conf.items():
            if not re.match(r"^net\d+$", str(k)):
                continue
            net = dict(x.split("=", 1) for x in str(v).split(",") if "=" in x)
            bridge, tag = net.get("bridge", ""), _number(net.get("tag"))
            if bridge in vnets:
                bridge, tag, _name = vnets[bridge]
            tags = used.setdefault(str(g["node"]), {}).setdefault(bridge, set())
            tags |= numbers(net.get("trunks", "").replace(";", ",")) | ({int(tag)} if tag else set())
    if found is not None:
        from core import guests as machines
        found += [machines.row(called(n), "vm", [machines.proxmox(g, conf, vnets) for g, conf in some.values()]) for n, some in held.items() if some]
    out = []
    for n in nodes:
        who = called(str(n["node"]))
        try:
            faces = {str(f["iface"]): f for f in data(f"/nodes/{n['node']}/network") or [] if isinstance(f, dict) and f.get("iface")}
        except Exception as e:
            out.append(row(device=who, uses=True, error=_why(e)))
            continue
        out.append(row(_proxmox_ports(faces, used.get(str(n["node"]), {}), names), names, uses=True, device=who, error=f"{missed} guests were not read" if missed and not out else ""))
    return [r for r in out if r["ports"] or r["error"]]


def _proxmox_ports(faces, used, names):
    """The network ports of one node, with the VLANs that reach them: of the guests on a bridge, and of the node's own VLAN interfaces."""
    on, member = {}, {}
    words = lambda f, *keys: [w for k in keys for w in str(f.get(k) or "").split()]

    def put(face, tags, seen=()):
        """These VLANs leave through `face`: to the ports of a bridge or bond, or under the VLAN interface that it is."""
        f = faces.get(face) or {}
        if face in seen:
            return
        kind, seen = str(f.get("type") or ""), (*seen, face)
        m = re.match(r"^(.+)\.(\d{1,4})$", face)
        raw, vlan = str(f.get("vlan-raw-device") or "") or (m.group(1) if m else ""), _number(f.get("vlan-id")) or (_number(m.group(2)) if m else "") or _number(re.sub(r"^vlan", "", face))
        if kind == "OVSIntPort":
            put(str(f.get("ovs_bridge") or ""), {int(f["ovs_tag"])} if _number(f.get("ovs_tag")) else set(), seen)
        elif (kind == "vlan" or m and not f) and raw and vlan:             # what is inside another tag is that one, to the switch
            put(raw, {int(vlan)}, seen)
        elif "ridge" in kind:
            for p in words(f, "bridge_ports", "ovs_ports"):
                put(p, tags, seen)
        else:
            on.setdefault(face, set()).update(tags)
            for p in words(f, "slaves", "ovs_bonds"):
                member[p] = face
    for face, f in faces.items():
        kind = str(f.get("type") or "")
        if "ridge" in kind:
            put(face, used.get(face, set()))
        elif kind in ("vlan", "OVSIntPort"):
            put(face, set())
            vlan = _number(f.get("vlan-id") or f.get("ovs_tag") or face.rsplit(".", 1)[-1])
            if vlan and str(f.get("comments") or "").strip():
                names.setdefault(vlan, str(f["comments"]).strip().splitlines()[0][:40])
    on = {p: v for p, v in on.items() if v and not p.startswith(("tap", "veth", "fwpr"))}
    return _with_members(on, member)


# ---------------------------------------------------------------- the two ends of a link
class Ports:
    """The ports of a discovery's VLAN rows, to look up a link's end in."""

    def __init__(self, l3rows, nodes=None):
        from core import db, topology
        self.short = lambda p: topology.short_port(re.sub(r"^((?:[gx]e|et|ae)-?[\d/:]+)\.\d+$", r"\1", p or ""))
        inv, self.of, self.errors = topology.Names(db.list_devices()), {}, {}
        others = topology.Names()
        for n, info in (nodes or {}).items():
            if not info.get("inventory") and not info.get("group"):
                for said in {n, *(info.get("names") or ())}:
                    others.add(said, n)
        keys = {d["key"] for d in db.list_devices()} | set(nodes or ())
        for r in l3rows:
            if r.get("kind") != "vlans":
                continue
            n = r["device"]
            n = n if n in keys else inv.find(n) or others.find(n) or n
            if r.get("error"):
                self.errors[n] = r["error"]
            have = self.of.setdefault(n, {"ports": {}, "all": [], "names": {}, "uses": bool(r["uses"])})
            have["names"].update({k: v for k, v in r["names"].items() if v or k not in have["names"]})
            for p in r["ports"]:
                have["all"].append(p)
                for name in (p["port"], *p["aka"]):
                    have["ports"].setdefault(self.short(name), p)

    def find(self, device, names, channel=""):
        """The port of a device that goes by one of these names, with its aggregated port's VLANs where it has none of its own."""
        have = self.of.get(device)
        if not have:
            return None
        get = lambda n: have["ports"].get(self.short(n)) if n else None
        p = next((x for x in map(get, names) if x), None)
        if p and p["mode"]:
            return p
        group = get(channel) or (get(p["member"]) if p else None)
        if group and group["mode"]:
            return {**group, "member": group["port"]}
        if not p and have["uses"] and not any(names):                     # a host seen by its MAC address: its only way out, if it has one
            ways = {(q["mode"], q["vlans"]) for q in have["all"] if q["mode"]}
            if len(ways) == 1:
                return next(q for q in have["all"] if q["mode"])
        return p


def names_of(l3rows):
    """{VLAN: its name}: the one that most devices give it, a switch's before a host's."""
    count = {}
    for r in l3rows:
        for v, name in r["names"].items() if r.get("kind") == "vlans" else ():
            if name:
                n = count.setdefault(v, {})
                n[name] = n.get(name, 0) + (1 if r["uses"] else 1000)
    return {v: max(sorted(n), key=n.get) for v, n in count.items()}


def carried(p, exist=()):
    """The VLANs on a port as numbers: of 'all', the ones the device has. None when that is not known."""
    if not p or not p["mode"]:
        return None
    exist = {int(v) for v in exist}
    if p["vlans"] == ALL:
        return exist or None
    found = numbers(p["vlans"])
    return found & (exist | numbers(p["native"])) if exist else found


def compare(a, b, a_has=(), b_has=(), a_uses=False, b_uses=False, a_name="A", b_name="B"):
    """What does not match between the two ports of a cable, in words. `a_has`: the VLANs that the device has; `a_uses`: see 'uses' above."""
    if not a or not b or not a["mode"] or not b["mode"]:
        return []
    out = []
    if a["mode"] != b["mode"]:
        t, x, t_name, x_name = (a, b, a_name, b_name) if a["mode"] == "trunk" else (b, a, b_name, a_name)
        return [f"{t_name} is a trunk, {x_name} an access port" + (f" in VLAN {x['native']}" if x["native"] else "")]
    if a["mode"] == "access":
        return [f"access VLAN {a['native']} on {a_name}, {b['native']} on {b_name}"] if a["native"] and b["native"] and a["native"] != b["native"] else []
    if a["native"] and b["native"] and a["native"] != b["native"]:
        out.append(f"native VLAN {a['native']} on {a_name}, {b['native']} on {b_name}")
    natives = numbers(a["native"]) | numbers(b["native"])
    for one, two, has, uses, two_uses, one_name, two_name in ((a, b, a_has, a_uses, b_uses, a_name, b_name), (b, a, b_has, b_uses, a_uses, b_name, a_name)):
        if two["vlans"] == ALL or two_uses:
            continue
        mine = carried(one, () if uses else has)
        if mine is None:
            continue
        left = mine - numbers(two["vlans"]) - natives - (RESERVED if one["vlans"] == ALL else set())
        if left:
            out.append(f"VLAN{'s' if len(left) > 1 else ''} {ranges(left).replace(',', ', ')} {'used' if uses else 'allowed'} on {one_name}, not allowed on {two_name}")
    return out


def on_links(links, l3rows, nodes, label=None):
    """Put on every Layer 2 link what its ports carry ('a_vlans', 'b_vlans': a port or None) and what does not match ('mismatch': [words]). A
    neighbour that was not read can still have said its native VLAN over CDP ('a_said', 'b_said')."""
    from core import topology
    label, ports = label or (lambda n: topology.label_of(n, nodes)), Ports(l3rows, nodes)
    for l in links:
        found = {}
        for s in "ab":
            names = [l.get(f"{s}_port") or "", *sorted(l.get(f"{s}_names") or ())]
            found[s] = None if l.get("wireless") else ports.find(l[s], names, l.get(f"{s}_channel") or "")
        a, b = found["a"], found["b"]
        for s, p in found.items():                                         # 'carries': of 'all', the ones there are
            here = carried(p, () if ports.of[l[s]]["uses"] else ports.of[l[s]]["names"]) if p else None
            l[f"{s}_vlans"] = {**p, "carries": p["vlans"] if here is None else ranges(here)} if p else None
        l["mismatch"] = []
        if l.get("change") == "gone" or l["a"] == l["b"]:
            continue
        of = lambda s: ports.of.get(l[s]) or {"names": {}, "uses": False}
        l["mismatch"] = compare(a, b, of("a")["names"], of("b")["names"], of("a")["uses"], of("b")["uses"], label(l["a"]), label(l["b"]))
        for s, t in ("ab", "ba"):
            mine, said = found[s], _number(l.get(f"{t}_said"))
            if mine and mine["native"] and said and not (found[t] or {}).get("mode") and said != mine["native"]:
                l["mismatch"].append(f"native VLAN {mine['native']} on {label(l[s])}, {said} on {label(l[t])}")
    return links


def words(p, names=None, long=False):
    """A port's VLANs in words: 'Access, VLAN 10 Users', 'Trunk, native 1, VLANs 10, 20-30'. `long`: with the names of the VLANs."""
    if not p or not p["mode"]:
        return ""
    called = lambda v: f"{v} {names[v]}" if (names or {}).get(v) else v
    voice = f", voice VLAN {called(p['voice'])}" if p["voice"] else ""
    if p["mode"] == "access":
        return (f"Access, VLAN {called(p['native'])}" if p["native"] else "Access") + voice
    listed = numbers(p["vlans"])
    said = "all VLANs" if p["vlans"] == ALL else f"VLAN{'s' if len(listed) != 1 else ''} " + (", ".join(called(str(v)) for v in sorted(listed)) if long and len(listed) <= 12 else p["vlans"].replace(",", ", ")) if listed else "no VLANs"
    return "Trunk" + (f", native {called(p['native'])}" if p["native"] else "") + f", {said}" + voice


def has(link, vlan):
    """How a link carries this VLAN: 'tagged', 'untagged', or '' for not at all or not known. Where both ends were read, both have to."""
    if link.get("under"):                                              # a tile of several endpoints: what any of them has
        under = {has(l, vlan) for l in link["under"]}
        return "tagged" if "tagged" in under else "untagged" if "untagged" in under else ""
    how = []
    for s in "ab":
        p = link.get(f"{s}_vlans")
        if p and p["mode"]:
            how.append("untagged" if p["native"] == vlan else "tagged" if p["mode"] == "trunk" and (p["carries"] == ALL or int(vlan) in numbers(p["carries"])) else "")
    return "" if not how or "" in how else "tagged" if "tagged" in how else "untagged"


def main(link):
    """What a link is on the map in colours: ('access', its VLAN), ('trunk', '') or ('', '') where no VLANs were read."""
    if link.get("under"):                                              # a tile of several endpoints: what they all are
        under = {main(l) for l in link["under"]}
        return under.pop() if len(under) == 1 else ("access", "") if {k for k, _v in under} == {"access"} else ("trunk", "") if "trunk" in {k for k, _v in under} else ("", "")
    ends = [p for p in (link.get("a_vlans"), link.get("b_vlans")) if p and p["mode"]]
    if not ends:
        return "", ""
    if any(p["mode"] == "trunk" for p in ends):
        return "trunk", ""
    return "access", next((p["native"] for p in ends if p["native"]), "")
