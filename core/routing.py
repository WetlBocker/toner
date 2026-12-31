"""What a router says of its networks and routes, read only: from a UniFi console, SNMP, a Cisco, Arista, Juniper or MikroTik command line, a
FortiGate or a Palo Alto firewall. Each reader gives rows of two kinds, kept with the topology's Layer 3 rows:
{'kind': 'net', 'name', 'vlan', 'interface', 'address' (the router's own in it), 'subnet', 'role' ('', 'wan' or 'vpn')} and
{'kind': 'route', 'dest', 'via' (the next hop, '' when connected), 'interface', 'source', 'distance', 'metric', 'table' ('' is the main one),
'used', 'drop' (a route to nowhere)}. A third, {'kind': 'note', 'text'}, says what could not be read. Main table, IPv4 (IPv6 where a console
or firewall lists it); a table longer than LIMIT is not read whole: BGP's own routes are left out."""
import ipaddress
import re

from core import quiet, snmp

LIMIT = 2000                         # more routes than this are the internet's or a carrier's: nothing to draw, slow to fetch, much to keep
_IP = r"\d+\.\d+\.\d+\.\d+"


# a tunnel by its interface name: Tunnel0, st0.1, gr-0/0/0.0, wg0, tun1, vti64, gre-tunnel1, ovpn-out1, Virtual-Access2
_TUNNEL = re.compile(r"^(?:tun(?:nel)?[-_.]?\d|tu\d|st\d+\.\d|gr-\d|(?:wg|wireguard|vti|gre|ipip|eoip|l2tp|sstp|pptp|ovpn|ipsec)(?=[-_.\d]|$)|wgsrv|wgclt|virtual-(?:access|template))", re.I)


def net(subnet, address="", interface="", name="", vlan="", role=""):
    if not role and _TUNNEL.match(interface or ""):
        role = "vpn"
    if not vlan:
        m = re.match(r"^vl(?:an)?[- ]?(?:interface|if)?[- ]?(\d+)$", interface or "", re.I)
        vlan = m.group(1) if m else ""
    return {"kind": "net", "name": name or "", "vlan": str(vlan or ""), "interface": interface or "", "address": address or "", "subnet": subnet or "", "role": role}


def route(dest, via="", interface="", source="", distance="", metric="", table="", used=True, drop=False):
    return {"kind": "route", "dest": dest, "via": via or "", "interface": interface or "", "source": source, "distance": str(distance if distance is not None else ""),
            "metric": str(metric if metric is not None else ""), "table": table or "", "used": bool(used), "drop": bool(drop)}


def note(text):
    return {"kind": "note", "text": text}


def cidr(text, mask=""):
    """'10.0.10.1/24', or an address and its mask, as (the network '10.0.10.0/24', the address '10.0.10.1'); ('', '') for what is neither."""
    try:
        i = ipaddress.ip_interface(f"{text}/{mask}" if mask not in ("", None) else str(text))
        return str(i.network), str(i.ip)
    except ValueError:
        return "", ""


def _drawable(subnet):
    """A network worth a row: not a host route, loopback, link-local or multicast."""
    try:
        n = ipaddress.ip_network(subnet)
    except ValueError:
        return False
    return n.prefixlen > 0 and not (n.is_loopback or n.is_link_local or n.is_multicast)


def connected(routes, addresses=(), names=None):
    """The net rows of a routing table's connected routes. `addresses`: [(interface, 'address/length')] where the table does not list the
    router's own; `names`: {VLAN number: its name}."""
    names, own, out = names or {}, {}, []
    for r in routes:
        if r["source"] == "Local":
            own.setdefault(r["interface"], []).append(r["dest"].split("/")[0])
    for interface, address in addresses:
        own.setdefault(interface, []).append(address.split("/")[0])
    for r in routes:
        if r["source"] != "Connected" or not _drawable(r["dest"]):
            continue
        inside = ipaddress.ip_network(r["dest"])
        mine = next((a for a in own.get(r["interface"], ()) if ipaddress.ip_address(a) in inside), "")
        if inside.num_addresses == 1 and not mine:
            mine = str(inside.network_address)
        n = net(r["dest"], mine, r["interface"])
        out.append({**n, "name": names.get(n["vlan"], "")})
    return out


# ---------------------------------------------------------------- UniFi
_UNIFI_ROLE = {"wan": "wan", "site-vpn": "vpn", "vpn-client": "vpn", "remote-user-vpn": "vpn"}
_UNIFI_SOURCE = {"kernel": "Connected", "static": "Static", "dhcp": "DHCP", "ospf": "OSPF", "bgp": "BGP", "vpn": "VPN", "pbr": "Policy",
                 "c": "Connected", "k": "Connected", "s": "Static", "o": "OSPF", "b": "BGP"}


def unifi_networks(body, switches=None):
    """(net rows, {a network's id, or its subnet: its name}) of a console's network list. Only these fields are read: the list also holds VPN keys and
    provider passwords, which go nowhere. `switches`: {MAC address: name} of the console's devices: a network can be routed by a switch."""
    rows, names = [], {}
    for n in body or []:
        if not isinstance(n, dict) or n.get("enabled") is False:
            continue
        name, purpose = str(n.get("name") or ""), str(n.get("purpose") or "").lower()
        for k in ("_id", "external_id"):
            if n.get(k):
                names[str(n[k])] = name
        if purpose == "vlan-only":                                     # a VLAN another device routes, or nobody does
            continue
        subnet, address = cidr(n.get("ip_subnet") or "") if purpose != "wan" else ("", "")
        if purpose == "site-vpn" and not subnet:                       # this end's address in the tunnel, of those that were given one by hand
            address = cidr((n.get("ipsec_tunnel_ip") if n.get("ipsec_tunnel_ip_enabled") else "") or n.get("openvpn_local_address") or "")[1]
        role = _UNIFI_ROLE.get(purpose, "")
        if subnet:
            names[subnet] = name
        if subnet or role:
            row = net(subnet, address, name, name, n.get("vlan") if n.get("vlan_enabled", True) else "", role)
            by = (switches or {}).get(str(n.get("gateway_device") or "").lower()) if n.get("gateway_type") == "switch" else None
            rows.append({**row, "device": by} if by else row)
    return rows, names


def unifi_wan(gateway):
    """[(name of the internet port, its 'address/length', its gateway)] a gateway's own device entry lists."""
    out = []
    for k in sorted(gateway or {}):
        w = gateway[k]
        if re.match(r"^wan\d*$", k) and isinstance(w, dict) and w.get("ip") and w.get("up", True):
            subnet, address = cidr(w["ip"], w.get("netmask") or "")
            if subnet:
                out.append((k, f"{address}/{subnet.split('/')[1]}", str(w.get("gateway") or "")))
    return out


def unifi_routes(body, names=None):
    """The live routing table: the newer form ({'items': [{'destination', 'nexthops', 'origin', ...}]}) or the older ([{'pfx', 'nh', ...}]).
    A table named by a number is a policy's, one named by a network is that internet port's: part of the main one."""
    names, out = dict(names or {}), []
    items = body.get("items") if isinstance(body, dict) else body
    if isinstance(body, dict) and items is None:
        items = body.get("data")
    for r in items or []:                                              # an id the network list does not have, told by the network it is connected to
        for h in (r.get("nexthops") or []) if isinstance(r, dict) else ():
            if isinstance(h, dict) and h.get("interface") and not h.get("gateway") and r.get("destination") in names:
                names.setdefault(str(h["interface"]), names[r["destination"]])
    for r in items or []:
        if not isinstance(r, dict):
            continue
        dest = cidr(r.get("destination") or r.get("pfx") or "")[0]
        if not dest:
            continue
        origin = str(r.get("origin") or r.get("type") or "")
        source = _UNIFI_SOURCE.get(origin.strip("<>* ").lower(), origin)
        table = r.get("table")
        table = str(table) if isinstance(table, int) or str(table or "").isdigit() else ""
        hops = r.get("nexthops") if "nexthops" in r else r.get("nh")
        hops = hops if isinstance(hops, list) else [{"via": hops}]
        for h in hops or [{}]:
            h = h if isinstance(h, dict) else {"via": h}
            face = str(h.get("interface") or h.get("intf") or r.get("intf") or "")
            via = str(h.get("gateway") or h.get("via") or "")
            face = names.get(face, "" if re.match(r"^[0-9a-f]{8}-[0-9a-f-]{27}$|^[0-9a-f]{24}$", face) else face)
            out.append(route(dest, via if re.match(rf"^(?:{_IP}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)$", via) else "", face, source, r.get("distance"), r.get("metric"), table,
                             h.get("in_use", r.get("fib", True)), str(r.get("type") or "").lower() == "blackhole"))
    return out


def unifi_static(body):
    """The static routes as they are set, for a console that does not give its live table."""
    out = []
    for r in body or []:
        if not isinstance(r, dict) or r.get("enabled") is False or str(r.get("type") or "static-route") != "static-route":
            continue
        dest = cidr(r.get("static-route_network") or "")[0]
        if dest:
            kind = str(r.get("static-route_type") or "")
            out.append(route(dest, r.get("static-route_nexthop") if kind != "blackhole" else "", "", "Static", r.get("static-route_distance"), drop=kind == "blackhole"))
    return out


def unifi(get, get_v2, site, routers):
    """Networks and routes of one site of a console. `get(path)`: the classic API's data, `get_v2(path)`: the newer one's answer; both raise.
    `routers`: topology.unifi_routers. What cannot be read is a note, and the rest is still shown."""
    rows, names = [], {}
    who, gateway = routers[""]
    try:
        nets, names = unifi_networks(get(f"s/{site}/rest/networkconf"), routers)
        rows += nets
    except Exception as e:
        rows.append(note(f"networks not read: {quiet_error(e)}"))
    routes, why = [], ""
    for read in (lambda: get_v2(f"site/{site}/routes"), lambda: get(f"s/{site}/stat/routing")):
        try:
            routes = unifi_routes(read(), names)
        except Exception as e:
            why = why or quiet_error(e)
        if routes:
            break
    if not routes:
        try:
            routes = unifi_static(get(f"s/{site}/rest/routing"))
        except Exception:
            quiet.ignored()
        rows.append(note("live routing table not read" + (f": {why}" if why else ": the console gave none")))
    known = {r["subnet"] for r in rows if r["kind"] == "net"}
    roles = {r["name"]: r["role"] for r in rows if r["kind"] == "net"}
    ways = unifi_wan(gateway)
    for k, address, _gw in ways:                                       # an internet port: its own name in the network list where the table gives it
        subnet, mine = cidr(address)
        face = next((r["interface"] for r in routes if r["dest"] == subnet), "")
        rows = [r for r in rows if not (r["kind"] == "net" and r["role"] == "wan" and r["name"] == face and not r["subnet"])]
        rows.append(net(subnet, mine, face or k.upper(), face or k.upper(), role="wan"))
        known.add(subnet)
    for r in connected(routes):                                        # networks the list has no subnet for: an internet port's, a tunnel's, IPv6
        if r["subnet"] not in known:
            known.add(r["subnet"])
            role = roles.get(r["interface"], "")
            if role:
                rows = [x for x in rows if not (x["kind"] == "net" and x["name"] == r["interface"] and not x["subnet"])]
            rows.append({**r, "name": r["interface"], "role": role or r["role"]})
    if not any(r["dest"] in ("0.0.0.0/0",) and not r["table"] for r in routes):
        routes += [route("0.0.0.0/0", gw, next((r["interface"] for r in rows if r["kind"] == "net" and r["address"] == address.split("/")[0]), ""), "DHCP")
                   for _name, address, gw in ways if gw][:1]
    return [{"device": who, **r} for r in rows + routes]


def quiet_error(e):
    """An error in a few words, without the address asked: a console's own words can be a page long."""
    code = getattr(getattr(e, "response", None), "status_code", None)
    return f"HTTP {code}" if code else str(e)[:120] if isinstance(e, ValueError) and "://" not in str(e) else type(e).__name__


# ---------------------------------------------------------------- SNMP
_PROTO = {"2": "Connected", "3": "Static", "8": "RIP", "9": "IS-IS", "13": "OSPF", "14": "BGP", "16": "EIGRP"}      # ipRouteProto, the numbers all three tables share


def from_snmp(client):
    """The address table and the newest of the three routing tables the device has. IPv4."""
    text = lambda oid: {i: snmp.text_of(x) for i, x in client.try_column(oid).items()}
    if snmp.text_of(client.try_get("1.3.6.1.2.1.4.1.0").get("1.3.6.1.2.1.4.1.0", "")) not in ("1", "forwarding(1)", "forwarding"):
        return []                                                      # it has an address and does not route: a switch, a printer
    masks, faces = text("1.3.6.1.2.1.4.20.1.3"), text("1.3.6.1.2.1.4.20.1.2")
    names = {**text(snmp.NAMES["ifDescr"]), **{i: n for i, n in text(snmp.NAMES["ifName"]).items() if n}}
    alias = text("1.3.6.1.2.1.31.1.1.1.18")
    rows = []
    for ip, mask in masks.items():
        subnet, address = cidr(ip, mask)
        i = faces.get(ip, "")
        if _drawable(subnet):
            rows.append(net(subnet, address, names.get(i, ""), alias.get(i, "")))
    for counter in ("1.3.6.1.2.1.4.24.6.0", "1.3.6.1.2.1.4.24.3.0"):
        if snmp.number_of(client.try_get(counter).get(counter, ""), 0) > LIMIT:
            return rows + [note(f"routes not read: more than {LIMIT}")]
    dotted = ".".join
    t = "1.3.6.1.2.1.4.24.7.1."                                        # inetCidrRouteTable: 1.4.<dest>.<length>.<policy, its size first>.1.4.<next hop>, or .0.0
    found = text(t + "7")
    if found:
        proto, metric, kind = text(t + "9"), text(t + "12"), text(t + "8")
        for index, i in found.items():
            p = index.split(".")
            if len(p) < 10 or p[:2] != ["1", "4"]:
                continue
            hop = p[8 + int(p[7]):]
            rows.append(_snmp_route(dotted(p[2:6]), p[6], dotted(hop[2:6]) if hop[:2] == ["1", "4"] else "", names.get(i, ""), proto.get(index), metric.get(index), kind.get(index) in ("2", "5")))
        return rows
    t = "1.3.6.1.2.1.4.24.4.1."                                        # ipCidrRouteTable: <dest>.<mask>.<tos>.<next hop>
    found = text(t + "5")
    if found:
        proto, metric, kind = text(t + "7"), text(t + "11"), text(t + "6")
        for index, i in found.items():
            p = index.split(".")
            if len(p) == 13:
                rows.append(_snmp_route(dotted(p[:4]), dotted(p[4:8]), dotted(p[9:13]), names.get(i, ""), proto.get(index), metric.get(index), kind.get(index) == "2"))
        return rows
    t = "1.3.6.1.2.1.4.21.1."                                          # ipRouteTable, of old: one route per destination
    masks, hops, faces, proto, metric, kind = (text(t + c) for c in ("11", "7", "2", "9", "3", "8"))
    for dest, mask in masks.items():
        rows.append(_snmp_route(dest, mask, hops.get(dest, ""), names.get(faces.get(dest, ""), ""), proto.get(dest), metric.get(dest), kind.get(dest) == "2"))
    return rows


def _snmp_route(dest, mask, via, interface, proto, metric, drop):
    subnet = cidr(dest, mask)[0]
    here = via in ("", "0.0.0.0")
    source = _PROTO.get(str(proto or "").strip(), "Connected" if here and not drop else "")
    if here and source == "Connected" and subnet.endswith("/32"):
        source = "Local"
    return route(subnet or f"{dest}/32", "" if here else via, interface, source, metric="" if metric in (None, "-1", "4294967295") else metric, drop=drop)


# ---------------------------------------------------------------- command lines
COMMANDS = {"cisco_ios": "show ip route", "cisco_xe": "show ip route", "cisco_nxos": "show ip route", "cisco_asa": "show route", "arista_eos": "show ip route",
            "juniper_junos": "show route table inet.0 active-path | no-more", "mikrotik_routeros": "/ip route print terse"}
SHORT = {"cisco_ios": ("show ip route connected", "show ip route static", "show ip route ospf", "show ip route eigrp"),        # when BGP brings the internet table
         "cisco_nxos": ("show ip route direct", "show ip route local", "show ip route static"),
         "cisco_asa": ("show route connected", "show route static", "show route ospf", "show route eigrp"),
         "arista_eos": ("show ip route connected", "show ip route static", "show ip route ospf"),
         "juniper_junos": ("show route table inet.0 active-path protocol direct | no-more", "show route table inet.0 active-path protocol local | no-more",
                           "show route table inet.0 active-path protocol static | no-more", "show route table inet.0 active-path protocol ospf | no-more")}
SHORT["cisco_xe"] = SHORT["cisco_ios"]
COUNT = {"cisco_ios": "show ip route summary", "cisco_xe": "show ip route summary", "cisco_nxos": "show ip route summary", "arista_eos": "show ip route summary",
         "juniper_junos": "show route summary | no-more", "cisco_asa": "show route summary"}
ADDRESSES = {"arista_eos": "show ip interface brief", "mikrotik_routeros": "/ip address print terse"}      # where the table lacks the router's own
VLANS = {p: "show vlan brief" for p in ("cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos")}
_SOURCES = {"C": "Connected", "L": "Local", "S": "Static", "R": "RIP", "O": "OSPF", "B": "BGP", "D": "EIGRP", "i": "IS-IS", "E": "EGP", "U": "Static", "V": "VPN"}
_CODE = re.compile(rf"^\s*([A-Za-z][A-Za-z0-9*%+&]*(?:\s[A-Z][A-Z0-9]?\d?)?[*%+&]*)\s+({_IP})(?:/(\d+)|\s+(\d+\.\d+\.\d+\.\d+))?\s*(.*)$")
_HOP = re.compile(rf"(?:\[(\d+)/(\d+)\]\s*)?(?:via\s+({_IP})(?:\s\([^)]*\))?|is directly connected|is a summary|connected by VPN(?: \(advertised\))?|(?<=\])(?=,))(.*)$")
_AGE = re.compile(r"^(?:\d+:\d+:\d+|(?:\d+[ywdhms])+|never)$")
_NX_DEST = re.compile(rf"^({_IP}/\d+), ubest/mbest")
_NX_HOP = re.compile(rf"^\s+(\*?)via\s+({_IP}|\S+?)(?:%\S+)?,\s*(.*)$")
_JUNOS = re.compile(rf"^({_IP}/\d+)\s+.*?[*+]\[([\w-]+)/(\d+)\]")


def _after(tail):
    """The interface at the end of ', 1w2d, GigabitEthernet0/1' (a time is not one)."""
    parts = [p.strip() for p in tail.split(",") if p.strip()]
    return parts[-1].split()[0] if parts and not _AGE.match(parts[-1]) else ""


def parse_ios(text):
    """`show ip route` of IOS, IOS XE and Arista, `show route` of an ASA."""
    out, last, length = [], None, ""
    for line in (text or "").splitlines():
        m = re.match(rf"^\s*{_IP}/(\d+) is subnetted", line)
        if m:
            length = m.group(1)                                        # the rows under it leave their length out
            continue
        if re.match(rf"^\s*{_IP}(?:/\d+|\s+{_IP}) is variably subnetted", line):
            continue
        m = _CODE.match(line)
        if m and m.group(1)[0] in _SOURCES:
            dest = cidr(m.group(2), m.group(3) or m.group(4) or length or "32")[0]
            last, rest = (dest, _SOURCES[m.group(1)[0]]), m.group(5)
        elif last and re.match(r"^\s+(?:\[|via\s|is directly)", line):
            rest = line.strip()
        else:
            continue
        h = _HOP.search(rest)
        if h and last[0]:
            face = _after(h.group(4))
            out.append(route(last[0], h.group(3), face, last[1], h.group(1) or "", h.group(2) or "", drop=face.lower().startswith("null")))
    return out


def parse_nxos(text):
    out, dest = [], ""
    for line in (text or "").splitlines():
        m = _NX_DEST.match(line)
        if m:
            dest = m.group(1)
            continue
        m = _NX_HOP.match(line)
        if m and dest:
            parts = [p.strip() for p in m.group(3).split(",")]
            weight = next((re.match(r"^\[(\d+)/(\d+)\]$", p) for p in parts if p.startswith("[")), None)
            what = next((p for p in parts if re.match(r"^(?:direct|local|static|ospf|bgp|eigrp|rip|isis|hsrp|vrrp|am)\b", p)), "")
            face = parts[0] if parts and not parts[0].startswith("[") else "" if re.match(rf"^{_IP}$", m.group(2)) else m.group(2)
            source = {"direct": "Connected", "local": "Local", "hsrp": "Local", "vrrp": "Local", "static": "Static", "ospf": "OSPF", "bgp": "BGP", "eigrp": "EIGRP",
                      "rip": "RIP", "isis": "IS-IS"}.get(what.split("-")[0], "")
            if not source:
                continue                                               # an ARP entry (am) is no route
            via = "" if source in ("Connected", "Local") or not re.match(rf"^{_IP}$", m.group(2)) else m.group(2)
            out.append(route(dest, via, face, source, weight.group(1) if weight else "", weight.group(2) if weight else "", used=bool(m.group(1)), drop=m.group(2).lower().startswith("null")))
    return out


def parse_junos(text):
    out, last = [], None
    for line in (text or "").splitlines():
        m = _JUNOS.match(line)
        if m:
            kind = m.group(2)
            source = {"direct": "Connected", "local": "Local", "static": "Static", "access-internal": "DHCP"}.get(kind.lower(), kind)
            last = (m.group(1), source, m.group(3))
            if re.search(r"\b(?:Discard|Reject)\b", line):
                out.append(route(m.group(1), "", "", source, m.group(3), drop=True))
            continue
        m = re.match(rf"^\s+>?\s*(?:to ({_IP}) )?via (\S+?)(?:,.*)?$", line) or re.match(r"^\s+(Local) via (\S+)", line)
        if m and last:
            out.append(route(last[0], "" if m.group(1) in (None, "Local") else m.group(1), m.group(2), last[1], last[2]))
        elif last and re.match(r"^\s+(?:Discard|Reject)\b", line):
            out.append(route(last[0], "", "", last[1], last[2], drop=True))
    return out


_PAIR = re.compile(r'([\w.-]+)=("[^"]*"|\S*)')


def parse_routeros(text):
    """`/ip route print terse`: a line per route, its flags (A active, c connected, s static, o OSPF, b BGP, d by itself) before the pairs."""
    out = []
    for line in (text or "").splitlines():
        p = {k: v.strip('"') for k, v in _PAIR.findall(line)}
        dest = cidr(p.get("dst-address") or "")[0]
        if not dest:
            continue
        flags = (re.match(r"^\s*(?:\d+\s+)?([A-Za-z+ ]*?)\s+[\w.-]+=", line) or re.match("()", "")).group(1)
        if "X" in flags:
            continue
        via = p.get("gateway") or ""
        ip = re.match(rf"^({_IP})", via)
        source = "Connected" if re.search(r"[cC]", flags) else "OSPF" if "o" in flags else "BGP" if "b" in flags else "VPN" if "v" in flags else "DHCP" if "d" in flags or ("D" in flags and "S" in flags) else "Static"
        table = p.get("routing-table") or p.get("routing-mark") or ""
        face = (p.get("immediate-gw") or "").split("%")[-1] if "%" in (p.get("immediate-gw") or "") else "" if ip else via.split("%")[-1]
        out.append(route(dest, ip.group(1) if ip else "", face, source, p.get("distance") or "", table="" if table == "main" else table,
                         used="A" in flags, drop="B" in flags or p.get("type") in ("blackhole", "unreachable")))
    return out


def parse_addresses(platform, text):
    """[(interface, 'address/length')]"""
    if platform == "mikrotik_routeros":
        pairs = [{k: v.strip('"') for k, v in _PAIR.findall(line)} for line in (text or "").splitlines()]
        return [(p.get("actual-interface") or p.get("interface") or "", p["address"]) for p in pairs if "/" in p.get("address", "")]
    return [(m.group(1), m.group(2)) for m in re.finditer(rf"^(\S+)\s+({_IP}/\d+)\s", text or "", re.M)]


def parse_vlans(text):
    """{VLAN number: name} of `show vlan brief`; a name that only repeats the number is none."""
    out = {}
    for m in re.finditer(r"^(\d{1,4})\s+(\S.*?)\s+(?:active|act/\S+|sus\S*)\b", text or "", re.M | re.I):
        if not re.match(rf"^vlan0*{m.group(1)}$", m.group(2), re.I) and m.group(2).lower() != "default":
            out[m.group(1)] = m.group(2)
    return out


def parse(platform, text):
    return {"cisco_nxos": parse_nxos, "juniper_junos": parse_junos, "mikrotik_routeros": parse_routeros}.get(platform, parse_ios)(text)


def count_of(text):
    """How many routes a summary says there are, from its total line."""
    totals = [int(x) for line in (text or "").splitlines() if re.match(r"^\s*(?:total\b|inet\.0:)", line, re.I)
              for x in re.findall(r"(?<![\d.])\d+(?![\d.])", line)[:2]]            # after its networks and subnets a Cisco's total line has memory
    return max(totals, default=0)


def from_cli(platform, send):
    """Networks and routes over a session that is open. `send(command)` returns what it answers, or raises."""
    if platform not in COMMANDS:
        return []

    def ask(command):
        try:
            return send(command) or ""
        except Exception:                                              # a command this device does not have
            quiet.ignored()
            return ""

    many = platform in COUNT and count_of(ask(COUNT[platform])) > LIMIT
    routes = [r for c in (SHORT[platform] if many else (COMMANDS[platform],)) for r in parse(platform, ask(c))]
    if not routes:
        return []
    addresses = parse_addresses(platform, ask(ADDRESSES[platform])) if platform in ADDRESSES else ()
    names = parse_vlans(ask(VLANS[platform])) if platform in VLANS else {}
    return connected(routes, addresses, names) + routes + ([note(f"BGP routes left out: more than {LIMIT} routes")] if many else [])


# ---------------------------------------------------------------- firewalls
_FORTI = {"connect": "Connected", "connected": "Connected", "static": "Static", "ospf": "OSPF", "bgp": "BGP", "rip": "RIP", "isis": "IS-IS", "kernel": "Kernel", "dhcp": "DHCP"}


def fortinet_routes(body):
    out = []
    for r in (body.get("results") if isinstance(body, dict) else body) or []:
        if not isinstance(r, dict) or r.get("vrf"):
            continue
        dest = cidr(r.get("ip_mask") or "")[0]
        via = str(r.get("gateway") or "")
        if dest:
            kind = str(r.get("type") or "").lower()
            out.append(route(dest, "" if via in ("0.0.0.0", "::") else via, r.get("interface"), _FORTI.get(kind, kind), r.get("distance"), r.get("metric"),
                             drop=str(r.get("interface") or "").lower() == "blackhole"))
    return out


def fortinet_networks(body):
    """monitor/system/interface: a row per interface with an address (its results are a dict by name)."""
    found = (body.get("results") if isinstance(body, dict) else body) or {}
    out = []
    for i in found.values() if isinstance(found, dict) else found:
        if not isinstance(i, dict):
            continue
        ip = str(i.get("ip") or "").split()
        subnet, address = cidr(ip[0], ip[1] if len(ip) > 1 else "" if "/" in ip[0] else i.get("mask", "")) if ip else ("", "")
        if address == "0.0.0.0" or not _drawable(subnet):
            continue
        name = str(i.get("name") or i.get("id") or "")
        role = "wan" if str(i.get("role") or "").lower() == "wan" or re.match(r"^wan\d*$", name, re.I) else "vpn" if str(i.get("type") or "").lower() == "tunnel" else ""
        out.append(net(subnet, address, name, str(i.get("alias") or ""), i.get("vlanid") or i.get("vlan_id") or "", role))
    return out


def panos_routes(text):
    out, root = [], _xml(text)
    codes = {"C": "Connected", "S": "Static", "O": "OSPF", "B": "BGP", "R": "RIP", "H": "Local"}
    for e in root.iter("entry") if root is not None else ():
        dest = cidr((e.findtext("destination") or "").strip())[0]
        flags = (e.findtext("flags") or "").split()
        if not dest or not flags:
            continue
        via, face = (e.findtext("nexthop") or "").strip(), (e.findtext("interface") or "").strip()
        source = next((codes[f[0]] for f in flags if f[0] in codes), "")
        here = source in ("Connected", "Local") or not re.match(r"^[0-9a-fA-F.:]+$", via) or via == "0.0.0.0"
        out.append(route(dest, "" if here else via, face, source, metric=(e.findtext("metric") or "").strip(), used="A" in flags, drop=via.lower() == "discard"))
    return out


def panos_networks(text):
    out, root = [], _xml(text)
    for e in root.iter("entry") if root is not None else ():
        for ip in [(e.findtext("ip") or "").strip(), *[(a.text or "").strip() for a in e.iter("member")]]:
            subnet, address = cidr(ip) if "/" in ip else ("", "")
            if _drawable(subnet):
                tag = (e.findtext("tag") or "").strip()
                name = (e.findtext("name") or "").strip()
                out.append(net(subnet, address, name, (e.findtext("zone") or "").strip(), tag if tag != "0" else "", "vpn" if name.startswith("tunnel") else ""))
    return out


def _xml(text):
    import xml.etree.ElementTree as ET
    try:
        return ET.fromstring(text or "")
    except ET.ParseError:
        return None
