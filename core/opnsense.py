"""What an OPNsense firewall says for the topology map, over its API, read only: its networks and VLANs (Interfaces > Overview), its routes, the
names and addresses of the devices behind it (its ARP table, and the leases of whichever DHCP server it runs: Dnsmasq, Kea or ISC), and with the
plugins os-lldpd and os-frr its LLDP, BGP and OSPF neighbours. Rows as core/routing.py, core/vlans.py and core/macs.py have them. A path that a
version or a missing plugin does not have answers 404, which is no error."""
import re
import time

from core import macs, routing, vlans

LEASES = ("/api/dnsmasq/leases/search", "/api/kea/leases4/search", "/api/dhcpv4/leases/searchLease")
_VPN = re.compile(r"^(?:ovpn[sc]?|wg|gif|gre|ipsec|tun|tap|openvpn|wireguard)\d*", re.I)


def rows(body):
    """The records of an answer: a list, or a search's {'rows': [...]}."""
    found = body.get("rows") if isinstance(body, dict) else body
    return [r for r in found or [] if isinstance(r, dict)] if isinstance(found, list) else []


def _tag(i):
    return str(i.get("vlan_tag") or (i.get("vlan") or {}).get("tag") or "") if isinstance(i.get("vlan") or {}, dict) else ""


def networks(body):
    """The overview's interfaces. An address with a 'vhid' is the one that a pair shares (CARP): the firewall's own comes before it."""
    out = []
    for i in rows(body):
        device, found = str(i.get("device") or ""), {}
        ips = [ip for ip in i.get("ipv4") or [] if isinstance(ip, dict)] if isinstance(i.get("ipv4"), list) else []
        for ip in sorted(ips, key=lambda ip: bool(ip.get("vhid"))):
            subnet, address = routing.cidr(str(ip.get("ipaddr") or ""))
            if routing._drawable(subnet):
                found.setdefault(subnet, address)
        ident = str(i.get("identifier") or "")
        role = "vpn" if _VPN.match(device) else "wan" if ident == "wan" or re.match(r"^wan\d*$", str(i.get("description") or ""), re.I) or i.get("gateways") and str(i.get("link_type") or "static") not in ("static", "none") else ""
        out += [routing.net(subnet, address, device, str(i.get("description") or "") if ident else "", _tag(i), role) for subnet, address in found.items()]
    return out


def routes(body):
    """The routing table as FreeBSD's netstat has it: its flags say what kind a route is (G through a gateway, H one address, S static, B and R to nowhere)."""
    out = []
    for r in rows(body):
        for r in [c for c in r["_children"] if isinstance(c, dict)] if isinstance(r.get("_children"), list) else [r]:
            dest, flags, via, on = str(r.get("destination") or ""), str(r.get("flags") or ""), str(r.get("gateway") or ""), str(r.get("netif") or "")
            subnet = {"ipv6": "::/0"}.get(r.get("proto"), "0.0.0.0/0") if dest == "default" else routing.cidr(dest.replace(f"%{on}", ""))[0]
            if not subnet or not flags or subnet not in ("0.0.0.0/0", "::/0") and not routing._drawable(subnet):
                continue
            here, drop = "G" not in flags, bool(set("BR") & set(flags))
            source = "Static" if "S" in flags and not here else "Local" if here and "H" in flags else "Connected" if here else "Dynamic"
            out.append(routing.route(subnet, "" if here or drop else via.split("%")[0], on, source, drop=drop))
    if len(out) > routing.LIMIT:
        return [r for r in out if r["source"] != "Dynamic"][:routing.LIMIT] + [routing.note(f"routes of the routing plugin left out: more than {routing.LIMIT} routes")]
    return out


def carried(body):
    """The VLAN interfaces on the ports that carry them, and the ports of a lagg that has some."""
    on, names, member = {}, {}, {}
    for i in rows(body):
        of = i.get("vlan") if isinstance(i.get("vlan"), dict) else {}
        tag = vlans._number(_tag(i))
        if tag and of.get("parent"):
            on.setdefault(str(of["parent"]), set()).add(int(tag))
            names[tag] = str(i.get("description") or "") if i.get("identifier") else ""
        for p in i.get("laggport") or {} if isinstance(i.get("laggport"), dict) else ():
            member[str(p)] = str(i.get("device") or "")
    return [vlans.row(vlans._with_members(on, member), names, uses=True)] if on else []


def _lease(r, now):
    """(MAC address, name, address or '' where it has run out, when it ends) of a lease of any of the three servers."""
    ends = r.get("expire") if isinstance(r.get("expire"), (int, float)) else None
    over = ends is not None and 0 < ends < now or str(r.get("state") or "").lower() in ("expired", "free", "released", "abandoned", "backup")
    name = str(r.get("hostname") or "").strip().rstrip(".")
    name = name if name not in ("", "*") else str(r.get("descr") or "").strip()
    return macs.clean(r.get("hwaddr") or r.get("mac")), name, "" if over else str(r.get("address") or "").strip(), ends or float("inf")


def addresses(arp, leases, faces, now=None):
    """The table of who has which address. A device that the ARP table has not heard of lately keeps the address of a lease that still runs."""
    here, on, names, own = {}, {}, {}, {macs.clean(i.get("macaddr")) for i in rows(faces)}
    for r in rows(arp):
        mac = macs.clean(r.get("mac"))
        if mac and r.get("permanent"):
            own.add(mac)
        elif mac and r.get("ip") and not r.get("expired"):
            here.setdefault(mac, str(r["ip"]))
            on.setdefault(mac, str(r.get("intf") or ""))
            if str(r.get("hostname") or "").strip() not in ("", "?"):
                names[mac] = str(r["hostname"]).strip().rstrip(".")
    found = sorted((x for body in leases for x in (_lease(r, now or time.time()) for r in rows(body)) if x[0]), key=lambda x: -x[3])      # the newest first
    for mac, name, address, _ends in found:
        if address:
            here.setdefault(mac, address)
        if name:
            names.setdefault(mac, name)
    own -= {""}
    known = lambda t: {m: x for m, x in t.items() if m not in own}
    return [macs.table(arp=known(here), on=known(on), names=known(names), own=sorted(own))]


def neighbours(body):
    """The LLDP plugin's answer: what `lldpcli show neighbors` prints."""
    out = []
    text = body.get("response") if isinstance(body, dict) else ""
    for block in re.split(r"(?m)^Interface:", text if isinstance(text, str) else "")[1:]:
        local, said = block.split(",")[0].strip(), {}
        for line in block.splitlines()[1:]:
            key, colon, value = line.strip().partition(":")
            if colon and value.strip() and key.isalnum():
                said.setdefault(key, []).append(value.strip())
        first = lambda key: next(iter(said.get(key, ())), "")
        what, _, port = first("PortID").partition(" ")
        kind, _, chassis = first("ChassisID").partition(" ")
        name = first("SysName") or (macs.clean(chassis) if kind == "mac" else chassis)
        port = (first("PortDescr") or macs.clean(port)) if what == "mac" else port or first("PortDescr")
        if local and name:
            out.append({"protocol": "LLDP", "local_port": local, "remote_name": name, "remote_port": port, "remote_desc": first("SysDescr")[:120], "remote_addr": next((a for a in said.get("MgmtIP", ()) if re.match(r"^\d+\.\d+\.\d+\.\d+$", a)), ""),
                        "remote_chassis": macs.clean(chassis) if kind == "mac" else "", "remote_caps": ", ".join(c.split(",")[0].strip() for c in said.get("Capability", ()) if c.endswith("on"))})
    return out


def adjacencies(bgp, ospf):
    """The BGP and OSPF neighbours of the FRR plugin, as FRR's own JSON has them."""
    from core import topology
    out, answer = {}, lambda body: body.get("response") if isinstance(body, dict) else None
    for family in answer(bgp).values() if isinstance(answer(bgp), dict) else ():
        for peer, p in (family.get("peers") or {}).items() if isinstance(family, dict) and isinstance(family.get("peers"), dict) else ():
            state = str((p or {}).get("state") or "")
            out.setdefault(("BGP", peer), topology._l3("BGP", peer, state, state == "Established", as_=(p or {}).get("remoteAs")))
    old = answer(ospf).get("neighbors") if isinstance(answer(ospf), dict) else None
    for r in rows(ospf) or [{**n, "neighborid": rid} for rid, found in (old or {}).items() for n in found]:
        state, peer = str(r.get("converged") or r.get("nbrState") or r.get("state") or "").split("/")[0], str(r.get("ifaceAddress") or r.get("address") or "")
        if peer:
            out.setdefault(("OSPF", peer), topology._l3("OSPF", peer, state, state.lower() in ("full", "2-way"), str(r.get("ifaceName") or "").split(":")[0], router_id=str(r.get("neighborid") or "")))
    return list(out.values())


def read(get, tables=False):
    """(Layer 2 rows, the rows of all the rest). `get(path)`: the answer, None for a path that is not there; raises for the rest. A part that the key's
    user may not read (ValueError) is told in a note; a wrong key or a firewall that is not there costs the whole reading."""
    from drivers.base import AuthRejected
    missed = []

    def part(path):
        try:
            return get(path)
        except AuthRejected:                                           # every other path would answer the same
            raise
        except ValueError as e:
            missed.append(routing.quiet_error(e))
            return None
    faces, table = part("/api/interfaces/overview/interfacesInfo"), part("/api/diagnostics/interface/getRoutes")
    found, ways = networks(faces), routes(table)
    if not found:                                                      # a version before the overview was in the API
        names = part("/api/diagnostics/interface/getInterfaceNames") or {}
        linked = {r["interface"] for r in ways if r["kind"] == "route" and r["source"] == "Connected"}
        own = [(on, r["dest"]) for on in linked for r in ways if r["kind"] == "route" and r["source"] == "Local"]      # these are all on the loopback interface
        found = [{**n, "name": n["name"] or str(names.get(n["interface"]) or "")} for n in routing.connected([r for r in ways if r["kind"] == "route"], own) if "." in n["subnet"] and n["address"]]
    out = adjacencies(part("/api/quagga/diagnostics/bgpsummary"), part("/api/quagga/diagnostics/searchOspfneighbor")) + found + ways + carried(faces)
    near = neighbours(part("/api/lldpd/service/neighbor"))
    out += [routing.note(f"not read: {'; '.join(dict.fromkeys(missed))}")] if missed else []
    if tables:
        try:
            out += addresses(get("/api/diagnostics/interface/getArp"), [part(p) for p in LEASES], faces)
        except ValueError as e:
            out.append(macs.table(error=routing.quiet_error(e)))
    return near, out
