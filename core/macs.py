"""Which device is behind which switch port, by the switches' own MAC address tables: for the ones that announce nothing over CDP or LLDP.
Read only, from a UniFi console, SNMP, or show commands. A reader gives one row for each switch or router it read, {'kind': 'table', 'device',
'seen': [(mac, port)], 'arp': {mac: IP address}, 'names': {mac: name}, 'own': its own addresses, 'aka': {port: its other names}, 'members':
{port: the aggregated port it is in}, 'error'}; place() makes of them what is kept with the topology's Layer 3 rows, one row per port:
{'kind': 'macs', 'device', 'port', 'seen': [{'mac', 'name', 'addr', 'maker', 'is'}], 'count'}, or with 'peer' and 'peer_port' for a port that
leads to another switch, or with 'arp' and 'on' for the devices that only a router's ARP table has, on its interface 'on': on which port they
are, no switch said. Another row without a port says that the device's table was read, or in 'error' why not. 'on' in a reader's row:
{mac: the interface its ARP entry is on}."""
import ipaddress
import re

from core import db, oui, quiet, snmp

KEEP = 64                            # of a port with more devices than this, this many are kept by name; the rest are counted
KEEP_ARP = 512                       # ...and of a router's interface with more ARP entries
_MAC = r"(?:[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}|[0-9a-f]{6}-[0-9a-f]{6})"
_FIND = re.compile(rf"(?<![0-9a-f:.-]){_MAC}(?![0-9a-f:.-])", re.I)
_IP = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_PORT = re.compile(r"^(?!vlan|vxlan|vx\d|vl\d|lo\d)[a-z][a-z-]*\d[\w/.:-]*$", re.I)               # Gi1/0/1, Eth1/1, Po10: not CPU, Router, Vl10 or a tunnel between switches
_FACE = re.compile(r"^[a-z][a-z.-]*\d[\w/.:-]*$", re.I)                   # of an ARP entry: Vlan10, irb.0, Ethernet1/2
_VIRTUAL = re.compile(r"^(?:00:00:5e:00:0[12]|00:00:0c:07:ac|00:00:0c:9f:f|00:07:b4|00:05:73:a0)")      # an address that routers share (VRRP, HSRP, GLBP): it is no device
_AGGREGATE = re.compile(r"^(?:po|port-channel|ae|lag|trk|bond|team|bridge-aggregation|bagg)[ -]?\d", re.I)

COMMANDS = {"cisco_ios": "show mac address-table", "cisco_xe": "show mac address-table", "cisco_nxos": "show mac address-table",
            "arista_eos": "show mac address-table", "juniper_junos": "show ethernet-switching table | no-more", "aruba_aoscx": "show mac-address-table",
            "aruba_osswitch": "show mac-address", "mikrotik_routeros": "/interface bridge host print terse without-paging"}
ARP = {"cisco_ios": "show ip arp", "cisco_xe": "show ip arp", "cisco_nxos": "show ip arp", "arista_eos": "show ip arp", "juniper_junos": "show arp no-resolve | no-more",
       "aruba_aoscx": "show arp", "aruba_osswitch": "show arp", "mikrotik_routeros": "/ip arp print terse without-paging"}


def clean(mac):
    """A device's address as aa:bb:cc:dd:ee:ff, or '' for one that is nobody's: none, a group's, or one that routers share."""
    try:
        m = oui.pretty(mac).lower()
    except ValueError:
        return ""
    return "" if int(m[1], 16) & 1 or m == "00:00:00:00:00:00" or _VIRTUAL.match(m) else m


def table(seen=(), arp=None, names=None, own=(), aka=None, members=None, error="", on=None, **more):
    return {"kind": "table", "seen": list(seen), "arp": arp or {}, "on": on or {}, "names": names or {}, "own": list(own), "aka": aka or {}, "members": members or {}, "error": error, **more}


# ---------------------------------------------------------------- show commands
def parse_table(platform, text):
    """[(mac, port)] of a MAC address table, without the switch's own entries."""
    out = []
    for line in (text or "").splitlines():
        m = _FIND.search(line)
        mac = clean(m.group()) if m else ""
        if not mac:
            continue
        after = line[m.end():].split()
        if platform == "mikrotik_routeros":
            pairs = dict(re.findall(r"([\w-]+)=(\S+)", line))
            flags = re.match(r"^\s*\d+\s+([A-Z ]*)", line)
            port = "" if flags and "L" in flags.group(1) or pairs.get("local") == "yes" else pairs.get("on-interface") or pairs.get("interface") or ""
        elif platform == "aruba_osswitch":                             # address, port, VLAN
            port = after[0] if after else ""
        elif platform == "aruba_aoscx":                                # address, VLAN, how it is known, port
            port = after[2] if len(after) > 2 and not after[2].lower().startswith("vxlan") else ""
        else:                                                          # the first word after the address that is a port's name: the columns differ by model
            port = next((w.strip(",") for w in after if _PORT.match(w.strip(","))), "")
            if platform == "juniper_junos":
                port = re.sub(r"\.\d+$", "", port)
        if port:
            out.append((mac, port))
    return out


def parse_arp(text):
    """({mac: IP address}, {mac: interface, '' where none is said}): every line of an ARP table that has an address of each kind."""
    out, on = {}, {}
    for line in (text or "").splitlines():
        m, ip = _FIND.search(line), _IP.search(line)
        mac = clean(m.group()) if m and ip else ""
        if mac and mac not in out:
            said = re.search(r"(?<![\w-])interface=(\S+)", line)
            out[mac], on[mac] = ip.group(), said.group(1) if said else next((w for w in re.split(r"[\s,]+", line[max(m.end(), ip.end()):]) if _FACE.match(w)), "")
    return out, on


def from_cli(platform, send, members=None):
    """Over a session that is open. `send(command)` returns what it answers, or raises; `members`: {port: Port-Channel}, where it was read."""
    if platform not in COMMANDS:
        return []
    try:
        arp, on = parse_arp(send(ARP[platform]))
    except Exception:                                                  # a switch that does not route may have none
        arp, on = {}, {}
        quiet.ignored()
    try:
        return [table(parse_table(platform, send(COMMANDS[platform])), arp, members=members, on=on)]
    except Exception as e:
        return [table(arp=arp, on=on, error=_why(e))]


def _why(e):
    from core import routing
    return routing.quiet_error(e)


# ---------------------------------------------------------------- SNMP
_FDB_Q, _FDB_D = "1.3.6.1.2.1.17.7.1.2.2.1", "1.3.6.1.2.1.17.4.3.1"        # dot1qTpFdbTable (per VLAN), dot1dTpFdbTable: .2 the bridge's port, .3 how it is known
_BRIDGE_PORT = "1.3.6.1.2.1.17.1.4.1.2"                                    # the bridge's port -> the interface's number
_CISCO_VLANS = "1.3.6.1.4.1.9.9.46.1.3.1.1.2"                              # vtpVlanState
MOST_VLANS = 128


def _raw_mac(raw):
    try:
        b = raw if isinstance(raw, bytes) else bytes(raw)
    except TypeError:
        return clean(str(raw))
    return clean(b.hex()) if len(b) == 6 else clean(b.decode("latin-1"))


def _fdb(client):
    """{(mac, the bridge's port)} of the device's table, or of one VLAN's."""
    for root in (_FDB_Q, _FDB_D):
        ports = client.try_column(f"{root}.2")
        if ports:
            how = client.try_column(f"{root}.3")
            text = lambda i: clean(bytes(int(x) for x in i.split(".")[-6:]).hex()) if i.count(".") >= 5 else ""
            return {(text(i), snmp.text_of(p)) for i, p in ports.items() if snmp.text_of(p) != "0" and snmp.number_of(how.get(i), 3) != 4 and text(i)}      # 4: its own address
    return set()


def from_snmp(client, in_vlan=None):
    """The bridge and ARP tables. `in_vlan(vlan)`: another client that sees one VLAN's table, for a Cisco, which has one for each."""
    text = lambda oid: {i: snmp.text_of(x) for i, x in client.try_column(oid).items()}
    descr, name, alias = text(snmp.NAMES["ifDescr"]), text(snmp.NAMES["ifName"]), text("1.3.6.1.2.1.31.1.1.1.18")
    face, seen = text(_BRIDGE_PORT), {(m, p) for m, p in _fdb(client)}
    found = {(m, face.get(p, p)) for m, p in seen}
    vlans = [i.split(".")[-1] for i, state in text(_CISCO_VLANS).items() if state in ("1", "operational")] if in_vlan else []
    for vlan in [v for v in vlans if not 1002 <= int(v) <= 1005][:MOST_VLANS]:
        try:
            with in_vlan(vlan) as c:
                here = {i: snmp.text_of(x) for i, x in c.try_column(_BRIDGE_PORT).items()}
                found |= {(m, here[p]) for m, p in _fdb(c) if p in here}
        except (snmp.SnmpError, OSError):
            quiet.ignored()
    called = {i: name.get(i) or descr.get(i) or "" for i in {*descr, *name}}
    aka = {i: {n for n in (descr.get(i), name.get(i), alias.get(i)) if n} for i in called}
    loc = snmp.NAMES["lldpLocPortTable"]
    ids, says = text(loc + ".1.3"), text(loc + ".1.4")                      # LLDP can call a port by its number or its description
    for no in {*ids, *says}:
        mine = {x for x in (ids.get(no), says.get(no)) if x}
        i = next((i for i, names in aka.items() if names & mine), None) or face.get(no) or (no if no in aka else None)
        if i in aka:
            aka[i] |= mine | {no}
    in_ = text("1.2.840.10006.300.43.1.2.1.1.13")                          # dot3adAggPortAttachedAggID: LACP members
    arp, on = {}, {}
    for i, raw in client.try_column("1.3.6.1.2.1.4.22.1.2").items():       # ipNetToMediaPhysAddress: <interface>.<IPv4 address>
        if _raw_mac(raw):
            arp.setdefault(_raw_mac(raw), ".".join(i.split(".")[-4:]))
            on.setdefault(_raw_mac(raw), called.get(i.split(".")[0], ""))
    if not arp:
        for i, raw in client.try_column("1.3.6.1.2.1.4.35.1.4").items():   # ipNetToPhysicalPhysAddress: <interface>.1.4.<IPv4 address>
            p = i.split(".")
            if p[1:3] == ["1", "4"] and _raw_mac(raw):
                arp.setdefault(_raw_mac(raw), ".".join(p[3:7]))
                on.setdefault(_raw_mac(raw), called.get(p[0], ""))
    own = {_raw_mac(x) for x in (*client.try_column("1.3.6.1.2.1.2.2.1.6").values(), *client.try_get("1.3.6.1.2.1.17.1.1.0").values())} - {""}
    if not seen and not found and not arp:
        return []
    return [table(sorted((m, called.get(i) or f"Port {i}") for m, i in found), arp, on=on, own=sorted(own), aka={called[i]: sorted(n - {called[i]}) for i, n in aka.items() if called[i]},
                  members={called[i]: called[to] for i, to in in_.items() if to != i and called.get(i) and called.get(to)})]


def vlan_client(host, port, creds):
    """in_vlan for from_snmp: the community as community@vlan, or with SNMPv3 the context vlan-<number>."""
    from dataclasses import replace

    def of(vlan):
        if creds.version != "3":
            return snmp.Client(host, port, replace(creds, community=f"{creds.community}@{vlan}"), timeout=2, retries=0)
        c = snmp.Client(host, port, creds, timeout=2, retries=0)
        c.ctx = c.h.ContextData(contextName=f"vlan-{vlan}".encode())
        return c
    return of


# ---------------------------------------------------------------- UniFi, and the firewalls' ARP tables
def unifi(devices, clients, entry, host=""):
    """The wired clients of a console, each on the switch and port that it says, and its devices by the uplink they have. `clients`: its stat/sta
    list. Clients on Wi-Fi are on no port. The first row has the names and addresses of all."""
    from drivers.unifi import own_device
    devices = [d for d in devices or [] if isinstance(d, dict)]
    me = own_device(devices, host)
    text = lambda x: str(x or "").strip()
    address = lambda c: c.get("ip") or c.get("last_ip") or (c.get("fixed_ip") if c.get("use_fixedip") else "")       # UniFi Network 10 may leave ip out
    named = lambda d: entry if d is me else text(d.get("name") or d.get("hostname") or d.get("mac"))
    by, seen, names, arp = {clean(d.get("mac")): d for d in devices if clean(d.get("mac"))}, {}, {}, {}

    def port(d, no):
        said = next((x.get("local_port_name") for x in d.get("lldp_table") or [] if isinstance(x, dict) and x.get("local_port_idx") == no and x.get("local_port_name")), "")
        return text(said) or f"Port {no}"

    def put(mac, switch, no):
        d = by.get(clean(switch))
        if d is not None and no is not None and mac:
            seen.setdefault(named(d), []).append((mac, port(d, no)))
    for d in devices:
        up = d.get("uplink") if isinstance(d.get("uplink"), dict) else {}
        if up.get("type") != "wireless":
            put(clean(d.get("mac")), up.get("uplink_mac"), up.get("uplink_remote_port"))
    for c in clients or []:
        mac = clean(c.get("mac")) if isinstance(c, dict) else ""
        if mac:
            names[mac], arp[mac] = text(c.get("name") or c.get("hostname")), text(address(c))
            if c.get("is_wired") and mac not in by:
                put(mac, c.get("sw_mac"), c.get("sw_port"))
    for mac, d in by.items():
        arp[mac] = text(d.get("ip"))
    own = {}
    for mac, d in by.items():                                              # a device has more addresses than the one it goes by: its ports'
        own.setdefault(named(d), []).extend({mac, *(clean(x.get("mac")) for t in ("ethernet_table", "port_table", "network_table") for x in d.get(t) or [] if isinstance(x, dict))} - {""})
    rows = [table(seen.get(n, ()), own=sorted(own[n]), device=n) for n in own]
    if rows:
        rows[0]["names"], rows[0]["arp"] = {m: n for m, n in names.items() if n}, {m: a for m, a in arp.items() if a}
    return rows


def fortinet(body):
    found = {clean(r.get("mac")): r for r in (body or {}).get("results") or [] if isinstance(r, dict) and r.get("ip") and clean(r.get("mac"))}
    return [table(arp={m: str(r["ip"]) for m, r in found.items()}, on={m: str(r.get("interface") or "") for m, r in found.items()})]


def panos(text):
    value = lambda e, tag: next(iter(re.findall(rf"<{tag}>([^<]*)</{tag}>", e)), "").strip()
    found = {clean(value(e, "mac")): e for e in re.findall(r"<entry[^>]*>(.*?)</entry>", text or "", re.S) if value(e, "ip") and clean(value(e, "mac"))}
    return [table(arp={m: value(e, "ip") for m, e in found.items()}, on={m: value(e, "interface") for m, e in found.items()})]


# ---------------------------------------------------------------- where each one is
def place(rows, tables, guests=()):
    """The rows to keep: for each port that no CDP or LLDP neighbour is on, the devices behind it. `rows`: the discovery's Layer 2 rows. A
    device that several switches see is on the port that sees the fewest. A port that sees another of the switches leads to it: its devices
    are that one's to tell. `guests`: the rows of core/guests.py: a virtual machine is seen where its host is, a Wi-Fi client where its access
    point is, so a port with nothing else on it leads to that one."""
    from core import guests as g, topology
    short = lambda p: topology.short_port(re.sub(r"^((?:[gx]e|et|ae)-?[\d/]+)\.\d+$", r"\1", p or ""))
    hosts = {}
    for addr, key in topology.host_addresses(db.list_devices()):
        hosts.setdefault(addr, key)
    arp, names, own = {}, {}, {}
    for t in tables:
        arp.update({m: a for m, a in t["arp"].items() if m not in arp})
        names.update({m: n for m, n in t["names"].items() if m not in names})
        own.update({m: t["device"] for m in t["own"]})
    nodes, links = topology.build_graph(rows)
    which = g.tiles(nodes, links, rows)
    under = {m: host for r in guests if r.get("kind") == "guests" for host in [which(r)] for x in r["guests"] for m in x["macs"] if m not in own}
    itself = lambda m: own.get(m) or hosts.get(arp.get(m) or "-") or ""
    who = lambda m: under.get(m) or itself(m)
    taken = {}
    for l in links:
        for s in "ab":
            taken.setdefault(l[s], set()).update(short(x) for x in (l[f"{s}_port"], l.get(f"{s}_channel")) if x)
    at, busy, known = {}, set(), set()                                     # {(switch, port): {mac}}, the ports with a neighbour or that can't be told, the ports whose members are known
    for t in tables:
        d, near = t["device"], taken.get(t["device"], set())
        for p, of in t["members"].items():
            known.add((d, short(of)))
            if short(p) in near or any(short(x) in near for x in t["aka"].get(p, ())):
                busy.add((d, short(of)))
        for mac, p in t["seen"]:
            if who(mac) != d:
                at.setdefault((d, p), set()).add(mac)
        for p in {p for _m, p in t["seen"]}:
            if short(p) in near or any(short(x) in near for x in t["aka"].get(p, ())) or _AGGREGATE.match(p) and (d, short(p)) not in known:
                busy.add((d, short(p)))
    switches = {d for d, _p in at}
    where = {}                                                             # {switch: {another: the port it is seen on}}
    for (d, p), macs in at.items():
        for m in macs:
            if who(m) in switches:
                where.setdefault(d, {}).setdefault(who(m), p)
    free = {k: macs for k, macs in at.items() if (k[0], short(k[1])) not in busy}
    out, lead = [], set()
    for (d, p), macs in free.items():
        met = {who(m) for m in macs} & switches
        if not met:
            continue
        lead.add((d, p))
        told = {s for s in met if d in where.get(s, {})}                   # the next one sees this switch and the others on different ports
        near = {s for s in told if all(where[s].get(o) != where[s][d] for o in met - {s})} or (met if len(met) == 1 else set())
        for s in sorted(near):
            back = where.get(s, {}).get(d, "")
            if not topology.cables_between(links, d, s):
                out.append({"device": d, "kind": "macs", "port": p, "seen": [], "count": 0, "peer": s, "peer_port": back if (s, short(back)) not in busy else ""})
    best = {}
    for k in sorted(k for k in free if k not in lead):
        for m in free[k]:
            if m not in best or len(free[k]) < len(free[best[m]]):
                best[m] = k
    entry = lambda m: {"mac": m, "name": names.get(m, ""), "addr": arp.get(m, ""), "is": itself(m), "maker": oui.maker(m)}
    held = {}
    for m, k in best.items():
        if m not in under:
            held.setdefault(k, []).append(entry(m))
    for k, host in sorted({(k, under[m]) for m, k in best.items() if m in under}):
        if not any(x["is"] == host for x in held.get(k, ())):               # its own address may be there too
            held.setdefault(k, []).append({"mac": "", "name": "", "addr": "", "is": host, "maker": ""})
    order = lambda x: (not x["is"], not x["name"], _number(x["addr"]), x["mac"])
    for (d, p), xs in sorted(held.items()):
        out.append({"device": d, "kind": "macs", "port": p, "seen": sorted(xs, key=order)[:KEEP], "count": len({x["is"] or x["mac"] for x in xs})})
    rest, asked, done = {}, {t["device"] for t in tables}, set(best)
    for t in tables:
        for m, face in t["on"].items():
            if m not in done and itself(m) not in asked:
                done.add(m)
                rest.setdefault((t["device"], face), {})[m] = entry(m)
    for (d, face), xs in sorted(rest.items()):
        out.append({"device": d, "kind": "macs", "port": "", "arp": True, "on": face, "seen": sorted(xs.values(), key=order)[:KEEP_ARP], "count": len(xs)})
    return out + [{"device": t["device"], "kind": "macs", "port": "", "seen": [], "count": 0, "error": t["error"]} for t in tables]


def _number(addr):
    try:
        return int(ipaddress.ip_address(addr))
    except ValueError:
        return 1 << 130


def _said(nodes, links):
    """(the devices on a cable, every name and address they go by): they have said where they are."""
    from core import topology
    cabled = {n for l in links if l.get("change") != "gone" for n in (l["a"], l["b"])}
    return cabled, {x for n in cabled for x in (nodes.get(n) or {}).get("names") or ()} | {p.lower() for l in links for p in (l["a_port"], l["b_port"]) if topology._MAC.match(p or "")} | {n.lower() for n in cabled}


def by_arp(nodes, links, l3rows):
    """[(router, interface, device)] of the devices that only an ARP table has, and that hang on no cable either."""
    cabled, heard = _said(nodes, links)
    return [(r["device"], r["on"], x) for r in l3rows if r.get("kind") == "macs" and r.get("arp") for x in r["seen"] if x["mac"] not in heard and x["is"] not in cabled]


def add(nodes, links, l3rows, keys=None):
    """({node: info}, [link]) to draw beside a graph: one device on a port is itself, by its name in the inventory or else its MAC address; more
    are one tile. Nothing that already hangs on a cable: it has said where it is."""
    from core import topology
    keys = {d["key"] for d in db.list_devices()} if keys is None else keys
    cabled, heard = _said(nodes, links)
    new, out = {}, []
    here = lambda n: new.setdefault(n, nodes.get(n) or {"inventory": n in keys, "addr": "", "names": {topology._key(n)}})
    link = lambda r, b, port="", **k: {"a": r["device"], "b": b, "a_port": r["port"], "b_port": port, "a_channel": "", "b_channel": "", "protocols": {"MAC"}, "rows": [], "down": False,
                                       "speed": "", "change": "", "both": False, "unasked": False, "oneway": False, "wireless": False, "kept": r.get("kept") or "", "mac": True, **k}
    for r in l3rows:
        if r.get("kind") != "macs" or not r["port"]:
            continue
        if r.get("peer"):
            here(r["device"]), here(r["peer"])
            same = next((l for l in out if (l["a"], l["b"]) == (r["peer"], r["device"]) and topology._same_port(l["b_port"], r["port"]) and topology._same_port(l["a_port"], r.get("peer_port"))), None)
            if same:                                                       # the other one sees this one too
                same["both"], same["b_port"] = True, same["b_port"] or r["port"]
            else:
                out.append(link(r, r["peer"], r.get("peer_port") or ""))
            continue
        seen = {}
        for x in r["seen"]:
            if x["mac"] not in heard and x["is"] not in cabled:
                seen.setdefault(x["is"] or x["mac"], x)
        n = r["count"] - len({x["is"] or x["mac"] for x in r["seen"]}) + len(seen)
        if not seen:
            continue
        here(r["device"])
        if n == 1:
            name, x = next(iter(seen.items()))
            was = new.get(name) or {}                                      # one with two cables is one tile
            new[name] = {"inventory": name in keys, "addr": was.get("addr") or x["addr"], "names": {x["mac"], topology._key(name), *was.get("names", ())} - {""}, "maker": was.get("maker") or x["maker"], "said": was.get("said") or x["name"], "by_mac": True}
            out.append(link(r, name))
        else:
            name = f"{r['device']} » {r['port']}"
            new[name] = {"inventory": False, "addr": "", "group": True, "by_mac": True, "role": "unknown", "count": n, "members": list(seen), "seen": list(seen.values()),
                         "many": f"{n} devices on {r['port'] if ' ' in r['port'] else 'port ' + r['port'] if r['port'].isdigit() else r['port']}"}
            out.append(link(r, name))
    return new, out
