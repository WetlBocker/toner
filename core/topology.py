"""Neighbour discovery for the topology map: Layer 2 (LLDP / CDP over SNMP, over SSH for the SSH vendors, over the API for
Fortinet, Palo Alto and a UniFi console, which answers for every switch and access point it manages) and Layer 3 (BGP, OSPF and EIGRP adjacencies read the same ways), each device's role for its tile,
two layouts (tiers and organic), endpoint grouping, the link state read beside the neighbours, and the last discovery kept
per organization so the map is there on opening and changes since the one before are marked."""
import base64
import hashlib
import heapq
import ipaddress
import json
import math
import random
import re
import socket
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from datetime import datetime

from core import db, guests, jump, macs, oui, profiles, quiet, routing, snmp, vendors, vlans, wificlients
from drivers import clichecks

# the show commands per platform; a platform not listed (ASA) reports no Layer 2 neighbours
CLI = {"cisco_ios": ("show cdp neighbors detail", "show lldp neighbors detail"),
       "cisco_xe": ("show cdp neighbors detail", "show lldp neighbors detail"),
       "cisco_nxos": ("show cdp neighbors detail", "show lldp neighbors detail"),
       "arista_eos": ("show lldp neighbors detail",), "juniper_junos": ("show lldp neighbors | no-more",),
       "aruba_aoscx": ("show lldp neighbor-info detail",), "aruba_osswitch": ("show lldp info remote-device detail",),
       "mikrotik_routeros": ("/ip neighbor print detail",)}
# the port-channel summary per platform: which physical ports are members of which channel, so the map can say a link runs over one
CHANNELS = {"cisco_ios": "show etherchannel summary", "cisco_xe": "show etherchannel summary", "cisco_nxos": "show port-channel summary"}
API_VENDORS = ("fortinet", "paloalto")
UNIFI = ("unifi", "unifi_network")                 # a console on the network: its device list holds each device's LLDP table
HOSTS = ("proxmox", "vmware")                      # asked for their virtual machines and the VLANs these use; a vCenter also for the switch port each host is on
CLOUDS = ("meraki", "mist")                        # asked for their access points' Wi-Fi clients
OPNSENSE = "opnsense"                              # asked for its networks, and who has which address; for neighbours it needs a plugin
NOTHING = ("No devices that can report neighbours: set SNMP on a device (its SNMP tab) or a credential profile with SNMP, an SSH login "
           "on a Cisco, Arista, Juniper, HPE or MikroTik device, or the API key on a Fortinet, Palo Alto or OPNsense firewall.")


def devices(hosts=True):
    """The enabled devices that can be asked for neighbours: SNMP settings, an SSH vendor with commands, or an API firewall. `hosts`: and those
    that are asked for something else first: their virtual machines, Wi-Fi clients or networks."""
    out = []
    for d in db.list_devices(enabled_only=True):
        v = d.get("vendor") or ""
        if profiles.snmp_configured(d) or vendors.is_snmp(v) or v in API_VENDORS or v in UNIFI or hosts and v in HOSTS + CLOUDS + (OPNSENSE,):
            out.append(d)
        elif vendors.get(v).get("kind") == "ssh":
            plat = d.get("platform") or vendors.default_platform(v)
            if plat in CLI or plat in L3_CLI:
                out.append(d)
    return out


def discover(dev, tables=False):
    """(Layer 2 rows, Layer 3 rows) for one inventory device. A Layer 2 row: protocol, local_port, remote_name, remote_port,
    remote_desc, remote_addr, and for SNMP the local port's state (local_up, local_speed). A Layer 3 row: protocol (BGP, OSPF,
    EIGRP), neighbor (its address), state, up, interface, as, router_id; or, with a 'kind', a network or a route of the device (core/routing.py), or its ports' VLANs (core/vlans.py), or its virtual machines or Wi-Fi clients (core/guests.py). `tables`: its MAC address and ARP tables too (core/macs.py). Raises snmp.SnmpError / ValueError on failure."""
    dev = profiles.resolve(dev)
    key = dev.get("key") or dev["name"]                          # Global: keyed apart from same-named devices
    v = dev.get("vendor") or ""
    if v in UNIFI:                                               # its rows name the device each is from: the console's own are the entry's
        rows, l3 = _unifi_rows(dev, tables)
        return [{"via": "API", "local_up": None, "local_speed": "", **r} for r in rows], l3
    if v in HOSTS and not profiles.snmp_configured(dev):
        rows, l3 = _host_rows(dev)
        return [{"via": "API", "local_up": None, "local_speed": "", **r} for r in rows], [{"device": key, **r} for r in l3]
    if v in CLOUDS and not profiles.snmp_configured(dev):
        return [], [{"device": key, **r} for r in _cloud_rows(dev)]
    if v == OPNSENSE and not profiles.snmp_configured(dev):
        rows, l3 = _opnsense_rows(dev, tables)
        return [{"device": key, "via": "API", "local_up": None, "local_speed": "", **r} for r in rows], [{"device": key, **r} for r in l3]
    if profiles.snmp_configured(dev) or vendors.is_snmp(v):
        creds, port = snmp.credentials_for(dev)
        with snmp.Client(dev["host"], port, creds, timeout=4, retries=1) as c:
            rows = snmp.neighbors(c)
            state = _port_state(c) if rows else {}
            l3 = _routing_snmp(c) + _read(lambda: routing.from_snmp(c))
            carried = _vlans(lambda: vlans.from_snmp(c))
            l3 += _tables(lambda: macs.from_snmp(c, macs.vlan_client(dev["host"], port, creds))) if tables else []
            l3 += _guests(key, lambda: wificlients.from_snmp(c, key))
        for r in rows:
            st = state.get(short_port(r["local_port"]))
            r["local_up"], r["local_speed"] = (st[0], st[1]) if st else (None, "")
        if v in HOSTS:
            try:
                more, carried = _host_rows(dev)
            except Exception as e:                              # its neighbours were read: they stay
                more, carried = [], [vlans.row(error=routing.quiet_error(e))]
            rows += [{"via": "API", "local_up": None, "local_speed": "", **r} for r in more]
        if v == OPNSENSE and profiles.secret(dev):              # its API knows the names of its networks and its DHCP clients; SNMP the ports' speed
            try:
                more, better = _opnsense_rows(dev, tables)
            except Exception as e:
                more, better = [], [routing.note(f"API not read: {routing.quiet_error(e)}")]
            rows += [] if rows else [{"via": "API", "local_up": None, "local_speed": "", **r} for r in more]
            told = {r.get("kind") for r in better if r.get("kind") != "note" and not r.get("error")}
            l3, carried = [r for r in l3 if r.get("kind") not in told] + [r for r in better if r.get("kind") != "vlans"], [r for r in better if r.get("kind") == "vlans"] or carried
        l3 += carried if any(r["ports"] for r in carried) else _vlans_beside_snmp(dev) or carried
    elif v in API_VENDORS:
        rows, l3 = _api_rows(dev, tables)
    else:
        rows, l3 = _cli_rows(dev, tables)
    via = "SNMP" if profiles.snmp_configured(dev) or vendors.is_snmp(v) else "API" if v in API_VENDORS else "SSH"
    return ([{"device": key, "via": via, "local_up": None, "local_speed": "", **r} for r in rows],
            [{"device": key, **r} if r.get("kind") else {"device": key, "state": "", "up": True, "interface": "", "as": "", "router_id": "", **r} for r in l3])


def _host_rows(dev):
    """(Layer 2 rows, the rows of their VLANs and virtual machines) of a Proxmox cluster or a vCenter."""
    if dev["vendor"] == "vmware":
        from core import vsphere
        return vsphere.ask(dev, profiles.secret(dev), db.runtime_options()["http_timeout"])
    from drivers import DRIVERS
    drv = DRIVERS["proxmox"](dev, {}, db.runtime_options())
    found = []
    carried = vlans.proxmox(drv.data, dev.get("key") or dev["name"], dict(host_addresses(db.list_devices())), found)
    return [], carried + found


def _opnsense_rows(dev, tables=False):
    from core import opnsense
    from drivers import DRIVERS
    drv = DRIVERS[OPNSENSE](dev, {}, db.runtime_options())
    return opnsense.read(lambda path: drv.get(path, optional=True), tables)


def _cloud_rows(dev):
    """The Wi-Fi clients of a Meraki organization or a Mist one."""
    from drivers import DRIVERS
    drv = DRIVERS[dev["vendor"]](dev, {}, db.runtime_options())
    if dev["vendor"] == "meraki":
        return wificlients.rows(wificlients.meraki(drv._get, drv._org()["id"]))
    try:
        return wificlients.rows(wificlients.mist(drv.get, drv.org()))
    finally:
        drv.close()


def _guests(key, read):
    """The rows of the Wi-Fi clients that a reader gives, or one that says why not: the neighbours already read stay. What a device does not have is no error."""
    try:
        return wificlients.rows(read())
    except Exception as e:
        return [] if getattr(getattr(e, "response", None), "status_code", 0) == 404 else [guests.row(key, "wifi", [], error=routing.quiet_error(e))]


def _vlans(read):
    """The VLAN rows a reader gives, or one that says why not: the neighbours already read stay."""
    try:
        return read()
    except Exception as e:
        return [vlans.row(error=routing.quiet_error(e))]


SAYS_LITTLE = ("juniper_junos", "aruba_aoscx", "aruba_osswitch", "mikrotik_routeros")      # over SNMP some of these list no VLANs


def _vlans_beside_snmp(dev):
    """The VLAN rows of a device that is asked over SNMP and says nothing of its VLANs there, by its API or SSH login where it has one."""
    v = dev.get("vendor") or ""
    if not profiles.secret(dev):
        return []
    if v in API_VENDORS:
        return _vlans(lambda: _firewall_vlans(v, _firewall(dev)))
    plat = dev.get("platform") or vendors.default_platform(v) if vendors.get(v).get("kind") == "ssh" else ""
    if plat not in SAYS_LITTLE or not dev.get("username"):
        return []

    def ask():
        with _session(dev) as (_plat, send):
            return vlans.from_cli(plat, send)
    return _vlans(ask)


def _firewall(dev):
    """get(path, parameters) -> the response of a FortiGate or a Palo Alto firewall, or an error."""
    import requests
    from core import proxy, redirects, tlsverify
    kw = dict(verify=tlsverify.verify(dev), timeout=db.runtime_options()["http_timeout"], hooks=redirects.STAY, **proxy.requests_kwargs(dev))
    base, token = f"https://{dev['host']}:{dev.get('port') or 443}", profiles.secret(dev) or ""
    kw["headers"] = {"Authorization": f"Bearer {token}"} if dev["vendor"] == "fortinet" else {"X-PAN-KEY": token}

    def get(path, **params):
        r = requests.get(f"{base}/{path}", **({"params": params} if params else {}), **kw)
        r.raise_for_status()
        return r
    return get


def _firewall_vlans(vendor, get):
    if vendor == "fortinet":
        return vlans.fortinet(get("api/v2/cmdb/system/interface", format="name|type|vlanid|interface|member|alias").json())
    ethernet = ""
    try:                                                                # which ports an aggregate has is in the configuration only
        ethernet = get("api/", type="config", action="show", xpath="/config/devices/entry/network/interface/ethernet").text
    except Exception:
        quiet.ignored()
    return vlans.panos(get("api/", type="op", cmd="<show><interface>logical</interface></show>").text, ethernet)


def _read(rows):
    """The networks and routes a reader gives; what goes wrong there does not cost the neighbours already read."""
    try:
        return rows()
    except Exception as e:
        return [routing.note(f"networks and routes not read: {routing.quiet_error(e)}")]


def _tables(read):
    """The address tables a reader gives, or a row that says why not."""
    try:
        return read()
    except Exception as e:
        return [macs.table(error=routing.quiet_error(e))]


def neighbours_of(dev):
    """The Layer 2 rows alone (see discover)."""
    return discover(dev)[0]


def _port_state(client):
    """{short port name: (up, 'speed')} from the interface table, for the link state beside each neighbour."""
    names = {i: snmp.text_of(x) for i, x in client.try_column(snmp.NAMES["ifDescr"]).items()}
    alias = {i: snmp.text_of(x) for i, x in client.try_column(snmp.NAMES["ifName"]).items()}
    oper = {i: snmp.text_of(x) for i, x in client.try_column(snmp.NAMES["ifOperStatus"]).items()}
    high = {i: snmp.number_of(x, 0.0) * 1e6 for i, x in client.try_column(snmp.NAMES["ifHighSpeed"]).items()}
    low = {i: snmp.number_of(x, 0.0) for i, x in client.try_column(snmp.NAMES["ifSpeed"]).items()}
    out = {}
    for i in set(names) | set(alias):
        up = {"1": True, "up": True, "2": False, "down": False}.get((oper.get(i) or "").lower())
        bps = high.get(i) or low.get(i) or 0.0
        speed = f"{bps / 1e9:g} Gbps" if bps >= 1e9 else f"{bps / 1e6:g} Mbps" if bps >= 1e6 else ""
        for n in (names.get(i), alias.get(i)):
            if n:
                out[short_port(n)] = (up, speed)
    return out


# ---------------------------------------------------------------- SSH and API sources
@contextmanager
def _session(dev):
    """An SSH session to a device: (its platform, send(command) -> what it answers)."""
    from drivers import DRIVERS
    cls = DRIVERS[dev["vendor"]]
    plat = dev.get("platform") or cls.DEFAULT_PLATFORM
    opts = db.runtime_options()
    drv = cls(dev, {}, opts)
    drv.plat = plat
    with drv.connect() as c:
        try:
            c.enable()
        except Exception:
            quiet.ignored()
        wait = max(60, int(opts.get("ssh_timeout", 20)) * 3)
        yield plat, lambda cmd: c.send_command(cmd, read_timeout=wait)


def _cli_rows(dev, tables=False):
    rows, l3, members = [], [], {}
    with _session(dev) as (plat, send):
        for cmd in CLI.get(plat, ()):
            said = send(cmd)
            rows += parse(plat, cmd, said)
            if plat == "juniper_junos":
                members = junos_members(said)
        if (rows or tables) and plat in CHANNELS:                           # which of the local ports are members of a Port-Channel
            try:
                members = channel_members(clichecks.etherchannels(send(CHANNELS[plat])))
            except Exception:                                   # a device without Port-Channels, or one that refuses the command
                members = {}
                quiet.ignored()
            for r in rows:
                r["local_channel"] = members.get(short_port(r["local_port"]), "")
        for protocol, cmd in L3_CLI.get(plat, ()):
            try:
                l3 += parse_l3(protocol, send(cmd))
            except Exception:                                   # a protocol the device does not run: its command errors or answers nothing
                quiet.ignored()
        l3 += _read(lambda: routing.from_cli(plat, send)) + vlans.from_cli(plat, send, members)
        l3 += _guests(dev.get("key") or dev["name"], lambda: wificlients.from_cli(plat, send, dev.get("key") or dev["name"]))
        if tables:
            l3 += macs.from_cli(plat, send, members)
    return rows, l3


def _api_rows(dev, tables=False):
    import requests
    from core import proxy, redirects, tlsverify
    opts = db.runtime_options()
    kw = dict(verify=tlsverify.verify(dev), timeout=opts["http_timeout"], hooks=redirects.STAY, **proxy.requests_kwargs(dev))
    base = f"https://{dev['host']}:{dev.get('port') or 443}"
    token = profiles.secret(dev) or ""
    if dev["vendor"] == "fortinet":
        hdr = {"Authorization": f"Bearer {token}"}
        r = requests.get(f"{base}/api/v2/monitor/network/lldp/neighbors", headers=hdr, **kw)
        r.raise_for_status()
        l3 = []
        for protocol, path in (("BGP", "router/bgp/neighbors"), ("OSPF", "router/ospf/neighbors")):
            try:
                a = requests.get(f"{base}/api/v2/monitor/{path}", headers=hdr, **kw)
                if a.status_code == 200:
                    l3 += parse_fortinet_l3(protocol, a.json())
            except Exception:
                quiet.ignored()

        def forti(path):
            a = requests.get(f"{base}/api/v2/monitor/{path}", headers=hdr, **kw)
            a.raise_for_status()
            return a.json()
        l3 += _read(lambda: routing.fortinet_networks(forti("system/interface?include_vlan=true"))) + _read(lambda: routing.fortinet_routes(forti("router/ipv4")))
        l3 += _tables(lambda: macs.fortinet(forti("network/arp"))) if tables else []
        l3 += _vlans(lambda: _firewall_vlans("fortinet", _firewall(dev)))
        l3 += _guests(dev.get("key") or dev["name"], lambda: wificlients.fortinet(forti("wifi/client")))
        return parse_fortinet(r.json()), l3
    hdr = {"X-PAN-KEY": token}
    r = requests.get(f"{base}/api/", params={"type": "op", "cmd": "<show><lldp><neighbors>all</neighbors></lldp></show>"}, headers=hdr, **kw)
    r.raise_for_status()
    l3 = []
    for protocol, cmd in (("BGP", "<show><routing><protocol><bgp><peer></peer></bgp></protocol></routing></show>"),
                          ("OSPF", "<show><routing><protocol><ospf><neighbor></neighbor></ospf></protocol></routing></show>")):
        try:
            a = requests.get(f"{base}/api/", params={"type": "op", "cmd": cmd}, headers=hdr, **kw)
            if a.status_code == 200:
                l3 += parse_panos_l3(protocol, a.text)
        except Exception:
            quiet.ignored()

    def panos(cmd):
        a = requests.get(f"{base}/api/", params={"type": "op", "cmd": cmd}, headers=hdr, **kw)
        a.raise_for_status()
        return a.text
    l3 += _read(lambda: routing.panos_networks(panos("<show><interface>logical</interface></show>")))
    l3 += _read(lambda: routing.panos_routes(panos("<show><routing><route></route></routing></show>")))
    l3 += _tables(lambda: macs.panos(panos("<show><arp><entry name='all'/></arp></show>"))) if tables else []
    l3 += _vlans(lambda: _firewall_vlans("paloalto", _firewall(dev)))
    return parse_panos(r.text), l3


@contextmanager
def unifi_console(dev):
    """A console on the network, signed in with its login or the Network API key: (ask a path, get the data of a path under api/, the sites
    that the entry covers). The device list is /proxy/network/api/s/<site>/stat/device. shortcut: the key is sent to that same list, which a console may refuse it (the error says so);
    read the Integration API's uplinks then, when someone needs the map from a key alone."""
    import requests
    from core import proxy, redirects, tlsverify
    base = f"https://{dev['host']}" + (f":{dev['port']}" if dev.get("port") else "")
    timeout = db.runtime_options()["http_timeout"]
    by_key = dev["vendor"] == "unifi_network"
    s = requests.Session()
    s.hooks["response"].append(redirects.stay)
    verify = tlsverify.verify(dev)             # requests lets REQUESTS_CA_BUNDLE (core/trust.py sets it) override a session's verify=False, so each call carries the flag itself
    s.proxies.update(proxy.requests_kwargs(dev).get("proxies", {}))
    if by_key:
        s.headers["X-API-KEY"] = profiles.secret(dev) or ""
    else:
        from drivers.unifi import sign_in
        sign_in(s, base, dev.get("username"), profiles.secret(dev), timeout, verify)

    def ask(path):
        r = s.get(f"{base}/proxy/network/{path}", timeout=timeout, verify=verify)
        if by_key and r.status_code in (401, 403):
            raise ValueError(f"this API key may not read {path.split('/', 1)[1]} (HTTP {r.status_code})")
        r.raise_for_status()
        return r.json()

    get = lambda path: ask(f"api/{path}")["data"]

    try:
        want = (dev.get("site") or "default").strip().lower()
        sites = get("self/sites")
        match = [x for x in sites if want in ("*", "all") or want in (str(x.get("name", "")).lower(), str(x.get("desc", "")).lower())]
        if not match:
            avail = ", ".join(f"{x.get('desc')} ({x.get('name')})" for x in sites) or "none visible"
            raise ValueError(f"site '{want}' not found; this {'key' if by_key else 'account'} can see: {avail}")
        yield ask, get, [x["name"] for x in match]
    finally:
        if not by_key:
            try:
                s.post(f"{base}/api/auth/logout", timeout=min(5, timeout), verify=verify)
            except requests.RequestException:
                quiet.ignored()


def _once(read):
    """What a reader gives, read when it is first asked for."""
    got = []

    def ask():
        if not got:
            got.append(read())
        return got[0]
    return ask


def _unifi_rows(dev, tables=False):
    """(every managed device's LLDP neighbours, the gateway's networks and routes) from a console on the network."""
    key, rows, l3 = dev.get("key") or dev["name"], [], []
    with unifi_console(dev) as (ask, get, sites):
        for site in sites:
            devices = get(f"s/{site}/stat/device")
            rows += parse_unifi(devices, key, dev.get("host") or "")
            routers = unifi_routers(devices, key, dev.get("host") or "")
            if routers:
                l3 += _read(lambda: routing.unifi(get, lambda path: ask(f"v2/api/{path}"), site, routers))
            networks, clients = _once(lambda: get(f"s/{site}/rest/networkconf")), _once(lambda: get(f"s/{site}/stat/sta"))
            l3 += _vlans(lambda: vlans.unifi(devices, networks(), get(f"s/{site}/rest/portconf"), key, dev.get("host") or ""))
            l3 += _guests(key, lambda: wificlients.unifi(devices, clients(), networks(), key, dev.get("host") or ""))
            if tables:
                l3 += _tables(lambda: macs.unifi(devices, clients(), key, dev.get("host") or ""))
    return rows, [{"device": key, **r} for r in l3]


_UNIFI_CAPS = {"uap": "wlan", "usw": "bridge", "ugw": "router", "udm": "router", "uxg": "router"}      # what a device type is, for its tile


def unifi_routers(devices, entry, host=""):
    """{a device's MAC address: its name on the map}, the gateway first under '' with its own entry, for a console that has a gateway."""
    from drivers.unifi import own_device
    devices = [d for d in devices or [] if isinstance(d, dict)]
    me = own_device(devices, host)
    name = lambda d: entry if d is me else _pick(d, "name", "hostname", "mac")
    gateway = next((d for d in devices if str(d.get("type") or "").lower() in ("ugw", "udm", "uxg")), None)
    return {"": (name(gateway), gateway), **{str(d.get("mac") or "").lower(): name(d) for d in devices}} if gateway else {}


def parse_unifi(devices, entry, host=""):
    """A UniFi console's device list as neighbour rows: one per line of each device's lldp_table (the neighbour's chassis MAC and port,
    on a local port). A neighbour that is another of the console's devices is named as the console names it, with the port that device
    itself lists for the cable, so both ends agree; any other is the name it announced, else its MAC. `entry`: the inventory key of the
    console's entry, which stands for the device at `host`, else the only gateway (as in the Inventory)."""
    from drivers.unifi import own_device
    devices = [d for d in devices or [] if isinstance(d, dict)]
    kind = lambda d: str(d.get("type") or "").lower()
    me = own_device(devices, host)
    mac = lambda d: str(d.get("mac") or "").lower()
    name = lambda d: entry if d is me else _pick(d, "name", "hostname", "mac")
    table = lambda d: [n for n in d.get("lldp_table") or [] if isinstance(n, dict)]
    chassis = lambda n: str(n.get("chassis_id") or "").lower()
    port = lambda n: _pick(n, "local_port_name") or (f"Port {n['local_port_idx']}" if n.get("local_port_idx") is not None else "")
    by_mac = {mac(d): d for d in devices if mac(d)}
    for d in devices:                                          # a device announces itself with any of its addresses: a port's, a radio's, a network's
        for table_, field in (("ethernet_table", "mac"), ("port_table", "mac"), ("network_table", "mac"), ("vap_table", "bssid")):
            for x in d.get(table_) or []:
                if isinstance(x, dict) and x.get(field):
                    by_mac.setdefault(str(x[field]).lower(), d)
    ours = lambda n, d: by_mac.get(chassis(n)) is d

    def wireless(d, n, other):
        """A mesh link: the line says it has no cable, or it is the uplink that one of the two devices says is wireless."""
        up = lambda x, to: (x.get("uplink") or {}).get("type") == "wireless" and by_mac.get(str(x["uplink"].get("uplink_mac") or "").lower()) is to
        return n.get("is_wired") is False or bool(other) and (up(d, other) or up(other, d))

    def far_port(d, n, other):
        """The port `other` lists for this cable. Several cables between the two: the one whose line names this port; else what was announced."""
        back = [x for x in table(other) if ours(x, d)]
        if len(back) > 1:
            back = [x for x in back if _pick(x, "port_id").lower() in (port(n).lower(), str(n.get("local_port_idx")))]
        return port(back[0]) if len(back) == 1 and port(back[0]) else _pick(n, "port_id", "port_descr")

    rows = []
    for d in devices:
        ports = {p.get("port_idx"): p for p in d.get("port_table") or [] if isinstance(p, dict)}
        for n in table(d):
            other, p = by_mac.get(chassis(n)), ports.get(n.get("local_port_idx")) or {}
            if other is d:
                continue
            air = wireless(d, n, other)
            far = far_port(d, n, other) if other else _pick(n, "port_id", "port_descr")
            mbps = p.get("speed") if isinstance(p.get("speed"), (int, float)) else 0
            cable = lambda p: "" if air and _MAC.match(p) else p            # over the air an end is a radio's address, which is no port
            rows.append({"device": name(d), "protocol": "LLDP", "local_port": cable(port(n)), "local_chassis": mac(d), "remote_chassis": chassis(n),
                         "local_up": p.get("up") if isinstance(p.get("up"), bool) else None,
                         "local_speed": f"{mbps / 1000:g} Gbps" if mbps >= 1000 else f"{mbps:g} Mbps" if mbps else "",
                         "local_desc": _pick(d, "model"), "local_caps": _UNIFI_CAPS.get(kind(d), ""),
                         "remote_name": name(other) if other else _pick(n, "chassis_name", "system_name", "chassis_id"),
                         "remote_port": cable(far), "wireless": air,
                         "remote_desc": (_pick(other, "model") if other else _pick(n, "chassis_descr", "system_descr"))[:120],
                         "remote_caps": _UNIFI_CAPS.get(kind(other), "") if other else "", "remote_addr": _pick(other, "ip") if other else ""})
    return [r for r in rows if r["device"] and (r["local_port"] or r["wireless"]) and (r["remote_name"] or r["remote_port"])]


def _pick(d, *keys):
    for k in keys:
        if d.get(k) not in (None, ""):
            return str(d[k])
    return ""


def parse_fortinet(body):
    """FortiOS /api/v2/monitor/network/lldp/neighbors: one row per neighbour. shortcut: the field names are the 7.x ones
    (port / system_name / port_id); widen _pick when a FortiGate answers with others."""
    rows = []
    for n in (body.get("results") if isinstance(body, dict) else body) or []:
        if not isinstance(n, dict):
            continue
        rows.append({"protocol": "LLDP", "local_port": _pick(n, "port", "name", "local_port", "interface"),
                     "remote_name": _pick(n, "system_name", "system-name", "sysname", "hostname"), "remote_port": _pick(n, "port_id", "port-id", "portid"),
                     "remote_desc": _pick(n, "system_description", "system-description")[:120], "remote_addr": _pick(n, "mgmt_address", "management_address", "ip", "address")})
    return [r for r in rows if r["local_port"] and (r["remote_name"] or r["remote_port"])]


def parse_panos(text):
    """PAN-OS `show lldp neighbors all` as XML: an entry per local port, its neighbours under it."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    rows = []
    for port in root.iter("entry"):
        local = port.get("name") or ""
        if not local or port.find("neighbors") is None:
            continue
        for n in port.find("neighbors").findall("entry"):
            rows.append({"protocol": "LLDP", "local_port": local, "remote_name": (n.findtext("system-name") or "").strip(),
                         "remote_port": (n.findtext("port-id") or "").strip(), "remote_desc": (n.findtext("system-description") or "").strip()[:120],
                         "remote_addr": (n.findtext("management-address") or "").strip()})
    return [r for r in rows if r["remote_name"] or r["remote_port"]]


# ---------------------------------------------------------------- CLI parsers
_LOCAL = re.compile(r"^\s*(?:Local Intf|Local Interface|Local Port id|Local Port|Port)\s*:\s*(\S+)", re.I)
_CDP_IF = re.compile(r"^\s*Interface:\s*(\S+?),\s*Port ID \(outgoing port\):\s*(\S+)", re.I)
_ARISTA_IF = re.compile(r"^\s*Interface\s+(\S+)\s+detected\s+\d+\s+LLDP", re.I)
_NAME = re.compile(r"^\s*-?\s*(?:Device ID|System Name|SysName|System-Name)\s*:\s*\"?([^\"]*?)\"?\s*$", re.I)
_RPORT = re.compile(r"^\s*-?\s*(?:Port id|Port ID|PortId)(?:\s*\(type [^)]*\))?\s*:\s*\"?([^\"]*?)\"?\s*$", re.I)
_ADDR = re.compile(r"^\s*-?\s*(?:IP(?:v4)? address|IP|Management Address(?:es)?|Address)\s*:\s*(\d+\.\d+\.\d+\.\d+)", re.I)
_ARISTA_NB = re.compile(r"^\s*Neighbor\s+\S+/", re.I)          # a second neighbour on the same Arista port
_DESC = re.compile(r"^\s*-?\s*(?:Platform|System Description)\s*:\s*(.+?)\s*,?\s*$", re.I)
_NATIVE = re.compile(r"^\s*Native VLAN(?: ID)?\s*:\s*(\d+)", re.I)      # CDP: the VLAN that the neighbour has untagged on its port
_JUNOS_ROW = re.compile(r"^(\S+)\s+(\S+)\s+(\S+)\s+(.+?)\s+(\S+)\s*$")
_MT_PAIR = re.compile(r'(\S+?)=("[^"]*"|\S+)')


def parse(platform, command, text):
    """The neighbour rows one show command's output holds."""
    if platform == "juniper_junos":
        return parse_junos(text)
    if platform == "mikrotik_routeros":
        return parse_mikrotik(text)
    return parse_blocks(text, "CDP" if "cdp" in command else "LLDP")


def _blank(protocol):
    return {"protocol": protocol, "local_port": "", "remote_name": "", "remote_port": "", "remote_desc": "", "remote_addr": ""}


def parse_blocks(text, protocol):
    """Cisco, Arista and HPE 'detail' output: a block per neighbour with 'Key: value' lines. A block starts at the line that
    names the local port (or, CDP, at the Device ID before it) and ends at the next one or a ---- rule."""
    rows, cur = [], None

    def flush():
        if cur and cur["local_port"] and (cur["remote_name"] or cur["remote_port"]):
            rows.append(cur)

    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if re.match(r"^\s*-{5,}\s*$", line):
            flush()
            cur = None
            continue
        m = _CDP_IF.match(line)
        if m:                                                   # CDP: both ports on one line, after the Device ID
            if cur is None or cur["local_port"]:
                flush()
                cur = _blank(protocol)
            cur["local_port"], cur["remote_port"] = m.group(1), m.group(2)
            continue
        m = _LOCAL.match(line) or _ARISTA_IF.match(line)
        if m:                                                   # the local port: opens a block, or completes one that began with the remote side (NX-OS)
            if cur is None or cur["local_port"]:
                flush()
                cur = _blank(protocol)
            cur["local_port"] = m.group(1)
            continue
        if _ARISTA_NB.match(line) and cur and cur["remote_name"]:
            local = cur["local_port"]
            flush()
            cur = _blank(protocol)
            cur["local_port"] = local
            continue
        m = _NAME.match(line)
        if m and cur is not None and cur["remote_name"]:       # a second Device ID / System Name: the next neighbour
            flush()
            cur = _blank(protocol)
        for rx, key in ((_NAME, "remote_name"), (_RPORT, "remote_port"), (_ADDR, "remote_addr"), (_DESC, "remote_desc"), (_NATIVE, "remote_native")):
            m = rx.match(line)
            if m:
                if cur is None:
                    cur = _blank(protocol)
                if not cur.get(key):
                    cur[key] = m.group(1).strip()[:120]
                break
    flush()
    return rows


def parse_junos(text):
    """`show lldp neighbors`: Local Interface, Parent Interface, Chassis Id, Port info, System Name."""
    rows, started = [], False
    for line in (text or "").splitlines():
        if re.match(r"^\s*Local Interface\s+", line, re.I):
            started = True
            continue
        m = _JUNOS_ROW.match(line.strip()) if started else None
        if m:
            rows.append({"protocol": "LLDP", "local_port": m.group(1), "remote_name": m.group(5), "remote_port": m.group(4).strip(),
                         "remote_desc": "", "remote_addr": ""})
    return rows


def junos_members(text):
    """{port: the aggregated interface it is in} from the same table's Parent Interface."""
    rows = (_JUNOS_ROW.match(line.strip()) for line in (text or "").splitlines())
    return {re.sub(r"\.\d+$", "", m.group(1)): re.sub(r"\.\d+$", "", m.group(2)) for m in rows if m and re.match(r"^ae\d", m.group(2))}


def parse_mikrotik(text):
    """`/ip neighbor print detail`: an entry per neighbour, 'key=value' pairs over one or more lines, a blank line between entries."""
    rows = []
    for chunk in re.split(r"\n\s*\n", (text or "").strip()):
        pairs = {k: v.strip('"') for k, v in _MT_PAIR.findall(chunk.replace("\n", " "))}
        if not pairs.get("interface"):
            continue
        by = pairs.get("discovered-by", "").lower()
        rows.append({"protocol": "CDP" if "cdp" in by and "lldp" not in by else "LLDP",
                     "local_port": pairs["interface"].split(",")[0], "remote_name": pairs.get("identity", ""), "remote_port": pairs.get("interface-name", ""),
                     "remote_desc": (pairs.get("platform", "") + " " + pairs.get("board", "")).strip()[:120], "remote_addr": pairs.get("address", "")})
    return [r for r in rows if r["remote_name"] or r["remote_port"]]


# ---------------------------------------------------------------- asking many
def _named(dev):
    """A device's Host in small letters when it is a name that this computer looks up itself: not an address, and not behind a jump host."""
    host = (dev.get("host") or "").strip().lower()
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        return "" if jump.spec(dev) else host


def look_up(devs):
    """Keep the addresses of the devices that are in the inventory by a name, for host_addresses(): the network tells of addresses only. DNS
    can take seconds, so this is for a discovery's thread. A name that has no answer now keeps the one it had."""
    names, had = sorted({n for d in devs if (n := _named(d))}), db.get_setting("topology_addresses") or {}

    def ask(name):
        try:
            return socket.gethostbyname(name)
        except (OSError, UnicodeError):
            return had.get(name, "")
    with ThreadPoolExecutor(max_workers=16) as pool:
        now = {n: a for n, a in zip(names, pool.map(ask, names)) if a}
    if now != had:
        db.set_setting("topology_addresses", now)


def host_addresses(devs):
    """[(a device's address, its key)] of those that have a Host: that, or for a name the address that it stood for at the last discovery."""
    known = db.get_setting("topology_addresses") or {}
    return [(known.get(_named(d)) or d["host"].strip(), d["key"]) for d in devs if (d.get("host") or "").strip()]


def collect(devices, workers=6, on_done=None, tables=None):
    """Ask each device for its neighbours. Returns (Layer 2 rows, Layer 3 rows, errors) where errors is {device: message}. A row's
    'from' is the inventory device that gave it (a console gives rows of the devices it manages). With "Devices by MAC address" ticked the
    switches' address tables are read too, and what they say is among the Layer 3 rows (core/macs.py). tables: whether it is, for a
    caller whose person can tick it, or pick another organization, before this thread has looked."""
    rows, l3, errors, tables = [], [], {}, bool(db.get_setting("topology_macs")) if tables is None else tables
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        def one(d):
            with db.within(d.get("org")):                  # its SNMP settings and passwords are in its own organization
                return discover(d, True) if tables else discover(d)
        futs = {pool.submit(one, d): d.get("key") or d["name"] for d in devices}
        for f in as_completed(futs):
            name = futs[f]
            try:
                a, b = f.result()
                rows.extend({**r, "from": name} for r in a)
                l3.extend({**r, "from": name} for r in b)
            except Exception as e:
                errors[name] = str(e)
            if on_done:
                on_done(name)
    look_up(db.list_devices())
    found = [r for r in l3 if r.get("kind") == "table"]
    if tables:                                                 # one that has no such table was asked too: the page then knows that these were read
        found += [{**macs.table(), "device": n, "from": n} for n in futs.values() if n not in errors and not any(r["from"] == n for r in found)]
    if found:
        give = {r["device"]: r["from"] for r in found}
        guests.fill(l3, found)
        away = [r for r in last()["l3"] if r.get("kind") == "guests" and (r.get("from") or r["device"]) in errors]      # a host that did not answer has its machines still
        l3 = [r for r in l3 if r.get("kind") != "table"] + [{**r, "from": give[r["device"]]} for r in macs.place(rows, found, l3 + away)]
    for r in rows:                                             # looked up here, off the window's thread: the full list of makers is 6 MB
        if _MAC.match(r.get("remote_name") or ""):
            r["remote_maker"] = oui.maker(r["remote_name"]) or (oui.maker(r["remote_port"]) if _MAC.match(r.get("remote_port") or "") else "")
    return rows, l3, errors


_SERIAL = re.compile(r"^([^()]+)\([A-Za-z0-9]+\)$")                # a Nexus announces itself over CDP as name(serial number)
_ADDRESS = re.compile(r"^(?:\d+\.\d+\.\d+\.\d+|[0-9a-f]*:[0-9a-f:.]+)$")      # an IP or MAC address is a name whole: its dots part nothing


def _key(name):
    """A device's name as it is compared: lower case, without a serial number in brackets or a last dot."""
    s = (name or "").strip()
    m = _SERIAL.match(s)
    return (m.group(1) if m else s).strip().lower().rstrip(".")


def _short(key):
    return key if _ADDRESS.match(key) else key.split(".")[0]


class Names:
    """Which device a neighbour's name means. Names are the same when they are equal, or when one lacks the domain the other has and no
    second device fits, or when the address is the same too: 'core.nyc' and 'core.bos' are two devices, and a bare 'core' is one of them
    only when its address says which."""

    def __init__(self, devices=()):
        at = {k: a for a, k in host_addresses(devices)}
        self.by = {}                                           # short name -> [(whole name, what it stands for, its address, its organization)]
        for d in devices:
            org = db.split_key(d["key"])[1]
            for name in {_key(d["name"]), _key(d["key"])}:
                self.add(name, d["key"], at.get(d["key"], ""), org)

    def add(self, name, value, addr="", org=None):
        k = _key(name)
        self.by.setdefault(_short(k), []).append((k, value, addr, org))

    def find(self, name, addr="", org=None):
        """What `name` stands for, or None. `org`: the organization of the device that said it, whose own devices come first."""
        k = _key(name)
        near = self.by.get(_short(k), ())
        for fits in ([e for e in near if e[0] == k], [e for e in near if "." not in e[0] or "." not in k], [e for e in near if addr and e[2] == addr]):
            for keep in (lambda e: True, lambda e: e[3] == org, lambda e: addr and e[2] == addr):
                values = {e[1] for e in fits if keep(e)}
                if len(values) == 1:
                    return values.pop()
        return None


_IF_WORDS = (("tengigabitethernet", "te"), ("twentyfivegige", "twe"), ("fortygigabitethernet", "fo"),
             ("hundredgige", "hu"), ("gigabitethernet", "gi"), ("fastethernet", "fa"), ("port-channel", "po"),
             ("ethernet", "eth"), ("management", "mgmt"))


def short_port(name):
    """'GigabitEthernet1/0/1' and 'Gi1/0/1' are the same port: compare them in one short form."""
    s = (name or "").strip().lower().replace(" ", "")
    for long, short in _IF_WORDS:
        if s.startswith(long):
            return short + s[len(long):]
    return s


def channel_members(channels):
    """{short port name: channel} from clichecks.etherchannels: 'gi1/0/1' -> 'Po1'."""
    out = {}
    for chan, _flags, members in channels or ():
        for port, _f in members:
            out[short_port(port)] = chan
    return out


def _same_end(a, b):
    """The same of a device's ports in two readings, each {its names}; or one of the two not known."""
    return not a or not b or bool(a & b)


def _names(*names):
    return {short_port(n) for n in names if n}


def _same_port(a, b):
    """Two readings of one end of a cable: the same port, or one of them not known."""
    return not a or not b or short_port(a) == short_port(b)


def one_box(rows):
    """{address: what its tile goes by}. For a device that said its own address (over LLDP it sends no neighbour more than that), the device.
    For a neighbour that sent an address and no name: the device in the inventory at the address it says it is managed at. And for a box that
    announces itself with several addresses, one of them: neighbours known only by a MAC address, heard on the same port and naming the same
    port of their own."""
    heard, own, at, hosts = {}, {}, {}, {}
    for addr, key in host_addresses(db.list_devices()):
        hosts.setdefault((addr, db.split_key(key)[1]), set()).add(key)
    for r in rows:
        name, port = (r.get("remote_name") or "").lower(), (r.get("remote_port") or "").lower()
        if _MAC.match(name) and _MAC.match(port):
            heard.setdefault((r["device"], r["local_port"], port), set()).add(name)
        if r.get("local_chassis"):
            own.setdefault(r["local_chassis"].lower(), set()).add(r["device"])
        if name and name == (r.get("remote_chassis") or "").lower() and r.get("remote_addr"):
            at.setdefault(name, set()).update(hosts.get((r["remote_addr"], db.split_key(r["device"])[1]), ()))
    out = {name: min(names) for names in heard.values() if len(names) > 1 for name in names}
    for known in (at, own):                                      # an address that two devices call their own (one was copied from the other) names neither
        out.update({name: next(iter(who)) for name, who in known.items() if len(who) == 1})
    return out


def build_graph(rows, boxes=None):
    """Turn neighbour rows into (nodes, links). A node is an inventory device or an outside neighbour; a link is
    one cable: the same cable reported from both ends is merged. `boxes`: see one_box, for discoveries that are compared: of all their
    rows. nodes: {id: {'inventory': bool, 'addr': str, 'names': what it was called, 'maker': who made a neighbour that gave only a MAC
    address}}, links: [{'a','b','a_port','b_port','a_channel','b_channel','protocols','rows' (indexes into rows),'down','speed','change',
    'kept','both','unasked','oneway','wireless','a_desc','b_desc' (the ports' descriptions),'a_names','b_names' (every name its port goes by),'a_said','b_said' (the native VLAN that the device at that end announced over CDP)}]; a link seen from one end is 'unasked' when Toner has no way to ask the other, else 'oneway'; a_channel / b_channel name the Port-Channel the port at that end belongs to, where the device reported one; 'kept' is the
    time of the discovery the link is from, when no device answered for it since (see keep_unanswered)."""
    devs = db.list_devices()
    keys, inv, others = {d["key"] for d in devs}, Names(devs), Names()
    nodes, links, between = {}, [], {}
    boxes = one_box(rows) if boxes is None else boxes

    def node(name, addr="", org=None):
        canon = name if name in keys else inv.find(name, addr, org) or others.find(name, addr)
        if canon is None:
            canon = name
            others.add(name, canon, addr)
        n = nodes.setdefault(canon, {"inventory": canon in keys, "addr": addr, "names": set()})
        n["names"].add(_key(name))
        if addr and not n["addr"]:
            n["addr"] = addr
        return canon

    called = {}                                                 # {what a device calls itself: the devices that do, by the address sent with the name}
    for r in rows:
        if boxes.get((r.get("remote_chassis") or "").lower()):
            called.setdefault((r["remote_name"] or "").lower(), set()).add(boxes[r["remote_chassis"].lower()])

    def far(said, r):
        """The neighbour's tile: by its name, unless only the address it sent says which of the devices it is."""
        addr, org = r.get("remote_addr", ""), db.split_key(r["device"])[1]
        if said.lower() in boxes:
            said = boxes[said.lower()]
        elif said not in keys and not inv.find(said, addr, org):
            who = called.get(said.lower(), ())
            said = boxes.get((r.get("remote_chassis") or "").lower()) or (next(iter(who)) if len(who) == 1 else said)
        return node(said, addr, org)

    for i, r in enumerate(rows):
        a = node(r["device"])
        said = r["remote_name"] or r.get("remote_addr") or "?"
        b = far(said, r)
        nodes[b]["names"].add(_key(said))
        if r.get("remote_maker"):
            nodes[b]["maker"] = r["remote_maker"]
        if a == b:
            continue
        ap, bp = r["local_port"], r["remote_port"]
        down, speed = r.get("local_up") is False, r.get("local_speed") or ""
        mine, its = _names(ap, r.get("local_port_id")), _names(bp, r.get("remote_port_id"))
        near = between.setdefault(frozenset((a, b)), [])
        found = next((l for l in near if all(_same_end(l["a_names" if l["a"] == n else "b_names"], x) for n, x in ((a, mine), (b, its)))), None)
        if found:
            found["protocols"].add(r["protocol"])
            found["rows"].append(i)
            found["down"] = found["down"] or down
            found["speed"] = found["speed"] or speed
            found["wireless"] = found["wireless"] or bool(r.get("wireless"))
            x, y = ("a", "b") if found["a"] == a else ("b", "a")
            if ap and not _same_port(ap, found[f"{x}_port"]) or not found[f"{x}_port"]:      # a device knows its own port best
                found[f"{x}_port"] = ap
            found[f"{y}_port"] = found[f"{y}_port"] or bp
            found[f"{x}_names"] |= mine
            found[f"{y}_names"] |= its
            found[f"{x}_desc"] = r.get("local_port_desc") or found[f"{x}_desc"]
            found[f"{y}_desc"] = found[f"{y}_desc"] or r.get("remote_port_desc") or ""
            found[f"{y}_said"] = found[f"{y}_said"] or r.get("remote_native") or ""
            found[f"{x}_channel"] = found[f"{x}_channel"] or r.get("local_channel") or ""
        else:
            links.append({"a": a, "b": b, "a_port": ap, "b_port": bp, "a_channel": r.get("local_channel") or "", "b_channel": "",
                          "protocols": {r["protocol"]}, "rows": [i], "down": down, "speed": speed, "change": "",
                          "wireless": bool(r.get("wireless")), "a_names": mine, "b_names": its,
                          "a_desc": r.get("local_port_desc") or "", "b_desc": r.get("remote_port_desc") or "",
                          "a_said": "", "b_said": r.get("remote_native") or ""})
            near.append(links[-1])
    tells = {d["key"] for d in devices(hosts=False)} | {inv.find(r["device"]) or r["device"] for r in rows}
    for l in links:
        l["both"] = len({rows[i]["device"] for i in l["rows"]}) >= 2        # seen from both ends, or from one device only
        l["unasked"] = not l["both"] and not (l["a"] in tells and l["b"] in tells)
        l["oneway"] = not l["both"] and not l["unasked"] and not l["wireless"] and not all(rows[i].get("by_guest") for i in l["rows"])      # an access point does not always list those that joined it; a host whose machine was heard (guests.on_host) said nothing itself
        l["kept"] = _kept(rows, l)
    return nodes, links


def _kept(rows, link):
    """The time a link's rows are from when every one of them is kept from an earlier discovery, else ''."""
    times = [rows[i].get("kept") or "" for i in link["rows"]]
    return max(times) if all(times) else ""


def link_key(l):
    return tuple(sorted(((l["a"], short_port(l["a_port"])), (l["b"], short_port(l["b_port"])))))


_MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.I)


def same_link(x, y):
    """The same cable in two discoveries, though an end reads differently: its port was not known in one of them, or is a radio's address
    in both (a wireless uplink is on whichever radio it joined last), or was known by its description before."""
    if {x["a"], x["b"]} != {y["a"], y["b"]}:
        return False

    def end(s, t):
        p, q = x[f"{s}_port"], y[f"{t}_port"]
        return (_same_end(x.get(f"{s}_names") or _names(p), y.get(f"{t}_names") or _names(q)) or bool(_MAC.match(p) and _MAC.match(q))
                or short_port(p) == short_port(y.get(f"{t}_desc")) or short_port(q) == short_port(x.get(f"{s}_desc")))
    return end("a", "a") and end("b", "b") if x["a"] == y["a"] else end("a", "b") and end("b", "a")


def mark_changes(nodes, links, prev_links):
    """Compare with the discovery before: a link not seen then is 'new'; one seen then and not now is added as 'gone'
    (its nodes too, when they went with it). Returns (nodes, links) with 'change' set on every link."""
    now, before = {link_key(l): l for l in links}, {link_key(l): l for l in prev_links}
    lost = {k: l for k, l in before.items() if k not in now}
    for k, l in now.items():
        was = k if k in before else next((o for o, x in lost.items() if same_link(l, x)), None)
        lost.pop(was, None)
        l["change"] = "new" if was is None else ""
    for l in lost.values():
        links.append({**l, "protocols": set(), "rows": [], "down": False, "speed": "", "change": "gone", "both": False, "kept": ""})
        for n in (l["a"], l["b"]):
            nodes.setdefault(n, {"inventory": False, "addr": ""})
    return nodes, links


# ---------------------------------------------------------------- the discovery kept per organization
def keep_unanswered(rows, l3, answered):
    """(Layer 2 rows, Layer 3 rows) of a discovery, with the last known rows of every device that was not asked or did not answer added,
    each marked 'kept': the time they are from. `answered`: the keys of the devices that did. Silence is not a change: only a device that
    answers can say a link is gone, so a kept row is dropped when the device at the link's other end reported it before and now does not."""
    k = last()
    answered, askable = set(answered), {d["key"] for d in devices()}
    source = lambda r: r.get("from") or r["device"]              # rows kept by an older Toner name no source: a console's own are let go
    silent = lambda r: source(r) in askable and source(r) not in answered
    old = [r for r in k["rows"] if silent(r)]
    if old:
        now = build_graph(rows)[1]
        for l in build_graph(k["rows"])[1]:
            mine = [k["rows"][i] for i in l["rows"]]
            if any(source(r) in answered for r in mine) and not any(same_link(l, x) for x in now):
                old = [r for r in old if not any(r is m for m in mine)]
    stamp = lambda r: {**r, "kept": r.get("kept") or k["at"]}
    return list(rows) + [stamp(r) for r in old], list(l3) + [stamp(r) for r in k["l3"] if silent(r)]


def remember(rows, l3=(), errors=None):
    """Keep this discovery as the latest, with why each device that failed did; the one before it becomes the previous one, for change
    marking. The history has it too, when it found something else than the one before."""
    last_ = db.get_setting("topology_last")
    now = {"at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "rows": rows, "l3": list(l3), "errors": dict(errors or {})}
    bare = lambda k: {**k, "l3": [r for r in k.get("l3") or [] if r.get("kind") not in ("macs", "vlans", "guests")]}       # who is on a port comes and goes: only the latest is kept
    db.set_setting("topology_prev", bare(last_) if isinstance(last_, dict) else None)
    db.set_setting("topology_last", now)
    kept = db.get_setting("topology_history") or []
    for k in ([bare(last_)] if not kept and isinstance(last_, dict) else []) + [bare(now)]:
        sig = _signature(k)
        if (k.get("rows") or k.get("l3")) and (not kept or kept[-1]["sig"] != sig):
            packed = base64.b64encode(zlib.compress(json.dumps({"rows": k.get("rows") or [], "l3": k.get("l3") or []}, default=list).encode())).decode()
            kept.append({"at": k.get("at") or "", "sig": sig, "data": packed})
    db.set_setting("topology_history", kept[-HISTORY:])


HISTORY = 20                                                      # discoveries that found something else are kept, this many


def _signature(k):
    """What a discovery found, whatever order it was read in and whatever state it was in."""
    l2 = sorted({(r["device"], r["local_port"], r["remote_name"], r["remote_port"]) for r in k.get("rows") or []})
    l3 = sorted({tuple(str(r.get(f) or "") for f in ("device", "kind", "protocol", "neighbor", "subnet", "name", "address", "dest", "via", "table", "used")) for r in k.get("l3") or []
                 if r.get("kind") != "note"})
    return hashlib.sha256(json.dumps([l2, l3]).encode()).hexdigest()[:16]


def history():
    """[(time, number)] of the discoveries kept, newest first; the newest is the latest one, or the last that found something else."""
    return [(k["at"], i) for i, k in enumerate(db.get_setting("topology_history") or [])][::-1]


def from_history(at):
    """(Layer 2 rows, Layer 3 rows) of the discovery kept from this time, or None."""
    k = next((k for k in db.get_setting("topology_history") or [] if k["at"] == at), None)
    try:
        data = json.loads(zlib.decompress(base64.b64decode(k["data"]))) if k else None
    except (ValueError, zlib.error):
        return None
    return (data["rows"], data["l3"]) if data else None


def last():
    """{'rows', 'l3', 'at', 'errors', 'prev_rows', 'prev_l3'} for this organization: the latest discovery and the one before it."""
    last_, prev = db.get_setting("topology_last"), db.get_setting("topology_prev")
    last_ = last_ if isinstance(last_, dict) else {}
    prev = prev if isinstance(prev, dict) else {}
    # Global's map once had every organization's devices on it ('edge-fw@@3'): it is Global's own now, whatever was kept
    own = lambda rows: [r for r in rows or [] if not any("@@" in str(r.get(k) or "") for k in ("device", "from"))]
    return {"rows": own(last_.get("rows")), "l3": own(last_.get("l3")), "at": last_.get("at") or "",
            "errors": {k: v for k, v in (last_.get("errors") or {}).items() if "@@" not in k},
            "prev_rows": own(prev.get("rows")), "prev_l3": own(prev.get("l3"))}


def _layer_setting(key, layer):
    p = db.get_setting(key)
    return (p.get(layer) if isinstance(p, dict) else None) or {}


def _set_layer_setting(key, layer, value):
    p = db.get_setting(key)
    p = dict(p) if isinstance(p, dict) else {}
    p[layer] = value
    db.set_setting(key, p if any(p.values()) else None)


def positions(layer="l2"):
    """{node: (x, y)} the user dragged to on this layer's map. Places saved for the map as it was before the tree are not for this one."""
    kept = _layer_setting("topology_positions", layer).get("tree")
    return {k: (float(v[0]), float(v[1])) for k, v in (kept if isinstance(kept, dict) else {}).items()}


def save_positions(pos, layer="l2"):
    _set_layer_setting("topology_positions", layer, {"tree": {k: [round(x, 1), round(y, 1)] for k, (x, y) in pos.items()}} if pos else {})


def top_tier(layer="l2"):
    """The nodes pinned to the top tier of this layer's tiers layout."""
    return set(_layer_setting("topology_top", layer).get("names") or [])


def pin_top(names, layer="l2"):
    _set_layer_setting("topology_top", layer, {"names": sorted(names)} if names else {})


def layout(nodes, links, width=900, height=600, iterations=250, seed=7, fixed=None):
    """Fruchterman-Reingold: linked nodes attract, all nodes repel. Returns {node: (x, y)} inside the box. `fixed`
    positions (the ones the user dragged to) are kept as they are."""
    fixed = {k: v for k, v in (fixed or {}).items() if k in nodes}
    names = list(nodes)
    n = len(names)
    if n == 0:
        return {}
    if n == 1:
        return {names[0]: fixed.get(names[0], (width / 2, height / 2))}
    rnd = random.Random(seed)
    pos = {k: [width / 2 + math.cos(2 * math.pi * i / n) * width / 3 + rnd.uniform(-5, 5),
               height / 2 + math.sin(2 * math.pi * i / n) * height / 3 + rnd.uniform(-5, 5)] for i, k in enumerate(names)}
    for k, (x, y) in fixed.items():
        pos[k] = [x, y]
    k = math.sqrt(width * height / n) * 0.8
    edges = {(l["a"], l["b"]) for l in links}
    temp = width / 8
    for it in range(iterations):
        disp = {v: [0.0, 0.0] for v in names}
        for i, u in enumerate(names):
            for v in names[i + 1:]:
                dx, dy = pos[u][0] - pos[v][0], pos[u][1] - pos[v][1]
                d = math.hypot(dx, dy) or 0.01
                f = k * k / d
                disp[u][0] += dx / d * f
                disp[u][1] += dy / d * f
                disp[v][0] -= dx / d * f
                disp[v][1] -= dy / d * f
        for a, b in edges:
            dx, dy = pos[a][0] - pos[b][0], pos[a][1] - pos[b][1]
            d = math.hypot(dx, dy) or 0.01
            f = d * d / k
            disp[a][0] -= dx / d * f
            disp[a][1] -= dy / d * f
            disp[b][0] += dx / d * f
            disp[b][1] += dy / d * f
        for v in names:
            if v in fixed:
                continue
            dx, dy = disp[v]
            d = math.hypot(dx, dy) or 0.01
            pos[v][0] += dx / d * min(d, temp)
            pos[v][1] += dy / d * min(d, temp)
            pos[v][0] = min(width - 40, max(40, pos[v][0]))
            pos[v][1] = min(height - 30, max(30, pos[v][1]))
        temp *= 0.97
    return {v: (p[0], p[1]) for v, p in pos.items()}


def latest_status():
    """{device: worst status in the most recent run that included it}."""
    return {k: v["status"] for k, v in db.device_health().items()}


def guess_vendor(desc):
    """The inventory vendor a neighbour's platform or description points at, or ''."""
    d = (desc or "").lower()
    for words, vendor in ((("cisco",), "cisco"), (("arista",), "arista"), (("juniper", "junos"), "juniper"), (("fortigate", "fortinet"), "fortinet"),
                          (("palo alto", "pan-os"), "paloalto"), (("mikrotik", "routeros"), "mikrotik"), (("aruba", "procurve", "hp "), "hpe")):
        if any(w in d for w in words):
            return vendor
    return ""


# ---------------------------------------------------------------- roles: what a tile is, by what the device or its neighbour said
ROLES = ("router", "l3switch", "switch", "firewall", "wlc", "ap", "phone", "server", "unknown")
ROLE_NAMES = {"router": "Router", "l3switch": "Layer 3 switch", "switch": "Switch", "firewall": "Firewall", "wlc": "Wireless controller",
              "ap": "Access point", "phone": "IP phone", "server": "Server / virtual host", "unknown": "Device"}
ROLE_COLORS = {"router": "#2F6EA5", "l3switch": "#237356", "switch": "#3B8C68", "firewall": "#B5452E", "wlc": "#6A4C99",
               "ap": "#8857AE", "phone": "#9B7428", "server": "#56616B", "unknown": "#78838A"}
NET_ROLES = ("internet", "network", "vpn", "remote")                # the Layer 3 map's tiles that are no device
ROLES += ("vm", "client", "folded") + NET_ROLES
ROLE_NAMES.update({"vm": "Virtual machine", "client": "Wi-Fi client", "folded": "Folded folder or location"})
ROLE_COLORS.update({"vm": "#3D7C8A", "client": "#A3567E", "folded": "#44607D"})
ROLE_NAMES.update({"internet": "Internet", "network": "Network", "vpn": "VPN", "remote": "Network behind another router"})
ROLE_COLORS.update({"internet": "#1B87B8", "network": "#4F5FB8", "vpn": "#A8467C", "remote": "#7A7FA3"})
ENDPOINT_ROLES = ("phone", "ap", "server")
GROUP_WORDS = {"phone": ("IP phone", "IP phones"), "ap": ("access point", "access points"), "server": ("host", "hosts")}
_TEXT_RULES = ((r"wireless controller|\bwlc\b|c9800|air-ct|-wlc\b", "wlc"),
               (r"\bair-(?:c?ap|lap|sap)|\bc91[0-9]{2}|\bc9105|aironet|access point|\bap\d|-ap\b|-ap\d|\bmr\d\d\b", "ap"),
               (r"\bsep[0-9a-f]{12}\b|ip phone|\bcp-\d{4}|\bphone\b", "phone"),
               (r"vmware|\besx|vmnic|hyper-v|proxmox|windows server|\blinux\b|\bubuntu\b|\bhost\b|\bsrv-?\d|\bvm-?\d", "server"),
               (r"\basa\b|firepower|\bftd\b|fortigate|fortinet|pan-os|palo alto|\bsrx\d|firewall|\bfw-|-fw\b|\bfw\d|opnsense|pfsense", "firewall"))
_NAME_RULES = ((r"\brtr|\brouter|-r\d|\bisr\d|\basr\d|\bwan\b|\bedge\b|\bgw\b|\bmikrotik\b|\bccr\b|\bhex\b", "router"),
               (r"\bcore|\bdist|\bagg|\bl3|\bn9k|\bnexus|\bc95|\bc93|\bc9[23]00x\b", "l3switch"),
               (r"\bsw\b|\bsw\d|\bacc|\bidf|\bmdf|catalyst|\bws-c|\bc9[23]00|\bc3[68]50|\bc2960|\bcrs\d|\bex\d{4}", "switch"))
_VENDOR_ROLES = {"fortinet": "firewall", "paloalto": "firewall", "opnsense": "firewall", "juniper": "router", "mikrotik": "router",
                 "arista": "l3switch", "hpe": "switch", "windows": "server", "proxmox": "server", "truenas": "server",
                 "sophos": "firewall", "sonicwall": "firewall", "ciscofmc": "server", "ciscoise": "server", "ciscosdwan": "server",
                 "vmware": "server", "esxi": "server", "dell": "switch", "extreme": "switch", "mist": "wlc"}


def role_of(name="", desc="", caps="", dev=None):
    """The role a tile shows: from the neighbour's platform or description and capabilities, else the inventory device's
    vendor and platform, else the name."""
    text = f"{name} {desc}".lower()
    for rx, role in _TEXT_RULES:
        if re.search(rx, text):
            return role
    if dev:
        v, plat = dev.get("vendor") or "", dev.get("platform") or ""
        if plat == "cisco_asa":
            return "firewall"
        if plat == "cisco_nxos":
            return "l3switch"
        if v in _VENDOR_ROLES:
            return _VENDOR_ROLES[v]
    c = (caps or "").lower()
    if "router" in c and ("switch" in c or "bridge" in c):
        return "l3switch"
    if "router" in c:
        return "router"
    if "phone" in c:
        return "phone"
    if "wlan" in c:
        return "ap"
    if "host" in c and "switch" not in c:
        return "server"
    for rx, role in _NAME_RULES:
        if re.search(rx, text):
            return role
    if "switch" in c or "bridge" in c:
        return "switch"
    return "switch" if dev and (dev.get("vendor") or "") == "cisco" else "unknown"


def roles_for(nodes, rows=(), devices=None):
    """{node: role} for a graph's nodes: inventory devices by their record, outside neighbours by what their neighbours said."""
    devices = devices if devices is not None else {d["key"]: d for d in db.list_devices()}
    said = {}
    for r in rows:
        said.setdefault(_key(r.get("remote_name") or r.get("remote_addr") or ""),
                        (f"{r.get('remote_desc') or ''} {r.get('remote_maker') or ''}".strip(), r.get("remote_caps") or ""))
        if r.get("local_desc") or r.get("local_caps"):         # a console said what its own device is
            said.setdefault(_key(r["device"]), (r.get("local_desc") or "", r.get("local_caps") or ""))
    out = {}
    for name, info in nodes.items():
        if info.get("net"):
            out[name] = info["role"]
            continue
        dev = devices.get(name) if info.get("inventory") else None
        desc, caps = next((said[k] for k in (_key(name), *sorted(info.get("names") or ())) if k in said), ("", ""))
        out[name] = role_of(db.label(name) if dev else name, desc + " " + (dev.get("details") or "" if dev else ""), caps, dev)
    return out


def caption(name, info, drop_domain=True):
    """(what a tile is called, its MAC address when that is not it): a neighbour that gave only an address goes by its maker."""
    if info.get("net"):
        return info["title"], ""
    if info.get("many"):
        return info["many"], ""
    if info.get("fold"):
        return info["fold"].partition(": ")[2], ""
    if info.get("said") and _MAC.match(name):
        return short_name(info["said"], drop_domain), name
    if info.get("maker") and _MAC.match(name):
        return f"{info['maker']} device", name
    return short_name(name, drop_domain), ""


def label_of(name, nodes):
    """A device's name in a line of text: its label, or the maker before a bare MAC address; a network by its name and addresses."""
    if (nodes.get(name) or {}).get("net"):
        info = nodes[name]
        return " ".join(dict.fromkeys(x for x in (info["title"], info["subnet"]) if x))
    info = nodes.get(name) or {}
    who, mac = caption(name, info, False)
    return f"{who} {mac}" if mac else who if info.get("many") or info.get("fold") else db.label(name)


def short_name(name, drop_domain=True):
    """A tile's caption: the inventory label, without the domain when asked."""
    label = db.label(name)
    return label.split(".")[0] if drop_domain and not re.match(r"^\d+\.\d+\.\d+\.\d+$", label) else label


# ---------------------------------------------------------------- Layer 3: routing adjacencies
L3_CLI = {"cisco_ios": (("BGP", "show ip bgp summary"), ("OSPF", "show ip ospf neighbor"), ("EIGRP", "show ip eigrp neighbors")),
          "cisco_xe": (("BGP", "show ip bgp summary"), ("OSPF", "show ip ospf neighbor"), ("EIGRP", "show ip eigrp neighbors")),
          "cisco_nxos": (("BGP", "show ip bgp summary"), ("OSPF", "show ip ospf neighbor"), ("EIGRP", "show ip eigrp neighbors")),
          "cisco_asa": (("BGP", "show bgp summary"), ("OSPF", "show ospf neighbor"), ("EIGRP", "show eigrp neighbors")),
          "arista_eos": (("BGP", "show ip bgp summary"), ("OSPF", "show ip ospf neighbor")),
          "juniper_junos": (("BGP", "show bgp summary | no-more"), ("OSPF", "show ospf neighbor | no-more"))}
L3_PROTOCOLS = ("BGP", "OSPF", "EIGRP")
L3_COLORS = {"BGP": "#7E57C2", "OSPF": "#1F9E9E", "EIGRP": "#D08A2E"}
_BGP_IOS = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+4\s+(\d+)\s+.*?\s(\S+)\s*$")
_BGP_JUNOS = re.compile(r"^\s*(\S+)\s+(\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+.*?\s(Establ|Active|Connect|Idle|OpenSent|OpenConfirm|\d+/\d+/\d+/\d+)\s*$")
_OSPF_IOS = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+\d+\s+([A-Z0-9]+)\s*/\s*(\S+)\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)")
_OSPF_JUNOS = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+([A-Za-z]+)\s+(\d+\.\d+\.\d+\.\d+)\s+\d+\s+\d+")


def _l3(protocol, neighbor, state="", up=True, interface="", as_="", router_id=""):
    return {"protocol": protocol, "neighbor": neighbor, "state": state, "up": bool(up), "interface": interface, "as": str(as_ or ""), "router_id": router_id}


def parse_l3(protocol, text):
    """The adjacency rows one routing show command's output holds (IOS, IOS XE, NX-OS, ASA, Arista and Junos forms)."""
    rows = []
    text = text or ""
    if protocol == "EIGRP":
        _running, nbrs = clichecks.eigrp_neighbors(text)
        return [_l3("EIGRP", a, "up", True, i) for a, i in nbrs]
    for line in text.splitlines():
        if protocol == "BGP":
            m = _BGP_IOS.match(line)
            if m and "Neighbor" not in line:
                last_ = m.group(3)
                up = last_.isdigit() or last_.lower().startswith("estab")
                rows.append(_l3("BGP", m.group(1), "Established" if up else last_, up, as_=m.group(2)))
                continue
            m = _BGP_JUNOS.match(line)
            if m:
                st = m.group(3)
                up = st == "Establ" or "/" in st
                rows.append(_l3("BGP", m.group(1), "Established" if up else st, up, as_=m.group(2)))
        elif protocol == "OSPF":
            m = _OSPF_IOS.match(line)
            if m:
                st = m.group(2).upper()
                rows.append(_l3("OSPF", m.group(4), st, st in ("FULL", "2WAY"), m.group(5), router_id=m.group(1)))
                continue
            m = _OSPF_JUNOS.match(line)
            if m:
                st = m.group(3).upper()
                rows.append(_l3("OSPF", m.group(1), st, st in ("FULL", "2WAY"), m.group(2), router_id=m.group(4)))
    return rows


def _routing_snmp(client):
    """BGP peers (BGP4-MIB) and OSPF neighbours (OSPF-MIB) over SNMP; a device without the tables gives none."""
    rows = []
    try:
        state = client.try_column("1.3.6.1.2.1.15.3.1.2")              # bgpPeerState, indexed by the peer's address; 6 = established
        remote_as = client.try_column("1.3.6.1.2.1.15.3.1.9")
        for idx, v in state.items():
            st = str(snmp.text_of(v)).strip()
            rows.append(_l3("BGP", idx, "Established" if st == "6" else {"1": "Idle", "2": "Connect", "3": "Active", "4": "OpenSent", "5": "OpenConfirm"}.get(st, st),
                            st == "6", as_=snmp.text_of(remote_as.get(idx, ""))))
    except Exception:
        quiet.ignored()
    try:
        addr = client.try_column("1.3.6.1.2.1.14.10.1.1")               # ospfNbrIpAddr, indexed by address.ifIndex
        rid = client.try_column("1.3.6.1.2.1.14.10.1.3")
        st = client.try_column("1.3.6.1.2.1.14.10.1.6")                 # 8 = full, 4 = twoWay
        names = {"1": "DOWN", "2": "ATTEMPT", "3": "INIT", "4": "2WAY", "5": "EXSTART", "6": "EXCHANGE", "7": "LOADING", "8": "FULL"}
        for idx, v in addr.items():
            s = names.get(str(snmp.text_of(st.get(idx, ""))).strip(), "")
            rows.append(_l3("OSPF", snmp.text_of(v) or idx.rsplit(".", 1)[0], s, s in ("FULL", "2WAY"), router_id=snmp.text_of(rid.get(idx, ""))))
    except Exception:
        quiet.ignored()
    return rows


def parse_fortinet_l3(protocol, body):
    """FortiOS /api/v2/monitor/router/bgp/neighbors and /router/ospf/neighbors. shortcut: the field names are the 7.x ones
    (neighbor_ip, state, remote_as, router_id); widen _pick when a FortiGate answers with others."""
    rows = []
    for n in (body.get("results") if isinstance(body, dict) else body) or []:
        if not isinstance(n, dict):
            continue
        ip = _pick(n, "neighbor_ip", "neighbor-ip", "ip", "address", "neighbor")
        st = _pick(n, "state", "status")
        if ip:
            up = st.lower() in ("established", "full", "2way", "up", "2-way")
            rows.append(_l3(protocol, ip, st, up, _pick(n, "interface"), _pick(n, "remote_as", "remote-as", "as"), _pick(n, "router_id", "neighbor_id")))
    return rows


def parse_panos_l3(protocol, text):
    """PAN-OS `show routing protocol bgp peer` / `ospf neighbor` as XML: an entry per peer."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    rows = []
    for e in root.iter("entry"):
        ip = (e.findtext("peer-address") or e.findtext("neighbor-address") or e.findtext("peer-ip") or "").split(":")[0].strip()
        st = (e.findtext("status") or e.findtext("state") or "").strip()
        if ip:
            up = st.lower() in ("established", "full", "2way", "up", "2-way")
            rows.append(_l3(protocol, ip, st, up, (e.findtext("interface") or "").strip(), (e.findtext("peer-as") or e.findtext("remote-as") or "").strip(),
                            (e.findtext("peer-router-id") or e.findtext("neighbor-router-id") or e.findtext("neighbor-id") or "").strip()))
    return rows


def build_l3(l3rows, l2nodes=None):
    """(nodes, links) for the Layer 3 map: a neighbour address is an inventory device when it is one's management address or
    an address the Layer 2 discovery learned for it, else an outside node named by the address. links: [{'a','b','protocol',
    'state','up','as','interface','rows','both','change'}]; the same adjacency seen from both ends is one link."""
    devs = db.list_devices()
    inv = dict(host_addresses(devs))
    keys = {d["key"] for d in devs}
    learned = {info["addr"]: name for name, info in (l2nodes or {}).items() if info.get("addr")}
    learned.update(own_addresses(l3rows))
    nodes, links, called = {}, [], {}

    def node(name, addr=""):
        n = nodes.setdefault(name, {"inventory": name in keys, "addr": addr})
        if addr and not n["addr"]:
            n["addr"] = addr
        return name

    for i, r in enumerate(l3rows):
        if r.get("kind"):                                          # a network or a route: core/l3map.py puts those on the map
            continue
        a = node(r["device"])
        ip, rid = r.get("neighbor") or "", r.get("router_id") or ""
        known = inv.get(ip) or learned.get(ip) or inv.get(rid) or learned.get(rid)
        b = node(known or (called.setdefault(rid, ip) if rid not in ("", "0.0.0.0") else ip), ip)      # one outside router met on two links is one tile
        if a == b:
            continue
        found = next((l for l in links if {l["a"], l["b"]} == {a, b} and l["protocol"] == r["protocol"]), None)
        if found:
            found["rows"].append(i)
            found["up"] = found["up"] and bool(r.get("up", True))
            found["state"] = found["state"] or r.get("state", "")
            found["both"] = True
        else:
            links.append({"a": a, "b": b, "protocol": r["protocol"], "state": r.get("state", ""), "up": bool(r.get("up", True)), "as": r.get("as", ""),
                          "interface": r.get("interface", ""), "rows": [i], "both": False, "change": "", "down": not r.get("up", True), "speed": ""})
    tells = {d["key"] for d in devices(hosts=False)} | {r["device"] for r in l3rows if r.get("kind") not in ("vlans", "guests")}
    for l in links:
        l["both"] = len({l3rows[i]["device"] for i in l["rows"]}) >= 2
        l["unasked"] = not l["both"] and not (l["a"] in tells and l["b"] in tells)
        l["oneway"] = not l["both"] and not l["unasked"]
        l["a_port"], l["b_port"] = l["interface"], ""
        l["kept"] = _kept(l3rows, l)
        l["protocols"] = {l["protocol"]}
    return nodes, links


def own_addresses(l3rows):
    """{address: the device that has it}, of the networks the devices told of; one that two of them have says nothing."""
    out = {}
    for r in l3rows:
        if r.get("kind") == "net" and r.get("address"):
            out.setdefault(r["address"], set()).add(r["device"])
    return {ip: next(iter(who)) for ip, who in out.items() if len(who) == 1}


def l3_key(l):
    return (frozenset((l["a"], l["b"])), l["protocol"])


def mark_l3_changes(nodes, links, prev_links):
    now, before = {l3_key(l): l for l in links}, {l3_key(l): l for l in prev_links}
    for k, l in now.items():
        l["change"] = "new" if k not in before else ""
    for k, l in before.items():
        if k not in now:
            links.append({**l, "rows": [], "both": False, "change": "gone", "down": False, "up": True, "kept": ""})
            for n in (l["a"], l["b"]):
                nodes.setdefault(n, {"inventory": False, "addr": ""})
    return nodes, links


def cables_between(links, a, b):
    """The links from one device to another, [(link, from, to)] in order: the fewest cables, over ones that are up where there is a choice. []
    when nothing that is there now joins them. It is the way the cables run; a switch may block one of two that are as short."""
    near = {}
    for l in links:
        if l.get("change") != "gone":
            near.setdefault(l["a"], []).append((l, l["b"]))
            near.setdefault(l["b"], []).append((l, l["a"]))
    came, queue = {a: None}, [(0, 0, 0, a)]
    done, n = set(), 0
    while queue:
        down, far, _n, at = heapq.heappop(queue)
        if at in done:
            continue
        done.add(at)
        if at == b:
            break
        for l, to in near.get(at, ()):
            cost = (down + bool(l.get("down")), far + 1)
            if to not in done and (to not in came or cost < came[to][0]):
                n += 1
                came[to] = (cost, l, at)
                heapq.heappush(queue, (*cost, n, to))
    if b not in done or a == b:
        return []
    out = []
    while came[b]:
        _cost, l, at = came[b]
        out.append((l, at, b))
        b = at
    return out[::-1]


# ---------------------------------------------------------------- the picture: grouping, merging, tiers
def group_endpoints(nodes, links, roles, mode="group", keep=(), but=(), opened=None):
    """Endpoints (phones, access points, hosts) outside the inventory: shown one by one ('each'), folded into one tile per
    switch and kind ('group': '6 IP phones'), or left out ('hide'). `keep`: those that something else hangs on (core/guests.py), which stay
    tiles of their own in a group. `but`: the groups, as (switch, kind), that are the other way than `mode`: unfolded in 'group', folded in
    'each'. `opened`, a dict, is told of the unfolded ones: {(switch, kind): (what its tile is called, its members)}. Returns (nodes, links) to draw."""
    gone_ends = {n for l in links if l.get("change") == "gone" for n in (l["a"], l["b"])}       # a link that went is shown as it was
    ends = {n for n, info in nodes.items() if not info.get("inventory") and roles.get(n) in ENDPOINT_ROLES and n not in gone_ends}
    if mode != "hide":                                         # one that others hang on (a mesh access point), or that hangs on one, is a tile of its own
        near = {}
        for l in links:
            near.setdefault(l["a"], set()).add(l["b"])
            near.setdefault(l["b"], set()).add(l["a"])
        ends = {n for n in ends if len(near.get(n, ())) == 1 and not near[n] & ends and n not in keep}
    folded = lambda key: (mode == "group") != (key in but)
    if not ends or mode == "each" and not but and opened is None:
        return nodes, links
    out_nodes = {n: info for n, info in nodes.items() if n not in ends}
    out_links, groups = [], {}
    for l in links:
        end = l["b"] if l["b"] in ends else l["a"] if l["a"] in ends else None
        if end is None:
            out_links.append(l)
            continue
        if mode == "hide":
            continue
        parent = l["a"] if end == l["b"] else l["b"]
        g = groups.setdefault((parent, roles[end]), {"members": [], "ports": [], "links": []})
        g["members"].append(end)
        g["ports"].append(l["a_port"] if parent == l["a"] else l["b_port"])
        g["links"].append(l)
    for (parent, role), g in groups.items():
        n = len(g["members"])
        called = f"{n} {GROUP_WORDS[role][1]}"
        if n == 1 or not folded((parent, role)):               # one of a kind stays itself: a group of one says nothing
            out_nodes.update({m: nodes[m] for m in g["members"]})
            out_links.extend(g["links"])
            if n > 1 and opened is not None:
                opened[parent, role] = (called, set(g["members"]))
            continue
        name = f"{parent} » {called}"
        out_nodes[name] = {"inventory": False, "addr": "", "group": True, "set": (parent, role), "members": g["members"], "role": role, "count": n}
        out_links.append({"a": parent, "b": name, "a_port": ", ".join(p for p in g["ports"] if p)[:60], "b_port": "", "a_channel": "", "b_channel": "",
                          "protocols": set(), "rows": [], "down": False, "speed": "", "change": "", "both": False, "under": g["links"],
                          "mismatch": [x for l in g["links"] for x in l.get("mismatch") or ()]})
    return out_nodes, out_links


def bundle_channels(links):
    """Links that run over a Port-Channel become one link per channel, labelled with the channel's name and carrying its
    members' ports ('members': [(port at A, port at B)], 'count', 'channel': True). Parallel cables with no channel stay
    as they are: the map says a Port-Channel is there only when the device reported one."""
    out, by = [], {}
    for l in links:
        ca, cb = l.get("a_channel") or "", l.get("b_channel") or ""
        if not ca and not cb:
            out.append(l)
            continue
        k = (l["a"], ca, l["b"], cb)
        if k in by:
            m = by[k]
            m["count"] += 1
            m["members"].append((l.get("a_port", ""), l.get("b_port", "")))
            m["down"] = m.get("down", False) or l.get("down", False)
            m["mismatch"] = list(dict.fromkeys([*(m.get("mismatch") or ()), *(l.get("mismatch") or ())]))
            m.update({k: l[k] for k in ("a_vlans", "b_vlans") if l.get(k) and not (m.get(k) or {}).get("mode")})
            m["change"] = m["change"] if m["change"] == l["change"] else (m["change"] or l["change"])
            m["both"] = m.get("both", False) or l.get("both", False)
            m["unasked"] = not m["both"] and m.get("unasked", False) and l.get("unasked", False)
            m["oneway"] = not m["both"] and (m.get("oneway", False) or l.get("oneway", False))
            continue
        m = dict(l, count=1, members=[(l.get("a_port", ""), l.get("b_port", ""))], channel=True)
        by[k] = m
        out.append(m)
    for m in by.values():                                      # the link is labelled with the channel; an end without one lists its ports
        ports = lambda i: ", ".join(p for p, _ in (m["members"] if i == 0 else [(b, a) for a, b in m["members"]]) if p)
        m["a_port"] = m.get("a_channel") or ports(0)
        m["b_port"] = m.get("b_channel") or ports(1)
    return out


def merge_parallel(links):
    """Links between the same two devices become one thicker link that lists the ports."""
    out, by = [], {}
    for l in links:
        k = (frozenset((l["a"], l["b"])), l.get("protocol", ""))
        if k in by:
            m = by[k]
            m["count"] = m.get("count", 1) + 1
            for side in ("a_port", "b_port"):
                if l[side] and l[side] not in m[side]:
                    m[side] = f"{m[side]}, {l[side]}" if m[side] else l[side]
            m["down"] = m.get("down", False) or l.get("down", False)
            m["change"] = m["change"] if m["change"] == l["change"] else (m["change"] or l["change"])
            continue
        by[k] = dict(l, count=1)
        out.append(by[k])
    return out


def degree(nodes, links):
    d = {n: 0 for n in nodes}
    for l in links:
        d[l["a"]] = d.get(l["a"], 0) + 1
        d[l["b"]] = d.get(l["b"], 0) + 1
    return d
