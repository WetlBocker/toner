"""Who is on Wi-Fi, by access point and Wi-Fi name, as the thing that runs the access points says it: a UniFi console, a FortiGate, the Meraki
dashboard, Mist, a Cisco controller (Catalyst 9800 over SSH, any over SNMP), Aruba controllers and Instant access points and a Ruckus
ZoneDirector over SNMP, and MikroTik with its own radios or as a CAPsMAN. Read only. A reader gives client()s; rows() makes of them the rows
that core/guests.py has."""
import re

from core import guests, macs, quiet, snmp, vlans

MOST = 200                           # Meraki networks, Mist sites: a request or more for each
_text = lambda x: str(x if x is not None else "").strip()


def client(ap, ssid="", mac="", name="", addr="", vlan="", ap_addr="", ap_mac=""):
    """One device on Wi-Fi. `ap`: its access point's name, or what else it goes by."""
    vlan = _text(vlan)
    return {"ap": _text(ap), "ssid": _text(ssid), "ap_addr": _text(ap_addr), "ap_mac": _text(ap_mac), "guest": guests.guest(_text(name), [mac], addr, vlan if vlan.isdigit() and 0 < int(vlan) < 4095 else "", what="client")}


def rows(clients):
    by = {}
    for c in clients:
        if c["ap"] and c["guest"]["macs"]:
            by.setdefault((c["ap"], c["ssid"]), {})[c["guest"]["macs"][0]] = c
    at = lambda cs, key: next((c[key] for c in cs.values() if c[key]), "")
    return [guests.row(ap, "wifi", [c["guest"] for c in cs.values()], group=ssid, addr=at(cs, "ap_addr"), mac=at(cs, "ap_mac")) for (ap, ssid), cs in sorted(by.items())]


# ---------------------------------------------------------------- consoles, firewalls and clouds
def unifi(devices, clients, networks, entry, host=""):
    """`clients`: the console's stat/sta list, `networks`: its networks, for the VLAN of a client that names only its network."""
    from drivers.unifi import own_device
    devices = [d for d in devices or [] if isinstance(d, dict)]
    me, by = own_device(devices, host), {macs.clean(d.get("mac")): d for d in devices}
    tags = {n.get("_id"): n.get("vlan") for n in networks or [] if isinstance(n, dict)}
    out = []
    for c in clients or []:
        d = by.get(macs.clean(c.get("ap_mac"))) if isinstance(c, dict) and not c.get("is_wired") and c.get("ap_mac") else None
        if d:
            out.append(client(entry if d is me else d.get("name") or d.get("hostname") or d.get("mac"), c.get("essid"), c.get("mac"), c.get("name") or c.get("hostname"), c.get("ip") or c.get("last_ip") or (c.get("fixed_ip") if c.get("use_fixedip") else ""),
                              c.get("vlan") or tags.get(c.get("network_id")), d.get("ip"), d.get("mac")))
    return out


def fortinet(body):
    """A FortiGate's /api/v2/monitor/wifi/client."""
    return [client(c.get("wtp_name") or c.get("wtp_id"), c.get("ssid") or c.get("vap_name"), c.get("mac"), c.get("host") or c.get("hostname") or c.get("user"), c.get("ip"), c.get("vlan_id"), c.get("wtp_ip"))
            for c in (body or {}).get("results") or [] if isinstance(c, dict)]


def meraki(get, org):
    """`get(path, parameters)`: every page of the Dashboard API's answer. The clients that are online now, of each network with Wi-Fi."""
    devices = {d.get("serial"): d for d in get(f"/organizations/{org}/devices", {"perPage": 1000}) or [] if isinstance(d, dict)}
    out = []
    for n in [n for n in get(f"/organizations/{org}/networks", {"perPage": 1000}) or [] if "wireless" in (n.get("productTypes") or ())][:MOST]:
        for c in get(f"/networks/{n['id']}/clients", {"perPage": 1000, "timespan": 7200, "statuses[]": "Online", "recentDeviceConnections[]": "Wireless"}) or []:
            if c.get("recentDeviceConnection") == "Wireless":
                d = devices.get(c.get("recentDeviceSerial")) or {}
                out.append(client(d.get("name") or c.get("recentDeviceName") or c.get("recentDeviceMac") or d.get("serial"), c.get("ssid"), c.get("mac"), c.get("description") or c.get("user"), c.get("ip"), c.get("vlan"), d.get("lanIp"), d.get("mac") or c.get("recentDeviceMac")))
    return out


def mist(get, org):
    """`get(path, params)`: one page of Mist's API. The clients of each site that has access points."""
    found = get(f"/api/v1/orgs/{org}/stats/devices", params={"type": "all", "limit": 1000}) or []
    aps = {macs.clean(d.get("mac")): d for d in (found.get("results") or [] if isinstance(found, dict) else found) if d.get("type") == "ap"}
    out = []
    for site in list(dict.fromkeys(d.get("site_id") for d in aps.values() if d.get("site_id")))[:MOST]:
        for page in range(1, 11):
            some = get(f"/api/v1/sites/{site}/stats/clients", params={"limit": 1000, "page": page}) or []
            for c in some:
                d = aps.get(macs.clean(c.get("ap_mac"))) or {}
                out.append(client(d.get("name") or c.get("ap_mac"), c.get("ssid"), c.get("mac"), c.get("hostname") or c.get("username"), c.get("ip"), c.get("vlan_id"), d.get("ip") or (d.get("ip_stat") or {}).get("ip"), c.get("ap_mac")))
            if len(some) < 1000:
                break
    return out


# ---------------------------------------------------------------- show commands
_CISCO = re.compile(r"^\s*([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s+(\S.*?)\s+(?:WLAN|RLAN)\s+(\d+)\s+(\S.*)$", re.I)


def from_cli(platform, send, entry):
    """Over a session that is open: `send(command)` returns what it answers, or raises. A device that is no controller is asked one thing."""
    def ask(command):
        try:
            return send(command) or ""
        except Exception:                                              # a command that this one does not have
            quiet.ignored()
            return ""
    if platform in ("cisco_xe", "cisco_ios"):
        return _catalyst(ask)
    return _routeros(ask, entry) if platform == "mikrotik_routeros" else []


def _catalyst(ask):
    found = [m.groups() for m in map(_CISCO.match, ask("show wireless client summary").split("Number of Excluded")[0].splitlines()) if m]
    if not found:
        return []
    names, at = {}, {}
    for line in ask("show wlan summary").splitlines():
        m = re.match(r"^\s*(\d+)\s+(\S.*?)\s{2,}(\S.*?)\s{2,}\S", line)
        if m:
            names[m[1]] = m[3]
    for line in ask("show device-tracking database").splitlines():
        m = re.match(r"^\s*\S+\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f.]{14})\s+\S+\s+(\d+)\s", line, re.I)
        if m:
            at[macs.clean(m[2])] = (m[1], m[3])
    return [client(ap, names.get(no) or f"WLAN {no}", mac, "", *at.get(macs.clean(mac), ("", ""))) for mac, ap, no, _state in found]


def _routeros(ask, entry):
    read = lambda what: vlans._terse(ask(f"{what} print terse without-paging"))
    out, leases = [], None

    def put(c, ap, ssid, addr=""):
        nonlocal leases
        if leases is None:
            leases = {macs.clean(x.get("mac-address")): x for x in read("/ip dhcp-server lease")}
        lease = leases.get(macs.clean(c.get("mac-address"))) or {}
        out.append(client(ap, ssid, c.get("mac-address"), lease.get("comment") or c.get("dhcp-hostname") or lease.get("host-name"), c.get("dhcp-address") or c.get("last-ip") or lease.get("address"), c.get("vlan-id"), addr))
    for menu, radios, faces, whose in (("/interface wifi", "/interface wifi radio", "/interface wifi", "cap"), ("/caps-man", "/caps-man radio", "/caps-man interface", "remote-cap-identity")):
        found = [c for c in read(f"{menu} registration-table") if c.get("mac-address")]
        if found:
            master = {x.get("name"): x.get("master-interface") for x in read(faces)}      # one more Wi-Fi name on a radio is an interface under the radio's own
            caps = {x.get("interface"): x.get(whose) or "" for x in read(radios)}
            for c in found:
                name, _at, addr = (caps.get(master.get(c.get("interface")) or "-") or caps.get(c.get("interface")) or "").partition("@")
                put(c, name or entry, c.get("ssid"), next(iter(re.findall(r"^\d+\.\d+\.\d+\.\d+", addr)), ""))
    found = [c for c in read("/interface wireless registration-table") if c.get("mac-address") and c.get("ap") != "yes"]
    if found:
        names = {x.get("name"): x.get("ssid") for x in read("/interface wireless")}
        for c in found:
            put(c, entry, names.get(c.get("interface")))
    return out


# ---------------------------------------------------------------- SNMP
_AIR, _AIR_AP = "1.3.6.1.4.1.14179.2.1.4.1", "1.3.6.1.4.1.14179.2.2.1.1"              # AIRESPACE-WIRELESS-MIB: bsnMobileStationEntry, bsnAPEntry
_IAP, _IAP_AP, _IAP_WLAN = (f"1.3.6.1.4.1.14823.2.3.3.1.2.{n}.1" for n in (4, 1, 3))   # AI-AP-MIB: aiClientEntry, aiAccessPointEntry, aiWlanEntry
_USER, _STATION = "1.3.6.1.4.1.14823.2.2.1.4.1.2.1", "1.3.6.1.4.1.14823.2.2.1.5.2.2.1.1"      # WLSX-USER-MIB: wlsxUserEntry, WLSX-WLAN-MIB: wlsxWlanStationEntry
_ZD, _ZD_AP = "1.3.6.1.4.1.25053.1.2.2.1.1.3.1.1", "1.3.6.1.4.1.25053.1.2.2.1.1.2.1.1"         # RUCKUS-ZD-WLAN-MIB: ruckusZDWLANStaEntry, ruckusZDWLANAPEntry


def _ip(raw):
    try:
        b = b"" if isinstance(raw, str) else bytes(raw)
    except TypeError:
        b = b""
    return ".".join(map(str, b)) if len(b) == 4 else snmp.text_of(raw) if raw is not None else ""


def _indexed(index):
    """The MAC address that a table's row number begins with."""
    p = index.split(".")[:6]
    return ":".join(f"{int(x):02x}" for x in p) if len(p) == 6 and all(x.isdigit() and int(x) < 256 for x in p) else ""


def from_snmp(c, entry):
    """The clients of a wireless controller, by the tables of its maker."""
    said = next(iter(c.try_get(snmp.NAMES["sysObjectID"] + ".0").values()), "")
    maker = next(iter(re.findall(r"1\.3\.6\.1\.4\.1\.(\d+)", str(said))), "")
    text = lambda oid: {i: snmp.text_of(x) for i, x in c.try_column(oid).items()}
    mac = lambda oid: {i: macs._raw_mac(x) for i, x in c.try_column(oid).items()}
    ip = lambda oid: {i: _ip(x) for i, x in c.try_column(oid).items()}
    of = lambda table, i: table.get(i) or ""
    out = []
    if maker in ("9", "14179"):
        on = mac(_AIR + ".4")
        if on:
            names, ssid, user, addr, vlan = {_indexed(i): x for i, x in text(_AIR_AP + ".3").items()}, text(_AIR + ".7"), text(_AIR + ".3"), ip(_AIR + ".2"), text(_AIR + ".29")
            for i, ap in on.items():
                me = _indexed(i)
                out.append(client(names.get(ap) or ap, of(ssid, i), me, "" if macs.clean(of(user, i)) == me else of(user, i), of(addr, i), of(vlan, i), ap_mac=ap))
    elif maker == "14823":
        on = ip(_IAP + ".4")
        if on:
            aps, names = {a: _indexed(i) for i, a in ip(_IAP_AP + ".3").items()}, {_indexed(i): x for i, x in text(_IAP_AP + ".2").items()}
            wlans, radio = text(_IAP_WLAN + ".3"), {x: i for i, x in mac(_IAP_WLAN + ".4").items()}
            heard, addr, user = mac(_IAP + ".2"), ip(_IAP + ".3"), text(_IAP + ".5")
            for i, a in on.items():
                out.append(client(names.get(aps.get(a)) or a, wlans.get(radio.get(of(heard, i))), _indexed(i), of(user, i), of(addr, i), "", a, aps.get(a)))
        else:
            aps = text(_USER + ".10")
            if any(aps.values()):
                user, vlan, ssid = text(_USER + ".3"), text(_USER + ".22"), {_indexed(i): x for i, x in text(_STATION + ".12").items()}
                for i, ap in aps.items():
                    out.append(client(ap, ssid.get(_indexed(i)), _indexed(i), of(user, i), ".".join(i.split(".")[-4:]), of(vlan, i)))
    elif maker == "25053":
        on = mac(_ZD + ".2")
        if on:
            names, at = {_indexed(i): x for i, x in text(_ZD_AP + ".2").items()}, {_indexed(i): x for i, x in ip(_ZD_AP + ".10").items()}
            ssid, user, addr, vlan = text(_ZD + ".4"), text(_ZD + ".5"), ip(_ZD + ".8"), text(_ZD + ".30")
            for i, ap in on.items():
                out.append(client(names.get(ap) or ap, of(ssid, i), _indexed(i), of(user, i), of(addr, i), "" if of(vlan, i) == "1" else of(vlan, i), at.get(ap), ap))
    return out
