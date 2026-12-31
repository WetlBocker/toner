"""The security settings of a UniFi console, a vCenter and the ESXi hosts it manages, read from them when a scan asks (core/hardening.py):
they have no configuration backup to read. Everything here only reads.

A snapshot is what core/ruleformats.Settings gives the rules. A setting that could not be read is left out of it, so the rule about it
answers N/A and never that it is kept. No secret goes into one: a Wi-Fi password is only said to be short or not, an SNMP community only to
be public, private or another. It is not stored either.

An ESXi host in the inventory is asked over SNMP, which says nothing of its settings, so they come from the vCenter that manages it. One
scan asks each vCenter once, however many of its hosts are scanned, and a login it refuses is not tried again for every host."""
import re
import socket
import threading
from contextlib import contextmanager

from core import db, profiles, quiet, vsphere
from core.vsphere import _text

VENDORS = {"unifi": "unifi", "unifi_network": "unifi", "vmware": "vmware", "esxi": "esxi"}      # whose settings are read: the rules' vendor for each
SHORT = 12                                   # characters: a Wi-Fi password under this counts as short
MOST_WAIT = 30                               # seconds for one answer
NO_VCENTER = "ESXi's settings are read from the vCenter that manages the host. Add that vCenter to the Inventory."
NOT_LISTED = "None of the vCenters in the Inventory lists this host, so its settings could not be read."
AWAY = "vCenter is not connected to this host, so its settings could not be read."
REFUSED = "The settings could not be read: {}"

# The advanced settings of an ESXi host that the rules ask for. Only these are kept: others can hold a password.
OPTIONS = ("UserVars.ESXiShellTimeOut", "UserVars.ESXiShellInteractiveTimeOut", "UserVars.ESXiVPsDisabledProtocols", "Security.AccountLockFailures", "Security.AccountUnlockTime",
           "Security.PasswordQualityControl", "Security.PasswordQualityControlPwquality", "Syslog.global.logHost", "Config.HostAgent.plugins.solo.enableMob", "Config.HostAgent.plugins.hostsvc.esxAdminsGroupAutoAdd",
           "Config.HostAgent.plugins.hostsvc.esxAdminsGroup")
SERVICES = ("TSM-SSH", "TSM", "ntpd", "ptpd", "slpd", "snmpd")
MANAGEMENT = ("sshServer", "webAccess", "vSphereClient")      # the firewall's rulesets for whoever manages the host
HOST = ("name", "runtime.connectionState", "configManager.snmpSystem", "config.option", "config.service", "config.lockdownMode", "config.dateTimeInfo", "config.firewall",
        "config.authenticationManagerInfo", "config.network.vnic", "config.network.vswitch", "config.network.portgroup")
GROUP = ("name", "config.uplink", "config.defaultPortConfig")

_lock = threading.Lock()
_asked = {}                                  # {vCenter: [its lock, what it said or the Unread]}, for one scan


class Unread(ValueError):
    """Why the settings could not be read, for the person."""


def begin():
    """A scan starts: every vCenter is asked anew."""
    with _lock:
        _asked.clear()


def read(dev):
    """The snapshot of a device's settings. Raises Unread."""
    vendor = VENDORS[dev["vendor"]]
    if vendor == "esxi":
        return _host_of(dev)
    if vendor == "vmware":
        said = _vcenter(dev)
        return {k: said[k] for k in ("appliance", "groups") if k in said}
    try:
        return unifi(dev)
    except Exception as e:
        raise _unread(e) from None


def _unread(e):
    from core import routing
    return e if isinstance(e, Unread) else Unread(REFUSED.format(routing.quiet_error(e)))


@contextmanager
def _optional():
    """What an account may not read, or a version doesn't have, is left out; the rest is still read."""
    try:
        yield
    except Exception:
        quiet.ignored()


# ---------------------------------------------------------------- UniFi
def unifi(dev):
    from core import topology
    sites = []
    with topology.unifi_console(dev) as (_ask, get, names):
        called = {}
        if len(names) > 1:
            with _optional():
                called = {s.get("name"): s.get("desc") for s in get("self/sites")}
        for name in names:
            sites.append({"name": called.get(name) or name, **_site(get, f"s/{name}/")})
    if not any(len(s) > 1 for s in sites):
        raise Unread(REFUSED.format("this login or key may not read them. A view-only admin of the site is enough."))
    return {"sites": sites}


def _site(get, at):
    """What one site says, by part; a part that could not be read is left out."""
    out = {}
    with _optional():
        out["settings"] = _unifi_settings(get(at + "get/setting"))
    guests = set()                           # the networks for guests: a Wi-Fi network can be one by the network it leads to
    with _optional():
        networks = get(at + "rest/networkconf")
        guests = {n.get("_id") for n in networks if n.get("purpose") == "guest"}
        out["vpns"] = [{"name": n.get("name") or "VPN", "type": n["vpn_type"]} for n in networks if n.get("vpn_type") and n.get("enabled", True)]
    with _optional():
        out["wlans"] = [_wlan(w, guests) for w in get(at + "rest/wlanconf") if w.get("enabled", True)]
    with _optional():
        out["forwards"] = [_forward(f) for f in get(at + "rest/portforward") if f.get("enabled", True)]
    with _optional():
        out["gateway"] = any(d.get("type") in ("ugw", "usg", "uxg", "udm") for d in get(at + "stat/device"))
    return out


# (what the rules call it, UniFi's section, the key in it)
UNIFI_SETTINGS = (("ssh", "mgmt", "x_ssh_enabled"), ("upnp", "usg", "upnp_enabled"), ("ips", "ips", "ips_mode"), ("syslog", "rsyslogd", "enabled"),
                  ("snmp", "snmp", "enabled"), ("snmpv3", "snmp", "enabledV3"))


def _unifi_settings(sections):
    said = {s.get("key"): s for s in sections if isinstance(s, dict)}
    out = {name: said[section][key] for name, section, key in UNIFI_SETTINGS if key in (said.get(section) or {})}
    if (said.get("snmp") or {}).get("community"):
        out["community"] = _community(said["snmp"]["community"])
    return out


def _community(name):
    """An SNMP community as a snapshot may hold it."""
    return name.lower() if str(name).lower() in ("public", "private") else "other"


def _wlan(w, guests=()):
    out = {"name": w.get("name") or "?", "guest": bool(w.get("is_guest")) or w.get("networkconf_id") in guests}
    out.update({k: w[key] for k, key in (("security", "security"), ("wpa", "wpa_mode"), ("cipher", "wpa_enc"), ("wpa3", "wpa3_support"), ("mixed", "wpa3_transition"), ("pmf", "pmf_mode")) if key in w})
    given = [w.get("x_passphrase")] + [k.get("password") for k in w.get("private_preshared_keys") or () if isinstance(k, dict)]
    given = [g for g in given if isinstance(g, str) and g and set(g) != {"*"}]
    if given:                                # (left out when the account isn't shown them)
        out["short"] = any(len(g) < SHORT for g in given)
    return out


def _forward(f):
    src = str(f.get("src") or "any").strip().lower()
    limited = src not in ("any", "0.0.0.0/0", "::/0") or bool(f.get("src_limiting_enabled")) or bool(f.get("src_firewall_group_id"))
    return {"name": f.get("name") or "port forward", "port": str(f.get("dst_port") or ""), "to": str(f.get("fwd_port") or f.get("dst_port") or ""), "limited": limited}


# ---------------------------------------------------------------- vCenter
def _vcenter(dev):
    """What a vCenter says of itself and of its hosts, asked once in a scan. Raises Unread."""
    key = (dev.get("org"), dev["name"], dev["host"])
    with _lock:
        held = _asked.setdefault(key, [threading.Lock(), None])
    with held[0]:
        if held[1] is None:
            try:
                held[1] = vcenter(dev)
            except Exception as e:
                held[1] = _unread(e)
        if isinstance(held[1], Unread):
            raise held[1]
        return held[1]


def vcenter(dev):
    """{appliance: its own settings, groups: the distributed port groups that let more through, hosts: [a snapshot of each]}. A part is
    left out when the account may not read it; raises when nothing can be."""
    from core.runner import DRIVERS
    dev = {**dev, "username": profiles.username(dev)}
    out, opts = {}, db.runtime_options()
    opts["http_timeout"] = min(MOST_WAIT, opts["http_timeout"])
    api = DRIVERS["vmware"](dev, {}, opts)
    try:
        api.login()                          # a password it refuses is not tried a second time at /sdk
        with _optional():
            out["appliance"] = appliance(api)
    finally:
        with _optional():
            api.call("DELETE", "/api/session", optional=True, raw=True)
        api.close()
    failed = None
    try:
        with vsphere.signed_in(dev, profiles.secret(dev), opts["http_timeout"]) as soap:
            with _optional():
                out["groups"] = _groups(soap)
            out["hosts"] = _hosts(soap)
    except Exception as e:                   # the appliance's own settings can still be told
        failed = _unread(e)
        out["hosts_unread"] = str(failed)
    if failed and not out.get("appliance"):
        raise failed
    return out


def appliance(api):
    """The settings of the vCenter appliance itself, over its REST API."""
    out = {}

    def ask(name, path, take):
        with _optional():
            got = api.get("/api/appliance/" + path, optional=True)
            if got is not None:              # (None: this version has no such path)
                out[name] = take(got)
    ask("ssh", "access/ssh", bool)
    ask("shell", "access/shell", lambda g: bool(g["enabled"]))
    ask("syslog", "logging/forwarding", len)
    ask("time", "timesync", str)
    ask("ntp", "ntp", len)
    ask("backups", "recovery/backup/schedules", lambda g: sum(1 for x in (g.values() if isinstance(g, dict) else (s.get("value", s) for s in g)) if x.get("enable", True)))
    ask("firewall", "networking/firewall/inbound", len)
    ask("tls", "tls/profiles/global", lambda g: g["profile"])
    return out


def _yes(e, path=None):
    """True or False as the element says it, None when it says neither."""
    return {"true": True, "false": False, "1": True, "0": False}.get(_text(e, path).lower())


def _items(e):
    return e if e is not None else ()


def _security(policy):
    """{promiscuous, mac, forged} of a security policy, in either of the two ways it is written; what it doesn't say is left out."""
    said = {k: _yes(policy, p) if _yes(policy, p) is not None else _yes(policy, p + "/value")
            for k, p in (("promiscuous", "allowPromiscuous"), ("mac", "macChanges"), ("forged", "forgedTransmits"))} if policy is not None else {}
    return {k: v for k, v in said.items() if v is not None}


def _groups(soap):
    """Each distributed port group with what its security policy accepts."""
    out = []
    for g in soap.all("DistributedVirtualPortgroup", GROUP).values():
        if _yes(g.get("config.uplink")):
            continue
        at = g.get("config.defaultPortConfig")
        policy = {**_security(at.find("securityPolicy")), **_security(at.find("macManagementPolicy"))} if at is not None else {}      # (the second since vSphere 6.7)
        out.append({"name": _text(g.get("name")), **policy})
    return out


def _hosts(soap):
    hosts = soap.all("HostSystem", HOST)
    out = [(_host(h), _text(h.get("configManager.snmpSystem"))) for h in hosts.values()]
    snmp = {}
    with _optional():
        snmp = soap.of("HostSnmpSystem", [ref for _h, ref in out if ref], ("configuration",))
    for h, ref in out:
        at = (snmp.get(ref) or {}).get("configuration")
        if at is not None and _yes(at, "enabled") is not None:
            h["snmp"] = {"on": _yes(at, "enabled"), "communities": sorted({_community(_text(c)) for c in at.findall("readOnlyCommunities") if _text(c)})}
    return [h for h, _ref in out]


def _host(h):
    """The snapshot of one host. `name`, `addresses` and `connected` say which it is; the rest is for the rules."""
    out = {"name": _text(h.get("name")), "connected": _text(h.get("runtime.connectionState")) in ("", "connected"),
           "addresses": [_text(n, "spec/ip/ipAddress") for n in _items(h.get("config.network.vnic")) if _text(n, "spec/ip/ipAddress")]}
    if h.get("config.option") is not None:
        out["options"] = {_text(o, "key"): _value(o.find("value")) for o in h["config.option"] if _text(o, "key") in OPTIONS}
    if h.get("config.service") is not None:
        out["services"] = {_text(s, "key"): {"running": _yes(s, "running"), "policy": _text(s, "policy")} for s in h["config.service"].findall("service") if _text(s, "key") in SERVICES}
    if _text(h.get("config.lockdownMode")):
        out["lockdown"] = _text(h["config.lockdownMode"])
    if h.get("config.dateTimeInfo") is not None:
        out["time_servers"] = len(h["config.dateTimeInfo"].findall("ntpConfig/server"))
    wall = h.get("config.firewall")
    if wall is not None:
        if _yes(wall, "defaultPolicy/incomingBlocked") is not None:
            out["incoming_blocked"] = _yes(wall, "defaultPolicy/incomingBlocked")
        out["open_to_all"] = [_text(r, "label") or _text(r, "key") for r in wall.findall("ruleset")
                              if _text(r, "key") in MANAGEMENT and _yes(r, "enabled") and _yes(r, "allowedHosts/allIp") is not False]
    who = h.get("config.authenticationManagerInfo")
    if who is not None:
        out["joined"] = any(_yes(a, "enabled") and _text(a, "joinedDomain") for a in who.findall("authConfig"))
    if h.get("config.network.vswitch") is not None:
        out["switches"] = [{"name": _text(s, "name"), **_security(s.find("spec/policy/security"))} for s in h["config.network.vswitch"]]
        out["switches"] += [{"name": _text(g, "spec/name"), **_security(g.find("computedPolicy/security"))} for g in _items(h.get("config.network.portgroup"))]
    return out


def _value(e):
    """An advanced setting's value: a number, true or false where it is one."""
    said, kind = _text(e), (e.get(vsphere._XSI) or "") if e is not None else ""
    if kind.endswith("boolean") or said in ("true", "false"):
        return said in ("true", "1")
    return int(said) if re.fullmatch(r"-?\d{1,18}", said) else said


# ---------------------------------------------------------------- ESXi, from its vCenter
def _host_of(dev):
    with db.within(dev.get("org")):
        vcenters = [d for d in db.list_devices() if d.get("vendor") == "vmware" and d.get("enabled", 1)]
    if not vcenters:
        raise Unread(NO_VCENTER)
    failed, hosts = [], []
    for v in vcenters:
        try:
            said = _vcenter(v)
        except Unread as e:
            failed.append(f"{v['name']}: {e}")
            continue
        if "hosts_unread" in said:
            failed.append(f"{v['name']}: {said['hosts_unread']}")
        hosts += said.get("hosts") or []
    host = which(dev, hosts)
    if host is None:
        raise Unread("; ".join(failed) or NOT_LISTED)
    if not host["connected"]:
        raise Unread(AWAY)
    return {k: v for k, v in host.items() if k not in ("addresses", "connected")}


def which(dev, hosts):
    """The host among vCenter's that a device of the inventory is: by its address or name, then by the short name when only one has it."""
    host, name = dev["host"].strip().lower(), dev["name"].strip().lower()
    by = [h for h in hosts if host in (h["name"].lower(), *h["addresses"])] or [h for h in hosts if h["name"].lower() == name]
    if not by and not _is_address(host):
        with _optional():
            found = {a[4][0] for a in socket.getaddrinfo(host, None)}
            by = [h for h in hosts if found & {h["name"], *h["addresses"]}]
    if not by:
        short = {x.split(".")[0] for x in (host, name) if not _is_address(x)}
        by = [h for h in hosts if not _is_address(h["name"]) and h["name"].lower().split(".")[0] in short]
    return by[0] if len(by) == 1 else None


def _is_address(text):
    return bool(re.fullmatch(r"[\d.]+|[0-9a-f:]*:[0-9a-f:.]*", text))
