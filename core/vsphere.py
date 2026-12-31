"""What VMware vCenter says of its hosts' networks, read only: the switch port that each host's network ports are plugged into, as the switch
announces itself (CDP or LLDP), and the VLANs of the port groups that leave through them; and the hosts' virtual machines. The REST API has neither, so this speaks the older
web services API (SOAP, /sdk), which every vCenter answers with the same login; a read-only role is enough. Gives rows as core/topology.py
and core/vlans.py have them, named by the host."""
import re
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from xml.sax.saxutils import escape

from core import guests, quiet, vlans

VERSION = "6.5"                      # of the API, when vCenter does not list the ones it speaks
MOST_HOSTS = 500
_XSI = "{http://www.w3.org/2001/XMLSchema-instance}type"
HOST = ("name", "configManager.networkSystem", "runtime.connectionState", "config.network.vswitch", "config.network.proxySwitch", "config.network.portgroup")
MACHINE = ("name", "runtime.host", "runtime.powerState", "config.template", "config.hardware.device", "guest.net", "guest.ipAddress")
GROUP = ("name", "config.defaultPortConfig", "config.distributedVirtualSwitch", "config.uplink")


def _bare(e):
    """The tree without namespaces: they are on every tag and say nothing here."""
    for x in e.iter():
        x.tag = x.tag.rsplit("}", 1)[-1]
    return e


class Vsphere:
    """A signed-in session. `post(url, data, headers)` and `get(url)` return a requests response."""

    def __init__(self, base, session, **kw):
        self.url, self.s, self.kw, self.version = f"{base}/sdk", session, kw, VERSION

    def call(self, method, this, kind, body=""):
        """One method of a managed object: its answer's element, without namespaces."""
        said = (f'<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
                f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body><{method} xmlns="urn:vim25"><_this type="{kind}">{escape(this)}</_this>{body}</{method}>'
                "</soapenv:Body></soapenv:Envelope>")
        r = self.s.post(self.url, data=said.encode(), headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f"urn:vim25/{self.version}"}, **self.kw)
        try:
            root = _bare(ET.fromstring(r.content))
        except ET.ParseError:
            r.raise_for_status()
            raise ValueError("vCenter's answer at /sdk was not understood") from None
        fault = root.find(".//Fault")
        if fault is not None:
            what = (fault.findtext("faultstring") or "").strip()
            raise ValueError("vCenter rejected the login: check the user name and password" if fault.find(".//InvalidLoginFault") is not None or "InvalidLogin" in ET.tostring(fault, "unicode")
                             else f"vCenter: {what[:150] or method + ' failed'}")
        r.raise_for_status()
        return root.find(f".//{method}Response")

    def sign_in(self, username, password):
        try:                                                           # the newest it speaks
            r = self.s.get(f"{self.url}/vimServiceVersions.xml", **self.kw)
            found = re.search(r"<name>\s*urn:vim25\s*</name>\s*<version>\s*([\w.]+)\s*</version>", r.text if r.status_code == 200 else "")
            self.version = found.group(1) if found else self.version
        except OSError:                                                # requests' own errors are OSErrors: the next call says what is wrong
            quiet.ignored()
        about = self.call("RetrieveServiceContent", "ServiceInstance", "ServiceInstance").find("returnval")
        self.at = {k: about.findtext(k) or "" for k in ("rootFolder", "propertyCollector", "viewManager", "sessionManager")}
        self.call("Login", self.at["sessionManager"], "SessionManager", f"<userName>{escape(username)}</userName><password>{escape(password)}</password>")

    def sign_out(self):
        self.call("Logout", self.at["sessionManager"], "SessionManager")

    def all(self, kind, paths):
        """{an object's id: {property: its element}} of every object of a kind."""
        view = self.call("CreateContainerView", self.at["viewManager"], "ViewManager",
                         f'<container type="Folder">{escape(self.at["rootFolder"])}</container><type>{kind}</type><recursive>true</recursive>').findtext("returnval")
        spec = (f"<specSet><propSet><type>{kind}</type>" + "".join(f"<pathSet>{p}</pathSet>" for p in paths) + f'</propSet><objectSet><obj type="ContainerView">{escape(view)}</obj><skip>true</skip>'
                '<selectSet xsi:type="TraversalSpec"><name>all</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet></specSet><options/>')
        return self._properties(spec)

    def of(self, kind, refs, paths):
        """all(), for objects that no view lists: the ones with these ids."""
        if not refs:
            return {}
        return self._properties(f"<specSet><propSet><type>{kind}</type>" + "".join(f"<pathSet>{p}</pathSet>" for p in paths) + "</propSet>"
                                + "".join(f'<objectSet><obj type="{kind}">{escape(r)}</obj></objectSet>' for r in refs) + "</specSet><options/>")

    def _properties(self, spec):
        out, at = {}, self.call("RetrievePropertiesEx", self.at["propertyCollector"], "PropertyCollector", spec)
        while at is not None:
            page = at.find("returnval")
            for o in page.findall("objects") if page is not None else ():
                out[o.findtext("obj")] = {p.findtext("name"): p.find("val") for p in o.findall("propSet") if p.find("val") is not None}
            token = page.findtext("token") if page is not None else None
            at = self.call("ContinueRetrievePropertiesEx", self.at["propertyCollector"], "PropertyCollector", f"<token>{escape(token)}</token>") if token else None
        return out


def _text(e, path=None):
    return ((e.findtext(path) if path else e.text) or "").strip() if e is not None else ""


def _nic(key):
    """'key-vim.host.PhysicalNic-vmnic0' -> 'vmnic0'"""
    return key.rsplit("PhysicalNic-", 1)[-1]


def group_vlans(config):
    """The VLANs of a distributed port group's setting, as numbers. One that passes everything on is its guests' to say: none."""
    v = config.find("vlan") if config is not None else None
    if v is None:
        return set()
    if "Trunk" in (v.get(_XSI) or ""):
        found = {n for r in v.findall("vlanId") for n in range(max(1, int(_text(r, "start") or 0)), min(4094, int(_text(r, "end") or 0)) + 1)}
        return found if len(found) < vlans.MOST else set()
    return vlans.numbers(_text(v, "pvlanId") or _text(v, "vlanId"))


def _machines(api, hosts, groups):
    """The virtual machines of the hosts, a row for each host that has any (core/guests.py). `hosts`: {id: (its name, {port group: its VLAN})};
    `groups`: {a distributed port group's id: (its name, its VLANs)}. An address needs VMware Tools in the machine."""
    held = {}
    for m in api.all("VirtualMachine", MACHINE).values():
        at = hosts.get(_text(m.get("runtime.host")))
        if at is None or _text(m.get("config.template")) == "true":
            continue
        cards, on, tags = [], [], set()
        for c in m.get("config.hardware.device") if m.get("config.hardware.device") is not None else ():
            if not _text(c, "macAddress"):                             # a disk, a keyboard
                continue
            key = _text(c, "backing/port/portgroupKey")
            name, tag = groups.get(key, ("", set())) if key else (_text(c, "backing/deviceName"), at[1].get(_text(c, "backing/deviceName"), set()))
            cards.append(_text(c, "macAddress"))
            tags |= tag
            on += [name] if name and name not in on else []
        told = [_text(m.get("guest.ipAddress")), *(_text(a) for n in (m.get("guest.net") if m.get("guest.net") is not None else ()) for a in n.iter("ipAddress"))]
        addr = next((a for a in told if re.match(r"^\d+\.\d+\.\d+\.\d+$", a)), told[0])
        held.setdefault(at[0], []).append(guests.guest(_text(m.get("name")), cards, addr, vlans.ranges(tags), _text(m.get("runtime.powerState")) == "poweredOn", port=", ".join(on)))
    return [guests.row(name, "vm", some) for name, some in held.items()]


def read(api):
    """(Layer 2 rows, VLAN rows and rows of virtual machines) of every connected host."""
    hosts = api.all("HostSystem", HOST)
    groups = api.all("DistributedVirtualPortgroup", GROUP)
    switches = {_text(x.get("uuid")): i for i, x in api.all("DistributedVirtualSwitch", ("uuid",)).items()}
    shared, names = {}, {}                                             # {distributed switch: the VLANs of its port groups}
    for g in groups.values():
        if _text(g.get("config.uplink")) == "true":
            continue
        found = group_vlans(g.get("config.defaultPortConfig"))
        shared.setdefault(_text(g.get("config.distributedVirtualSwitch")), set()).update(found)
        if len(found) == 1:
            names.setdefault(str(next(iter(found))), _text(g.get("name")))
    rows, l3, connected = [], [], {}
    for ref, h in list(hosts.items())[:MOST_HOSTS]:
        name = _text(h.get("name"))
        if not name or _text(h.get("runtime.connectionState")) not in ("", "connected"):
            continue
        on = {}                                                        # {network port: the VLANs that leave through it}
        local, own = {}, {}
        connected[ref] = (name, own)
        for g in h.get("config.network.portgroup") if h.get("config.network.portgroup") is not None else ():
            v = _text(g, "spec/vlanId")
            if v.isdigit() and 0 < int(v) < 4095:                      # 0: untagged, 4095: the guests tag
                local.setdefault(_text(g, "spec/vswitchName"), set()).add(int(v))
                names.setdefault(v, _text(g, "spec/name"))
                own[_text(g, "spec/name")] = {int(v)}
        for path, called, tags in (("config.network.vswitch", "name", local), ("config.network.proxySwitch", "dvsUuid", {u: shared.get(i, set()) for u, i in switches.items()})):
            for s in h.get(path) if h.get(path) is not None else ():
                for p in s.findall("pnic"):
                    on.setdefault(_nic(_text(p)), set()).update(tags.get(_text(s, called), ()))
        ports = [vlans.trunk(p, "", vlans.ranges(v)) if v else vlans.port(p) for p, v in sorted(on.items())]
        error = ""
        try:
            rows += hints(name, api.call("QueryNetworkHint", _text(h.get("configManager.networkSystem")), "HostNetworkSystem"))
        except (ValueError, OSError) as e:
            error = f"the switch ports were not read: {vlans._why(e)}"
        l3.append(vlans.row(ports, uses=True, error=error, device=name))
    for r in l3:
        r["names"] = {v: names.get(v, "") for p in r["ports"] for v in map(str, sorted(vlans.numbers(p["vlans"])))}
    l3 = [r for r in l3 if r["ports"] or r["error"]]
    try:
        l3 += _machines(api, connected, {i: (_text(g.get("name")), group_vlans(g.get("config.defaultPortConfig"))) for i, g in groups.items()})
    except (ValueError, OSError) as e:
        l3.append(guests.row(next(iter(connected.values()))[0] if connected else "", "vm", [], error=vlans._why(e)))
    return rows, l3


def hints(host, answer):
    """The Layer 2 rows of what a host heard on its network ports."""
    rows = []
    for hint in answer.findall("returnval") if answer is not None else ():
        nic, cdp, lldp = _text(hint, "device"), hint.find("connectedSwitchPort"), hint.find("lldpInfo")
        row = {"device": host, "local_port": nic, "local_desc": "VMware ESXi", "local_caps": "host"}
        if cdp is not None and _text(cdp, "portId"):
            rows.append({**row, "protocol": "CDP", "remote_name": _text(cdp, "devId") or _text(cdp, "systemName"), "remote_port": _text(cdp, "portId"),
                         "remote_desc": _text(cdp, "hardwarePlatform")[:120], "remote_addr": _text(cdp, "mgmtAddr") or _text(cdp, "address"), "remote_native": vlans._number(_text(cdp, "vlan"))})
        elif lldp is not None and _text(lldp, "portId"):
            said = {_text(p, "key").lower(): _text(p, "value") for p in lldp.findall("parameter")}
            chassis = _text(lldp, "chassisId").lower()
            rows.append({**row, "protocol": "LLDP", "remote_name": said.get("system name") or chassis, "remote_port": _text(lldp, "portId"), "remote_desc": said.get("system description", "")[:120],
                         "remote_addr": said.get("management address", ""), "remote_chassis": chassis, "remote_port_desc": said.get("port description", "")})
    return [r for r in rows if r["remote_name"]]


@contextmanager
def signed_in(dev, secret, timeout):
    """A signed-in session with a vCenter in the inventory, signed out at the end."""
    import requests
    from core import proxy, redirects, tlsverify
    s = requests.Session()
    base = f"https://{dev['host']}" + (f":{dev['port']}" if dev.get("port") and dev["port"] != 443 else "")
    api = Vsphere(base, s, verify=tlsverify.verify(dev), timeout=timeout, hooks=redirects.STAY, **proxy.requests_kwargs(dev))
    api.sign_in(dev.get("username") or "", secret or "")
    try:
        yield api
    finally:
        try:
            api.sign_out()
        except (ValueError, OSError):
            quiet.ignored()
        s.close()


def ask(dev, secret, timeout):
    """(Layer 2 rows, VLAN rows) of a vCenter in the inventory."""
    with signed_in(dev, secret, timeout) as api:
        return read(api)
