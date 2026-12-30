# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# vCenter's hosts on the topology map (core/vsphere.py): the switch port each is on, and the VLANs of its port groups. Against a stand-in vCenter.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "vsphere%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingvsphere%d" % int(time.time()))
from core import db
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
import requests
from core import topology, vlans, vsphere

def host(ref, name, state="connected", nics="", groups="", proxy=""):
    prop = lambda n, v: f"<propSet><name>{n}</name>{v}</propSet>"
    return (f'<objects><obj type="HostSystem">{ref}</obj>' + prop("name", f'<val xsi:type="xsd:string">{name}</val>') + prop("configManager.networkSystem", f'<val type="HostNetworkSystem">net-{ref}</val>')
            + prop("runtime.connectionState", f"<val>{state}</val>") + prop("config.network.vswitch", f'<val xsi:type="ArrayOfHostVirtualSwitch">{nics}</val>') + prop("config.network.portgroup", f"<val>{groups}</val>")
            + prop("config.network.proxySwitch", f"<val>{proxy}</val>") + "</objects>")
nic = lambda *ns: "".join(f"<pnic>key-vim.host.PhysicalNic-{n}</pnic>" for n in ns)
group = lambda name, vlan, switch="vSwitch0": f"<HostPortGroup><spec><name>{name}</name><vlanId>{vlan}</vlanId><vswitchName>{switch}</vswitchName><policy/></spec></HostPortGroup>"
H1 = host("host-1", "esx1.corp.example", nics=f"<HostVirtualSwitch><name>vSwitch0</name><key>k</key>{nic('vmnic0', 'vmnic1')}</HostVirtualSwitch>", groups=group("Management", 0) + group("Servers &amp; more", 20) + group("Guests tag", 4095),
          proxy=f"<HostProxySwitch><dvsUuid>50 11</dvsUuid><dvsName>dvs</dvsName>{nic('vmnic2')}</HostProxySwitch>")
H2, H3 = host("host-2", "esx2.corp.example", nics=f"<HostVirtualSwitch><name>vSwitch0</name>{nic('vmnic0')}</HostVirtualSwitch>"), host("host-3", "esx3", "disconnected", nics=f"<HostVirtualSwitch><name>vSwitch0</name>{nic('vmnic0')}</HostVirtualSwitch>")
def pg(ref, name, vlan, uplink="false"):
    return (f'<objects><obj type="DistributedVirtualPortgroup">{ref}</obj><propSet><name>name</name><val>{name}</val></propSet><propSet><name>config.uplink</name><val>{uplink}</val></propSet>'
            f'<propSet><name>config.distributedVirtualSwitch</name><val type="VmwareDistributedVirtualSwitch">dvs-1</val></propSet><propSet><name>config.defaultPortConfig</name><val xsi:type="VMwareDVSPortSetting">{vlan}</val></propSet></objects>')
one = lambda v: f'<vlan xsi:type="VmwareDistributedVirtualSwitchVlanIdSpec"><inherited>false</inherited><vlanId>{v}</vlanId></vlan>'
many = lambda *r: '<vlan xsi:type="VmwareDistributedVirtualSwitchTrunkVlanSpec"><inherited>false</inherited>' + "".join(f"<vlanId><start>{a}</start><end>{b}</end></vlanId>" for a, b in r) + "</vlan>"
GROUPS = [pg("pg-1", "Database", one(30)), pg("pg-2", "Firewall", many((40, 42))), pg("pg-3", "Everything", many((0, 4094))), pg("pg-4", "Uplinks", many((100, 110)), "true"),
          pg("pg-5", "Private", '<vlan xsi:type="VmwareDistributedVirtualSwitchPvlanSpec"><inherited>false</inherited><pvlanId>55</pvlanId></vlan>'), pg("pg-6", "No VLAN", one(0))]
HINT = {"net-host-1": """<returnval><device>vmnic0</device><connectedSwitchPort><devId>sw1.corp.example</devId><address>192.0.2.1</address><portId>GigabitEthernet1/0/5</portId><hardwarePlatform>cisco WS-C3850</hardwarePlatform><vlan>1</vlan><mgmtAddr>192.0.2.1</mgmtAddr></connectedSwitchPort></returnval>
<returnval><device>vmnic1</device></returnval>
<returnval><device>vmnic2</device><lldpInfo><chassisId>AA:00:00:00:00:02</chassisId><portId>Ethernet7</portId><timeToLive>120</timeToLive><parameter><key>System Name</key><value xsi:type="xsd:string">sw2</value></parameter>
<parameter><key>Management Address</key><value xsi:type="xsd:string">192.0.2.2</value></parameter><parameter><key>Port Description</key><value xsi:type="xsd:string">esx1 vmnic2</value></parameter></lldpInfo></returnval>"""}
def vm(ref, name, host, power="poweredOn", cards="", net="", ip="", template="false"):
    prop = lambda n, v: f"<propSet><name>{n}</name>{v}</propSet>" if v else ""
    return (f'<objects><obj type="VirtualMachine">{ref}</obj>' + prop("name", f"<val>{name}</val>") + prop("runtime.host", f'<val type="HostSystem">{host}</val>') + prop("runtime.powerState", f"<val>{power}</val>") + prop("config.template", f"<val>{template}</val>")
            + prop("config.hardware.device", f'<val xsi:type="ArrayOfVirtualDevice"><VirtualDevice xsi:type="VirtualDisk"><key>2000</key></VirtualDevice>{cards}</val>') + prop("guest.net", net and f'<val xsi:type="ArrayOfGuestNicInfo">{net}</val>') + prop("guest.ipAddress", ip and f"<val>{ip}</val>") + "</objects>")
card = lambda mac, back: f'<VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><backing xsi:type="x">{back}</backing><macAddress>{mac}</macAddress></VirtualDevice>'
VMS = [vm("vm-1", "web &amp; shop", "host-1", cards=card("AA:00:00:00:00:41", "<deviceName>Servers &amp; more</deviceName>") + card("aa:00:00:00:00:42", "<port><switchUuid>50 11</switchUuid><portgroupKey>pg-1</portgroupKey></port>"), ip="192.0.2.141"),
       vm("vm-2", "old", "host-2", "poweredOff", card("aa:00:00:00:00:43", "<deviceName>Gone</deviceName>")), vm("vm-3", "golden", "host-1", template="true"), vm("vm-4", "far", "host-3"),
       vm("vm-5", "six", "host-1", cards=card("aa:00:00:00:00:45", "<port><portgroupKey>pg-2</portgroupKey></port>"), ip="fe80::1", net="<GuestNicInfo><ipAddress>fe80::1</ipAddress><ipAddress>192.0.2.145</ipAddress><macAddress>aa:00:00:00:00:45</macAddress></GuestNicInfo>")]
ENV = '<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>%s</soapenv:Body></soapenv:Envelope>'
CALLS, BAD, VERSIONS = [], set(), ['<?xml version="1.0"?><namespaces version="1.0"><namespace><name>urn:vim25</name><version>8.0.2.0</version><priorVersions><version>7.0</version></priorVersions></namespace></namespaces>']
class VCenter(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def say(self, text, code=200, cookie=""):
        b = text.encode(); self.send_response(code)
        if cookie: self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self): self.say(VERSIONS[0], 200 if VERSIONS[0] else 404)
    def do_POST(self):
        said = self.rfile.read(int(self.headers["Content-Length"])).decode()
        method = said.split("<soapenv:Body><")[1].split(" ")[0]
        what = lambda tag: said.split(f"<{tag}")[1].split(">", 1)[1].split("<")[0]
        CALLS.append((method, said, self.headers.get("SOAPAction"), self.headers.get("Cookie") or ""))
        fault = lambda what, kind="x": self.say(ENV % f'<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{what}</faultstring><detail><{kind}Fault xmlns="urn:vim25" xsi:type="{kind}"/></detail></soapenv:Fault>', 500)
        back = lambda body, **k: self.say(ENV % f'<{method}Response xmlns="urn:vim25">{body}</{method}Response>', **k)
        if method in BAD: return fault("Cannot complete login due to an incorrect user name or password.", "InvalidLogin") if method == "Login" else fault("Permission to perform this operation was denied.", "NoPermission")
        if method == "RetrieveServiceContent": return back('<returnval><rootFolder type="Folder">group-d1</rootFolder><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><viewManager type="ViewManager">ViewManager</viewManager><sessionManager type="SessionManager">SessionManager</sessionManager></returnval>')
        if method == "Login": return back("<returnval><key>s</key></returnval>", cookie="vmware_soap_session=abc; Path=/; HttpOnly")
        if "vmware_soap_session" not in (self.headers.get("Cookie") or ""): return fault("The session is not authenticated.", "NotAuthenticated")
        if method == "CreateContainerView": return back(f'<returnval type="ContainerView">view-{what("type")}</returnval>')
        if method == "RetrievePropertiesEx":
            if "view-HostSystem" in said: return back(f"<returnval><token>1</token>{H1}</returnval>")
            if "view-DistributedVirtualPortgroup" in said: return back(f"<returnval>{''.join(GROUPS)}</returnval>")
            if "view-VirtualMachine" in said: return fault("Permission to perform this operation was denied.", "NoPermission") if "VirtualMachine" in BAD else back(f"<returnval>{''.join(VMS)}</returnval>")
            return back('<returnval><objects><obj type="VmwareDistributedVirtualSwitch">dvs-1</obj><propSet><name>uuid</name><val>50 11</val></propSet></objects></returnval>')
        if method == "ContinueRetrievePropertiesEx": return back(f"<returnval>{H2}{H3}</returnval>")
        if method == "QueryNetworkHint": return back(HINT.get(what("_this"), ""))
        back("")
srv = HTTPServer(("127.0.0.1", 0), VCenter); threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_port}"
def read(user="svc@vsphere.local", password="p<&>"):
    CALLS.clear(); s = requests.Session(); s.trust_env = False
    api = vsphere.Vsphere(base, s, timeout=5); api.sign_in(user, password); got = vsphere.read(api); api.sign_out(); return got

print("== reading")
rows, both = read()
l3, machines = [r for r in both if r["kind"] == "vlans"], [r for r in both if r["kind"] == "guests"]
methods = {c[0] for c in CALLS}
check("only calls that read (a view is this session's own list)", methods == {"RetrieveServiceContent", "Login", "CreateContainerView", "RetrievePropertiesEx", "ContinueRetrievePropertiesEx", "QueryNetworkHint", "Logout"}, methods)
check("in the newest version that vCenter speaks, with the password as it is", {c[2] for c in CALLS} == {"urn:vim25/8.0.2.0"} and "<password>p&lt;&amp;&gt;</password>" in next(c[1] for c in CALLS if c[0] == "Login"), {c[2] for c in CALLS})
check("a host on a Cisco switch, by CDP, with the native VLAN that the switch announced", rows[0] == {"device": "esx1.corp.example", "local_port": "vmnic0", "local_desc": "VMware ESXi", "local_caps": "host", "protocol": "CDP", "remote_name": "sw1.corp.example",
      "remote_port": "GigabitEthernet1/0/5", "remote_desc": "cisco WS-C3850", "remote_addr": "192.0.2.1", "remote_native": "1"}, rows[0])
check("...and on one that says it over LLDP", (rows[1]["protocol"], rows[1]["local_port"], rows[1]["remote_name"], rows[1]["remote_port"], rows[1]["remote_addr"], rows[1]["remote_chassis"], rows[1]["remote_port_desc"]) == ("LLDP", "vmnic2", "sw2", "Ethernet7", "192.0.2.2", "aa:00:00:00:00:02", "esx1 vmnic2") and len(rows) == 2, rows)
by = {r["device"]: {p["port"]: (p["mode"], p["vlans"]) for p in r["ports"]} for r in l3}
check("a standard switch's port groups on its network ports; untagged, and tagged by the guests, name no VLAN", by["esx1.corp.example"]["vmnic0"] == by["esx1.corp.example"]["vmnic1"] == ("trunk", "20"), by)
check("a distributed switch's, private VLANs and ranges too; not the uplinks or one that passes everything", by["esx1.corp.example"]["vmnic2"] == ("trunk", "30,40-42,55"), by["esx1.corp.example"])
check("the port groups' names", l3[0]["names"] == {"20": "Servers & more", "30": "Database", "40": "", "41": "", "42": "", "55": "Private"} and l3[0]["uses"], l3[0]["names"])
check("a second page of hosts is read; one that is disconnected is not", set(by) == {"esx1.corp.example", "esx2.corp.example"} and by["esx2.corp.example"] == {"vmnic0": ("", "")}, by)
named = {g["name"]: (r["device"], g["macs"], g["addr"], g["vlans"], g["on"], g["port"]) for r in machines for g in r["guests"]}
check("the virtual machines of each host: their network cards, the port groups these are in and their VLANs", named.get("web & shop") == ("esx1.corp.example", ["aa:00:00:00:00:41", "aa:00:00:00:00:42"], "192.0.2.141", "20,30", True, "Servers & more, Database"), named)
check("...one that is off; one on a port group with several VLANs, by its IPv4 address", named.get("old") == ("esx2.corp.example", ["aa:00:00:00:00:43"], "", "", False, "Gone") and named.get("six") == ("esx1.corp.example", ["aa:00:00:00:00:45"], "192.0.2.145", "40-42", True, "Firewall"), named)
check("...not the templates, nor those of a host that is not connected", set(named) == {"web & shop", "old", "six"} and [r["count"] for r in machines] == [2, 1], named)
BAD.add("VirtualMachine"); rows2, l32 = read(); BAD.clear()
check("an account that may not see them still gives the rest, and it is told", rows2 == rows and [r for r in l32 if r["kind"] == "vlans"] == l3 and "Permission" in l32[-1]["error"], l32[-1])
BAD.add("QueryNetworkHint"); rows, l3 = read(); BAD.clear()
check("where the switch ports may not be read the VLANs still are, and it is told", rows == [] and l3[0]["ports"] and "Permission" in l3[0]["error"], l3[0]["error"])
VERSIONS[0] = ""; read(); check("a vCenter that does not list its versions is asked in one that all have", {c[2] for c in CALLS} == {f"urn:vim25/{vsphere.VERSION}"})


print("== refused")
BAD.add("Login")
try: read(); said = ""
except ValueError as e: said = str(e)
check("a wrong password says so, without it", said == "vCenter rejected the login: check the user name and password" and not any(c[0] == "Logout" for c in CALLS), said)
BAD.clear(); BAD.add("RetrievePropertiesEx")
try: read(); said = ""
except ValueError as e: said = str(e)
check("what the account may not read", said == "vCenter: Permission to perform this operation was denied.", said)
BAD.clear()

print("== on the map")
import keyring
keyring.get_password = lambda s, u: "p"
def dev(name, h, vendor, port=0): db.save_device(dict(name=name, vendor=vendor, host=h, port=port, platform="", username="svc", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""))
dev("vcenter", "192.0.2.50", "vmware"); dev("sw1", "192.0.2.1", "cisco"); dev("esx1", "192.0.2.51", "esxi")
asked = []
class Direct(vsphere.Vsphere):
    def __init__(self, b, s, **kw): asked.append((b, kw)); s.trust_env = False; super().__init__(base, s, timeout=5)
real, vsphere.Vsphere = vsphere.Vsphere, Direct
rows, l3 = topology.discover(db.find_device("vcenter")); vsphere.Vsphere = real
check("a vCenter in the inventory is asked over HTTPS, and its key stays there", asked[0][0] == "https://192.0.2.50" and "hooks" in asked[0][1] and CALLS[-1][0] == "Logout", asked)
nodes, links = topology.build_graph(rows)
vlans.on_links(links, l3 + [vlans.row([vlans.access("Gi1/0/5", "20")], device="sw1")], nodes)
l = next(l for l in links if "sw1" in (l["a"], l["b"]))
check("a host is its own device in the inventory, on its switch port, and what does not match is told", {l["a"], l["b"]} == {"esx1", "sw1"} and l["mismatch"] == ["esx1 is a trunk, sw1 an access port in VLAN 20"], l)
srv.shutdown()
print(f"\n{ok} passed, {bad} failed")
raise SystemExit(1 if bad else 0)
