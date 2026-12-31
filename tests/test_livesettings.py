# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The settings of UniFi, vCenter and ESXi that a scan reads for the hardening rules (core/livesettings.py). Against a stand-in console and vCenter, no network.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import json, os, re, sys, time
from urllib.parse import urlsplit
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "live%d.db" % int(time.time())); os.environ["APPDATA"] = SP
from core import db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u), "Vault-pass-1")
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
import requests
from core import accepted, advisories, hardening as H, livesettings as L, vendors

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

# ---------------------------------------------------------------- the stand-ins: every request ends here
ASKED, REFUSE = [], {}                       # REFUSE: {(address, the start of a path, or SOAP method, or the kind asked for): status}
def answer(request, status=200, body=b"", headers=None):
    r = requests.Response(); r.status_code, r._content, r.request, r.url = status, body if isinstance(body, bytes) else body.encode(), request, request.url
    r.headers.update(headers or {}); return r
def send(self, request, **kw):
    at = urlsplit(request.url); body = (request.body or b"").decode() if isinstance(request.body, bytes) else request.body or ""
    ASKED.append((request.method, at.hostname, at.path, body))
    if at.hostname not in HOSTS: raise requests.ConnectionError("nothing there")
    return HOSTS[at.hostname](request, at.path, body)
requests.adapters.HTTPAdapter.send = send
refused = lambda host, *words: next((code for (h, w), code in REFUSE.items() if h == host and any(x.startswith(w) for x in words)), None)

SETTINGS = [{"key": "mgmt", "x_ssh_enabled": True, "x_ssh_username": "admin", "x_ssh_password": "Dev-secret-1"}, {"key": "usg", "upnp_enabled": True}, {"key": "ips", "ips_mode": "disabled"},
            {"key": "rsyslogd", "enabled": False}, {"key": "snmp", "enabled": True, "community": "Hidden-comm", "enabledV3": False, "x_password": "Snmp-secret"}]
WLANS = [{"name": "Office", "enabled": True, "security": "wpapsk", "wpa_mode": "wpa2", "wpa_enc": "ccmp", "pmf_mode": "disabled", "x_passphrase": "Short-psk1"},
         {"name": "Lobby", "enabled": True, "security": "open", "networkconf_id": "n2", "pmf_mode": "disabled"}, {"name": "Old", "enabled": False, "security": "wep"}]
NETS = [{"_id": "n1", "name": "LAN", "purpose": "corporate"}, {"_id": "n2", "name": "Guests", "purpose": "guest"},
        {"_id": "n3", "name": "Home office", "purpose": "remote-user-vpn", "vpn_type": "l2tp-server", "enabled": True, "x_ipsec_pre_shared_key": "Vpn-secret"}]
FORWARDS = [{"name": "Terminal", "enabled": True, "src": "any", "dst_port": "33890", "fwd_port": "3389", "fwd": "10.0.0.9"}, {"name": "Vendor", "enabled": True, "src": "198.51.100.7", "dst_port": "22", "fwd_port": "22"},
            {"name": "Off", "enabled": False, "src": "any", "dst_port": "22", "fwd_port": "22"}, {"name": "Group", "enabled": True, "src": "any", "src_firewall_group_id": "g1", "dst_port": "23", "fwd_port": "23"}]
SITES = [{"name": "default", "desc": "Head office"}]
def console(request, path, body):
    code = refused("192.0.2.10", path.rpartition("/proxy/network/")[2], path)
    if code: return answer(request, code, "{}")
    said = {"api/self/sites": SITES, "get/setting": SETTINGS, "rest/wlanconf": WLANS, "rest/networkconf": NETS, "rest/portforward": FORWARDS, "stat/device": [{"type": "udm", "model": "UDMPRO"}, {"type": "usw"}]}
    return answer(request, 200, json.dumps({"data": next((v for k, v in said.items() if path.endswith(k)), [])}))

REST = {"access/ssh": True, "access/shell": {"enabled": False, "timeout": 0}, "logging/forwarding": [], "timesync": "NTP", "ntp": ["192.0.2.1"], "recovery/backup/schedules": {"default": {"enable": True}},
        "networking/firewall/inbound": [], "tls/profiles/global": {"profile": "COMPATIBLE"}}
prop = lambda n, v, kind="": f'<propSet><name>{n}</name><val{kind and f" xsi:type={chr(34)}{kind}{chr(34)}"}>{v}</val></propSet>'
option = lambda k, v, kind="xsd:long": f'<OptionValue xsi:type="OptionValue"><key>{k}</key><value xsi:type="{kind}">{v}</value></OptionValue>'
service = lambda k, running, policy: f"<service><key>{k}</key><label>{k}</label><required>false</required><running>{running}</running><policy>{policy}</policy></service>"
security = lambda p, m, f: f"<security><allowPromiscuous>{p}</allowPromiscuous><macChanges>{m}</macChanges><forgedTransmits>{f}</forgedTransmits></security>"
def host(ref, name, address, state="connected", more=""):
    return (f'<objects><obj type="HostSystem">{ref}</obj>' + prop("name", name) + prop("runtime.connectionState", state) + f'<propSet><name>configManager.snmpSystem</name><val type="HostSnmpSystem">snmp-{ref}</val></propSet>'
            + prop("config.network.vnic", f"<HostVirtualNic><device>vmk0</device><spec><ip><dhcp>false</dhcp><ipAddress>{address}</ipAddress></ip></spec></HostVirtualNic>") + more + "</objects>")
BAD = (prop("config.option", option("UserVars.ESXiShellTimeOut", 0) + option("UserVars.ESXiShellInteractiveTimeOut", 900) + option("Security.AccountLockFailures", 5) + option("Security.AccountUnlockTime", 900)
            + option("Security.PasswordQualityControl", "retry=3 min=disabled,disabled,disabled,7,7", "xsd:string") + option("Syslog.global.logHost", "", "xsd:string") + option("Config.HostAgent.plugins.solo.enableMob", "false", "xsd:boolean")
            + option("Config.HostAgent.plugins.hostsvc.esxAdminsGroupAutoAdd", "true", "xsd:boolean") + option("UserVars.Something.Password", "Option-secret", "xsd:string"))
       + prop("config.service", service("TSM-SSH", "true", "on") + service("TSM", "false", "off") + service("ntpd", "true", "on") + service("vpxa", "true", "on")) + prop("config.lockdownMode", "lockdownDisabled")
       + prop("config.dateTimeInfo", "<timeZone/><ntpConfig><server>192.0.2.1</server><server>192.0.2.2</server></ntpConfig>")
       + prop("config.firewall", "<defaultPolicy><incomingBlocked>true</incomingBlocked><outgoingBlocked>true</outgoingBlocked></defaultPolicy>"
              "<ruleset><key>sshServer</key><label>SSH Server</label><enabled>true</enabled><allowedHosts><allIp>true</allIp></allowedHosts></ruleset><ruleset><key>vSphereClient</key><label>vSphere Web Client</label><enabled>true</enabled><allowedHosts><allIp>false</allIp></allowedHosts></ruleset>"
              "<ruleset><key>dns</key><label>DNS Client</label><enabled>true</enabled><allowedHosts><allIp>true</allIp></allowedHosts></ruleset>")
       + prop("config.authenticationManagerInfo", '<authConfig xsi:type="HostLocalAuthenticationInfo"><enabled>true</enabled></authConfig><authConfig xsi:type="HostActiveDirectoryInfo"><enabled>true</enabled><joinedDomain>corp.example</joinedDomain></authConfig>')
       + prop("config.network.vswitch", f"<HostVirtualSwitch><name>vSwitch0</name><spec><policy>{security('false', 'true', 'true')}</policy></spec></HostVirtualSwitch>")
       + prop("config.network.portgroup", f"<HostPortGroup><spec><name>Servers</name><policy/></spec><computedPolicy>{security('false', 'false', 'false')}</computedPolicy></HostPortGroup>"))
ESX = [host("host-1", "esx1.corp.example", "192.0.2.51", more=BAD), host("host-2", "esx2.corp.example", "192.0.2.52"), host("host-3", "esx3.corp.example", "192.0.2.53", "disconnected", BAD)]
group = lambda ref, name, policy, uplink="false": f'<objects><obj type="DistributedVirtualPortgroup">{ref}</obj>' + prop("name", name) + prop("config.uplink", uplink) + prop("config.defaultPortConfig", policy, "VMwareDVSPortSetting") + "</objects>"
value = lambda p, m, f: "<securityPolicy><inherited>false</inherited>" + "".join(f"<{t}><inherited>false</inherited><value>{v}</value></{t}>" for t, v in (("allowPromiscuous", p), ("macChanges", m), ("forgedTransmits", f))) + "</securityPolicy>"
GROUPS = [group("pg-1", "Database", value("false", "false", "false")), group("pg-2", "Sensor", value("true", "false", "false")), group("pg-3", "Newer", "<macManagementPolicy><allowPromiscuous>false</allowPromiscuous><macChanges>false</macChanges><forgedTransmits>true</forgedTransmits></macManagementPolicy>"),
          group("pg-4", "Uplinks", value("true", "true", "true"), "true")]
SNMP = lambda ref, on, *names: f'<objects><obj type="HostSnmpSystem">{ref}</obj>' + prop("configuration", f"<enabled>{on}</enabled><port>161</port>" + "".join(f"<readOnlyCommunities>{n}</readOnlyCommunities>" for n in names)) + "</objects>"
ENV = '<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>%s</soapenv:Body></soapenv:Envelope>'
def vcenter(request, path, body, at="192.0.2.50"):
    if path == "/api/session" and request.method == "POST": return answer(request, refused(at, "login") or 201, '"token"')
    if path.startswith("/api/appliance/"):
        name = path[len("/api/appliance/"):]; code = refused(at, name) or (200 if name in REST else 404)
        return answer(request, code, json.dumps(REST.get(name)))
    if path != "/sdk": return answer(request, 204 if request.method == "DELETE" else 404)
    method = re.search(r"Body><(\w+)", body)[1]
    kind = (re.search(r"<propSet><type>(\w+)", body) or ["", ""])[1]
    if refused(at, method, *([kind] if kind else [])): return answer(request, 500, ENV % "<soapenv:Fault><faultstring>Permission to perform this operation was denied.</faultstring></soapenv:Fault>")
    said = {"RetrieveServiceContent": "<returnval><rootFolder>g</rootFolder><propertyCollector>p</propertyCollector><viewManager>v</viewManager><sessionManager>s</sessionManager></returnval>",
            "CreateContainerView": "<returnval>view</returnval>"}.get(method, "")
    if method == "RetrievePropertiesEx":
        said = "<returnval>" + "".join({"HostSystem": ESX, "DistributedVirtualPortgroup": GROUPS, "HostSnmpSystem": [SNMP("snmp-host-1", "true", "public", "Esx-comm"), SNMP("snmp-host-2", "false", "private")]}[kind]) + "</returnval>"
    return answer(request, 200, ENV % f'<{method}Response xmlns="urn:vim25">{said}</{method}Response>')
HOSTS = {"192.0.2.10": console, "192.0.2.50": vcenter}

def dev(name, vendor, address, **k):
    db.save_device({**dict(name=name, vendor=vendor, host=address, port=0, platform="", username="svc", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""), **k})
    return db.find_device(name)
def scan(d):
    ASKED.clear(); L.begin(); return {r.check.removeprefix(H.PREFIX): (r.status, re.sub(r" \(read \d{4}-\d\d-\d\d \d\d:\d\d\)$", " (read)", r.message)) for r in H.scan(d)}
NOTE, UNSEEN, UNSEEN_V = "Hardening", "Toner could not read this setting with this login or key.", "Toner could not read this setting from vCenter with this account."
SECRETS = ("Dev-secret-1", "Hidden-comm", "Snmp-secret", "Short-psk1", "Vpn-secret", "Option-secret", "Esx-comm", "Vault-pass-1")

print("== UniFi")
edge, key = dev("edge", "unifi", "192.0.2.10"), dev("edge-key", "unifi_network", "192.0.2.10")
got = scan(edge)
want = {"Open Wi-Fi network": ("WARN", "no password and no encryption on Lobby (for guests) (read)"), "Outdated Wi-Fi encryption": ("OK", H.KEPT), "Short Wi-Fi password": ("WARN", "the password of Office is shorter than 12 characters (read)"),
        "Protected Management Frames disabled": ("WARN", "PMF is disabled on Office (read)"), "UPnP on": ("WARN", "UPnP is on (read)"), "Intrusion prevention off": ("WARN", "Intrusion Prevention is off (read)"),
        "SSH to UniFi devices on": ("WARN", "Device SSH Authentication is on (read)"), "SNMP community public or private": ("OK", H.KEPT), "SNMP version 1 or 2c in use": ("WARN", "SNMP version 1 and 2c is on (read)"),
        "No logging host": ("WARN", "no SIEM or syslog server is set (read)"), "Remote access forwarded from the internet": ("FAIL", "Terminal forwards Remote Desktop from any address (read)"), "L2TP VPN server on": ("WARN", "an L2TP VPN server is on: Home office (read)")}
check("each rule, from what the console says; what is switched off or limited to an address doesn't count", got == want, {k: (got.get(k), want.get(k)) for k in {*got, *want} if got.get(k) != want.get(k)})
check("nothing is changed: only the sign-in and the sign-out are sent, the rest is read", {(m, p) for m, _h, p, _b in ASKED if m != "GET"} == {("POST", "/api/auth/login"), ("POST", "/api/auth/logout")}, ASKED)
snapshot = json.dumps(L.read(edge)); check("no secret is in what the rules are given", not [s for s in SECRETS if s in snapshot], snapshot)
check("a console by its API key has the same rules", scan(key) == want and not [a for a in ASKED if a[0] != "GET"])
REFUSE[("192.0.2.10", "api/s/default/get/setting")] = 403; got = scan(edge)
check("what the account may not read is N/A, and the rest is still told", got["UPnP on"] == ("N/A", UNSEEN) and got["Open Wi-Fi network"][0] == "WARN", got)
REFUSE[("192.0.2.10", "api/s/")] = 403; check("nothing readable at all is one line that says so", scan(edge) == {NOTE: ("N/A", L.REFUSED.format("this login or key may not read them. A view-only admin of the site is enough."))}, scan(edge)); REFUSE.clear()
WLANS[0]["x_passphrase"] = "********"; check("a password that is hidden from the account is not taken for a long one", scan(edge)["Short Wi-Fi password"] == ("N/A", UNSEEN)); WLANS[0]["x_passphrase"] = "Short-psk1"
SITES.append({"name": "shop1", "desc": "Shop"}); got = scan({**edge, "site": "*"}); SITES.pop()
check("with more sites a finding names the site, as people call it", got["UPnP on"] == ("WARN", "Head office: UPnP is on; Shop: UPnP is on (read)"), got.get("UPnP on"))
check("a console that doesn't answer", scan({**edge, "host": "192.0.2.99"}) == {NOTE: ("N/A", "The settings could not be read: ConnectionError")}, scan({**edge, "host": "192.0.2.99"}))
check("UniFi Protect and the cloud have no rules", all(scan(dev(v, v, "192.0.2.10")) == {NOTE: ("N/A", H.NO_RULES)} and not ASKED for v in ("unifi_protect", "unifi_cloud")))

print("== vCenter")
esx1 = dev("WetESXi", "esxi", "192.0.2.51")
check("an ESXi host without a vCenter in the Inventory says where its settings come from", scan(esx1) == {NOTE: ("N/A", L.NO_VCENTER)} and not ASKED, scan(esx1))
vc = dev("center", "vmware", "192.0.2.50"); got = scan(vc)
want = {"SSH or Bash shell on": ("WARN", "SSH is on (read)"), "No logging host": ("WARN", "no syslog server is set (read)"), "Clock not synchronized": ("OK", H.KEPT), "No scheduled backup of vCenter": ("OK", H.KEPT),
        "TLS profile allows old ciphers": ("WARN", "the TLS profile is COMPATIBLE (read)"), "Management not limited by address": ("WARN", "the appliance's firewall has no rules: any address may connect (read)"),
        "Promiscuous mode accepted": ("WARN", "1 of 3 distributed port groups accept promiscuous mode: Sensor (read)"), "Forged addresses accepted": ("WARN", "1 of 3 distributed port groups accept forged transmits or MAC address changes: Newer (read)")}
check("each rule, from the appliance and its distributed switches, not the uplinks", got == want, {k: (got.get(k), want.get(k)) for k in {*got, *want} if got.get(k) != want.get(k)})
soap = {re.search(r"Body><(\w+)", b)[1] for _m, _h, p, b in ASKED if p == "/sdk" and b}
check("only calls that read, and both sessions are closed", soap == {"RetrieveServiceContent", "Login", "CreateContainerView", "RetrievePropertiesEx", "Logout"} and {(m, p) for m, _h, p, _b in ASKED if p != "/sdk" and m != "GET"} == {("POST", "/api/session"), ("DELETE", "/api/session")}, soap)
for part in ("access", "logging"): REFUSE[("192.0.2.50", part)] = 403
got = scan(vc); REFUSE.clear()
check("what the account may not read is N/A", got["SSH or Bash shell on"] == got["No logging host"] == ("N/A", UNSEEN_V) and got["TLS profile allows old ciphers"][0] == "WARN", got)
del REST["tls/profiles/global"]; check("a version without TLS profiles", scan(vc)["TLS profile allows old ciphers"] == ("N/A", "This version of vCenter has no TLS profiles, or Toner could not read them.")); REST["tls/profiles/global"] = {"profile": "NIST_2024"}
REST["recovery/backup/schedules"] = [{"key": "default", "value": {"enable": False}}]; check("a schedule that is switched off is no backup, in either way it is written", scan(vc)["No scheduled backup of vCenter"][0] == "WARN")

print("== ESXi")
got = scan(esx1)
want = {"SSH on": ("WARN", "SSH is running and starts with the host (read)"), "ESXi Shell on": ("OK", H.KEPT), "Lockdown mode off": ("WARN", "lockdown mode is off (read)"), "SSH and Shell without a time limit": ("WARN", "ESXiShellTimeOut is 0 (read)"),
        "Weak account lockout": ("OK", H.KEPT), "Password minimum under 15": ("WARN", "passwords of 7 characters are accepted (read)"), "No logging host": ("WARN", "Syslog.global.logHost is not set (read)"), "Clock not synchronized": ("OK", H.KEPT),
        "Managed Object Browser on": ("OK", H.KEPT), "Domain group becomes administrator by its name": ("FAIL", "esxAdminsGroupAutoAdd is on: a domain group becomes administrator of the host by its name alone (read)"), "SLP service on": ("OK", H.KEPT),
        "SNMP community public or private": ("FAIL", "SNMP is on with the community public (read)"), "Firewall lets everything in": ("OK", H.KEPT), "Management not limited by address": ("WARN", "any address may connect to: SSH Server (read)"),
        "Promiscuous mode accepted": ("OK", H.KEPT), "Forged addresses accepted": ("WARN", "1 of 2 standard switches and port groups accept forged transmits or MAC address changes: vSwitch0 (read)")}
check("each rule, for a host found by its address, from its vCenter", got == want, {k: (got.get(k), want.get(k)) for k in {*got, *want} if got.get(k) != want.get(k)})
snapshot = json.dumps(L.read(esx1)); check("no secret is in what the rules are given, nor a setting they don't ask for", not [s for s in SECRETS if s in snapshot] and "Something" not in snapshot and "vpxa" not in snapshot, snapshot)
got = scan(dev("esx2", "esxi", "esx2.elsewhere.example"))
check("a host by its short name; what vCenter doesn't say is N/A, never kept", got["SSH on"] == got["Lockdown mode off"] == ("N/A", UNSEEN_V) and got["SNMP community public or private"] == ("OK", H.KEPT), got)
check("a host that vCenter has lost, and one that it doesn't know", scan(dev("esx3", "esxi", "192.0.2.53")) == {NOTE: ("N/A", L.AWAY)} and scan(dev("other", "esxi", "192.0.2.77")) == {NOTE: ("N/A", L.NOT_LISTED)})
which = lambda name, address, *hosts: (L.which({"name": name, "host": address}, [{"name": n, "addresses": [a]} for n, a in hosts]) or {}).get("name")
check("two hosts of one short name are not guessed between; the full name decides", which("esx1", "192.0.2.9", ("esx1.a.example", "192.0.2.1"), ("esx1.b.example", "192.0.2.2")) is None and which("esx1.b.example", "192.0.2.9", ("esx1.a.example", "192.0.2.1"), ("esx1.b.example", "192.0.2.2")) == "esx1.b.example")

print("== one scan")
db.set_setting("rules_update", "manual"); db.set_setting("cve_update", "manual"); db.set_setting("scan_enabled", False)
four = [db.find_device(n) for n in ("center", "WetESXi", "esx2", "esx3")]
ASKED.clear(); rows = advisories.scan_all(four)
logins = lambda: sum(1 for m, _h, p, _b in ASKED if (m, p) == ("POST", "/api/session"))
check("a vCenter is asked once for itself and all its hosts", logins() == 1 and len({r.device for r in rows}) == 4, logins())
ASKED.clear(); advisories.scan_all(four[:2]); check("...and again in the next scan", logins() == 1)
REFUSE[("192.0.2.50", "login")] = 401; ASKED.clear(); rows = [r for r in advisories.scan_all(four) if r.check.startswith("Hardening")]; REFUSE.clear()
check("a password it refuses is tried once, not once for every host, and not at /sdk too", logins() == 1 and not [a for a in ASKED if a[2] == "/sdk"], ASKED)
check("...and every row says so", len(rows) == 4 and all(r.status == "N/A" and "rejected the login" in r.message for r in rows) and "center: " in rows[1].message, [(r.device, r.message) for r in rows])
REFUSE[("192.0.2.50", "HostSystem")] = 500; a, b = scan(vc), scan(esx1); REFUSE.clear()
check("a login that may not see the hosts still gives vCenter's own settings, and the host's row says why", a["SSH or Bash shell on"][0] == "WARN" and set(b) == {NOTE} and "Permission" in b[NOTE][1], b)
db.save_device({**vc, "enabled": 0}); check("a vCenter that is switched off in the Inventory isn't asked", scan(esx1) == {NOTE: ("N/A", L.NO_VCENTER)}); db.save_device({**vc, "enabled": 1})
off = [r.id for v in H.vendors() if v.id == "unifi" for r in v.rules]; db.set_setting("hardening_off", off); check("with every rule off, nothing is asked", scan(edge) == {} and not ASKED); db.set_setting("hardening_off", [])
found = next(r for r in H.scan(edge) if r.check.endswith("UPnP on"))
entry = {"finding": re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d", "2026-01-01 01:01", found.message)}
check("a finding is the same one at the next scan, whenever it was read, so it can be accepted", accepted._parts(entry["finding"]) == accepted._parts(found.message) and "read" not in accepted._parts(found.message)[0], found.message)
check("every vendor whose settings are read is one Toner has, with rules", all(vendors.get(v) and L.VENDORS[v] in {x.id for x in H.vendors()} for v in L.VENDORS))
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
