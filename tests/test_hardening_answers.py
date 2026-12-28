# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Hardening rules that answered wrongly: an OK on a device that has the problem, a finding on one that is set up properly, and
# the rows of rules that do not apply to the device. The rules themselves are in test_hardening.py.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import json, os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "answers%d.db" % int(time.time())); os.environ["APPDATA"] = SP
from core import backup, db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u))
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from core import advisories as A
from core import hardening as H

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

def ask(key, text, plat="", vendor="cisco"):
    return {k: (s, m) for k, s, m in H.findings(text, plat, (), vendor)}[key]
IOS, XE, NX, ASA = H.IOS, H.XE, H.NXOS, H.ASA
OK = ("OK", H.KEPT)
NOT_HERE = ("N/A", H.NOT_HERE)

print("== Cisco: login, SNMP, SSH")
AAA = "aaa new-model\nline vty 0 4\n transport input ssh\n"
check("IOS with aaa new-model prints no login line for the default method: kept", ask("vty login", AAA, XE) == OK, ask("vty login", AAA, XE))
check("...but no login is still a finding", ask("vty login", AAA + " no login\n", XE) == ("FAIL", "no login on line vty 0 4"))
check("...and so is a line without login when aaa new-model is off", ask("vty login", AAA.replace("aaa new-model\n", ""), XE)[0] == "FAIL")
NXCFG = "feature ssh\nline vty\n  exec-timeout 10\n"
check("NX-OS has no login line: the rule does not apply", ask("vty login", NXCFG, NX) == NOT_HERE, ask("vty login", NXCFG, NX))
RW_NX = "snmp-server community s3cret group network-admin\n"
check("NX-OS: group network-admin is read-write, and the name is not shown", ask("snmp community", RW_NX, NX) == ("FAIL", "read-write community: snmp-server community <masked>"), ask("snmp community", RW_NX, NX))
check("NX-OS: group network-operator is not", ask("snmp community", RW_NX.replace("admin", "operator"), NX) == OK)
ACL_NX = "snmp-server community a1 group network-operator\nsnmp-server community b2 group network-operator\nsnmp-server community a1 use-acl SNMP\n"
check("NX-OS: an access list on a line of its own counts, per community", ask("snmp acl", ACL_NX, NX) == ("WARN", "1 of 2 without an access list: snmp-server community <masked>"), ask("snmp acl", ACL_NX, NX))
check("NX-OS: use-ipv4acl counts too", ask("snmp acl", ACL_NX + "snmp-server community b2 use-ipv4acl X use-ipv6acl Y\n", NX) == OK)
check("NX-OS: the use-acl lines are not counted as communities", ask("snmp v2c", ACL_NX, NX)[1].startswith("2 communities"), ask("snmp v2c", ACL_NX, NX))
check("IOS: an IPv6 access list with an IPv4 one counts", ask("snmp acl", "snmp-server community x RO ipv6 V6 10\n", IOS) == OK and ask("snmp acl", "snmp-server community x view v RO 10\n", IOS) == OK
      and ask("snmp acl", "snmp-server community x RO\n", IOS)[0] == "WARN" and ask("snmp acl", "snmp-server community RO RO\n", IOS)[0] == "WARN")
HOST = "snmp-server host inside 10.0.0.5 community ***** version 2c\n"
for text in (HOST, "snmp-server community *****\n", HOST + "snmp-server community *****\n"):
    check("ASA: a community the ASA itself hides is N/A, not OK", ask("snmp community", text, ASA)[0] == "N/A" and "the ASA prints it as *****" in ask("snmp community", text, ASA)[1], ask("snmp community", text, ASA))
check("ASA: a community on the host line alone is version 2c in use", ask("snmp v2c", HOST, ASA) == ("WARN", "1 community (version 1 or 2c); 0 SNMPv3 users"), ask("snmp v2c", HOST, ASA))
check("ASA: a version 3 host is not", ask("snmp v2c", "snmp-server host inside 10.0.0.5 version 3 mon\n", ASA) == OK)
check("ASA: the masked copy of a host line cannot tell the version", ask("snmp v2c", backup.mask_secrets(HOST), ASA)[0] == "N/A" and ask("snmp community", backup.mask_secrets(HOST), ASA)[0] == "N/A", ask("snmp v2c", backup.mask_secrets(HOST), ASA))
check("ASA: a readable public community still fails, on either line", ask("snmp community", "snmp-server community public\n", ASA)[0] == "FAIL" and ask("snmp community", HOST.replace("*****", "public"), ASA)[0] == "FAIL")
check("ASA: communities take no access list, so that rule does not apply", ask("snmp acl", "snmp-server community *****\n", ASA) == NOT_HERE)
check("ASA 9.16 and later have no ssh version line and only version 2", ask("ssh version", "ASA Version 9.16(4)\n", ASA) == OK and ask("ssh version", "ASA Version 9.20(2)10\n", ASA) == OK)
check("...before that the line is needed, and with no version line too", ask("ssh version", "ASA Version 9.8(4)32\n", ASA)[0] == "WARN" and ask("ssh version", "hostname fw\n", ASA)[0] == "WARN")

print("== Cisco: ASA access lists and logging")
FW = """interface GigabitEthernet0/0
 nameif outside
 security-level 0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
"""
OPEN = "access-list acl_x extended permit ip any any{}\naccess-group acl_x in interface {}\n"
check("ASA: permit ip any any that ends in log is found", ask("acl any", FW + OPEN.format(" log", "outside"), ASA) == ("FAIL", "1 line permits everything: access-list acl_x extended permit ip any any log"), ask("acl any", FW + OPEN.format(" log", "outside"), ASA))
check("ASA: with a level and an interval too; inactive is not", ask("acl any", FW + OPEN.format(" log warnings interval 60", "outside"), ASA)[0] == "FAIL" and ask("acl any", FW + OPEN.format(" log inactive", "outside"), ASA) == OK)
check("ASA: the outbound list on the inside interface is not a finding", ask("acl any", FW + OPEN.format("", "inside"), ASA) == OK)
check("ASA: a list on both, applied globally, or on an interface with no level is one", all(ask("acl any", t, ASA)[0] == "FAIL" for t in (
      FW + OPEN.format("", "inside") + "access-group acl_x in interface outside\n", FW + OPEN.format("", "inside").replace("in interface inside", "global"), OPEN.format("", "dmz"))))
check("ASA: a list no interface uses is not", ask("acl any", FW + OPEN.format("", "outside").split("access-group")[0], ASA) == OK)
check("ASA: a logging host sends nothing until logging enable", ask("logging", "logging host inside 10.0.0.5\n", ASA) == ("WARN", "logging host is set but logging enable is not, so nothing is sent")
      and ask("logging", "logging enable\nlogging host inside 10.0.0.5\n", ASA) == OK and ask("logging", "logging enable\n", ASA) == ("WARN", "no logging host"))

print("== Cisco: switches and timeouts")
SW = "ip dhcp snooping\ninterface GigabitEthernet1/0/1\n switchport mode access\n"
check("DHCP snooping on with no VLAN protects nothing", ask("dhcp snooping", SW, XE) == ("WARN", "ip dhcp snooping is on but ip dhcp snooping vlan is not set, so no VLAN is covered") and ask("dhcp snooping", SW + "ip dhcp snooping vlan 10,20\n", XE) == OK, ask("dhcp snooping", SW, XE))
check("...on NX-OS too", ask("dhcp snooping", "feature dhcp\n" + SW, NX)[0] == "WARN" and ask("dhcp snooping", "feature dhcp\nip dhcp snooping vlan 10\n" + SW, NX) == OK)
check("Smart Install: a router is not asked, a switch is", ask("smart install", "hostname isr\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n", IOS) == ("N/A", H.NOT_SWITCH) and ask("smart install", SW, IOS)[0] == "WARN")
check("...also a switch whose ports are all left at their defaults", ask("smart install", "spanning-tree mode pvst\ninterface FastEthernet0/1\n", IOS)[0] == "WARN")
check("login block-for is a lockout", ask("lockout", "login block-for 900 attempts 3 within 120\n", IOS) == OK and ask("lockout", "hostname a\n", IOS)[0] == "WARN")
T = "line vty 0 4\n exec-timeout {}\n login local\n"
check("exec-timeout over 10 minutes is a finding, 10 is not", ask("exec-timeout", T.format("1440 0"), IOS) == ("WARN", "line vty 0 4: exec-timeout 1440 0 is over 10 minutes") and ask("exec-timeout", T.format("10 30"), IOS)[0] == "WARN"
      and ask("exec-timeout", T.format("10 0"), IOS) == OK and ask("exec-timeout", T.format("0 30"), IOS) == OK and ask("exec-timeout", T.format("0 0"), IOS) == ("WARN", "line vty 0 4: exec-timeout 0 0 never times out"), ask("exec-timeout", T.format("1440 0"), IOS))

print("== FortiGate")
HEAD = "#config-version=FGT60F-7.4.5-FW-build2702-240905:opmode=0:vdom=1:user=admin\n"
fg = lambda key, text: ask(key, HEAD + text, "", "fortinet")
def policy(src, service="ALL", n=1):
    return f'config firewall policy\n edit {n}\n  set srcintf "{src}"\n  set dstintf "lan"\n  set action accept\n  set srcaddr "all"\n  set dstaddr "all"\n  set service "{service}"\n next\nend\n'
def vdoms(root, cust):
    return ('config vdom\nedit root\nnext\nedit cust\nnext\nend\nconfig global\nconfig system interface\n edit "wan1"\n next\n edit "lan"\n next\nend\nend\n'
            f"config vdom\nedit root\n{root}end\nconfig vdom\nedit cust\n{cust}end\n")
VDOMS = vdoms(policy("wan1"), policy("lan", "HTTPS"))
check("two VDOMs that both have a policy 1: the open one is found and named with its VDOM", fg("fg policy any", VDOMS) == ("FAIL", "policy root/1: accept all from wan1"), fg("fg policy any", VDOMS))
check("...in the second VDOM too", fg("fg policy any", vdoms(policy("lan", "HTTPS"), policy("wan1"))) == ("FAIL", "policy cust/1: accept all from wan1"))
check("one VDOM: the policy keeps its plain number", fg("fg policy any", VDOMS.replace("edit cust\nnext\n", "").split("config vdom\nedit cust")[0]) == ("FAIL", "policy 1: accept all from wan1"))
LOGV = "config vdom\nedit a\nnext\nedit b\nnext\nend\nconfig vdom\nedit a\nconfig log eventfilter\n set event disable\nend\nend\nconfig vdom\nedit b\nconfig log eventfilter\n set event enable\nend\nend\n"
check("event logging off in one VDOM is found though the next has it on", fg("fg event log", LOGV)[0] == "WARN" and fg("fg event log", LOGV.replace("disable", "enable")) == OK, fg("fg event log", LOGV))
IFACE = 'config system interface\n edit "port1"\n  set ip {}\n  set allowaccess ping https ssh\n  set role {}\n next\nend\n'
SDWAN = 'config system sdwan\n config zone\n  edit "virtual-wan-link"\n  next\n  edit "overlay"\n  next\n end\n config members\n  edit 1\n   set interface "port1"\n  next\n  edit 2\n   set interface "hub-vpn"\n   set zone "overlay"\n  next\n end\nend\nconfig vpn ipsec phase1-interface\n edit "hub-vpn"\n next\nend\n'
PRIV = IFACE.format("10.0.0.2 255.255.255.0", "undefined")
check("an SD-WAN member is an internet link: admin access on it, and an open policy from its zone", fg("fg wan admin", SDWAN + PRIV) == ("FAIL", "port1: set allowaccess ping https ssh") and fg("fg policy any", SDWAN + PRIV + policy("virtual-wan-link")) == ("FAIL", "policy 1: accept all from virtual-wan-link"), fg("fg policy any", SDWAN + PRIV + policy("virtual-wan-link")))
check("...but a zone of VPN tunnels is not", fg("fg policy any", SDWAN + PRIV + policy("overlay")) == OK, fg("fg policy any", SDWAN + PRIV + policy("overlay")))
ZONE = 'config system zone\n edit "outside"\n  set interface "wan1" "wan2"\n next\n edit "inside"\n  set interface "port3"\n next\nend\n'
WAN12 = 'config system interface\n edit "wan1"\n next\n edit "port3"\n next\nend\n'
check("an ordinary zone counts by the interfaces in it", fg("fg policy any", WAN12 + ZONE + policy("outside"))[0] == "FAIL" and fg("fg policy any", WAN12 + ZONE + policy("inside")) == OK)
check("an interface with a public address counts, unless its role says LAN or DMZ", fg("fg wan admin", IFACE.format("9.9.9.2 255.255.255.0", "undefined"))[0] == "FAIL" and fg("fg wan admin", PRIV) == OK
      and fg("fg wan admin", IFACE.format("9.9.9.2 255.255.255.0", "dmz")) == OK)
ROUTE = 'config router static\n edit 1\n  set gateway {}\n  set device "port1"\n next\nend\n'
check("so does one with the default route to a public gateway; a private gateway, or a route to one network, does not", fg("fg wan admin", PRIV + ROUTE.format("9.9.9.1"))[0] == "FAIL" and fg("fg wan admin", PRIV + ROUTE.format("10.0.0.1")) == OK
      and fg("fg wan admin", PRIV + ROUTE.format("9.9.9.1").replace("set gateway", "set dst 10.9.0.0 255.255.0.0\n  set gateway")) == OK)
FULL = 'config system admin\n edit "ops"\n  set trusthost1 {}\n  set trusthost2 0.0.0.0 0.0.0.0\n  set ip6-trusthost1 ::/0\n next\nend\n'
check("trusted hosts written out as the default, anywhere, are none", fg("fg trusthost", FULL.format("0.0.0.0 0.0.0.0")) == ("WARN", "1 of 1 admins without trusted hosts: ops") and fg("fg trusthost", FULL.format("10.0.0.0 255.255.255.0")) == OK, fg("fg trusthost", FULL.format("0.0.0.0 0.0.0.0")))
SYS = "config log syslogd setting\n set status enable\n set mode reliable\n{}end\n"
check("reliable syslog with no encryption setting is not encrypted", fg("fg syslog", SYS.format("")) == ("WARN", "set mode reliable, enc-algorithm is disable (the default)") and fg("fg syslog", SYS.format(" set enc-algorithm high\n")) == OK, fg("fg syslog", SYS.format("")))
FAZ = 'config log fortianalyzer setting\n set status enable\n set server "10.0.0.9"\nend\n'
check("logging to FortiAnalyzer alone is enough; an unencrypted syslog beside it is still found", fg("fg syslog", FAZ) == OK and fg("fg syslog", FAZ + "config log syslogd setting\n set status enable\nend\n") == ("WARN", "set mode udp (unencrypted)"), fg("fg syslog", FAZ))
check("the second syslog server is read too", fg("fg syslog", SYS.format(" set enc-algorithm high\n") + "config log syslogd2 setting\n set status enable\nend\n") == ("WARN", "set mode udp (unencrypted)"))
check("NTP sync is off by default", fg("fg ntp", "config system global\nend\n") == ("WARN", "ntpsync is not enabled (disable is the default)") and fg("fg ntp", "config system ntp\n set ntpsync enable\nend\n") == OK)

print("== Palo Alto")
def pan(frm="any", svc="any", app="any", action="allow"):
    m = lambda t, v: f"<{t}><member>{v}</member></{t}>"
    return ('<config><devices><entry><vsys><entry><rulebase><security><rules><entry name="r">' + m("from", frm) + m("to", "any") + m("source", "any") + m("destination", "any")
            + m("application", app) + m("service", svc) + f"<action>{action}</action></entry></rules></security></rulebase></entry></vsys></entry></devices></config>")
pa = lambda **kw: ask("pa rule any", pan(**kw), "", "paloalto")
check("everything allowed from an outside zone is found, naming it", pa(frm="untrust") == ("FAIL", "rule r: everything from zone untrust, allow") and pa(frm="L3-Outside")[0] == "FAIL" and pa(frm="Internet")[0] == "FAIL", pa(frm="untrust"))
check("...and so is service application-default", pa(svc="application-default") == ("FAIL", "rule r: any to any, allow"), pa(svc="application-default"))
check("from an inside zone, one application, one port, or deny is not", all(x == OK for x in (pa(frm="trust"), pa(frm="untrust", app="ssl"), pa(svc="service-https"), pa(frm="untrust", action="deny"))))

print("== Juniper, HPE, MikroTik")
JN = "version 21.4R3;\nsystem {{\n login {{\n{}\n }}\n}}\n{}"
jn = lambda key, login="", rest="": ask(key, JN.format(login, rest), "", "juniper")
cls = lambda n, body: f"  class {n} {{\n   {body}\n  }}\n"
check("each class is read on its own: one with a timeout does not cover another", jn("jn idle timeout", cls("a", "idle-timeout 10;") + cls("b", "permissions all;")) == ("WARN", "class b: idle-timeout not set: set system login class b idle-timeout 10"))
USER = "  user joe {\n   class super-user;\n  }\n"
check("a user on a built-in class has no timeout", jn("jn idle timeout", USER) == ("WARN", "user joe: built-in class super-user has no idle-timeout: use a login class with idle-timeout 10"), jn("jn idle timeout", USER))
check("a user on a class with one is fine", jn("jn idle timeout", cls("a", "idle-timeout 10;") + USER.replace("super-user", "a")) == OK)
SRX = "security {\n zones {\n  security-zone trust {\n   interfaces {\n    ge-0/0/1.0;\n   }\n  }\n }\n}\n"
check("an SRX limits management by its zones: the lo0 filter rule does not apply", jn("jn lo0 filter", "", SRX) == NOT_HERE and jn("jn lo0 filter")[0] == "WARN", jn("jn lo0 filter", "", SRX))
OS = '; J9774A Configuration Editor; Created on release #YA.16.10.0003\nsnmp-server community "{}" operator{}\n'
hp = lambda *a: ask("hp snmp community", OS.format(*a), "aruba_osswitch", "hpe")
check("ArubaOS-Switch: unrestricted is write access", hp("corp99", " unrestricted") == ("FAIL", "read-write community: snmp-server community <masked>: set it to restricted") and hp("corp99", "") == OK and hp("corp99", " restricted") == OK, hp("corp99", " unrestricted"))
check("...and the masked copy says it cannot tell", ask("hp snmp community", backup.mask_secrets(OS.format("corp99", " unrestricted")), "aruba_osswitch", "hpe") == ("N/A", f"1 community; whether one is public, private or read-write cannot be told, {H.MASKED}"))
mt = lambda rule: ask("mt firewall", f"# by RouterOS 7.15\n/ip firewall filter\nadd {rule}\n", "", "mikrotik")
check("a drop rule for invalid packets, one port or one source is not a closed input chain", all(mt("action=drop chain=input " + r)[0] == "WARN" for r in ("connection-state=invalid", "protocol=tcp dst-port=53", "src-address-list=bad")))
check("one for everything else is", all(mt("action=drop chain=input" + r) == OK for r in ("", " in-interface-list=!LAN", ' comment="drop the rest" log=yes', " in-interface=ether1", " src-address-list=!mgmt", " connection-state=!established,related", " connection-state=new")))

print("== Windows")
def win(key, product=None, build="26100.2000", **reg):
    o = {"v": 1, "build": build, "dc": False, "joined": True, "reg": {n: None for n in ("SmbServerSigning", "SmbClientSigning", "Tls10Server", "Tls11Server", "CredGuardPolicy", "CredGuardLsa", "LmCompatibilityLevel")} | reg}
    if product: o["product"] = product
    return ask(key, json.dumps(o), "", "windows")
S25, W11, HOME = "Microsoft Windows Server 2025 Standard", "Microsoft Windows 11 Enterprise", "Microsoft Windows 11 Home"
check("Server 2025 requires signing on what it sends, not on what it receives", win("win smb signing", S25)[0] == "WARN" and "is off on server:" in win("win smb signing", S25)[1] and win("win smb signing", S25, SmbServerSigning=1) == OK, win("win smb signing", S25))
check("Windows 11 24H2 requires both, Home neither", win("win smb signing", W11) == OK and "is off on server, client:" in win("win smb signing", HOME)[1])
check("...and with no product name the server side is unknown", win("win smb signing") == ("N/A", H.UNREAD_SETTING))
check("TLS 1.0 and 1.1 are on when nothing is set, on 24H2 and Server 2025 too", win("win tls", S25)[0] == "WARN" and win("win tls", W11, build="26200.1")[0] == "WARN" and win("win tls", W11, Tls10Server=0, Tls11Server=0) == OK)
check("...a newer Windows whose default is not known is N/A", win("win tls", W11, build="28000.1") == ("N/A", H.UNREAD_SETTING))
check("Credential Guard does not apply to Pro and Home", win("win credential guard", "Microsoft Windows 11 Pro") == NOT_HERE and win("win credential guard", HOME) == NOT_HERE)
from core import hardening_windows as WIN
check("...where Windows turns it on by itself, an unset value says so", win("win credential guard", W11, build="22621.1") == win("win credential guard", S25) == ("N/A", WIN.CG_DEFAULT), win("win credential guard", S25))
check("...set to 0 there, or unset on an older Windows, it is a finding", win("win credential guard", S25, CredGuardPolicy=0)[0] == "WARN" and win("win credential guard", "Microsoft Windows Server 2022 Standard", build="20348.1")[0] == "WARN")
check("LAN Manager level 3 (the default) and 4 warn, lower fails", win("win ntlm")[0] == "WARN" and win("win ntlm", LmCompatibilityLevel=4)[0] == "WARN" and win("win ntlm", LmCompatibilityLevel=2)[0] == "FAIL" and win("win ntlm", LmCompatibilityLevel=5) == OK)

print("== the rows a scan adds")
def dev(name, vendor, platform="", version=""):
    d = {"name": name, "vendor": vendor, "host": "10.0.0.9", "platform": platform, "enabled": 1}
    d["id"] = db.save_device(d)
    if version: db.set_software(d, {"version": version})
    return db.find_device(name)
db.set_setting("scan_enabled", False)
nx = dev("n9k", "cisco", NX)
backup.store("n9k", NXCFG + "ntp server 10.0.0.1\n", mask=False)
rows = {r.check: r for r in A.scan(nx)[1:]}
gone = [k for k, s, m in H.findings(NXCFG, NX) if m in (H.NOT_HERE, H.NOT_SWITCH)]
check("a rule that does not apply to the device has no row", len(gone) > 10 and not any(r.message in (H.NOT_HERE, H.NOT_SWITCH) for r in rows.values()) and len(rows) == len(H.CISCO) - len(gone), list(rows))
check("a kept rule reads 'No problem found', not 'not found'", H.KEPT == "No problem found" and rows["Hardening: No NTP server"].message == "No problem found")
asa = dev("asa", "cisco", ASA)
backup.store("asa", "hostname fw\nsnmp-server community *****\n", mask=False)
check("a rule that applies but cannot be told keeps its N/A row", {r.check: r.status for r in A.scan(asa)}["Hardening: SNMP community public, private or read-write"] == "N/A")
srv = dev("srv", "windows", version=S25 + " (build 26100.2000)")
db.set_device_settings(srv, {"v": 1, "build": "26100.2000", "dc": False, "joined": True, "reg": {"SmbServerSigning": None, "SmbClientSigning": None}, "policy": {}, "audit": {}})
check("a Windows scan knows the edition from the version it read", {r.check: r.status for r in A.scan(srv)}["Hardening: SMB signing not required"] == "WARN")

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
