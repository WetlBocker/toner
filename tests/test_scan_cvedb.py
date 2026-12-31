# Run directly (python tests/test_scan_cvedb.py) or all together (python tests/run_all.py). Its own throw-away database, a small CVE database, no network.
# Scan and Check CVEs answered from the CVE database on this computer (core.cvedb), and when the online sources are asked instead.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, time
from datetime import datetime, timezone
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "scancve%d" % int(time.time()), "toner.db"); os.environ["APPDATA"] = SP
os.makedirs(os.path.dirname(os.environ["NETCHECK_DB"]), exist_ok=True)
from core import db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u))
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from PySide6.QtWidgets import QApplication
app = QApplication([])
from core import advisories as A, cvedb, display, updates
import _cvefixture as F

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

FG, XE, PA, JN, WIN, RO, CX, SW, ESX, VC, UN, UO, UX7 = "fortinet:fortios", "cisco:ios_xe", "paloaltonetworks:pan-os", "juniper:junos", "microsoft:windows_server_2022", "mikrotik:routeros", "hpe:arubaos-cx", "hpe:arubaos-switch", "vmware:esxi", "vmware:vcenter_server", \
    "ui:unifi_network_application", "ui:unifi_os", "ui:unifi_express_7_firmware"
LONG = "An out-of-bounds write in " + "a very long description of the thing " * 6 + "ends here. More."
CVES = [
    {"cve": "CVE-2024-55591", "product": FG, "start": "7.0.0", "end": "7.0.17", "fixed": ["7.0.17"], "cvss": 9.6, "kev": "2025-01-14", "title": "Authentication bypass in Node.js websocket module"},
    {"cve": "CVE-2025-0001", "product": FG, "start": "7.0.0", "end": "7.2.0", "cvss": 7.5, "summary": LONG},
    {"cve": "CVE-2025-0002", "product": FG, "precise": False, "cvss": 9.8, "kev": "2025-02-02"}, {"cve": "CVE-2025-0022", "product": FG, "precise": False, "cvss": 5.0},
    {"cve": "CVE-2025-0003", "product": FG, "data": "none", "status": "Received"},
    {"cve": "CVE-2023-20198", "product": XE, "start": "17.9.1", "end": "17.9.4a", "fixed": ["17.9.4a"], "cvss": 10.0, "kev": "2023-10-16", "title": "Cisco IOS XE Web UI Privilege Escalation",
     "condition": "cisco:catalyst_9200, cisco:catalyst_9200l, cisco:catalyst_9300, cisco:catalyst_9400, cisco:catalyst_9500"},
    {"cve": "CVE-2025-0010", "product": JN, "start": "22.4R1", "end": "22.4R3-S4", "fixed": ["22.4R3-S4"], "cvss": 5.3, "title": "Junos: a thing.", "condition": "SRX Series, vSRX Series"},
    {"cve": "CVE-2025-0011", "product": PA, "start": "11.1.0", "end": "11.1.4", "cvss": 9.3, "title": "PAN-OS: Something"},
    {"cve": "CVE-2025-9999", "product": WIN, "start": "10.0.20348.0", "end": "10.0.20348.5761", "fixed": ["10.0.20348.5761"], "cvss": 7.8, "title": "Windows Kernel Elevation of Privilege Vulnerability"},
    {"cve": "CVE-2025-0020", "product": RO, "start": "7.1", "end": "7.13", "fixed": ["7.13"], "title": "RouterOS: unscored"},
    {"cve": "CVE-2026-23813", "product": CX, "start": "10.13.0000", "end": "10.13.1161", "fixed": ["10.13.1161"], "cvss": 9.8, "title": "AOS-CX: Authentication bypass"},
    {"cve": "CVE-2025-0040", "product": CX, "start": "10.13.0000", "end": "10.13.1161", "cvss": 5.0, "title": "AOS-CX: limited",
     "condition": ", ".join(f"arubanetworks:cx_{i}" for i in range(8000, 8300))},
    {"cve": "CVE-2025-0041", "product": CX, "start": "10.13.0000", "end": "10.13.1161", "cvss": 5.0, "title": "AOS-CX: one long name", "condition": "HPE Aruba\n Networking switches " + "with a very long description " * 180},
    {"cve": "CVE-2025-0044", "product": CX, "start": "10.13.0000", "end": "10.13.1161", "cvss": 5.0, "title": "AOS-CX: as NVD writes models",
     "condition": r"hpe:aruba_cx_10000-48y6c_\(r8p13a\), hpe:aruba_cx_10000-48y6c_\(r8p14a\), arubanetworks:2530_10\/100_port"},
    {"cve": "CVE-2025-0045", "product": CX, "start": "10.13.0000", "end": "10.13.1161", "cvss": 5.0, "title": "AOS-CX: as HPE writes models", "condition": "Aruba CX 6200F Switch Series; Aruba 6300 Switch Series;"},
    {"cve": "CVE-2023-39266", "product": SW, "start": "16.11.0000", "end": "16.11.0013", "fixed": ["16.11.0013"], "cvss": 8.3, "title": "AOS-S: Stored XSS", "condition": "KB/WC"},
    {"cve": "CVE-2025-0042", "product": SW, "start": "16.11.0000", "end": "16.11.0013", "cvss": 5.0, "title": "AOS-S: a model", "condition": "WC: 2930F Switch Series"},
    {"cve": "CVE-2025-0043", "product": SW, "start": "16.11.0000", "end": "16.11.0013", "cvss": 5.0, "title": "AOS-S: another line", "condition": "RA: 2620 Series Network Switches"},
    {"cve": "CVE-2025-22224", "product": ESX, "start": "8.0 U3", "end": "ESXi80U3d-24585383", "fixed": ["ESXi80U3d-24585383"], "cvss": 9.3, "kev": "2025-03-04", "title": "VMware ESXi: TOCTOU race"},
    {"cve": "CVE-2024-38812", "product": VC, "start": "8.0", "end": "8.0 U3b", "fixed": ["8.0 U3b"], "cvss": 9.8, "title": "vCenter: Heap overflow"},
    {"cve": "CVE-2026-54405", "product": UN, "end": "10.4.57", "fixed": ["10.4.57"], "cvss": 7.5, "title": "UniFi Network: a thing"},
    {"cve": "CVE-2026-34910", "product": UO, "end": "5.1.12", "fixed": ["5.1.12"], "cvss": 10.0, "title": "UniFi OS: Command injection"},
    {"cve": "CVE-2026-34911", "product": UX7, "end": "5.1.12", "fixed": ["5.1.12"], "cvss": 6.5, "title": "UniFi OS: a file read"},
    {"cve": "CVE-2025-0030"}, {"cve": "CVE-2025-0031", "status": "Received"}, {"cve": "CVE-2025-0032", "status": "Rejected"}]
F.install(F.database(CVES))
cvedb.now = lambda: datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
db.set_setting("cve_update", "manual"); db.set_setting("rules_update", "manual"); db.set_setting("scan_enabled", True)

asked = []
class Resp:
    def __init__(self, code, body): self.status_code, self._body, self.content = code, body, b""
    def json(self): return self._body
def fake_get(url, host, **kw):
    asked.append(host)
    if host == "api.first.org": return Resp(200, {"data": [{"cve": "CVE-2024-55591", "epss": "0.94"}]})
    if host == "services.nvd.nist.gov": return Resp(200, {"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []})
    if host == "www.cisa.gov": return Resp(200, {"vulnerabilities": []})
    return Resp(500, {})
A._get = fake_get
real_psirt, psirt_said = A.psirt, {}
def fake_psirt(os_, v, *a):
    if "answer" not in psirt_said: return real_psirt(os_, v, *a)
    if isinstance(psirt_said["answer"], Exception): raise psirt_said["answer"]
    return psirt_said["answer"]
A.psirt = fake_psirt
A.fortinet_feed = lambda version: (asked.append("feed"), [])[1]

n = 0
def dev(vendor, version, platform="", image=""):
    global n; n += 1
    d = {"name": f"{vendor}-{n}", "vendor": vendor, "host": f"10.0.0.{n}", "platform": platform, "enabled": 1}
    d["id"] = db.save_device(d); db.set_software(d, {"version": version, "image": image})
    return db.find_device(d["name"])
def rows(d):
    asked.clear(); got = A.versions(d); return got, {r.check: r for r in got}
def line(r): return (r.status, r.value, r.message)

print("== Scan, answered on this computer")
fg = dev("fortinet", "v7.0.10"); got, by = rows(fg)
check("NVD, CISA and the feed are not asked; only EPSS is", set(asked) == {"api.first.org"}, asked)
check("a row per CVE that affects it, worst first, with the title or the first sentence, and the fix", [r.check for r in got] == [A.SOFTWARE, "CVE-2024-55591", "CVE-2025-0001", A.UNSETTLED, A.KEV]
      and line(got[1]) == ("FAIL", "CVSS 9.6, EPSS 94%", "Authentication bypass in Node.js websocket module Fixed in 7.0.17.") and got[2].status == "WARN" and got[2].message.endswith("…") and len(got[2].message) == A.TITLE_MAX, [(r.check, *line(r)) for r in got])
check("the version row says what was found, and which day's database said so", by[A.SOFTWARE].status == "FAIL" and by[A.SOFTWARE].message.startswith("FortiOS 7.0.10, read 20")
      and by[A.SOFTWARE].message.endswith(", 2 advisories: 1 FAIL, 1 WARN. CVE database of 2026-12-22"), by[A.SOFTWARE].message)
check("the CVEs that could not be settled have a row of their own, CISA's named first, and are never counted as found", line(by[A.UNSETTLED]) == ("N/A", "", "2 CVEs may affect this version; what is published does not settle it: CVE-2025-0002 "
      "(on CISA's known exploited list), CVE-2025-0022. 1 CVE for FortiOS gives no version to compare with."), by[A.UNSETTLED].message)
check("the row's name is worded, not title-cased", display.check_name(A.UNSETTLED) == A.UNSETTLED == "May be affected")
check("the CISA row names the exploited one", line(by[A.KEV]) == ("FAIL", "", "CVE-2024-55591 on CISA's known exploited list"))
got, by = rows(dev("fortinet", "9.9.9"))
check("no match in a network product: could not confirm, never clean, and Fortinet's feed is asked as before", got[0].status == "N/A" and got[0].message == A.NOT_CONFIRMED and A.ADVISORIES not in by and A.UNSETTLED in by and asked == ["feed"], (asked, [(r.check, *line(r)) for r in got]))
got, by = rows(dev("windows", "Microsoft Windows Server 2022 Standard (build 20348.5760)"))
check("Windows by its exact build; the fix is a build", line(by["CVE-2025-9999"]) == ("WARN", "CVSS 7.8", "Windows Kernel Elevation of Privilege Vulnerability Fixed in build 10.0.20348.5761.") and got[0].message.startswith("Windows Server 2022 10.0.20348.5760, read 20"), [(r.check, *line(r)) for r in got])
got, by = rows(dev("windows", "Microsoft Windows Server 2022 Standard (build 20348.5761)"))
check("...and with nothing found it is clean", got[0].status == "OK" and line(by[A.ADVISORIES]) == ("OK", "", A.NONE_FOUND) and by[A.KEV].status == "OK" and asked == [], (asked, [(r.check, *line(r)) for r in got]))
got, by = rows(dev("juniper", "22.4R3-S2.1"))
check("a CVE for some models only says which", by["CVE-2025-0010"].message == "Junos: a thing. Only on SRX Series, vSRX Series. Fixed in 22.4R3-S4." and by["CVE-2025-0010"].status == "OK", by["CVE-2025-0010"].message)
check("...and the fix is still read back apart from the title", A.split_fixed(by["CVE-2025-0010"].message) == ("Junos: a thing. Only on SRX Series, vSRX Series.", "22.4R3-S4"))
got, by = rows(dev("mikrotik", "7.12 (stable)"))
check("RouterOS's '(stable)' is not part of the version; no score reads as unscored, WARN", line(by["CVE-2025-0020"]) == ("WARN", A.UNSCORED, "RouterOS: unscored Fixed in 7.13."), [(r.check, *line(r)) for r in got])
got, by = rows(dev("fortinet", "weird")); got = [r for r in got if r.check == A.SOFTWARE]; asked.clear()
check("a version the database can't compare is not clean", len(got) == 1 and got[0].status == "N/A" and got[0].message == A.NOT_COMPARED and asked == [], (asked, got))
got, by = rows(dev("paloalto", "11.1.2-h3"))
check("Palo Alto: the title comes from the database, not from a request for each CVE", by["CVE-2025-0011"].message == "PAN-OS: Something" and set(asked) == {"api.first.org"}, (asked, by))
cvedb.now = lambda: datetime(2026, 12, 30, 12, tzinfo=timezone.utc); db.set_setting("cve_update", "daily"); got, _ = rows(fg)
check("a database out of date says so on the version row", got[0].message.endswith("CVE database of 2026-12-22, which is out of date (Settings > Scanning)"), got[0].message)
db.set_setting("cve_update", "manual"); cvedb.now = lambda: datetime(2026, 12, 22, 12, tzinfo=timezone.utc)

print("== HPE switches: two kinds of software, answered by the database only")
cx, oss, blank = dev("hpe", "FL.10.13.1000", "aruba_aoscx"), dev("hpe", "WC.16.11.0012", "aruba_osswitch"), dev("hpe", "ML.10.13.1000")
check("AOS-CX and AOS-S are looked up as what they are, by the platform (blank is AOS-CX, as the checks take it), with the version as the switch writes it",
      [A.in_database(d) for d in (cx, oss, blank)] == [("hpe:arubaos-cx", "FL.10.13.1000", "AOS-CX", "AOS-CX FL.10.13.1000"), ("hpe:arubaos-switch", "WC.16.11.0012", "AOS-S", "AOS-S WC.16.11.0012"),
                                                 ("hpe:arubaos-cx", "ML.10.13.1000", "AOS-CX", "AOS-CX ML.10.13.1000")], [A.in_database(d) for d in (cx, oss, blank)])
got, by = rows(cx)
check("AOS-CX: what affects this release, with the fix, though the switch puts its hardware's letters in front", 
      line(by["CVE-2026-23813"]) == ("FAIL", "CVSS 9.8", "AOS-CX: Authentication bypass Fixed in 10.13.1161."), [(r.check, *line(r)) for r in got])
check("...from the database, not NVD", got[0].message.startswith("AOS-CX FL.10.13.1000, read 20") and got[0].message.endswith("CVE database of 2026-12-22") and set(asked) == {"api.first.org"}, (asked, got[0].message))
check("a CVE for hundreds of models names three", by["CVE-2025-0040"].message == "AOS-CX: limited. Only on cx 8000, cx 8001, cx 8002 and 297 more.", by["CVE-2025-0040"].message)
check("...and a limit that is one very long text is cut", by["CVE-2025-0041"].message.startswith("AOS-CX: one long name. Only on HPE Aruba Networking switches with") and by["CVE-2025-0041"].message.endswith("….")
      and len(by["CVE-2025-0041"].message) < 150, by["CVE-2025-0041"].message)
check("NVD's backslashes are not shown, and a model with several part numbers is named once", by["CVE-2025-0044"].message == "AOS-CX: as NVD writes models. Only on aruba cx 10000-48y6c, 2530 10/100 port.", by["CVE-2025-0044"].message)
check("models with semicolons between them are read as a list too", by["CVE-2025-0045"].message == "AOS-CX: as HPE writes models. Only on Aruba CX 6200F Switch Series, Aruba 6300 Switch Series.", by["CVE-2025-0045"].message)
got, by = rows(oss)
check("AOS-S: a CVE for this switch's own line is shown, without repeating the line; one for some models of the line names them; one for another line is left out",
      by["CVE-2023-39266"].message == "AOS-S: Stored XSS Fixed in 16.11.0013." and by["CVE-2025-0042"].message == "AOS-S: a model. Only on 2930F Switch Series." and "CVE-2025-0043" not in by, [(r.check, *line(r)) for r in got])
got, by = rows(dev("hpe", "16.11.0012", "aruba_osswitch"))
check("...and when the version doesn't say which line the switch is, the line is named", by["CVE-2023-39266"].message == "AOS-S: Stored XSS. Only on KB/WC releases. Fixed in 16.11.0013."
      and by["CVE-2025-0043"].message == "AOS-S: another line. Only on 2620 Series Network Switches.", [(r.check, *line(r)) for r in got])
got, by = rows(dev("hpe", "FL.10.13.1161", "aruba_aoscx")); check("a patched switch: could not confirm, never clean", len(got) == 1 and line(got[0]) == ("N/A", "FL.10.13.1161", A.NOT_CONFIRMED) and asked == [], (asked, got))
got, by = rows(dev("hpe", "XL.10.00.0002C-1-g1b84ef2", "aruba_aoscx")); check("a development build can't be compared", len(got) == 1 and got[0].message == A.NOT_COMPARED and asked == [], (asked, got))
trusted = cvedb.KEYS
F.install(F.database([], without=(CX, SW)), sequence=1766397601); got, by = rows(cx)
check("a database without them: N/A saying so, and NVD is not asked, as its search doesn't compare these versions", len(got) == 1 and line(got[0]) == ("N/A", "FL.10.13.1000", A.NOT_COVERED) and asked == [], (asked, got))
asked.clear(); r = A.check_all([oss], ["CVE-2023-39266"])[0]
check("...in Check CVEs too", (r["status"], r["details"]) == ("N/A", A.NOT_COVERED) and asked == [], (asked, r))
cvedb.KEYS = trusted
for kind in ("db", "json"): os.remove(cvedb.folder() / f"toner-cve-1766397601.{kind}")

print("== VMware and UniFi: from the database only")
got, by = rows(dev("esxi", "8.0.3", image="24414501"))
check("ESXi by its version and build, with the fix as VMware names it", line(by["CVE-2025-22224"]) == ("FAIL", "CVSS 9.3", "VMware ESXi: TOCTOU race Fixed in ESXi80U3d-24585383.")
      and got[0].message.startswith("ESXi 8.0.3 build 24414501, read 20") and by[A.KEV].status == "FAIL" and set(asked) == {"api.first.org"}, (asked, [(r.check, *line(r)) for r in got]))
got, by = rows(dev("esxi", "8.0.3", image="Releasebuild-24585383")); check("the fixed build is not affected, and could not be confirmed as clean", len(got) == 1 and got[0].message == A.NOT_CONFIRMED and asked == [], got)
got, by = rows(dev("esxi", "8.0.3")); check("without the build nothing is compared", len(got) == 1 and line(got[0]) == ("N/A", "8.0.3", A.NO_BUILD) and asked == [], got)
got, by = rows(dev("vmware", "8.0.3.00100", image="24091160"))
check("vCenter by the number it reports, with the fix as VMware names it", line(by["CVE-2024-38812"]) == ("FAIL", "CVSS 9.8", "vCenter: Heap overflow Fixed in 8.0 U3b.") and got[0].message.startswith("vCenter 8.0.3.00100, read 20"), [(r.check, *line(r)) for r in got])
check("...and the release with the fix is not", [r.check for r in rows(dev("vmware", "8.0.3.00200"))[0]] == [A.SOFTWARE])
udm, key = dev("unifi", "10.3.55", image="UniFi OS 5.1.11"), dev("unifi_network", "10.3.55")
got, by = rows(udm)
check("a UniFi console: the Network application and UniFi OS are both looked up, and each fix says of which", got[0].message.startswith("UniFi Network 10.3.55, UniFi OS 5.1.11, read 20") and "2 advisories" in got[0].message
      and by["CVE-2026-54405"].message == "UniFi Network: a thing Fixed in UniFi Network 10.4.57." and by["CVE-2026-34910"].message == "UniFi OS: Command injection Fixed in UniFi OS 5.1.12." and set(asked) == {"api.first.org"}, [(r.check, *line(r)) for r in got])
got, by = rows(key); check("with only the application known, that alone", [r.check for r in got if r.check.startswith("CVE")] == ["CVE-2026-54405"] and by["CVE-2026-54405"].message == "UniFi Network: a thing Fixed in 10.4.57.")
got, by = rows(dev("unifi_network", "10.5.67", image="UniFi OS 5.1.11 on Express 7")); check("the two Express consoles have UniFi OS releases of their own", [r.check for r in got if r.check.startswith("CVE")] == ["CVE-2026-34911"], [(r.check, *line(r)) for r in got])
def ask(d, cve):
    asked.clear(); r = A.check_all([d], [cve])[0]; return r["status"], r["details"]
check("Check CVEs: affected in either, else outside, else not listed", [ask(udm, c) for c in ("CVE-2026-34910", "CVE-2026-54405", "CVE-2024-38812")] ==
      [("FAIL", "Affected: UniFi OS 5.1.11. CVSS 10, fixed in UniFi OS 5.1.12."), ("WARN", "Affected: UniFi Network 10.3.55. CVSS 7.5, fixed in UniFi Network 10.4.57."), ("OK", "Not affected: CVE-2024-38812 does not list UniFi Network.")]
      and ask(dev("unifi", "10.4.57", image="UniFi OS 5.1.12"), "CVE-2026-34910") == ("OK", "Not affected: UniFi OS 5.1.12 is outside the affected versions."), [ask(udm, c) for c in ("CVE-2026-34910", "CVE-2026-54405", "CVE-2024-38812")])
two = A.check_all([dev("esxi", "8.0.3", image="24414501"), dev("esxi", "8.0.3", image="24585383")], ["CVE-2025-22224"])
check("two hosts of one version and different builds are answered apart", [r["status"] for r in two] == ["FAIL", "OK"], two)
trusted = cvedb.KEYS
F.install(F.database([], without=(ESX, VC, UN, UO, UX7)), sequence=1766397601)
check("a database without them: N/A saying so, and NVD is not asked", all(line(rows(d)[0][0])[::2] == ("N/A", A.NOT_COVERED) and asked == [] for d in (udm, dev("vmware", "8.0.3.00100"), dev("esxi", "8.0.3", image="24414501")))
      and ask(udm, "CVE-2026-34910") == ("N/A", A.NOT_COVERED) and asked == [], asked)
cvedb.KEYS = trusted
for kind in ("db", "json"): os.remove(cvedb.folder() / f"toner-cve-1766397601.{kind}")

print("== Cisco: the account is optional")
xe = dev("cisco", "17.09.04", "cisco_xe"); got, by = rows(xe)
check("without an account, the database answers", line(by["CVE-2023-20198"]) == ("FAIL", "CVSS 10", "Cisco IOS XE Web UI Privilege Escalation. Only on catalyst 9200, catalyst 9200l, catalyst 9300 and 2 more. Fixed in 17.9.4a.")
      and got[0].message.startswith("IOS XE 17.9.4, read") and "PSIRT" not in got[0].message and set(asked) == {"api.first.org"}, (asked, [(r.check, *line(r)) for r in got]))
A.set_secret("psirt_id", "i"); A.set_secret("psirt_secret", "s")
psirt_said["answer"] = [{"id": "cisco-sa-x", "title": "Cisco's own title", "cves": ["CVE-2023-20198"], "cvss": 8.0, "sir": "", "fixed": ["17.9.4a"], "url": ""}]
got, by = rows(xe)
check("with one, Cisco is asked first, and CISA's list comes from the database", by["cisco-sa-x"].status == "FAIL" and "CVE-2023-20198" not in by and "CVE database" not in got[0].message and "www.cisa.gov" not in asked and by[A.KEV].status == "FAIL", (asked, [(r.check, *line(r)) for r in got]))
psirt_said["answer"] = A.LookupError_("Cisco PSIRT: HTTP 503"); got, by = rows(xe)
check("...and when it can't answer the database does, saying so", "CVE-2023-20198" in by and "(Cisco PSIRT was not available)" in got[0].message and got[0].message.endswith("CVE database of 2026-12-22"), got[0].message)
psirt_said.clear(); STORE.clear()

print("== Check CVEs")
def one(d, cve):
    asked.clear(); r = A.check_all([d], [cve])[0]; return r["status"], r["details"]
check("affected, with score and fix", one(fg, "CVE-2024-55591") == ("FAIL", "Affected: FortiOS 7.0.10. CVSS 9.6, fixed in 7.0.17.") and asked == [], (one(fg, "CVE-2024-55591"), asked))
check("outside the affected versions", one(dev("fortinet", "v7.0.17"), "CVE-2024-55591") == ("OK", "Not affected: FortiOS 7.0.17 is outside the affected versions."))
check("one that doesn't settle it: cannot tell", one(fg, "CVE-2025-0002") == ("N/A", "Cannot tell: what is published about CVE-2025-0002 does not settle it for FortiOS 7.0.10."))
check("one that gives no version: cannot tell", one(fg, "CVE-2025-0003")[0] == "N/A")
check("a device's version that can't be compared: cannot tell, never 'outside'", one(dev("fortinet", "weird"), "CVE-2024-55591")[0] == "N/A")
check("...nor 'does not list'", one(dev("fortinet", "weird"), "CVE-2025-0011") == ("N/A", A.NOT_COMPARED))
check("an HPE switch: affected, for another line, fixed, not listed", [one(d, c) for d, c in ((oss, "CVE-2023-39266"), (oss, "CVE-2025-0043"), (dev("hpe", "WC.16.11.0013", "aruba_osswitch"), "CVE-2023-39266"), (oss, "CVE-2026-23813"))] ==
      [("WARN", "Affected: AOS-S WC.16.11.0012. CVSS 8.3, fixed in 16.11.0013."), ("OK", "Not affected: AOS-S WC.16.11.0012 is outside the affected versions."), ("OK", "Not affected: AOS-S WC.16.11.0013 is outside the affected versions."),
       ("OK", "Not affected: CVE-2026-23813 does not list AOS-S.")] and asked == [], ([one(oss, c) for c in ("CVE-2023-39266", "CVE-2025-0043", "CVE-2026-23813")], asked))
check("one that names other products only", one(fg, "CVE-2025-0011") == ("OK", "Not affected: CVE-2025-0011 does not list FortiOS.") and one(fg, "CVE-2025-0030")[0] == "OK")
check("not analysed, withdrawn, unknown", [one(fg, c) for c in ("CVE-2025-0031", "CVE-2025-0032", "CVE-2099-1234")] == [("N/A", "Cannot tell: NVD has not analysed CVE-2025-0031 yet."),
      ("N/A", "CVE-2025-0032 was withdrawn. It is not a vulnerability."), ("N/A", "The CVE database has no record of CVE-2099-1234.")], [one(fg, c) for c in ("CVE-2025-0031", "CVE-2025-0032", "CVE-2099-1234")])
check("Windows' fix is a build", one(dev("windows", "Microsoft Windows Server 2022 Standard (build 20348.5760)"), "CVE-2025-9999") == ("WARN", "Affected: Windows Server 2022 10.0.20348.5760. CVSS 7.8, fixed in build 10.0.20348.5761."))
check("Cisco without an account", one(xe, "CVE-2023-20198")[0] == "FAIL" and one(xe, "CVE-2024-55591") == ("OK", "Not affected: CVE-2024-55591 does not list IOS XE.") and asked == [], asked)
A.set_secret("psirt_id", "i"); A.set_secret("psirt_secret", "s"); psirt_said["answer"] = []
check("Cisco with one: PSIRT's answer for the version wins; the database only says which products", one(xe, "CVE-2023-20198") == ("OK", "Not affected: IOS XE 17.9.4 is outside the affected versions.") and one(xe, "CVE-2024-55591")[1].endswith("does not list IOS XE.") and asked == [], asked)
psirt_said.clear(); STORE.clear()

print("== fetched before it is used")
calls = []
real_refresh = cvedb.refresh; cvedb.refresh = lambda always=False: calls.append(always)
A.scan_all([fg, xe]); check("Scan looks for a newer one once, whatever the number of devices", calls == [False], calls)
A.check_all([fg, xe], ["CVE-2024-55591"]); check("Check CVEs looks each time", calls == [False, True], calls)
db.set_setting("scan_enabled", False); A.scan_all([fg]); A.check_all([fg], ["CVE-2024-55591"]); db.set_setting("scan_enabled", True)
A.scan_all([]); check("not with lookups off, nor for no devices", calls == [False, True], calls)
def broken(always=False): raise RuntimeError("x")
cvedb.refresh = broken; r = A.scan_all([fg]); check("nothing that goes wrong there ends the scan", any(x.check == "CVE-2024-55591" for x in r))
cvedb.refresh = real_refresh

print("== without the database")
def failing(url, host, **kw):
    asked.append(host); raise A.LookupError_("no")
A._get = failing; asked.clear(); A.forget_cache(); A.epss([f"CVE-2020-{i}" for i in range(1000, 1500)])
check("EPSS not answering is asked once, not for every hundred CVEs", len(asked) == 1, asked)
A._get = fake_get
(cvedb.folder() / "toner-cve-1766397600.db").write_bytes(b"junk"); A.forget_cache()
got, by = rows(dev("paloalto", "11.1.2"))
check("a damaged copy: the online sources are asked, as before there was one", "services.nvd.nist.gov" in asked and got[0].message == A.COULD_NOT_CONFIRM, (asked, got))
A.forget_cache(); got, by = rows(xe); check("no copy and no account: NVD, as before", "services.nvd.nist.gov" in asked, asked)
got, by = rows(cx); check("an HPE switch still isn't asked about online", got[0].message == A.NOT_COVERED and asked == [], (asked, got))
check("Check CVEs too", one(fg, "CVE-2024-55591") == ("N/A", "NVD has no record of CVE-2024-55591.") and "services.nvd.nist.gov" in asked, asked)

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
