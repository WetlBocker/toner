# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The Scanning section: lookups at fake PSIRT, NVD, CISA and EPSS servers, the rows a scan makes, the cache, storage per
# organization, the tab, its export, the Inventory menu, Settings > Scanning, the Assistant's tool, the README and the version.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time, json, threading
import http.server as _hs
from urllib.parse import parse_qs, urlparse
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = SP + (r"\scan%d.db").replace("\\", os.sep) % int(time.time()); os.environ["APPDATA"] = SP
from core import db, display, orgs
db.init()
db.set_setting("cve_update", "manual")                      # these tests are about the online sources: no CVE database is fetched (tests/test_scan_cvedb.py has that)
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u))
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from PySide6.QtWidgets import QApplication
app = QApplication([])
from core import advisories as A
from drivers.base import Result

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

# ---------------------------------------------------------------- the fake sources
hits = []
PSIRT = {"advisories": [
    {"advisoryId": "cisco-sa-iosxe-webui-privesc-j22SaA4z", "advisoryTitle": "Cisco IOS XE Software Web UI Privilege Escalation Vulnerability",
     "cves": ["CVE-2023-20198"], "cvssBaseScore": "10.0", "sir": "Critical", "firstFixed": ["17.9.4a"], "publicationUrl": "https://sec.cloudapps.cisco.com/x"},
    {"advisoryId": "cisco-sa-dhcp-dos-abc", "advisoryTitle": "Cisco IOS XE DHCP Snooping Denial of Service", "cves": ["CVE-2024-20259"],
     "cvssBaseScore": "8.6", "sir": "High", "firstFixed": ["17.9.5"], "publicationUrl": ""},
    {"advisoryId": "cisco-sa-low-thing", "advisoryTitle": "Cisco IOS XE Information Disclosure", "cves": ["CVE-2024-99999"],
     "cvssBaseScore": "4.3", "sir": "Medium", "firstFixed": ["NA"], "publicationUrl": ""}]}
NVD = {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2024-1111", "descriptions": [
    {"lang": "en", "value": "A heap-based buffer overflow in FortiOS SSL-VPN. An attacker may run code."}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}}]}
NVD_PA = {"resultsPerPage": 3, "totalResults": 3, "vulnerabilities": [
    {"cve": {"id": "CVE-2025-0108", "descriptions": [{"lang": "en", "value": "An authentication bypass in the Palo Alto Networks PAN-OS software enables an unauthenticated attacker with network access to the management web interface to bypass the authentication. The rest."}],
             "metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 9.1}}]}}},
    {"cve": {"id": "CVE-2024-3400", "descriptions": [{"lang": "en", "value": "A command injection as a result of arbitrary file creation vulnerability in the GlobalProtect feature of Palo Alto Networks PAN-OS software for specific PAN-OS versions and distinct feature configurations may enable an unauthenticated attacker to execute arbitrary code with root privileges on the firewall."}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0}}]}}},
    {"cve": {"id": "CVE-2025-0111", "descriptions": [{"lang": "en", "value": "An authenticated file read vulnerability in the Palo Alto Networks PAN-OS software enables an authenticated attacker with network access to the management web interface to read files on the PAN-OS filesystem that are readable by the nobody user. This is a long one."}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.1}}]}}}]}
NVD_UN = {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2024-2222", "descriptions": [{"lang": "en", "value": "Not scored yet. More."}]}}]}
NVD_CISCO = {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2023-20198", "descriptions": [
    {"lang": "en", "value": "Cisco IOS XE Web UI privilege escalation. More."}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0}}]}}}]}
NVD_BY = {"cpe:2.3:o:cisco:ios_xe:17.9.4a:*": NVD_CISCO, "cpe:2.3:o:fortinet:fortios:7.2.5:*": NVD, "cpe:2.3:o:paloaltonetworks:pan-os:11.1.4:*": NVD_PA, "cpe:2.3:o:fortinet:fortios:7.2.6:*": NVD_UN,
          "cpe:2.3:o:fortinet:fortios:8.0.0:*": NVD,
          "cpe:2.3:o:fortinet:fortios:7.9.9:*": {**NVD, "totalResults": 2},
          "cpe:2.3:o:fortinet:fortios:7.9.8:*": {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2024-3333", "descriptions": [{"lang": "en", "value": "No base score. More."}],
                                                                                                          "metrics": {"cvssMetricV31": [{"cvssData": {}}]}}}]}, "cpe:2.3:o:juniper:junos:22.4:r3-s2": NVD,
          "cpe:2.3:o:microsoft:windows_server_2022:10.0.20348.5760:*": {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2025-9999", "descriptions": [
              {"lang": "en", "value": "Windows kernel elevation of privilege. More."}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.8}}]},
              "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*", "versionEndExcluding": "10.0.20348.5761"}]}]}]}}]}}
CSAF = {"CVE-2025-0108": {"document": {"notes": [{"category": "summary", "title": "PAN-OS: Authentication Bypass in the Management Web Interface.", "text": "..."}]}}}
FEED = ('<?xml version="1.0"?><rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><item><title>x</title><link>https://www.fortiguard.com/psirt/FG-IR-26-182</link>'
        '<link>{base}/feed/csaf_double-free-in-signal-handler_fg-ir-26-182.json</link><link>{base}/feed/cvrf_x.xml</link></item>{extra}</channel></rss>')
FORTI_DOC = {"document": {"title": "Double free in signal handler"}, "vulnerabilities": [{"cve": "CVE-2026-106175",
             "product_status": {"known_affected": ["FortiOS >=7.6.0|<=7.6.8"]}, "scores": [{"cvss_v3": {"baseScore": 2.1}}],
             "remediations": [{"details": "FortiOS 7.6: Upgrade to upcoming  7.6.9 or above", "category": "vendor_fix"}]}]}
class Sources(_hs.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body):
        data = json.dumps(body).encode(); self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        hits.append(("token", form.get("client_id", [""])[0]))
        if (form.get("client_id"), form.get("client_secret"), form.get("grant_type")) == (["cid-1"], ["sec-1"], ["client_credentials"]):
            self._send(200, {"access_token": "tok-1", "expires_in": 3599})
        else:
            self._send(401, {"error": "invalid_client"})
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query); hits.append((u.path, q))
        if u.path.startswith("/psirt/"):
            if self.headers.get("Authorization") != "Bearer tok-1":
                return self._send(401, {"error": "bad token"})
            os_, version = u.path.split("/")[2], q.get("version", [""])[0]
            return self._send(200, PSIRT) if (os_, version) == ("iosxe", "17.9.4a") else self._send(406, {"errorCode": "NOT_FOUND", "errorMessage": "No data found"})
        if u.path == "/nvd":
            self.server.nvd_keys.append(self.headers.get("apiKey"))
            if self.server.nvd_down:
                return self._send(500, {})
            if self.server.nvd_404 == "all" or (self.server.nvd_404 == "later" and q.get("startIndex", ["0"])[0] != "0"):
                return self._send(404, {})
            return self._send(200, NVD_BY.get(q.get("virtualMatchString", [""])[0], {"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}))
        if u.path == "/kev":
            return self._send(200, {"vulnerabilities": [{"cveID": "CVE-2023-20198", "vulnerabilityName": "Cisco IOS XE Web UI Privilege Escalation Vulnerability"}, {"cveID": "CVE-2021-44228"},
                                                        {"cveID": "CVE-2024-3400", "vulnerabilityName": "Palo Alto Networks PAN-OS Command Injection Vulnerability"}]})
        if u.path.startswith("/csaf/"):
            cve = u.path.split("/")[2]
            return self._send(200, CSAF[cve]) if cve in CSAF else self._send(404, {})
        if u.path == "/epss":
            asked = q.get("cve", [""])[0].split(",")
            return self._send(200, {"data": [{"cve": c, "epss": "0.9432"} for c in asked if c == "CVE-2023-20198"] + [{"cve": c, "epss": "0.0071"} for c in asked if c == "CVE-2024-1111"]})
        if u.path == "/rss":
            if self.server.rss_down:
                return self._send(500, {})
            data = FEED.format(base=base, extra=self.server.rss_extra and "<item><link>%s/feed/csaf_bad_fg-ir-26-999.json</link></item><item><link>%s/feed/csaf_after_fg-ir-26-997.json</link></item><item><link>https://evil.example/csaf_x_fg-ir-26-998.json</link></item>" % (base, base)).encode(); self.send_response(200); self.send_header("Content-Type", "application/rss+xml")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); return self.wfile.write(data)
        if u.path.startswith("/feed/csaf_"):
            if "bad" in u.path:
                if self.server.rss_extra == "429":
                    return self._send(429, {})
                self.send_response(200); self.send_header("Content-Length", "4"); self.end_headers(); return self.wfile.write(b"[[[[")
            return self._send(200, FORTI_DOC)
        self._send(404, {})
web = _hs.ThreadingHTTPServer(("127.0.0.1", 0), Sources); web.nvd_keys = []; web.nvd_down = False; web.nvd_404 = ""; web.rss_down = False; web.rss_extra = ''; threading.Thread(target=web.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{web.server_address[1]}"
A.TOKEN_URL, A.PSIRT_URL, A.NVD_URL, A.KEV_URL, A.EPSS_URL = base + "/token", base + "/psirt/{os}?version={version}", base + "/nvd", base + "/kev", base + "/epss"
A.PAN_CSAF = base + "/csaf/{cve}"; A.FORTI_RSS = base + "/rss"; A.FEED_DELAY = 0; A.FEED_HOST = "127.0.0.1"; A.FEED_SCHEMES = ("http",)

# ---------------------------------------------------------------- devices: Global's and one organization's
def dev(name, vendor, version="", platform="", org=None, folder=None):
    d = {"name": name, "vendor": vendor, "host": f"10.0.0.{len(db.list_devices()) + 1}", "platform": platform, "folder_id": folder, "org": org, "enabled": 1}
    with db.within(org):
        d["id"] = db.save_device(d)
    if version:
        db.set_software(d, {"version": version})
    return d
acme = orgs.create("Acme Charter", "ACME")
core = db.create_folder("Core")
c9300 = dev("c9300", "cisco", "17.09.04a", "cisco_xe", folder=core)
old = dev("old-rtr", "cisco", "15.2(4)M7")
fw = dev("edge-fw", "fortinet", "v7.2.5")
mt = dev("mt", "mikrotik")
pc = dev("pc", "windows", "10.0.19045")
a_sw = dev("acme-sw", "cisco", "17.09.04a", "cisco_xe", org=acme)
A.set_secret("psirt_id", "cid-1"); A.set_secret("psirt_secret", "sec-1")

print("== the version each source is asked about")
check("a Catalyst's 17.09.04a is asked for as 17.9.4a; 15.2(4)M7 stays", A.cisco_version("17.09.04a") == "17.9.4a" and A.cisco_version("15.2(4)M7") == "15.2(4)M7")
check("a Cisco device without a platform: IOS XE for 16 and 17, else IOS, and it says so", A.cisco_os(c9300) == ("iosxe", False) and A.cisco_os(old) == ("ios", True)
      and A.cisco_os({"vendor": "cisco", "sw_version": "17.3.5"}) == ("iosxe", True))
check("CPE parts: FortiOS loses its v, Junos splits at R and drops the build", A.cpe_version("fortinet", "v7.2.5") == ("7.2.5", "*")
      and A.cpe_version("juniper", "22.4R3-S2.1") == ("22.4", "r3-s2") and A.cpe_version("mikrotik", "7.12 (stable)") == ("7.12", "*"))
check("statuses: KEV or 9+ fails, 7 to 8.9 warns, below is OK", A.status_of({"cvss": 4.3, "cves": ["CVE-2023-20198"]}, {"CVE-2023-20198"}) == "FAIL"
      and A.status_of({"cvss": 9.0, "cves": []}, set()) == "FAIL" and A.status_of({"cvss": 8.6, "cves": ["x"]}, set()) == "WARN" and A.status_of({"cvss": 6.9, "cves": []}, set()) == "OK")

P = "paloaltonetworks:pan-os"
rec = lambda *m: {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, **x} for x in m]}]}]}
star = f"cpe:2.3:o:{P}:*:*:*:*:*:*:*:*:*"
check("the range the version falls in gives the fix", A.fixed_from(rec({"criteria": star, "versionStartIncluding": "11.1.0", "versionEndExcluding": "11.1.6"},
      {"criteria": star, "versionStartIncluding": "10.2.0", "versionEndExcluding": "10.2.9"}), P, "11.1.4") == ["11.1.6"])
check("a range ending at a version still listed as vulnerable names no fix", A.fixed_from(rec({"criteria": star, "versionStartIncluding": "11.1.0", "versionEndExcluding": "11.1.6"},
      {"criteria": f"cpe:2.3:o:{P}:11.1.6:h1:*:*:*:*:*:*"}), P, "11.1.4") == [])
check("versionEndIncluding is not a fix", A.fixed_from(rec({"criteria": star, "versionEndIncluding": "11.1.6"}), P, "11.1.4") == [])
check("a version that cannot be compared names no fix (Junos)", A.fixed_from(rec({"criteria": "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", "versionEndExcluding": "22.4"}), "juniper:junos", "22.4R3-S2.1") == [])
check("a PAN-OS hotfix counts in the comparison", A.fixed_from(rec({"criteria": star, "versionEndExcluding": "11.1.4-h3"}), P, "11.1.4-h1") == ["11.1.4-h3"])
check("no score: WARN, or FAIL when exploited", A.status_of({"cvss": None, "cves": ["CVE-1"]}, {}) == "WARN" and A.status_of({"cvss": None, "cves": ["CVE-1"]}, {"CVE-1": "x"}) == "FAIL")
check("an unscored value is recognised and has no CVSS number", A.UNSCORED == "CVSS not given" and A.is_unscored("CVSS not given, EPSS 3%") and not A.is_unscored("CVSS 7.5") and A.cvss_of("CVSS not given") is None)

print("== one device's rows")
rows = A.scan(db.find_device("c9300"))
by = {r.check: r for r in rows}
check("software version row FAIL (its worst advisory), naming the OS, version, read date and the advisory counts", by[A.SOFTWARE].status == "FAIL" and by[A.SOFTWARE].value == "17.09.04a"
      and by[A.SOFTWARE].message.startswith("IOS XE 17.9.4a, read 20") and by[A.SOFTWARE].message.endswith(", 3 advisories: 1 FAIL, 1 WARN"), by[A.SOFTWARE])
check("the row names are worded, not title-cased, in exports too", A.SOFTWARE == "Software version" and A.KEV == "Known exploited (CISA)" and display.check_name(A.SOFTWARE) == A.SOFTWARE and display.check_name(A.KEV) == A.KEV)
check("one row per advisory, worst first, with CVSS and EPSS and the fix", [r.check for r in rows[1:4]] == ["cisco-sa-iosxe-webui-privesc-j22SaA4z", "cisco-sa-dhcp-dos-abc", "cisco-sa-low-thing"]
      and rows[1].status == "FAIL" and rows[1].value == "CVSS 10, EPSS 94%" and rows[1].message == "Cisco IOS XE Software Web UI Privilege Escalation Vulnerability Fixed in 17.9.4a."
      and rows[2].status == "WARN" and rows[2].value == "CVSS 8.6" and rows[3].status == "OK" and rows[3].message == "Cisco IOS XE Information Disclosure", [(r.check, r.status, r.value, r.message) for r in rows])
check("the CISA row fails, naming the exploited CVE", by[A.KEV].status == "FAIL" and by[A.KEV].message == "CVE-2023-20198 on CISA's known exploited list", by[A.KEV])
check("no 'advisories' row when some were found", A.ADVISORIES not in by and len(rows) == 6)
n_nvd = len(web.nvd_keys)
rows = A.scan(db.find_device("old-rtr")); by = {r.check: r for r in rows}
check("PSIRT's 404 is its answer: NVD is not asked", len(web.nvd_keys) == n_nvd and by[A.ADVISORIES].message == A.NONE_FOUND, web.nvd_keys)
check("a version with nothing published: software OK (platform assumed), 'No known advisories', CISA OK", by[A.SOFTWARE].message.startswith("IOS 15.2(4)M7 (platform assumed from the version), read 20")
      and by[A.ADVISORIES].status == "OK" and by[A.ADVISORIES].message == A.NONE_FOUND and by[A.KEV].status == "OK" and by[A.KEV].message == A.NONE_KEV, [(r.check, r.status, r.message) for r in rows])
rows = A.scan(db.find_device("edge-fw")); by = {r.check: r for r in rows}
check("a Fortinet goes to NVD: one row per CVE, the first sentence as its title, WARN at 7.5", by["CVE-2024-1111"].status == "WARN" and by["CVE-2024-1111"].value == "CVSS 7.5, EPSS 1%"
      and by["CVE-2024-1111"].message == "A heap-based buffer overflow in FortiOS SSL-VPN" and by[A.SOFTWARE].message.startswith("FortiOS 7.2.5, read 20")
      and by[A.SOFTWARE].status == "WARN" and by[A.SOFTWARE].message.endswith(", 1 advisory: 1 WARN"), [(r.check, r.status, r.value, r.message) for r in rows])
pa = dev("pa", "paloalto", "11.1.4")
rows = A.scan(db.find_device("pa")); by = {r.check: r for r in rows}
check("a Palo Alto CVE's message is the advisory's title from Palo Alto's CSAF document, without its full stop", by["CVE-2025-0108"].message == "PAN-OS: Authentication Bypass in the Management Web Interface"
      and by["CVE-2025-0108"].status == "FAIL", by["CVE-2025-0108"])
check("...CISA's name when there is no title and the CVE is on its list", by["CVE-2024-3400"].message == "Palo Alto Networks PAN-OS Command Injection Vulnerability", by["CVE-2024-3400"])
check("...else NIST's first sentence, cut to 120 characters", by["CVE-2025-0111"].message.endswith("…") and len(by["CVE-2025-0111"].message) == 120 and by["CVE-2025-0111"].message.startswith("An authenticated file read vulnerability"), by["CVE-2025-0111"])
check("the version row says PAN-OS and fails", by[A.SOFTWARE].message.startswith("PAN-OS 11.1.4, read 20") and by[A.SOFTWARE].message.endswith(", 3 advisories: 2 FAIL, 1 WARN") and by[A.SOFTWARE].status == "FAIL", by[A.SOFTWARE])
check("advisory ids open their pages: Cisco's, Palo Alto's own, NIST's for the rest; other rows open nothing",
      A.advisory_url("cisco-sa-iosxe-webui-privesc-j22SaA4z", "cisco") == "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z"
      and A.advisory_url("CVE-2025-0108", "paloalto") == "https://security.paloaltonetworks.com/CVE-2025-0108" and A.advisory_url("CVE-2024-1111", "fortinet") == "https://nvd.nist.gov/vuln/detail/CVE-2024-1111"
      and A.advisory_url(A.SOFTWARE, "cisco") == "" and A.advisory_url("Hardening: No NTP server", "cisco") == "")
db.delete_device(pa["id"])

print("== Windows, by its patched build")
S = "Microsoft Windows Server 2022 Standard (build 20348.5760)"
check("Server 2022", A.windows_cpe(S) == ("microsoft:windows_server_2022", "10.0.20348.5760"))
check("Server 2025 and Windows 11 share 26100; the name tells", A.windows_cpe("Microsoft Windows Server 2025 Datacenter (build 26100.2000)")[0] == "microsoft:windows_server_2025"
      and A.windows_cpe("Microsoft Windows 11 Pro (build 26100.2000)")[0] == "microsoft:windows_11_24h2")
check("no patch level: None", A.windows_cpe("Microsoft Windows Server 2022 Standard (build 20348)") is None)
check("a build not in the table: None", A.windows_cpe("Microsoft Windows 10 Pro (build 19041.1000)") is None)
check("Windows 11 26H1 and 26H2", A.windows_cpe("Microsoft Windows 11 Pro (build 28000.1575)") == ("microsoft:windows_11_26h1", "10.0.28000.1575")
      and A.windows_cpe("Microsoft Windows 11 Pro (build 26300.9711)") == ("microsoft:windows_11_26h2", "10.0.26300.9711"))
check("the table is the 15 names tried live", len(A.WINDOWS_NVD) == 15)
def wrows(name, text):
    d = dev(name, "windows", text); rows = {r.check: r for r in A.scan(db.find_device(name))}; db.delete_device(d["id"]); return rows
by = wrows("ws-old", S)
check("5760 with a record: one advisory row naming the fixing build", by["CVE-2025-9999"].status == "WARN" and by["CVE-2025-9999"].message.endswith(" Fixed in build 10.0.20348.5761.")
      and by[A.SOFTWARE].message.startswith("Windows Server 2022 10.0.20348.5760, read 20"), {k: (v.status, v.message) for k, v in by.items()})
by = wrows("ws-new", "Microsoft Windows Server 2022 Standard (build 20348.5761)")
check("5761 with zero: OK, none found (Windows is confirmed by its exact build)", by[A.SOFTWARE].status == "OK" and by[A.ADVISORIES].status == "OK" and by[A.ADVISORIES].message == A.NONE_FOUND, {k: (v.status, v.message) for k, v in by.items()})
by = wrows("ws-nopatch", "Microsoft Windows Server 2022 Standard (build 20348)")
check("no patch level: N/A, NO_PATCH", by[A.SOFTWARE].status == "N/A" and by[A.SOFTWARE].message == A.NO_PATCH and len(by) == 1 + len([k for k in by if k.startswith("Hardening")]), by)
by = wrows("ws-unmapped", "Microsoft Windows 10 Pro (build 19041.1000)")
check("a Windows name with an unmapped build: N/A, could not confirm", by[A.SOFTWARE].status == "N/A" and by[A.SOFTWARE].message == A.COULD_NOT_CONFIRM, by[A.SOFTWARE])
by = wrows("lnx", "Ubuntu 22.04.3 LTS (build 6.5)")
check("a Linux agent's OS text: N/A, no source", by[A.SOFTWARE].status == "N/A" and by[A.SOFTWARE].message == A.NO_SOURCE, by[A.SOFTWARE])
from core import backup
fg2 = dev("fg2", "fortinet"); pa2 = dev("pa2", "paloalto"); jn = dev("jn", "juniper")
backup.store("fg2", "#config-version=FGVM64-8.0.0-FW-build0167-260420:opmode=0:vdom=0:user=api-admin\n#conf_file_ver=2\nconfig system global\n    set alias \"FortiG8\"\nend\n", mask=False)
backup.store("pa2", '<config version="11.1.0" urldb="paloaltonetworks" detail-version="11.1.4"><mgt-config/></config>', mask=False)
backup.store("jn", "## Last commit: 2026-10-28 by admin\nversion 22.4R3-S2.1;\nsystem {\n    host-name jn;\n}\n", mask=False)
for d, want, what in ((fg2, "8.0.0", "FortiOS 8.0.0"), (pa2, "11.1.4", "PAN-OS 11.1.4"), (jn, "22.4R3-S2.1", "Junos 22.4 r3-s2")):
    r = A.scan(db.find_device(d["name"]))[0]
    check(f"no version from the checks: {d['vendor']} takes it from the newest backup", r.check == A.SOFTWARE and r.status != "N/A" and r.value == want
          and r.message.startswith(f"{what}, from the configuration backup of 20"), (r.value, r.message))
backup.store("pa2", '<config version="11.1.0"><mgt-config/></config>', mask=False)
check("PAN-OS without a detail-version: the version attribute", A.version_from_backup(db.find_device("pa2"))[0] == "11.1.0")
check("a backup with no version line, or none at all: nothing", A.version_from_backup({"name": "c9300", "vendor": "cisco"}) == ("", "") and A.version_from_backup(db.find_device("mt")) == ("", ""))
for d in (fg2, pa2, jn):
    db.delete_device(d["id"])                             # the later counts are of the six devices above
check("no version yet: one N/A row saying to run the checks", [(r.check, r.status, r.message) for r in A.scan(db.find_device("mt"))] == [(A.SOFTWARE, "N/A", A.NO_VERSION), ("Hardening", "N/A", "No configuration backup to read. Configs > Back up now reads one.")])
check("a vendor with no source: one N/A row saying so", [(r.check, r.status, r.message) for r in A.scan(db.find_device("pc"))] == [(A.SOFTWARE, "N/A", A.NO_SOURCE), ("Hardening", "N/A", "No hardening rules for this vendor yet.")])
n = len(hits); A.scan(db.find_device("c9300")); A.scan(db.find_device("edge-fw"))
check("a second scan of the same versions asks the sources nothing (a day's cache in the Global file)", len(hits) == n, hits[n:])
A.forget_cache(); A.set_secret("psirt_secret", "wrong"); web.nvd_down = True
rows = A.scan(db.find_device("c9300"))
check("a rejected sign-in: one ERROR row with Cisco's words and the app type to register", len(rows) == 2 and rows[0].status == "ERROR" and rows[0].message == f"17.09.04a: Cisco PSIRT: sign-in rejected (invalid_client). {A.APP_TYPE}", rows)
A.set_secret("psirt_secret", ""); A._token.clear()
check("no account: one ERROR row saying so", A.scan(db.find_device("c9300"))[0].message.endswith(f"Cisco PSIRT: no client id and secret. {A.CHECK_SETTINGS}"))
A.set_secret("psirt_secret", "sec-1")
check("Cisco's source order: its three NVD products, ASA dotted, parentheses escaped, lowercase", A.cisco_cpe("asa", "9.12(4)67") == ("cisco:adaptive_security_appliance_software", "9.12.4.67")
      and A.cisco_cpe("ios", "15.2(4)E10") == ("cisco:ios", r"15.2\(4\)e10") and A.cisco_cpe("iosxe", "17.9.4a") == ("cisco:ios_xe", "17.9.4a") and A.cisco_cpe("nxos", "9.3(8)") == ("cisco:nx-os", r"9.3\(8\)"))
web.nvd_down = False
A.forget_cache(); A.set_secret("psirt_secret", "")
rows = A.scan(db.find_device("c9300")); by = {r.check: r for r in rows}
check("no PSIRT account, NVD has a record: its rows, and the version row says where they came from", "CVE-2023-20198" in by and by[A.SOFTWARE].status == "FAIL" and A.FROM_NVD in by[A.SOFTWARE].message, [(r.check, r.message) for r in rows])
A.forget_cache(); A.set_secret("psirt_secret", "wrong"); A._token.clear()
rows = A.scan(db.find_device("c9300")); by = {r.check: r for r in rows}
check("PSIRT refusing the sign-in (HTTP 401): the same", "CVE-2023-20198" in by and A.FROM_NVD in by[A.SOFTWARE].message, [(r.check, r.message) for r in rows])
A.forget_cache(); A.set_secret("psirt_secret", "")
rows = A.scan(db.find_device("old-rtr")); by = {r.check: r for r in rows}
check("PSIRT unavailable and NVD knows nothing: N/A saying it could not confirm, and no 'advisories' row", len(rows) == 2 and by[A.SOFTWARE].status == "N/A" and by[A.SOFTWARE].message == A.COULD_NOT_CONFIRM and A.ADVISORIES not in by, [(r.check, r.status, r.message) for r in rows])
A.set_secret("psirt_secret", "sec-1"); A._token.clear()
nc = dev("nc-fw", "fortinet", "9.9.9")
rows = A.scan(db.find_device("nc-fw")); by = {r.check: r for r in rows}
check("NVD knows nothing: the version row is N/A with the wording, and no 'advisories' row", by[A.SOFTWARE].status == "N/A" and by[A.SOFTWARE].message == A.COULD_NOT_CONFIRM and A.ADVISORIES not in by, [(r.check, r.status, r.message) for r in rows])
sid_nc = db.save_scan(rows)
from ui.vulntab import VulnTab as _VT
v0 = _VT(); v0.show_device(db.find_device("nc-fw"))
check("its Vulnerabilities tab says so, with no chart", v0.empty.text() == A.COULD_NOT_CONFIRM and not v0.empty.isHidden() and v0.chart.isHidden(), v0.empty.text())
db.delete_device(nc["id"])
with db.connect() as c:
    c.execute("DELETE FROM scan_results WHERE scan_id=?", (sid_nc,)); c.execute("DELETE FROM scans WHERE id=?", (sid_nc,))
un = dev("un-fw", "fortinet", "7.2.6")
rows = A.scan(db.find_device("un-fw")); by = {r.check: r for r in rows}
check("an NVD record with no metrics: value is 'CVSS not given', WARN, not low", by["CVE-2024-2222"].value == A.UNSCORED and by["CVE-2024-2222"].status == "WARN" and by[A.SOFTWARE].status == "WARN", [(r.check, r.status, r.value) for r in rows])
sid_un = db.save_scan(rows)
from ui.vulntab import VulnTab
from ui import chartspec
vt = VulnTab(); vt.show_device(db.find_device("un-fw"))
check("the device's Vulnerabilities tab lists it, with a 'CVSS not given' slice", [r["id"] for r in vt.rows] == ["CVE-2024-2222"] and vt.rows[0]["cvss"] is None
      and [d["name"] for d in vt.chart._builder(chartspec.palette())["series"][0]["data"]] == ["Low", "Medium", "High", "Critical", "CVSS not given"])
vt._slice({"kind": "series", "name": "CVSS not given"})
check("...and selecting the slice lists the CVE", [r["id"] for r in vt.detail.rows] == ["CVE-2024-2222"])
db.delete_device(un["id"])

print("== Fortinet's feed when NVD has nothing")
ff = dev("ff-fw", "fortinet", "7.6.5"); A.forget_cache()
rows = A.scan(db.find_device("ff-fw")); by = {r.check: r for r in rows}
check("NVD zero, the feed matches: its advisory, OK at 2.1, with the fix and where it came from", by["FG-IR-26-182"].status == "OK" and by["FG-IR-26-182"].value == "CVSS 2.1"
      and by["FG-IR-26-182"].message == "Double free in signal handler Fixed in 7.6.9." and A.FROM_FEED in by[A.SOFTWARE].message and by[A.SOFTWARE].status == "OK", [(r.check, r.status, r.value, r.message) for r in rows])
check("an advisory id opens FortiGuard's page", A.advisory_url("FG-IR-26-182", "fortinet") == "https://fortiguard.fortinet.com/psirt/FG-IR-26-182")
n = sum(h[0] == "/rss" for h in hits); A.scan(db.find_device("ff-fw"))
check("the feed is cached for a day", sum(h[0] == "/rss" for h in hits) == n)
A.forget_cache(); web.rss_extra = "429"; n = sum(h[0] == "/rss" for h in hits)
rows = A.scan(db.find_device("ff-fw")); by = {r.check: r for r in rows}
check("a failing CSAF file (429) is skipped and one off the allowed host is not requested; the rest still count", "FG-IR-26-182" in by and any(h[0].startswith("/feed/csaf_bad") for h in hits), [r.check for r in rows])
A.scan(db.find_device("ff-fw"))
check("...and the first 429 ends the fetching: the files after it are not asked for", sum(h[0].startswith("/feed/csaf_after") for h in hits) == 0)
check("...a partial read is kept in memory for the hour: the next scan does not fetch the feed again", sum(h[0] == "/rss" for h in hits) == n + 1)
A.forget_cache(); n = sum(h[0] == "/rss" for h in hits); A.scan(db.find_device("ff-fw"))
check("...and forget_cache lets it be fetched again", sum(h[0] == "/rss" for h in hits) == n + 1)
web.rss_extra = "junk"; A.forget_cache(); n = sum(h[0].startswith("/feed/csaf_after") for h in hits); A.scan(db.find_device("ff-fw"))
check("without a 429 the files after a bad one are still read", sum(h[0].startswith("/feed/csaf_after") for h in hits) == n + 1)
web.rss_extra = "429"
web.rss_extra = "junk"; A.forget_cache()
check("a malformed CSAF body is skipped too", "FG-IR-26-182" in {r.check for r in A.scan(db.find_device("ff-fw"))})
web.rss_extra = ""; A.forget_cache()
db.delete_device(ff["id"])
nv = dev("nv-fw", "fortinet", "8.0.0"); A.forget_cache(); n = sum(h[0] == "/rss" for h in hits)
rows = A.scan(db.find_device("nv-fw"))
check("NVD with results: the feed is never fetched", sum(h[0] == "/rss" for h in hits) == n and A.FROM_FEED not in rows[0].message and rows[0].status != "N/A", rows[0].message)
db.delete_device(nv["id"])
no = dev("no-fw", "fortinet", "9.9.9"); A.forget_cache()
rows = A.scan(db.find_device("no-fw"))
check("NVD zero and the feed nothing: N/A, could not confirm", rows[0].status == "N/A" and rows[0].message == A.COULD_NOT_CONFIRM and len(rows) == 2, [(r.check, r.status, r.message) for r in rows])
A.forget_cache(); web.rss_down = True
rows = A.scan(db.find_device("no-fw"))
check("NVD zero and the feed failing: N/A too", rows[0].status == "N/A" and rows[0].message == A.COULD_NOT_CONFIRM, rows[0].message)
A.forget_cache(); web.nvd_down = True
rows = A.scan(db.find_device("no-fw"))
check("NVD erroring and the feed erroring: ERROR naming NVD", rows[0].status == "ERROR" and "NVD" in rows[0].message and "HTTP 500" in rows[0].message, rows[0].message)
web.nvd_down = web.rss_down = False; A.forget_cache()
db.delete_device(no["id"])

print("== NVD's 404, and a metric with no score")
web.nvd_404 = "all"; A.forget_cache()
check("a 404 on the first page is NVD's nothing for a router", A.nvd_cve("fortinet:fortios", "9.9.9", "*", "fortinet") == [])
try: A.nvd_cve("microsoft:windows_server_2022", "10.0.20348.5761", "*", "windows", build=True); check("a 404 for a Windows build is a failed lookup, not a clean one", False)
except A.LookupError_ as e: check("a 404 for a Windows build is a failed lookup, not a clean one", "HTTP 404" in str(e), str(e))
wd = dev("ws-404", "windows", "Microsoft Windows Server 2022 Standard (build 20348.5761)"); A.forget_cache()
r0 = A.scan(db.find_device("ws-404"))[0]
check("...so its version row is an ERROR, never OK", r0.status == "ERROR" and "404" in r0.message, (r0.status, r0.message)); db.delete_device(wd["id"])
web.nvd_404 = "later"; A.forget_cache()
try: A.nvd_cve("fortinet:fortios", "7.9.9", "*", "fortinet"); check("a 404 on a later page fails the lookup, keeping no half answer", False)
except A.LookupError_ as e: check("a 404 on a later page fails the lookup, keeping no half answer", "HTTP 404" in str(e), str(e))
web.nvd_404 = ""; A.forget_cache()
got = A.nvd_cve("fortinet:fortios", "7.9.8", "*", "fortinet")
check("a metric with no baseScore is unscored (None), not 0.0 and OK", got[0]["cvss"] is None and A.status_of(got[0], {}) == "WARN", got)
with db.connect() as c:                                     # the later checks count the scans and devices of the first six
    c.execute("DELETE FROM scan_results WHERE scan_id=?", (sid_un,)); c.execute("DELETE FROM scans WHERE id=?", (sid_un,))
check("the NVD key is sent when there is one", web.nvd_keys and web.nvd_keys[-1] is None and (A.set_secret("nvd_key", "nvd-k"), A.forget_cache(), A.scan(db.find_device("edge-fw"))) and web.nvd_keys[-1] == "nvd-k", web.nvd_keys)
check("Test says what Cisco and NVD answered", A.test("cid-1", "sec-1", "nvd-k") == "Cisco PSIRT answered: 3 advisories for IOS XE 17.9.4a. NVD answered: 1 CVE for FortiOS 7.2.5."
      and A.test("cid-1", "bad", "") == f"Cisco PSIRT: sign-in rejected (invalid_client). {A.APP_TYPE}", A.test("cid-1", "sec-1", "nvd-k"))

print("== stored per organization, read like results")
db.set_home(db.GLOBAL)
all_rows = A.scan_all(db.list_devices())
sid = db.save_scan(all_rows)
stored, at = db.latest_scan_results()
check("Global's latest scan holds every device of the view, keyed by organization", {r["device"] for r in stored} == {"c9300", "old-rtr", "edge-fw", "mt", "pc", db.dkey("acme-sw", acme)} and at[:2] == "20", {r["device"] for r in stored})
with db.within(acme):
    with db.connect() as c:
        own = c.execute("SELECT COUNT(*) FROM scan_results").fetchone()[0]
with db.connect() as c:
    here = c.execute("SELECT COUNT(*) FROM scan_results").fetchone()[0]
check("the organization's rows went to its own file, Global's to Global's", own == 6 and here == len(all_rows) - 6, (own, here))
db.save_run([Result("c9300", "cpu", "OK", "3%")])
check("health views do not see scan rows", all(r["check_name"] == "cpu" for r in db.latest_results()[0] if r["device"] == "c9300"))
db.set_home(acme)
check("seen from the organization: only its own", {r["device"] for r in db.latest_scan_results()[0]} == {"acme-sw"})
db.set_home(db.GLOBAL)

print("== the Scanning tab")
import ui.scanning as S
tab = S.ScanningTab(); tab.resize(1000, 600); tab.show(); app.processEvents()
check("laid out like Results, with its own words", tab.header.title.text() == "Scanning" and tab.run_btn.text() == "Scan" and tab.export_btn.text() == "Export..."
      and [a.text() for a in tab.export_btn.menu().actions()] == ["CSV", "HTML report", "PDF report"] and not tab.schedule_note.isVisible())
check("it opens on the latest stored scan", tab.stored and tab.summary.text().startswith("Latest scan of 6 devices") and tab.summary.text().endswith("Scan again for fresh ones."), tab.summary.text())
tab.charts_btn.setChecked(True); tab.resize(1280, 700); app.processEvents(); tab.draw_charts()
import ui.chartspec as cs_mod
pal = cs_mod.palette(); opt = tab.cvss_chart._builder(pal); ser = opt["series"][0]
from ui import themes as _themes
check("CVSS scores is a doughnut with the four severities in the status colours, Medium its own between Low and High", ser["type"] == "pie" and [d["name"] for d in ser["data"]] == ["Low", "Medium", "High", "Critical"]
      and [d["itemStyle"]["color"] for d in ser["data"]] == [cs_mod.status_color(pal, "OK"), _themes.mix(cs_mod.status_color(pal, "OK"), cs_mod.status_color(pal, "WARN"), 0.5),
                                                       cs_mod.status_color(pal, "WARN"), cs_mod.status_color(pal, "FAIL")], opt)
a, b = tab.vendor_chart.geometry(), tab.cvss_chart.geometry()
check("at 1280 px the two cards are the same height and do not overlap", a.height() == b.height() and a.right() < b.left() and a.top() == b.top(), (a, b))
tab.run_devices(["c9300", "edge-fw"])
t0 = time.time()
while tab.running() and time.time() - t0 < 30: app.processEvents(); time.sleep(0.02)
app.processEvents()
check("Scan runs just those devices and shows their rows", not tab.running() and tab.summary.text() == "2 devices, 10 checks" and tab.table.topLevelItemCount() == 2, tab.summary.text())
top = next(tab.table.topLevelItem(i) for i in range(tab.table.topLevelItemCount()) if tab.table.topLevelItem(i).text(0) == "c9300")
check("the device row says the worst, and the advisory rows sit under it", top.text(2) == "FAIL" and top.text(1) == "6 checks" and ("cisco-sa-iosxe-webui" in top.text(4) or "CVE-2023-20198" in top.text(4))
      and {top.child(k).text(1) for k in range(top.childCount())} >= {"Software version", "Known exploited (CISA)", "cisco-sa-dhcp-dos-abc"}, (top.text(1), top.text(2), top.text(4)))
from ui.results import URL_ROLE, OPEN_TIP
kids = {top.child(k).text(1): top.child(k) for k in range(top.childCount())}
check("an advisory row carries its page and says double-click opens it; the version row has none", kids["cisco-sa-dhcp-dos-abc"].data(1, URL_ROLE) == A.advisory_url("cisco-sa-dhcp-dos-abc")
      and kids["cisco-sa-dhcp-dos-abc"].toolTip(1) == OPEN_TIP and not kids[A.SOFTWARE].data(1, URL_ROLE) and not kids[A.SOFTWARE].toolTip(1))
from PySide6.QtGui import QPalette
check("...and looks like a link: underlined, in the link colour; the version row is plain", kids["cisco-sa-dhcp-dos-abc"].font(1).underline() and not kids[A.SOFTWARE].font(1).underline()
      and kids["cisco-sa-dhcp-dos-abc"].foreground(1).color() == tab.table.palette().color(QPalette.ColorRole.Link))
opened = []
import ui.results as RS
RS.QDesktopServices = type("D", (), {"openUrl": staticmethod(lambda u: opened.append(u.toString()))})
tab.table.setCurrentItem(kids["cisco-sa-dhcp-dos-abc"]); tab._enter()
check("Enter (and a double-click) on it opens the page", opened == [A.advisory_url("cisco-sa-dhcp-dos-abc")], opened)
import core.db as DB
calls = []; orig_find = DB.find_device; DB.find_device = lambda key: (calls.append(key), orig_find(key))[1]
tab.repopulate(); DB.find_device = orig_find
check("drawing the tab reads the device list once, not once per row", calls == [])
with db.connect() as c:
    newest = c.execute("SELECT MAX(id) FROM scans").fetchone()[0]
    just = {r[0] for r in c.execute("SELECT device FROM scan_results WHERE scan_id=?", (newest,))}
    n_scans = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
check("the run was stored as a scan of its own", n_scans == 2 and just == {"c9300", "edge-fw"}, (n_scans, just))
out = os.path.join(SP, "scan.html"); S.QFileDialog.getSaveFileName = lambda *a, **k: (out, "")
S.QDesktopServices.openUrl = lambda *a: None
tab.export("HTML report", "HTML (*.html)", S.reports.save_html, True)
html = open(out, encoding="utf-8").read()
check("Export writes what is shown, under its own title", "<h1>Toner Vulnerability Report</h1>" in html and "cisco-sa-iosxe-webui-privesc-j22SaA4z" in html and "CVE-2024-1111" in html and "Global" in html)
check("the first page lists every device as a link to its section, then a page break before Needs attention", '<a href="#dev-c9300">c9300</a>' in html and '<a href="#dev-edge-fw">edge-fw</a>' in html
      and '<a name="dev-c9300"' in html and 'page-break-before: always">Needs attention' in html and html.index("#dev-c9300") < html.index("Needs attention") < html.index('name="dev-c9300"'))
check("each device's section starts with its version, advisories and CISA line", "<p>Version 17.09.04a · 3 advisories (1 FAIL, 1 WARN) · on CISA&#x27;s known exploited list</p>" in html
      and "<p>Version v7.2.5 · 1 advisory (1 WARN)</p>" in html, [l[:80] for l in html.split("<p>") if l.startswith("Version")])
check("the report links each advisory id to its page", '<a href="https://nvd.nist.gov/vuln/detail/CVE-2024-1111">CVE-2024-1111</a>' in html
      and '<a href="https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-dhcp-dos-abc">cisco-sa-dhcp-dos-abc</a>' in html, [l for l in html.split("<td>") if "CVE-2024-1111" in l][:2])
check("...and the hardening part once rules ran", S.reports._scan_line([Result("x", "Hardening: Telnet allowed on VTY lines", "FAIL", "", "m"), Result("x", "Hardening: No NTP server", "OK", "", "not found")]) == "Version unknown · hardening: 1 of 2 rules flagged")
check("only the Status cell is coloured, and Message gets the widest column", html.count('bgcolor="#ffcdd2"') == html.count("<b>FAIL</b>") and '<th width="42%"' in html and '<td bgcolor' not in html.replace('<td bgcolor="#ffcdd2"><font', "").replace('<td bgcolor="#fff3b0"><font', "").replace('<td bgcolor="#c8e6c9"><font', "").replace('<td bgcolor="#e0e0e0"><font', ""))
pdf = os.path.join(SP, "scan.pdf")
S.reports.save_pdf(tab.shown_rows(), pdf, scope="Global", title="Toner Vulnerability Report", kind=S.reports.SCAN)
raw = open(pdf, "rb").read()
check("the PDF is landscape with clickable links to named destinations", b"/MediaBox [0 0 842" in raw and raw.count(b"/Subtype /Link") >= 2 and b"/Dests" in raw, (len(raw), raw.count(b"/Subtype /Link")))
out2 = os.path.join(SP, "scan.csv"); S.QFileDialog.getSaveFileName = lambda *a, **k: (out2, "")
tab.export("CSV", "CSV (*.csv)", S.reports.to_csv, False)
csv_text = open(out2, encoding="utf-8").read()
check("...and CSV, one line per check with its result", csv_text.startswith("Device,Check,Status,Value,Message") and csv_text.count("\n") == 11 and "edge-fw,CVE-2024-1111,WARN,\"CVSS 7.5, EPSS" in csv_text, csv_text)
tab.results = []; tab.last_ran = []; tab.repopulate()
check("the empty hint says Scan", tab.hint.isVisible() and tab.hint.head.text() == "No scans yet" and tab.hint.sub.text() == "Choose devices and press Scan")
from ui.results import ResultsTab
r = ResultsTab()
check("Results itself is unchanged", r.header.title.text() == "Results" and r.run_btn.text() == "Run checks" and not hasattr(r, "export_btn"))

print("== Inventory > right-click > Scan for vulnerabilities")
import ui.inventory as INV
inv = INV.InventoryTab(); inv.resize(900, 600); inv.show(); inv.refresh(); app.processEvents()
captured = {}
class FakeMenu(INV.QMenu):
    def exec(self, *a):
        captured.update(actions=[x.text() for x in self.actions() if x.text()], menu=self); return None
INV.QMenu = FakeMenu
asked = []; inv.scan_vulns.connect(asked.append)
def item_named(text):
    found = []
    def walk(it):
        if it.text(0) == text or it.text(0).startswith(text + "  ("): found.append(it)
        for k in range(it.childCount()): walk(it.child(k))
    for i in range(inv.table.topLevelItemCount()): walk(inv.table.topLevelItem(i))
    return found[0]
inv.table.expandAll(); inv.table.clearSelection(); it = item_named("edge-fw"); it.setSelected(True); inv.table.setCurrentItem(it)
inv.show_menu(inv.table.visualItemRect(it).center())
check("a device offers it, after Run Checks", captured["actions"].index("Scan for vulnerabilities") > captured["actions"].index("Run Checks"), captured["actions"])
next(x for x in captured["menu"].actions() if x.text() == "Scan for vulnerabilities").trigger()
check("...and asks for that device", asked == [["edge-fw"]], asked)
inv.table.clearSelection(); it = item_named("Core"); it.setSelected(True); inv.table.setCurrentItem(it); inv.show_menu(inv.table.visualItemRect(it).center())
asked.clear(); next(x for x in captured["menu"].actions() if x.text() == "Scan for vulnerabilities").trigger()
check("a folder offers it for the devices in it", asked == [["c9300"]], asked)
inv.table.clearSelection(); it = item_named("Acme Charter"); it.setSelected(True); inv.table.setCurrentItem(it); inv.show_menu(inv.table.visualItemRect(it).center())
asked.clear(); next(x for x in captured["menu"].actions() if x.text() == "Scan for vulnerabilities").trigger()
check("an organization's branch offers it for every device of the organization", asked == [[db.dkey("acme-sw", acme)]], asked)

print("== Settings > Scanning")
from ui.settings_pages.scanning import ScanningPage
import ui.settings as SET
pg = ScanningPage(); pg.load()
check("the page: the box, the Cisco account and the NVD key, saved values shown as such", pg.enabled.isChecked() and pg.enabled.text() == "Look up known vulnerabilities for each device's software version"
      and pg.cisco_id.placeholderText() == "saved; leave blank to keep" and pg.cisco_secret.placeholderText() == "saved; leave blank to keep" and pg.cisco_id.text() == "")
check("installation-wide, listed among the pages", "Scanning" in SET.GLOBAL_PAGES and any(isinstance(p, ScanningPage) for p in SET.SettingsTab().pages))
pg.cisco_secret.setText("sec-2"); pg.enabled.setChecked(False); pg.save()
check("saving keeps the setting and writes only what was typed to the vault", db.get_setting("scan_enabled") is False and A.get_secret("psirt_secret") == "sec-2" and A.get_secret("psirt_id") == "cid-1" and pg.cisco_secret.text() == "")
A.set_secret("psirt_secret", "sec-1"); db.set_setting("scan_enabled", True)
got = []; pg.tested.connect(got.append); pg.cisco_secret.setText(""); pg.test()
t0 = time.time()
while not got and time.time() - t0 < 15: app.processEvents(); time.sleep(0.02)
check("Test asks Cisco with the saved account and reports", got == ["Cisco PSIRT answered: 3 advisories for IOS XE 17.9.4a. NVD answered: 1 CVE for FortiOS 7.2.5."] and pg.result.text() == got[0] and pg.test_btn.isEnabled(), got)
pg.cisco_id.setText(""); A.set_secret("psirt_id", ""); pg.test()
check("without an account, Test says what to enter", pg.result.text() == "Enter the Cisco PSIRT client ID and secret first.")
A.set_secret("psirt_id", "cid-1")

print("== the report and the list do not read unknown as clean")
R = S.reports
na_sw = Result("w1", A.SOFTWARE, "N/A", "Microsoft Windows 10 Pro (build 19041.1000)", A.COULD_NOT_CONFIRM)
hard_na = [Result("w1", "Hardening: SMBv1 on", "N/A", "", "x"), Result("w1", "Hardening: UAC off", "N/A", "", "x")]
check("the front page does not say 'all OK' for a device whose version is N/A: it gives the version row's message", R._problems([na_sw] + hard_na) == A.COULD_NOT_CONFIRM
      and R._problems([Result("w1", A.SOFTWARE, "OK", "v", "m")]) == "all OK" and R._problems([na_sw, Result("w1", "x", "FAIL", "", "m")]) == "1 FAIL")
check("...and the device's line counts only OK rules as kept", R._scan_line([na_sw] + hard_na) == "Version Microsoft Windows 10 Pro (build 19041.1000) · hardening: 0 of 2 rules kept"
      and R._scan_line([Result("w", A.SOFTWARE, "OK", "1", "m"), Result("w", "Hardening: a", "OK", "", ""), Result("w", "Hardening: b", "OK", "", "")]).endswith("hardening: all 2 rules kept")
      and R._scan_line([Result("w", "Hardening: a", "OK", "", ""), Result("w", "Hardening: b", "N/A", "", "")]).endswith("hardening: 1 of 2 rules kept"), R._scan_line([na_sw] + hard_na))
page = R.to_html([na_sw] + hard_na, kind=R.SCAN)
check("the Devices list of the HTML report shows that message", f'w1</a> &nbsp; {A.COULD_NOT_CONFIRM}' in page and "all OK" not in page, page[page.index("<h2>Devices"):][:200])
fg_rows = [Result("fg", A.SOFTWARE, "WARN", "7.6.5", "FortiOS 7.6.5, 1 advisory"), Result("fg", "FG-IR-26-182", "WARN", "CVSS 7.5", "Title. Fixed in 7.6.9.")]
check("a FortiGate advisory (FG-IR-) is counted, not 'no known advisories'", R._scan_line(fg_rows) == "Version 7.6.5 · 1 advisory (1 WARN)"
      and "no known advisories" in R._scan_line([Result("fg", A.SOFTWARE, "OK", "7.6.5", "m")]) and display.check_name("FG-IR-26-182") == "FG-IR-26-182")
seen = []
from PySide6.QtWidgets import QApplication as _QA
_set, _restore = _QA.setOverrideCursor, _QA.restoreOverrideCursor
_QA.setOverrideCursor = staticmethod(lambda c: seen.append("wait")); _QA.restoreOverrideCursor = staticmethod(lambda: seen.append("restore"))
try:
    R.save_pdf([na_sw], os.path.join(SP, "wait.pdf"), kind=R.SCAN)
finally:
    _QA.setOverrideCursor, _QA.restoreOverrideCursor = _set, _restore
check("exporting a PDF shows the wait cursor and restores it", seen == ["wait", "restore"], seen)

print("== the Assistant's tool, the README, the version")
from core.assistant import tools as T
tool = T.BY_NAME["vulnerabilities"]
r = tool.fn({"device": "c9300"})
check("vulnerabilities(device) hands over the stored rows, problems first", r["count"] == 6 and all(x["status"] == "FAIL" for x in r["results"][:3]) and "cisco-sa-iosxe-webui-privesc-j22SaA4z" in {x["check"] for x in r["results"][:3]} and r["results"][-1]["status"] == "N/A", r)
r = tool.fn({})
check("...and every device's without one", r["count"] >= 8 and {x["device"] for x in r["results"]} >= {"c9300", "edge-fw", "pc"}, r["count"])
check("it is named among what the Assistant reads", any("vulnerability" in s for s in T.WHAT_THEY_READ))
readme = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md"), encoding="utf-8").read()
check("the README has a Scanning row", "| **Scanning** |" in readme and "Scan for vulnerabilities" in readme and "Settings > Scanning" in readme)
from core.version import VERSION
check("version 2.0.3", VERSION == "2.0.3")

web.shutdown()
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
