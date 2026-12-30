# Run directly (python tests/test_scan_tabs.py) or all together (python tests/run_all.py). The Scanning page's two tabs, Vulnerabilities and
# Hardening, and their lists by what was found: what is a line, what is under it, the counts, the filters, the menu and the export.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "tabs%d.db" % int(time.time())); os.environ["APPDATA"] = SP
from core import db
db.init()
from PySide6.QtWidgets import QApplication, QMenu
app = QApplication([])
from core import advisories as A, hardening, scanfindings as F
from drivers.base import Result as R
import ui.scanning as S
from ui.results import URL_ROLE

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

TELNET, HTTP, NTP = "Hardening: Telnet allowed on VTY lines", "Hardening: HTTP server on", "Hardening: No NTP server"
DEVICES = {"sw1": "cisco", "sw2": "cisco", "sw3": "cisco", "fw1": "fortinet", "pc1": "windows", "pc2": "windows", "old": "cisco"}
for i, (name, vendor) in enumerate(DEVICES.items()):
    db.save_device({"name": name, "vendor": vendor, "host": f"10.0.0.{i + 1}", "platform": "", "folder_id": None, "enabled": 1})
WIN = "Windows kernel elevation of privilege. Fixed in build 20348.%d."
ROWS = [R("sw1", A.SOFTWARE, "FAIL", "17.9.3", "2 advisories"), R("sw1", "cisco-sa-web", "FAIL", "CVSS 10", "Web UI. Fixed in 17.9.4."), R("sw1", "cisco-sa-dhcp", "WARN", "CVSS 8.6", "DHCP."),
        R("sw1", A.KEV, "FAIL", "", "CVE-2023-20198 on CISA's known exploited list"), R("sw1", TELNET, "FAIL", "", "line vty 0 4"), R("sw1", HTTP, "OK"), R("sw1", NTP, "WARN", "", "no ntp server"),
        R("sw2", A.SOFTWARE, "FAIL", "17.6.1", "1 advisory"), R("sw2", "cisco-sa-web", "FAIL", "CVSS 10", "Web UI. Fixed in 17.6.6."), R("sw2", A.KEV, "OK", "", A.NONE_KEV),
        R("sw2", TELNET, "FAIL", "", "line vty 5 15"), R("sw2", HTTP, "OK"), R("sw2", NTP, "OK"),
        R("sw3", A.SOFTWARE, "OK", "17.12.3", "x"), R("sw3", A.ADVISORIES, "OK", "", A.NONE_FOUND), R("sw3", A.KEV, "OK", "", A.NONE_KEV), R("sw3", TELNET, "OK"), R("sw3", HTTP, "OK"), R("sw3", NTP, "N/A", "", "masked"),
        R("fw1", A.SOFTWARE, "WARN", "7.2.6", "x"), R("fw1", "CVE-2025-0001", "OK", "CVSS 4.3", "A small thing."), R("fw1", A.UNSETTLED, "N/A", "", "1 CVE may affect this version"),
        R("fw1", A.KEV, "OK", "", A.NONE_KEV), R("fw1", "Hardening", "N/A", "", hardening.NO_BACKUP),
        R("old", A.SOFTWARE, "N/A", "", "No version read yet"), R("old", "Hardening", "N/A", "", hardening.NO_BACKUP)]
for pc, n in (("pc1", 3), ("pc2", 2)):
    ROWS += [R(pc, A.SOFTWARE, "FAIL", "build 20348.1", "x")] + [R(pc, f"CVE-2025-100{i}", "FAIL" if i == 0 else "WARN", "CVSS 9.8" if i == 0 else "CVSS 7.5", WIN % 10) for i in range(n)]
ROWS += [R("pc1", "CVE-2025-2000", "WARN", "CVSS 7.5", WIN % 20)]
vuln, hard = [r for r in ROWS if not r.check.startswith("Hardening")], [r for r in ROWS if r.check.startswith("Hardening")]

print("== the findings of the version lookups")
found = F.vulnerabilities(vuln, DEVICES); by = {f.title: f for f in found}
check("each once: problems first (CISA's before the rest), then what could not be told, small ones and the clean", [f.title for f in found] == [
      A.KEV, "3 CVEs, fixed in build 20348.10", "cisco-sa-web", "cisco-sa-dhcp", "CVE-2025-2000", F.UNCHECKED, F.UNSETTLED, "CVE-2025-0001", F.CLEAN], [f.title for f in found])
check("with the devices it is on", by["cisco-sa-web"].devices == {"sw1", "sw2"} and by["3 CVEs, fixed in build 20348.10"].devices == {"pc1", "pc2"} and by[F.CLEAN].devices == {"sw3"})
check("a device whose version could not be looked up is said to be unchecked, never left out", by[F.UNCHECKED].devices == {"old"} and by[F.UNCHECKED].message == "No version read yet" and by[F.UNCHECKED].status == "N/A")
check("a build's line is as bad as its worst CVE and has no score of its own", by["3 CVEs, fixed in build 20348.10"].status == "FAIL" and by["3 CVEs, fixed in build 20348.10"].value == "" and by["cisco-sa-web"].value == "CVSS 10")
seen = {r.device for f in found for r in f.rows}
check("every device of the scan is somewhere", seen == set(DEVICES), seen)
twice = F.vulnerabilities([R("a", "CVE-1", "WARN", "CVSS 7.5", WIN % 1), R("b", "CVE-1", "WARN", "CVSS 7.5", WIN % 2)], {"a": "windows", "b": "windows"})
check("a CVE two Windows versions fix in builds of their own is one line with both", [(f.title, f.devices) for f in twice] == [("CVE-1", {"a", "b"})], twice)
err = F.vulnerabilities([R("a", A.SOFTWARE, "ERROR", "1", "1: no answer")], {})
check("a lookup that failed is an ERROR", [(f.title, f.status) for f in err] == [(F.UNCHECKED, "ERROR")])

print("== the findings of the rules")
found = F.rules(hard); by = {f.title: f for f in found}
check("broken rules first, then what could not be read, then the rules nobody breaks in one line", [f.title for f in found] == ["Telnet allowed on VTY lines", "No NTP server", F.UNCHECKED, "1 rule kept"], [f.title for f in found])
check("counted among the devices it was checked on; one that could not be told is not one of them", (len(by["Telnet allowed on VTY lines"].devices), by["Telnet allowed on VTY lines"].of) == (2, 3) and (len(by["No NTP server"].devices), by["No NTP server"].of) == (1, 2))
check("...but is listed under it", [r.device for r in by["No NTP server"].rows] == ["sw1", "sw3"])
check("why it matters, from the rule", by["Telnet allowed on VTY lines"].message == next(r.why for r in hardening.rules() if r.name == "Telnet allowed on VTY lines") != "")
check("the kept ones say on how many", by["1 rule kept"].kept == [("HTTP server on", 3)] and by["1 rule kept"].status == "OK")

print("== the page")
db.save_scan(ROWS)
tab = S.ScanningTab(); tab.resize(1200, 800); tab.show(); app.processEvents()
tops = lambda: {tab.table.topLevelItem(i).text(0): tab.table.topLevelItem(i) for i in range(tab.table.topLevelItemCount())}
kids = lambda it: [it.child(i) for i in range(it.childCount())]
check("it opens on Vulnerabilities, by vulnerability, everything closed", tab.tab == S.VULN and tab.by_finding() and "cisco-sa-web" in tops() and not any(t.isExpanded() for t in tops().values()))
check("the tabs say on how many devices there is a problem", [b.text() for b in tab.tab_btns.values()] == ["Vulnerabilities (5)", "Hardening (2)"], [b.text() for b in tab.tab_btns.values()])
check("the summary counts the scan's devices", tab.summary.text().startswith("Latest scan of 7 devices"), tab.summary.text())
check("no hardening in it", not any("Hardening" in t or "Telnet" in t for t in tops()))
web = tops()["cisco-sa-web"]
check("a line has its devices only once it is opened", web.childCount() == 0 and web.text(1) == "2")
web.setExpanded(True)
check("...worst first, each with the version it runs, and its own fix where that differs", [(k.text(0), k.text(4)) for k in kids(web)] == [("sw1", "Runs 17.9.3"), ("sw2", "Runs 17.6.1. Web UI. Fixed in 17.6.6.")], [(k.text(0), k.text(4)) for k in kids(web)])
check("its name links to the advisory", web.data(1, URL_ROLE) == A.advisory_url("cisco-sa-web", "cisco") != "" and web.font(0).underline())
build = tops()["3 CVEs, fixed in build 20348.10"]; build.setExpanded(True); pc1 = next(k for k in kids(build) if k.text(0) == "pc1")
check("a build has the computers under it, and they their CVEs", [k.text(1) for k in kids(build)] == ["3 CVEs", "2 CVEs"] and pc1.childCount() == 0)
pc1.setExpanded(True)
check("...which link too", [k.text(0) for k in kids(pc1)] == ["CVE-2025-1000", "CVE-2025-1001", "CVE-2025-1002"] and all(k.data(1, URL_ROLE) for k in kids(pc1)))
tab.repopulate(); build = tops()["3 CVEs, fixed in build 20348.10"]
check("what was open stays open when the list is drawn again", build.isExpanded() and next(k for k in kids(build) if k.text(0) == "pc1").isExpanded() and tops()["cisco-sa-web"].isExpanded())
opened, S.QDesktopServices.openUrl = [], lambda *a: None
import ui.results as RS
RS.QDesktopServices = type("D", (), {"openUrl": staticmethod(lambda u: opened.append(u.toString()))})
web = tops()["cisco-sa-web"]
tab._double_clicked(web, 0); check("a double-click on the name opens its page and leaves the line as it is", len(opened) == 1 and web.isExpanded())
tab._double_clicked(web, 4); check("...beside it, it opens and closes the line", len(opened) == 1 and not web.isExpanded())
asked = []; tab.open_device.connect(asked.append)
web.setExpanded(True); tab.table.setCurrentItem(kids(web)[0]); tab._enter()
check("Enter on a device opens it", asked == ["sw1"], asked)
kev = tops()[A.KEV]; tab.table.setCurrentItem(kev); tab._enter()
check("...and on a line without a page opens the line", kev.isExpanded() and asked == ["sw1"])
check("CISA's line says which", [k.text(4) for k in kids(kev)] == ["CVE-2023-20198 on CISA's known exploited list"])
tab.expand_all(); check("Expand all opens every line, not the computers' CVEs", all(t.isExpanded() for t in tops().values()) and not any(k.childCount() for k in kids(tops()["3 CVEs, fixed in build 20348.10"]) if k.text(0) == "pc2"))
tab.table.collapseAll()

print("== counts, chips, search and filter")
check("the chips count the lines", tab.chips.counts == {"OK": 2, "WARN": 2, "FAIL": 3, "ERROR": 0}, tab.chips.counts)
tab.set_chip("FAIL"); check("a chip leaves the lines of that status", set(tops()) == {A.KEV, "cisco-sa-web", "3 CVEs, fixed in build 20348.10"}, list(tops())); tab.set_chip("ALL")
tab.find.setText("sw2"); check("a device's name leaves what is on it", set(tops()) == {"cisco-sa-web"} and tops()["cisco-sa-web"].text(1) == "1", list(tops()))
check("...and Scan would scan just it", tab.shown_names() == {"sw2"}, tab.shown_names())
tab.find.setText("CVE-2025-1001"); check("a CVE inside a build is found by its id", set(tops()) == {"CVE-2025-1001"} and tops()["CVE-2025-1001"].text(1) == "2", list(tops())); tab.find.clear()
tab.show_filter("healthy"); check("Healthy devices leaves the clean ones", tops().get(F.CLEAN) is not None and "cisco-sa-web" not in tops() and F.UNCHECKED not in tops(), list(tops()))
tab.show_filter("all")

print("== Hardening")
tab.show_tab(S.HARD); app.processEvents()
check("the rules only, without the word in front", list(tops())[:2] == ["Telnet allowed on VTY lines", "No NTP server"] and "cisco-sa-web" not in tops(), list(tops()))
check("a rule says how many of those checked", tops()["Telnet allowed on VTY lines"].text(1) == "2 of 3" and tops()["No NTP server"].text(1) == "1 of 2")
check("the CVE tools and the charts are the other tab's", tab.cve_btn.isHidden() and tab.charts_btn.isHidden() and tab.charts.isHidden())
telnet = tops()["Telnet allowed on VTY lines"]; telnet.setExpanded(True)
check("its devices say what was found on each", [(k.text(0), k.text(4)) for k in kids(telnet)] == [("sw1", "line vty 0 4"), ("sw2", "line vty 5 15")])
def menu(it):
    m = QMenu(tab); tab._more_menu(m, it); return [a.text() for a in m.actions() if a.text()]
tab.table.clearSelection()
check("one device's can be accepted, or the rule's all at once", menu(kids(telnet)[0]) == ["Accept this finding..."] and menu(telnet) == ["Accept 2 findings..."], (menu(kids(telnet)[0]), menu(telnet)))
telnet.setSelected(True); kids(telnet)[0].setSelected(True)
check("...each once, when both are selected", menu(telnet) == ["Accept 2 findings..."], menu(telnet))
from datetime import date, timedelta
from core import accepted
accepted.accept(tab._findings(kids(telnet)[0])[0][:1], "Lab", date.today() + timedelta(days=30), who="dana"); tab.repopulate(); telnet = tops()["Telnet allowed on VTY lines"]
check("an accepted one doesn't count, but is listed, last", telnet.text(1) == "1 of 3" and telnet.text(4).endswith("(1 accepted)") and [(k.text(0), k.text(3)) for k in kids(telnet)] == [("sw2", ""), ("sw1", "Accepted")], (telnet.text(1), telnet.text(4)))
check("...and can be ended there", menu(kids(telnet)[1]) == ["Stop accepting this finding"])
check("the tab's number follows", tab.tab_btns[S.HARD].text() == "Hardening (2)")
tab.find.setText("sw3"); check("a search that leaves only kept rules still shows them", [k.text(0) for k in (tops()["2 rules kept"].setExpanded(True), kids(tops()["2 rules kept"]))[1]] == ["HTTP server on", "Telnet allowed on VTY lines"], list(tops())); tab.find.clear()

print("== by device")
tab.group_by.setCurrentIndex(1); app.processEvents()
check("a row per device, of this tab's checks only", set(tops()) == {"sw1", "sw2", "sw3", "fw1", "old"} and tops()["sw1"].text(1) == "3 checks" and tab.table.headerItem().text(0) == "Device", list(tops()))
check("a rule is named without the word in front there too", {k.text(1) for k in kids(tops()["sw1"])} == {"Telnet allowed on VTY lines", "HTTP server on", "No NTP server"})
check("one whose configuration could not be read says why", tops()["old"].text(2) == "N/A" and tops()["old"].text(4) == hardening.NO_BACKUP)
tab.show_filter("healthy"); check("...and is not among the healthy ones", "old" not in tops() and "sw3" in tops(), list(tops())); tab.show_filter("all")
unread = [R("x", TELNET, "N/A", "", "masked"), R("x", NTP, "N/A", "", "masked")]
check("...nor is one none of whose rules could be told", tab._all_ok(unread) == "No rule could be checked")
tab.show_tab(S.VULN); check("the other tab keeps its own way", tab.by_finding() and "cisco-sa-web" in tops())
tab.group_by.setCurrentIndex(1)
check("an exploited advisory is what a device's row says, not a hardening finding", "Telnet" not in tops()["sw1"].text(4) and tops()["sw1"].text(2) == "FAIL", tops()["sw1"].text(4))
tab.group_by.setCurrentIndex(0); tab.show_tab(S.HARD); again = S.ScanningTab()
check("the tab and its grouping are remembered", again.tab == S.HARD and not again.by_finding() and again.tab_btns[S.HARD].isChecked())
again.deleteLater()

print("== export, the Assistant, and a scan from the Inventory")
made = []
for t in (S.HARD, S.VULN):
    tab.show_tab(t); names = []
    S.QFileDialog.getSaveFileName = lambda _p, _t, start, _f: (os.path.join(SP, "x.csv"), "")
    tab.export("CSV", "CSV (*.csv)", lambda rows, path, title="", **k: made.append((title, {r.check.startswith("Hardening") for r in rows}, len(rows))), False)
check("each tab exports its own list under its own title", made == [("Toner Hardening Report", {True}, len(hard)), ("Toner Vulnerability Report", {False}, len(vuln))], made)
made.clear()
S.reports.to_csv, to_csv = (lambda rows, path, title="", **k: made.append((title, len(rows)))), S.reports.to_csv
fresh = S.ScanningTab()
for a in fresh.export_btn.menu().actions(): a.menu().actions()[0].trigger()
check("Export... asks which: vulnerabilities, hardening or both, whatever tab is open", made == [("Toner Vulnerability Report", len(vuln)), ("Toner Hardening Report", len(hard)), ("Toner Scan Report", len(ROWS))], made)
made.clear(); fresh.show_filter("healthy"); fresh.export_btn.menu().actions()[2].menu().actions()[0].trigger()
check("...and it holds to the filter: a device that isn't healthy is not in it", {r.device for r in fresh.shown_rows(S.BOTH)} == {"sw3"} and made == [("Toner Scan Report", sum(r.device == "sw3" for r in ROWS))], ({r.device for r in fresh.shown_rows(S.BOTH)}, made))
said, S.toast = [], lambda _w, text: said.append(text); made.clear(); fresh.show_filter("all"); fresh.find.setText("pc1"); fresh.export_btn.menu().actions()[1].menu().actions()[0].trigger()
check("nothing of that kind shown: it says so and writes nothing", not made and said == ["No hardening results are shown. Clear the search and the filter."], (made, said))
S.reports.to_csv = to_csv; fresh.deleteLater()
by_finding = len(tab.shown_rows()); tab.group_by.setCurrentIndex(1)
check("...the same rows however it is grouped", len(tab.shown_rows()) == by_finding); tab.group_by.setCurrentIndex(0)
said = tab.screen_context()
check("the Assistant is told the tab and what is on it", said["tab"] == "Vulnerabilities" and {"device": "sw2", "check": "cisco-sa-web", "status": "FAIL", "value": "CVSS 10", "message": "Web UI. Fixed in 17.6.6."} in said["rows"], said)
tab.show_tab(S.HARD); ran = []; tab.run_devices = ran.append; tab.scan_devices(["sw1"])
check("Scan for vulnerabilities shows that tab", tab.tab == S.VULN and ran == [["sw1"]])

tab.results = []; tab._active = True; tab.org = db.home(); tab.show_tab(S.VULN)
check("while a scan has found nothing yet, the page says it is scanning", tab.hint.isVisible() and tab.hint.head.text() == "Scanning..." and tab.table.topLevelItemCount() == 0, tab.hint.head.text())
tab._active = False; tab.repopulate(); check("...and without one, to press Scan", tab.hint.head.text() == "No scans yet")
from core import orgs
acme = orgs.create("Acme", "ACME"); tab.show_tab(S.HARD); db.set_home(acme)
check("the tab stays when another organization is picked", db.get_setting("scanning_tab") == S.HARD); tab.show_tab(S.VULN); db.set_home(db.GLOBAL)
check("...and is not each organization's own", db.get_setting("scanning_tab") == S.VULN)

print("== many devices")
db.set_setting("scanning_by_device", [])
big = [R(f"d{d}", f"CVE-2024-{i:04d}", "WARN", "CVSS 7.5", "A thing.") for d in range(2000) for i in range(40)] + [R(f"d{d}", f"Hardening: rule {i}", "WARN" if (d + i) % 3 else "OK", "", "x") for d in range(2000) for i in range(25)]
for i in range(2000): DEVICES[f"d{i}"] = "cisco"
with db.connect() as c: c.executemany("INSERT INTO devices(name, vendor, host, enabled) VALUES(?,?,?,1)", [(f"d{i}", "cisco", f"10.9.{i // 250}.{i % 250}") for i in range(2000)])
tab.results = big; t0 = time.perf_counter(); tab.repopulate(); took = time.perf_counter() - t0
check(f"130,000 rows of 2,000 devices are 40 lines, listed in {took:.1f} s", len(tops()) == 40 and tops()["CVE-2024-0000"].text(1) == "2000" and took < 5, (len(tops()), took))

tab.close()
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
