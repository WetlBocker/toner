# Run directly (python tests/test_reports.py). What the health, vulnerability and hardening reports say (core/reports), and the pages they
# become (core/reportdoc: HTML, core/reportpdf: PDF).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, re, sys, threading, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "rep%d.db" % int(time.time())); os.environ["APPDATA"] = SP
from core import db, reportdoc as D, reports as R, statuscolors as C
from drivers.base import Result
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def res(dev, chk, status, value="", msg="", at=""):
    r = Result(dev, chk, status, value, msg)
    if at: r.at = at
    return r
def tables(rep):
    """{heading: table} of a report's tables that stand under a heading."""
    return {a.text: b for a, b in zip(rep.parts, rep.parts[1:]) if isinstance(a, D.Heading) and isinstance(b, D.Table)}
def words(row):
    return [c if isinstance(c, str) else getattr(c, "text", "") or getattr(c, "status", "") for c in row.cells]

print("== health: one run")
rep = R.report([res("a", "cpu", "OK", "5%"), res("a", "bgp", "N/A"), res("b", "cpu", "WARN", "85%", "limit 80%"), res("b", "fans", "FAIL", "1 of 2", "Fan 2")])
check("the answer comes first: how many devices need attention, and every check that applies counted", rep.verdict == "1 of 2 devices needs attention" and rep.detail == "1 of 3 checks passed. 1 failing, 1 warning.", (rep.verdict, rep.detail))
t = tables(rep)["Needs attention"]
check("a device's problems stay together, the worst first, its name once", [words(r)[:3] for r in t.rows] == [["b", "FAIL", "Fans"], ["b", "WARN", "CPU"]] and [r.more for r in t.rows] == [False, True], [words(r) for r in t.rows])
check("one run has no 'Wrong in' column", [h for h, _w in t.columns] == ["Device", "Status", "Check", "Finding"])
page = D.html(rep)
check("the device's name is not written again in the page's second row", page.count('<a href="#dev-b">b</a>') == 2, page.count('<a href="#dev-b">b</a>'))      # (this table, and the list of devices)
check("a check that does not apply is one line", "Does not apply: BGP." in page)
check("all healthy says so", R.report([res("a", "cpu", "OK"), res("b", "cpu", "OK")]).verdict == "All 2 devices are healthy" and "No problems found." in R.to_html([res("a", "cpu", "OK")]))
check("no rows at all makes a report too", R.report([]).verdict == "No results" and "<main" in R.to_html([]) and "<main" in R.to_html([], kind=R.SCAN))

print("== health: a time range with several runs")
T1, T2, T3 = "2026-12-01 08:00:00", "2026-12-01 16:00:00", "2026-12-02 00:00:00"
many = [res("a", "cpu", "OK", "5%", at=T3), res("a", "cpu", "FAIL", "99%", "busy", at=T2), res("a", "cpu", "FAIL", "98%", "busy", at=T1),
        res("b", "fans", "FAIL", "1 of 2", at=T3), res("b", "fans", "OK", "2 of 2", at=T2), res("b", "fans", "FAIL", "1 of 2", at=T1)]
for order in (many, many[::-1]):
    rep = R.report(order); t = tables(rep)
    check("each check once, as the newest run found it, with how often it was wrong", [words(r) for r in t["Needs attention"].rows] == [["b", "FAIL", "Fans", "1 of 2", "2 of 3 runs"]], [words(r) for r in t["Needs attention"].rows])
    check("what is fine again is kept apart, with its last finding", [words(r) for r in t["Went wrong, fine now"].rows] == [["a", "CPU", "99%", "1 Dec 2026 at 16:00", "2 of 3 runs"]], [words(r) for r in t["Went wrong, fine now"].rows])
back = [res("a", "connection", "ERROR", msg="timed out", at=T1), res("a", "cpu", "OK", "5%", at=T2), res("a", "cpu", "OK", "6%", at=T3)]
rep = R.report(back)
check("a device that answers again is not still down (a good run has no connection row)", rep.verdict == "The device is healthy" and [words(r)[4] for r in tables(rep)["Went wrong, fine now"].rows] == ["1 of 3 runs"], rep.verdict)
gone = [res("a", "cpu", "OK", "5%", at=T1), res("a", "connection", "ERROR", msg="timed out", at=T2)]
rep = R.report(gone)
check("one that stopped answering shows that, and not its older results as if they were current", rep.verdict == "1 of 1 device needs attention" and rep.detail == "0 of 1 check passed. 1 without a result.", (rep.verdict, rep.detail))

print("== vulnerabilities")
hot = "CVE-2024-1 on CISA's known exploited list"
scan = []
for d in ("sw1", "sw2"):
    scan += [res(d, R.SOFTWARE, "FAIL", "17.9", "IOS XE 17.9, 3 advisories"), res(d, "CVE-2024-1", "FAIL", "CVSS 7.8, EPSS 90%", "One Fixed in 17.10."), res(d, "CVE-2024-2", "WARN", "CVSS 8.1", "Two"),
             res(d, "CVE-2024-3", "OK", "CVSS 5", "Three"), res(d, R.KEV, "FAIL", "", hot)]
scan += [res("clean", R.SOFTWARE, "OK", "1.0", "x"), res("clean", "Advisories", "OK", "", "No known advisories"), res("odd", R.SOFTWARE, "N/A", "2.0", "Could not confirm")]
rep = R.report(scan, kind=R.SCAN); t = tables(rep)
check("the verdict is about what attackers use, and the unchecked device is told", rep.verdict == "2 of 4 devices run software with a vulnerability attackers are known to use" and "1 device could not be checked." in rep.detail, (rep.verdict, rep.detail))
rows = [words(r) for r in t["What to update"].rows]
check("an advisory on two devices is one row, the exploited one first, and the harmless one is left to the device's section", [r[2] for r in rows] == ["CVE-2024-1", "CVE-2024-2"]
      and rows[0][1] == "Exploited" and rows[0][3] == "17.10" and rows[1][3] == "No fix listed" and t["What to update"].rows[0].cells[4].sub == "sw1, sw2", rows)
check("every device is listed, the worst first", [words(r)[0] for r in t["Devices"].rows] == ["sw1", "sw2", "clean", "odd"])
check("the version and CISA rows are not counted as findings of their own", [r.cells[3].text for r in t["Devices"].rows[:2]] == ["3", "3"])
check("a device with nothing to say has no section, so no link that goes nowhere", {p.name for p in rep.parts if isinstance(p, D.Section)} == {"sw1", "sw2"} and t["Devices"].rows[2].cells[0].url == "")
page = D.html(rep)
check("every link inside the report has a place to go", set(re.findall(r'href="#([^"]+)"', page)) == set(re.findall(r'<details id="([^"]+)"', page)))
win = [res("w1", R.SOFTWARE, "FAIL", "10.0.1", "Windows")] + [res("w1", f"CVE-2024-{100 + i}", "WARN", f"CVSS {7 + i / 10:g}", "Bug Fixed in build 1.2.") for i in range(9)]
rep = R.report(win, kind=R.SCAN)
rows = tables(rep)["What to update"].rows
check("the CVEs one Windows build fixes are one row, with the worst score", len(rows) == 1 and rows[0].cells[2].text == "9 Windows CVEs fixed by one update" and rows[0].cells[0].text == "7.8" and rows[0].cells[3] == "build 1.2", words(rows[0]))
check("...and its section names every one of them", all(f"CVE-2024-{100 + i}" in D.html(rep) for i in range(9)))
csa = [res("r1", R.SOFTWARE, "FAIL", "17.6", ""), res("r1", "cisco-sa-x", "FAIL", "CVSS 10", "X"), res("r1", R.KEV, "FAIL", "", hot)]
check("a Cisco advisory the scan can't tie to the exploited CVE says 'Possibly', not nothing", words(tables(R.report(csa, kind=R.SCAN))["What to update"].rows[0])[1] == "Possibly")

print("== hardening")
H = R.HARDENING
hard = [res("sw1", H + "Telnet", "FAIL", msg="telnet on"), res("sw1", H + "NTP", "WARN", msg="none"), res("sw1", H + "SSH", "OK"), res("sw2", H + "NTP", "WARN", msg="none"), res("fw", "Hardening", "N/A", msg="No backup")]
rep = R.report(hard, kind=R.SCAN); t = tables(rep)
check("the verdict counts the devices that could be checked", rep.verdict == "1 of 2 checked devices has a serious hardening problem" and rep.detail == "1 serious finding and 2 moderate ones. 1 device could not be checked.", (rep.verdict, rep.detail))
check("each rule once with its devices", [words(r) for r in t["What to fix"].rows] == [["FAIL", "Telnet", "1", "sw1"], ["WARN", "NTP", "2", "sw1, sw2"]], [words(r) for r in t["What to fix"].rows])
both = R.report(scan + hard, kind=R.SCAN)
check("the Scanning page's export holds both, one section for each device", {"What to update", "What to fix"} <= set(tables(both)) and [p.name for p in both.parts if isinstance(p, D.Section)].count("sw1") == 1)

print("== more than 40 devices")
from core import hardening, orgs, reportlarge as L
serious = {r.name for r in hardening.rules() if r.severity == "FAIL"}
check("every serious hardening rule can be said in plain words", serious == set(hardening.plain()) and all(all(p) for p in hardening.plain().values()), serious ^ set(hardening.plain()))
def flat(parts):
    for p in parts:
        yield p
        if isinstance(p, (D.Section, D.Web)): yield from flat(p.parts)
def big(n):
    return [f"d{i:03d}" for i in range(n)]
names = big(L.LARGE + 1)
check("40 devices keep the layout by device, 41 get the one by problem", "Devices" in [p.text for p in R.report([res(d, "cpu", "OK") for d in names[:-1]]).parts if isinstance(p, D.Heading)]
      and any(isinstance(p, D.Web) for p in R.report([res(d, "cpu", "OK") for d in names]).parts))
names = big(90)
acme = orgs.create("Acme Clinics", "ACME", "#e91e63"); db.set_setting("report_org", "Our Company"); db.set_home(acme)
for i, d in enumerate(names):
    db.save_device(dict(name=d, vendor="cisco", host="10.0.0.%d" % i, port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1,
                        location=f"Site {i % 3}" if i else "", details="", folder_id=None, org=acme))
rows = [res(d, "disks", "FAIL" if i < 40 else "OK", "C: 95%") for i, d in enumerate(names)] + [res(d, "patches", "WARN" if i == 50 else "OK", "40 days ago") for i, d in enumerate(names)]
rep = R.report(rows, scope="Acme Clinics"); t = tables(rep)
check("an organization's report carries its name, prepared by Global's, and does not say it again as what it covers", rep.org == "Acme Clinics" and rep.facts[0] == "Prepared by Our Company" and len(rep.facts) == 2, (rep.org, rep.facts))
check("page one says the problems in plain words, the worst first", [words(r) for r in t["Main problems"].rows] == [["Disks filling up", "FAIL", "40 of 90"], ["Updates overdue", "WARN", "1 of 90"]], [words(r) for r in t["Main problems"].rows])
check("...and how each location does; a device without one is told", {words(r)[0]: words(r)[1] for r in t["By location"].rows} == {"No location": "1", "Site 0": "29", "Site 1": "30", "Site 2": "30"}, [words(r) for r in t["By location"].rows])
said = str(t["Details: what needs attention"].rows)
check("the details name every device with the problem, those after 25 together", len(t["Details: what needs attention"].rows) == L.EACH + 2 and all(d in said for d in names[:40]), len(t["Details: what needs attention"].rows))
check("every device checked is named, and has its results in the web page", all(d in str(t["Devices checked"].rows) for d in names) and {p.anchor for p in flat(rep.parts) if isinstance(p, D.Section)} >= {"dev-" + d for d in names})
page = D.html(rep)
check("every link in the page has a place to go", set(re.findall(r'href="#([^"]+)"', page)) <= set(re.findall(r'<details id="([^"]+)"', page)))
db.set_setting("report_include_all", False)
check("the per-device listing can still be left out", not any(isinstance(p, D.Web) for p in R.report(rows).parts)); db.set_setting("report_include_all", True)
vuln = [r for d in names[:80] for r in (res(d, R.SOFTWARE, "FAIL", "17.9", "IOS XE 17.9, read 2026-12-01, 1 advisory: 1 FAIL"), res(d, "CVE-2024-1", "FAIL", "CVSS 9.8", "One Fixed in 17.10."), res(d, R.KEV, "FAIL", "", hot))]
vuln += [res(d, R.SOFTWARE, "OK", "18.1", "IOS XE 18.1, read 2026-12-01") for d in names[80:88]] + [res(d, R.SOFTWARE, "N/A", "", "No version on record.") for d in names[88:]]
rep = R.report(vuln, kind=R.SCAN); t = tables(rep)
check("vulnerabilities: page one goes by software", [words(r) for r in t["What to update first"].rows] == [["IOS XE 17.9", "FAIL", "80 of 90"]] and not rep.landscape, [words(r) for r in t["What to update first"].rows])
by = [(r.cells[0].text, r.cells[4].text) for r in t["Devices by software version"].rows]
check("...and every device is named beside its version, also one that could not be checked", by == [("IOS XE 17.9", "80 devices"), ("IOS XE 18.1", "8 devices"), ("Unknown", "2 devices")] and all(d in str(t["Devices by software version"].rows) for d in names), by)
hard = [res(d, H + rule, "FAIL" if i >= few else "OK", msg="on") for rule, few in (("Telnet on", 0), ("SMBv1 on", 3), ("UAC off", 60)) for i, d in enumerate(names[:80])] + [res(d, "Hardening", "N/A", msg="No backup") for d in names[80:]]
rep = R.report(hard, kind=R.SCAN); t = tables(rep)
which = {r.cells[0].text: (r.cells[2], r.cells[3].text, r.cells[3].sub) for r in t["Details: what to fix"].rows}
check("hardening: a rule nearly all break names the devices that keep it, one few break names those", which["Telnet on"] == ("80 of 80", "All of them", "") and which["SMBv1 on"] == ("77 of 80", "All except", "d000, d001, d002")
      and which["UAC off"][:2] == ("20 of 80", "") and which["UAC off"][2].startswith("d060"), which)
check("...and the unchecked devices are named with the reason", words(t["Not checked"].rows[0]) == ["No backup", "10 devices"] and "d089" in str(t["Not checked"].rows))
both = R.report(vuln + hard, kind=R.SCAN)
check("both in one export: one section for each device", [p.name for p in flat(both.parts) if isinstance(p, D.Section)].count("d001") == 1 and {"What to update first", "Main problems"} <= set(tables(both)))
LARGE_ONES = [R.report(rows), R.report(vuln, kind=R.SCAN), R.report(hard, kind=R.SCAN)]
from core import trends
db.save_run([res(d, "cpu", "FAIL" if i % 3 == 1 else "OK", "5%") for i, d in enumerate(names)])
from datetime import datetime, timedelta
data = trends.compute(7, datetime.now() + timedelta(minutes=1))
check("the trend knows each location's share, the lowest first", data["by"] == "Location" and data["places"][0] == ("Site 1", 30, 0.0, None) and sum(x[1] for x in data["places"]) == 90, data["places"])
data["still"] = [(d, "disks" if i % 2 else "cpu", "FAIL", f"2026-12-{1 + i % 9:02d} 08:00:00") for i, d in enumerate(names)]
data["certs"] = [(d, "9 days") for d in names[:30]]
rep = trends.report(data); t = tables(rep)
check("...and in a large network lists what is wrong by problem, the oldest ten, and the first ten of a long list", len(t["Still wrong now"].rows) == 2 and len(t["Open the longest"].rows) == 10
      and words(t["Certificates running out"].rows[-1])[0] == "20 more" and "By location" in t and rep.org == "Acme Clinics", {k: len(v.rows) for k, v in t.items()})
db.set_home(0); db.set_setting("report_org", "")

print("== colours")
R.apply_colors()
for name, preset in C.COLOR_PRESETS.items():
    R.apply_colors(name)
    con = lambda a, b: (max(C.luminance(a), C.luminance(b)) + .05) / (min(C.luminance(a), C.luminance(b)) + .05)
    check(f"{name}: every chip's word reads on it, and every mark on white", all(con(*C.chip(s)) >= 4.4 and con(C.ink(s), "#ffffff") >= 4.5 for s in C.COLORS), {s: round(con(*C.chip(s)), 2) for s in C.COLORS})
R.apply_colors()

print("== the PDF")
from PySide6.QtWidgets import QApplication
app = QApplication([])
from core import reportpdf as P
def pages(rep):
    from PySide6.QtGui import QPageSize, QPdfWriter
    from PySide6.QtCore import QMarginsF
    w = QPdfWriter(os.path.join(SP, "lay.pdf")); w.setResolution(P.DPI); w.setPageSize(QPageSize(QPageSize.PageSizeId.A4)); w.setPageMargins(QMarginsF(0, 0, 0, 0))
    pg = P._Page(w, rep); log = []
    real = pg.words
    def noted(x, y, text, font, *a, **k): log.append((len(pg.pages), y, y + font[1].height(), text)); real(x, y, text, font, *a, **k)
    pg.words = noted
    pg.head(); pg.all(rep.parts)
    return pg, log
fleet = [res(f"sw{i:02d}", f"check {k}", "FAIL" if (i + k) % 5 == 0 else "OK", f"{k}%", "a message about it " * (1 + k % 4)) for i in range(30) for k in range(9)]
pg, log = pages(R.report(fleet))
check("nothing is drawn below the page", len(pg.pages) > 3 and all(b <= pg.bottom + 1 for _p, _y, b, _t in log), max(b for _p, _y, b, _t in log) - pg.bottom)
heads = {p: [t for q, _y, _b, t in log if q == p][-1] for p in range(1, len(pg.pages) + 1)}
check("no page ends on a heading", not any(h in ("Devices", "All results by device", "Finding", "Needs attention") or re.fullmatch(r"sw\d\d|FAIL|OK", h) for h in heads.values()), heads)
check("a table that goes on repeats its headings", sum(t == "Wrong in" or t == "Finding" for q, _y, _b, t in log if q == 2) >= 1)
laid = [pages(r) for r in LARGE_ONES]
check("a large network's reports: page one ends before the details, no page overflows, and they stay short", all(len(pg.pages) <= 4 and all(b <= pg.bottom + 1 for _p, _y, b, _t in log)
      and next(p for p, _y, _b, t in log if t.startswith("Details: ")) == 2 for pg, log in laid), [len(pg.pages) for pg, _l in laid])
check("a name with a hyphen is not split over two lines", all(re.fullmatch(r"(sw-\d+,? ?)+", l) for l in laid[0][0].wrap(", ".join(f"sw-{i}" for i in range(60)), laid[0][0].font(8), 1500)))
huge = os.path.join(SP, "huge.pdf")
R.save_pdf([res("a", "cpu", "FAIL", "x" * 400, "word " * 9000)], huge)
check("a message longer than a page does not stop the report", open(huge, "rb").read(5) == b"%PDF-")
out = os.path.join(SP, "scan.pdf"); linked = [res(*[getattr(r, k) for k in ("device", "check", "status", "value", "message")]) for r in scan]
for r in linked: r.url = "https://nvd.nist.gov/vuln/detail/" + r.check if r.check.startswith("CVE") else ""
R.save_pdf(linked, out, kind=R.SCAN); raw = open(out, "rb").read()
check("links to web pages and to places in the report are clickable", raw.count(b"/Subtype /Link") >= 6 and b"/Dests" in raw and re.search(rb"/URI \(https://nvd\.nist\.gov/vuln/detail/CVE-2024-1\)", raw) is not None, raw.count(b"/Subtype /Link"))
wrong = []
def work():
    try: R.save_pdf(fleet, os.path.join(SP, "thread.pdf"))
    except Exception as e: wrong.append(repr(e))
th = threading.Thread(target=work); th.start(); th.join()
check("it can be made on a worker thread (Send now)", not wrong and os.path.getsize(os.path.join(SP, "thread.pdf")) > 5000, wrong)
try:
    R.save_pdf(scan, os.path.join(SP, "no", "such", "folder.pdf"), kind=R.SCAN); said = ""
except OSError as e:
    said = str(e)
check("a place that can't be written is an error, not a report that is silently missing", "Could not write" in said, said)
big = [res(f"win{d}", f"CVE-2024-{10000 + c}", "WARN", "CVSS 7.8", f"Elevation of privilege Fixed in build 1.{c // 100}.") for d in range(10) for c in range(1000)]
t0 = time.perf_counter(); R.save_pdf(big, os.path.join(SP, "big.pdf"), kind=R.SCAN); took = time.perf_counter() - t0
check("10,000 CVEs on Windows computers take under 10 s", took < 10, round(took, 2))

print("== the lines of a chart")
check("a day without runs is a gap", D.runs([1, None, 2, 3]) == [[0], [2, 3]] and D.runs([]) == [])
check("labels at the edge never overlap and stay inside", (lambda ys: all(b - a >= 10 for a, b in zip(ys, ys[1:])) and ys[-1] <= 100)([y for y, _n, _c in D.apart([(99, "a", ""), (98, "b", ""), (97, "c", "")], 10, 0, 100)]))
check("the axis starts at a round number under the lowest value", [D.span(v) for v in ([99.0, 100], [93, None], [66], [2])] == [95, 90, 60, 0], [D.span(v) for v in ([99.0, 100], [93, None], [66], [2])])

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
