# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
#
# Accepted hardening findings: what an acceptance covers, when it ends, that the stored scan is left alone, renames, moves and removals,
# who may, the audit log, the Scanning page and its dialog, the reports (small, large and Global's) and what the Assistant is told.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import html as H, os, re, time
from datetime import date, datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, f"accept{int(time.time())}.db"); os.environ["APPDATA"] = SP
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from core import accepted as X, audit, db, orgs, perms, reports, scanreports
db.init()
from PySide6.QtWidgets import QApplication, QMenu
app = QApplication([])
from drivers.base import Result

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def refused(fn, kind=X.Refused):
    try: fn()
    except kind as e: return str(e) or "refused"
def dev(name, **kw):
    return db.save_device({**dict(name=name, vendor="cisco", host="10.0.0.1", port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1,
                                  location="", details="", folder_id=None), **kw})
def named(name): return next(d for d in db.list_devices() if d["name"] == name)
TELNET, BANNER, PORTS, NTP = (X.PREFIX + x for x in ("Telnet on VTY lines", "Login banner", "Port security", "NTP"))
AT = " (backup of 2026-12-01 10:00)"
F = {TELNET: "line vty 0 4: transport input telnet", BANNER: "no banner login or banner motd", PORTS: "3 of 40 access ports without port security: Gi1/0/1"}
def scan(name, telnet="FAIL", **other):
    rows = [Result(name, "Software version", "OK", "17.9.5", "Nothing found"), Result(name, TELNET, telnet, "", F[TELNET] + AT if telnet != "OK" else "No problem found"),
            Result(name, BANNER, "WARN", "", F[BANNER] + AT), Result(name, PORTS, "WARN", "", F[PORTS] + AT), Result(name, NTP, "OK", "", "No problem found")]
    db.save_scan([r for r in rows if r.check not in other.get("without", ())]); return rows
def stored(name, check_name, **kw):
    return next(r for r in db.latest_scan_results(**kw)[0] if db.label(r["device"]) == name and r["check_name"] == check_name)
def actions(): return [(r["action"], r["detail"]) for r in audit.recent(50)]
today, soon = date.today(), date.today() + timedelta(days=90)

print("== what it covers")
E = lambda finding, status="WARN", until=soon: {"finding": finding, "status": status, "until": until.isoformat()}
check("the same finding, read from a newer backup", X.covers(E(F[BANNER] + AT), "WARN", F[BANNER] + " (backup of 2026-12-20 02:00)"))
check("...or from Windows settings read later", X.covers(E("UAC is off (read 2026-12-01 10:00)"), "WARN", "UAC is off (read 2026-12-20 02:00)"))
check("one port more on the switch, or one fixed, changes nothing", X.covers(E(F[PORTS]), "WARN", F[PORTS].replace("40", "41")) and X.covers(E(F[PORTS]), "WARN", F[PORTS].replace("3 of", "2 of")))
check("one more port without it does", not X.covers(E(F[PORTS]), "WARN", F[PORTS].replace("3 of", "4 of")))
check("another line found does", not X.covers(E(F[TELNET], "FAIL"), "FAIL", F[TELNET] + "; line vty 5 15: transport input all"))
check("worse ends it, better does not", not X.covers(E(F[BANNER]), "FAIL", F[BANNER]) and X.covers(E(F[BANNER], "FAIL"), "WARN", F[BANNER]))
check("it covers its last day, and not the next", X.covers(E(F[BANNER], until=today), "WARN", F[BANNER]) and not X.covers(E(F[BANNER], until=today), "WARN", F[BANNER], today + timedelta(days=1)))
check("nothing else can be accepted: a kept rule, an advisory", not X.can(Result("d", TELNET, "OK")) and not X.can(Result("d", "CVE-2024-1", "FAIL", "CVSS 9.8")) and X.can(Result("d", TELNET, "FAIL")))

print("== accepting")
dev("SW1"); dev("SW2")
rows = scan("SW1"); telnet = next(r for r in rows if r.check == TELNET)
check("no reason, no acceptance", refused(lambda: X.accept([telnet], "  \n ", soon)) == "Say why it is accepted." and not X.here())
check("nor one that never ends, or already has", all(refused(lambda d=d: X.accept([telnet], "x", d)) for d in (today + timedelta(days=400), today - timedelta(days=1))))
check("nor a reason as long as a book", refused(lambda: X.accept([telnet], "x" * 501, soon)))
check("accepted", X.accept([telnet], "Old NMS needs it.\nTicket 1234", soon, who="dana") == 1)
r = stored("SW1", TELNET)
check("the row says so, with who, until when, why and what was found", (r["status"], r["value"]) == ("N/A", "Accepted") and
      r["message"] == f"Accepted until {soon} by dana: Old NMS needs it. Ticket 1234. Serious finding: {F[TELNET]}{AT}", r)
check("...and is taken apart again", X.said(Result("SW1", TELNET, "N/A", "Accepted", r["message"])) == {"until": str(soon), "who": "dana", "reason": "Old NMS needs it. Ticket 1234", "level": "Serious", "finding": F[TELNET] + AT})
check("what the scan stored is untouched", stored("SW1", TELNET, as_found=True)["status"] == "FAIL" and stored("SW1", TELNET, as_found=True)["message"] == F[TELNET] + AT)
check("the other findings stay", stored("SW1", BANNER)["status"] == "WARN" and stored("SW1", PORTS)["status"] == "WARN")
check("the audit log has a line", actions()[0] == ("finding accepted", f"SW1: Telnet on VTY lines, until {soon}: Old NMS needs it. Ticket 1234"), actions()[0])
scan("SW1"); check("a new scan that finds the same: still accepted", stored("SW1", TELNET)["value"] == "Accepted")
scan("SW2"); check("the same finding on another device is not", stored("SW2", TELNET)["status"] == "FAIL")
with db.connect() as c: c.execute("UPDATE accepted_findings SET until=?", ((today - timedelta(days=1)).isoformat(),))
check("the day has passed: it is back", stored("SW1", TELNET)["status"] == "FAIL")
check("...and what was said is still there for the dialog", X.entry_for(telnet)["reason"].startswith("Old NMS"))
X.accept([telnet], "again", soon, who="dana")
check("stopped by hand", X.stop([telnet]) == 1 and stored("SW1", TELNET)["status"] == "FAIL" and actions()[0] == ("finding no longer accepted", "SW1: Telnet on VTY lines") and X.stop([telnet]) == 0)

print("== the device")
X.accept([telnet], "kept", soon, who="dana")
db.save_device({**named("SW1"), "name": "SW1-new"}); scan("SW1-new")
check("a rename keeps it", stored("SW1-new", TELNET)["value"] == "Accepted")
db.save_device({**named("SW1-new"), "name": "SW1"})
acme = orgs.create("Acme", "ACME")
orgs.move_devices([named("SW1")], acme)
with db.within(acme):
    scan("SW1"); check("a move to another organization takes it along", stored("SW1", TELNET)["value"] == "Accepted" and len(X.here()) == 1)
check("...and out of the old file", not X.here())
with db.within(acme):
    db.delete_device(named("SW1")["id"]); dev("SW1"); scan("SW1")
    check("a device removed and added again starts afresh", stored("SW1", TELNET)["status"] == "FAIL" and not X.here())
    orgs.set_archived(acme, True); n = X.accept([telnet], "x", soon); orgs.set_archived(acme, False)
    check("nothing is accepted in an archived organization", n == 0 and not X.here())
    check("nor for a device that is gone", X.accept([Result("nobody", TELNET, "FAIL", "", "x")], "x", soon) == 0)

print("== who may")
keep = perms.allowed
perms.allowed = lambda key: key != "settings:Scanning"
check("only who may change what a scan looks for", refused(lambda: X.accept([telnet], "x", soon), perms.Denied) and refused(lambda: X.stop([telnet]), perms.Denied) and not X.allowed())
perms.allowed = keep
check("Engineers may, Techs may not, unless an admin says otherwise", perms.DEFAULTS["Engineer"][X.PAGE] and not perms.DEFAULTS["Tech"][X.PAGE])

print("== the Scanning page")
from ui import acceptfinding
from ui.scanning import ScanningTab
from ui.results import ROLE
db.set_setting("scanning_by_device", ["vuln", "hard"]); db.set_setting("scanning_tab", "hard")      # the lists by device (tests/test_scan_tabs.py has those by what was found)
page = ScanningTab(); page.resize(1200, 700); page.show(); page.load_stored(anyway=True); app.processEvents()
def item(check_name, name="SW2"):
    top = next(page.table.topLevelItem(i) for i in range(page.table.topLevelItemCount()) if page.table.topLevelItem(i).text(0) == name)
    return next(top.child(i) for i in range(top.childCount()) if top.child(i).text(1) == check_name.removeprefix("Hardening: "))
def menu(it):
    m = QMenu(page); page._more_menu(m, it); return {a.text(): a for a in m.actions() if a.text()}
page.table.expandAll()
check("a finding's menu offers it", list(menu(item(TELNET))) == ["Accept this finding..."] and menu(item(TELNET))["Accept this finding..."].isEnabled())
check("a kept rule's does not", menu(item(NTP)) == {})
page.show_tab("vuln"); check("...nor anything on the other tab", all(menu(page.table.topLevelItem(i)) == {} for i in range(page.table.topLevelItemCount()))); page.show_tab("hard"); page.table.expandAll()
perms.allowed = lambda key: False
check("...nor is it on offer to who may not", not menu(item(TELNET))["Accept this finding..."].isEnabled()); perms.allowed = keep
dlg = acceptfinding.AcceptDialog(page._findings(item(TELNET))[0], page)
check("the dialog wants a reason first", not dlg.ok.isEnabled())
dlg.reason.setPlainText("Lab only"); dlg.span.setCurrentIndex(0); check("...then it can", dlg.ok.isEnabled()); dlg.save(); page.repopulate(); app.processEvents()
it = item(TELNET)
check("the list shows it at once, in a row of its own", (it.text(2), it.text(3)) == ("N/A", "Accepted") and "Lab only" in it.text(4) and str(today + timedelta(days=30)) in it.text(4), it.text(4))
check("the device is only as bad as what is left", it.parent().text(2) == "WARN" and it.parent().toolTip(4) == "2 WARN", it.parent().toolTip(4))
check("its menu ends it", list(menu(it)) == ["Stop accepting this finding"])
page.table.clearSelection()
for k in (BANNER, PORTS): item(k).setSelected(True)
check("several at once", list(menu(item(BANNER))) == ["Accept 2 findings..."] and list(menu(item(TELNET))) == ["Stop accepting this finding"])
X.accept(page._findings(item(BANNER))[0], "Known", soon, who="dana"); page.repopulate(); app.processEvents()
top = item(BANNER).parent()
check("nothing left: the device is fine, and says how many are accepted", (top.text(2), top.text(4)) == ("OK", "all OK, 3 accepted"), (top.text(2), top.text(4)))
check("the export has them as they are shown", [r.value for r in page.shown_rows() if r.device == "SW2"].count("Accepted") == 3)
page.stop_accepting(page._findings(item(TELNET))[1]); app.processEvents()
check("stopped: a finding again, without a new scan", item(TELNET).text(2) == "FAIL" and item(TELNET).text(4) == F[TELNET] + AT)
page.results = page.ran = [Result("SW2", TELNET, "FAIL", "", F[TELNET] + AT), Result("SW2", BANNER, "WARN", "", F[BANNER] + AT)]; page._save()
check("a run's rows are kept as they were found", stored("SW2", BANNER, as_found=True)["status"] == "WARN" and stored("SW2", BANNER)["value"] == "Accepted")
page.repopulate(); check("...and listed as accepted", item(BANNER).text(3) == "Accepted")
again = acceptfinding.AcceptDialog([Result("SW2", BANNER, "WARN", "", "another thing")], page)
check("accepting again starts from the last reason", again.reason.toPlainText() == "Known" and again.ok.isEnabled())
page.close()

print("== the reports")
folder = os.path.join(SP, f"acc{int(time.time())}"); os.makedirs(folder)
def words(path):
    return " ".join(H.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<style.*?</style>", "", open(path, encoding="utf-8").read(), flags=re.S))).split())
def made(rows, name="r"):
    path = os.path.join(folder, name + ".html"); reports.save_html(rows, path, kind=reports.SCAN); reports.save_pdf(rows, path[:-4] + "pdf", kind=reports.SCAN); return words(path)
scan("SW2"); w = made(scanreports.rows("hardening_report"))
check("counted apart from what is to be done", "1 of 1 checked device has a serious hardening problem" in w and "2 more findings are accepted." in w, w[:600])
check("listed with the reason, who and until when", "Accepted findings" in w and "Accepted by dana" in w and str(soon) in w and "Known" in w)
check("not under what could not be told", "Could not be told Why" not in w)
X.accept([Result("SW2", TELNET, "FAIL", "", F[TELNET] + AT)], "<b>Lab</b> only", soon, who="dana"); w = made(scanreports.rows("hardening_report"))
check("with all of them accepted no device is called clean of findings it has", "No open hardening finding on 1 device" in w and "3 findings are accepted." in w and "keeps every hardening rule" not in w and "Every rule kept or accepted" in w, w[:600])
check("a reason is text, never markup", "<b>Lab</b>" not in open(os.path.join(folder, "r.html"), encoding="utf-8").read() and "<b>Lab</b> only" in w)
check("one whose other rules could not be told is not 'could not be checked'", reports.hard_state([Result("d", TELNET, "N/A", "Accepted", "x"), Result("d", NTP, "N/A", "", "x")]) == "OK"
      and reports.hard_state([Result("d", NTP, "N/A", "", "x")]) == "N/A" and reports.hard_state([Result("d", TELNET, "N/A", "Accepted", "x"), Result("d", NTP, "WARN", "", "x")]) == "WARN")
one = f"Accepted until {soon} by dana: Same reason. Serious finding: x"
w = made([r for i in range(60) for r in (Result(f"BIG{i:02}", TELNET, "N/A", "Accepted", one), Result(f"BIG{i:02}", NTP, "WARN", "", "no ntp server"))], "big")
check("60 devices: one entry for the rule, not sixty", "60 more findings are accepted." in w and w.split("Accepted findings", 1)[1].split("BIG59", 1)[0].count("Accepted by dana") == 1, w[:500])
from core import globalreports
rep = os.path.join(folder, "g.html"); globalreports.save(globalreports.report("hardening_report", 0), rep); w = words(rep)
check("Global's sum says how many", "1 of 2 checked devices has a serious hardening problem" in w and "3 findings are accepted." in w, w[:500])

print("== the Assistant, and an upgrade")
from core.assistant import tools
got = [r for r in tools.vulnerabilities({"device": "SW2"})["results"] if r["check"] == TELNET]
check("it is told the finding is accepted, and why", got and got[0]["value"] == "Accepted" and "Lab" in got[0]["message"], got)
with db.connect() as c: c.execute("DROP TABLE accepted_findings"); c.execute("PRAGMA user_version = 22")
db.init(); check("a database from before gets the table", db.schema_version() == db.SCHEMA_VERSION >= 23 and X.here() == {} and stored("SW2", TELNET)["status"] == "FAIL")
readme = open(os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "README.md"), encoding="utf-8").read()
check("the README tells", "Accept this finding" in readme)

print(f"\n{ok} passed, {bad} failed")
os._exit(1 if bad else 0)
