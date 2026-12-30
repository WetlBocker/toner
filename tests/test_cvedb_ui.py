# Run directly (python tests/test_cvedb_ui.py) or all together (python tests/run_all.py). Its own throw-away database, a small CVE database, no network.
# The CVE database in the window: Settings > Scanning (its date, Update now, how often), the May be affected row on Scanning and on a device's page, About.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, threading, time
from datetime import datetime, timezone
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "cveui%d" % int(time.time()), "toner.db"); os.environ["APPDATA"] = SP
os.makedirs(os.path.dirname(os.environ["NETCHECK_DB"]), exist_ok=True)
from core import db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u))
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from PySide6.QtWidgets import QApplication, QLabel
app = QApplication([])
from core import advisories as A, cvedb, updates
from drivers.base import Result
import _cvefixture as F

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def wait(cond, secs=10):
    end = time.time() + secs
    while not cond() and time.time() < end: app.processEvents(); time.sleep(0.01)
    app.processEvents()

print("== Settings > Scanning")
from ui.settings_pages.scanning import CISCO_NOTE, NVD_NOTE, ScanningPage
page = ScanningPage(); page.load(); box = page.database
check("nothing here yet: it says when it comes", box.status.text() == "Not downloaded yet. The next scan downloads it.", box.status.text())
db.set_setting("cve_update", "manual"); page.load()
check("...or what happens without it", box.status.text() == "Not downloaded. Until it is, scans ask NIST's database online.", box.status.text())
check("how often, in words; daily to begin with", [page.cve_update.itemText(i) for i in range(page.cve_update.count())] == ["Before every scan", "Once a day", "Once a week", "Only when I press Update now"] and page.cve_update.currentData() == "manual")
page.cve_update.setCurrentIndex(page.cve_update.findData("weekly")); page.save(); check("it is saved", db.get_setting("cve_update") == "weekly")
hold, told = threading.Event(), []
def fake_update(progress=None, cancel=None):
    progress(3, 6); hold.wait(10)
    if told: raise updates.UpdateError(told[0])
    F.install(F.database([]), 1766397600); db.set_setting("cve_checked", "2026-12-22 12:00:00"); db.set_setting("cve_error", "")
    return True
cvedb.update = fake_update; cvedb.now = lambda: datetime(2026, 12, 22, 13, tzinfo=timezone.utc)
box.button.click(); wait(lambda: box.bar.value() == 500)
check("Update now shows its progress and waits", box.bar.isVisibleTo(box) and box.bar.value() == 500 and not box.button.isEnabled())
hold.set(); wait(lambda: box.worker is None)
local = datetime(2026, 12, 22, 12, tzinfo=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
check("then the database's day and when it was looked for", box.status.text() == f"Built 2026-12-22. Last looked for a newer one {local}." and box.button.isEnabled() and not box.bar.isVisibleTo(box), box.status.text())
check("the button is not a setting: pressing it leaves nothing to save", box.button.property("notSetting") is True)
told.append("The CVE database could not be downloaded: x"); box.button.click(); wait(lambda: box.worker is None)
check("a failure is said, beside the copy that is still used", box.status.text().startswith("Built 2026-12-22.") and box.status.text().endswith("The last update failed: The CVE database could not be downloaded: x"), box.status.text())
cvedb.now = lambda: datetime(2027, 1, 22, tzinfo=timezone.utc); db.set_setting("cve_error", "why"); page.load()
check("out of date is said, and why the last update failed", "It is out of date." in box.status.text() and box.status.text().endswith("The last update failed: why"), box.status.text())
check("the accounts read as optional", CISCO_NOTE.startswith("Optional.") and NVD_NOTE.startswith("Optional.") and "Needed for Cisco" not in CISCO_NOTE)

print("== the May be affected row")
fg = {"name": "fg", "vendor": "fortinet", "host": "10.0.0.1", "platform": "", "enabled": 1}; fg["id"] = db.save_device(fg)
MAYBE = "2 CVEs may affect this version; what is published does not settle it: CVE-1, CVE-2."
rows = [Result("fg", A.SOFTWARE, "WARN", "7.0.10", "FortiOS 7.0.10"), Result("fg", "CVE-2025-0001", "WARN", "CVSS 7.5", "A thing"), Result("fg", A.UNSETTLED, "N/A", "", MAYBE),
        Result("fg", A.KEV, "OK", "", A.NONE_KEV), Result("fg", "Hardening", "N/A", "", "No configuration backup to read.")]
db.save_scan(rows)
from ui.scanning import ScanningTab
from ui.vulntab import VulnTab
db.set_setting("scanning_by_device", ["vuln", "hard"])      # the lists by device (tests/test_scan_tabs.py has those by what was found)
tab = ScanningTab(); tab.resize(1000, 600); tab.show(); app.processEvents()
top = tab.table.topLevelItem(0); kids = [(top.child(i).text(1), top.child(i).text(4)) for i in range(top.childCount())]
check("on Scanning it is in view, not folded under 'checks do not apply'", (A.UNSETTLED, MAYBE) in kids, kids)
check("...and is not counted as an advisory", [r.check for r, _s in tab._advisory_rows()] == ["CVE-2025-0001"])
v = VulnTab(); v.show_device(db.find_device("fg"))
check("a device's Vulnerabilities tab says it under its advisories", [r["id"] for r in v.rows] == ["CVE-2025-0001"] and v.unsettled.text() == MAYBE and not v.unsettled.isHidden())
db.save_scan([Result("fg", A.SOFTWARE, "OK", "7.0.10", "x"), Result("fg", A.ADVISORIES, "OK", "", A.NONE_FOUND)]); v.show_device(db.find_device("fg"))
check("...and nothing when there are none", v.unsettled.isHidden())

print("== About")
from ui.about import AboutTab
said = " ".join(l.text() for l in AboutTab().findChildren(QLabel))
check("NVD's sentence and MITRE's terms are shown", "This product uses the NVD API but is not endorsed or certified by the NVD." in said and "https://www.cve.org/Legal/TermsOfUse" in said)

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
