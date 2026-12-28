# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# With Global picked: Find a device (and Ctrl+K) looks in one organization's file after another, and Check CVEs answers with a row for each.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":          # the offscreen platform finds no fonts on Windows by itself
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import logging, os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "findall%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingfindall%d" % int(time.time()))
from core import db
db.init()
db.set_setting("cve_update", "manual")
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from core import advisories, findall, orgs
def dev(name, org=0, host="10.0.0.1", vendor="cisco", version="", **more):
    d = dict(name=name, vendor=vendor, host=host, port=0, platform="", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="",
             details="", folder_id=None, org=org); d.update(more)
    db.save_device(d)
    if version:
        with db.within(org):
            db.set_software(next(x for x in db.list_devices() if x["name"] == name), {"version": version})

print("== looking through the files")
acme, bolt, old = orgs.create("Acme", "ACME", "#e91e63"), orgs.create("Bolt", "BOLT", "#3f51b5"), orgs.create("Old Co", "OLD")
dev("edge-fw", 0, "10.0.0.1", "fortinet", "v7.0.17"); dev("hq-core")
dev("edge-fw", acme, "10.1.0.1", "fortinet", "v7.0.10", location="Portland"); dev("acme-sw 100%", acme, "10.1.0.2", tags="core, it's"); dev("acme_ap", acme, "10.1.0.3")
dev("bolt-fw", bolt, "10.2.0.1", "fortinet", "v7.0.10"); dev("bolt-fw2", bolt, "10.2.0.7", "fortinet", "v7.0.10"); dev("bolt-new", bolt, "10.2.0.8", "fortinet")
dev("old-fw", old, "10.3.0.1", "fortinet", "v7.0.10"); orgs.set_archived(old, True)
def find(text, **k): return [(m["org"], m["name"]) for m in findall.devices(text, **k)]
check("by name, Global's own first, then each organization", find("edge") == [(0, "edge-fw"), (acme, "edge-fw")], find("edge"))
check("by address", find("10.2.0.7") == [(bolt, "bolt-fw2")])
check("by vendor, location and tag, as the lists' search boxes", find("fortinet portland") == [(acme, "edge-fw")] and find("CORE it's") == [(acme, "acme-sw 100%")])
check("several words must all match", find("edge bolt") == [])
check("%, _ and quotes are ordinary characters", find("100%") == [(acme, "acme-sw 100%")] and find("e_a") == [(acme, "acme_ap")] and find("%") == [(acme, "acme-sw 100%")] and find("' OR 1=1") == [])
check("nothing for no text", find("  ") == [] and find("") == [])
check("not in archived organizations", find("old-fw") == [])
check("it ends at the limit", find("fw", limit=2) == [(0, "edge-fw"), (acme, "edge-fw")])
check("Global's own can be left out", find("edge", own=False) == [(acme, "edge-fw")])
asked = []
check("stop ends it before the next file", find("fw", stop=lambda: asked.append(1) or len(asked) > 2) == [(0, "edge-fw"), (acme, "edge-fw")])
says = []
class Heard(logging.Handler):
    def emit(self, r): says.append(r.getMessage())
h = Heard(); logging.getLogger("toner").addHandler(h)
torn = orgs.create("Aaa Torn", "TORN"); p = db.org_path(torn); db.release(); kept = p.read_bytes(); p.write_bytes(b"not a database, " * 300)
for side in ("-wal", "-shm"):
    if os.path.exists(str(p) + side): os.remove(str(p) + side)
check("a file that can't be read is left out and logged; the others are still searched", find("edge") == [(0, "edge-fw"), (acme, "edge-fw")] and any("could not be read" in s for s in says), says)
p.write_bytes(kept); orgs.remove(torn)
logging.getLogger("toner").removeHandler(h)
db.set_home(bolt)
check("it is the same from anywhere", find("edge") == [(0, "edge-fw"), (acme, "edge-fw")])
db.set_home(0)

print("== Find a device")
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMessageBox
app = QApplication([])
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
import app as A
A.apply_look(app)
w = A.Main(); w.resize(1440, 900); w.show(); app.processEvents(); w.go("Overview"); app.processEvents()
def until(cond, ms=10000):
    end = time.monotonic() + ms / 1000
    while not cond() and time.monotonic() < end: QTest.qWait(10)
    return bool(cond())
d = w.dashboard
check("its button is beside Check organizations", d.find_btn.isVisibleTo(d) and d.find_btn.parent() is d.check_orgs_btn.parent())
d.find_btn.click(); app.processEvents(); f = d.finder
def rows(): return [[f.tree.topLevelItem(i).text(c) for c in range(5)] for i in range(f.tree.topLevelItemCount())]
check("a small window with the box ready to type in", f.isVisible() and f.tree.topLevelItemCount() == 0)
f.box.setText("edge")
check("matches turn up with their organization", until(lambda: not f.search.busy()) and rows() == [["edge-fw", "10.0.0.1", "Fortinet", "", "Global"], ["edge-fw", "10.1.0.1", "Fortinet", "Portland", "Acme"]], rows())
check("...and how many", f.info.text() == "2 devices.", f.info.text())
f.box.setText("zzz"); until(lambda: not f.search.busy())
check("none: it says so", rows() == [] and f.info.text() == "No device matches.")
real, slow = findall.devices, []
def slowly(text, **k):
    for m in real(text, **k):
        slow.append(m["name"]); time.sleep(0.3); yield m
findall.devices = slowly
f.box.setText("fw"); until(lambda: slow)                          # the first search is under way...
f.box.setText("hq"); until(lambda: not f.search.busy()); QTest.qWait(700)
check("typing on starts again, and nothing of the search before it turns up", rows() == [["hq-core", "10.0.0.1", "Cisco", "", "Global"]], rows())
findall.devices = real
f.box.setText("fw"); until(lambda: not f.search.busy())
real_limit, findall.LIMIT = findall.LIMIT, 4
f._done(4); check("at the limit it asks for more letters", f.info.text() == "The first 4 matches. Type more to narrow them down.", f.info.text())
findall.LIMIT = real_limit
QTest.keyClick(f.box, Qt.Key.Key_Down); check("the arrow keys go through them from the box", f.tree.indexOfTopLevelItem(f.tree.currentItem()) == 1)
w.settings.confirm_leave = lambda *a, **k: False                  # unsaved settings, and "Stay in Settings"
QTest.keyClick(f.box, Qt.Key.Key_Return); app.processEvents()
check("when the switch is refused nothing opens, and the window stays", db.home() == 0 and not w.views and f.isVisible())
del w.settings.confirm_leave
QTest.keyClick(f.box, Qt.Key.Key_Return); app.processEvents()
v = next(iter(w.views.values()), None)
check("Enter opens it: its organization, the Inventory at it, and its window", db.home() == acme and w.tabs.currentWidget() is w.inventory and (w.inventory.selected() or {}).get("host") == "10.1.0.1"
      and v is not None and v.dev["host"] == "10.1.0.1", (db.home(), w.inventory.selected(), list(w.views)))
check("...and the search goes away", not f.isVisible())
v.close(); w.set_org(0); w.go("Overview"); app.processEvents()

from core import findall
real, findall.devices = findall.devices, lambda *a, **k: (m for m in real(*a, **k) if not time.sleep(.2))
w.dashboard.find_device(); f.box.setText(""); f.box.setText("fw"); until(lambda: f.tree.topLevelItemCount() > 0)
f.hide(); app.processEvents(); w.dashboard.find_device()
check("closed in the middle and opened again, it looks again to the end", until(lambda: f.info.text().endswith("devices.")) and len(rows()) == len({tuple(r) for r in rows()}) > 1, (f.info.text(), rows()))
findall.devices = real; f.hide()

print("== Ctrl+K")
def listed(): return [w.palette.list.item(i).text() for i in range(w.palette.list.count())]
w.open_palette(); app.processEvents()
w.palette.box.setText("organization: "); app.processEvents()
check("lists the organizations, not the archived ones", [t for t in listed() if t.startswith("Organization:")] == ["Organization: Acme    ACME", "Organization: Bolt    BOLT"], listed())
w.palette.box.setText("b"); QTest.qWait(400)
check("one letter does not search the organizations", not any("bolt-fw" in t for t in listed()))
w.palette.box.setText("bolt"); until(lambda: any("bolt-fw2" in t for t in listed()))
check("from two letters on their devices come after the rest", listed()[0].startswith("Organization: Bolt") and [t for t in listed() if t.startswith("Device:")] ==
      ["Device: bolt-fw    10.2.0.1, Bolt", "Device: bolt-fw2    10.2.0.7, Bolt", "Device: bolt-new    10.2.0.8, Bolt"], listed())
w.palette.box.setText("edge-fw"); until(lambda: any(", Acme" in t for t in listed()))
check("Global's own is there once", sum("10.0.0.1" in t and t.startswith("Device:") for t in listed()) == 1, listed())
w.palette.run_item(next(w.palette.list.item(i) for i in range(w.palette.list.count()) if ", Acme" in w.palette.list.item(i).text())); app.processEvents()
check("picking one opens it there", db.home() == acme and any(x.dev["host"] == "10.1.0.1" for x in w.views.values()))
for x in list(w.views.values()): x.close()
w.open_palette(); w.palette.box.setText("bolt"); QTest.qWait(500)
check("in an organization, only its own as before", not any("bolt" in t.lower() for t in listed()), listed())
w.palette.hide()
w.set_org(0); w.open_palette(); w.palette.box.setText("organization: bolt"); app.processEvents(); w.palette.run_item(w.palette.list.item(0)); app.processEvents()
check("picking an organization goes to it", db.home() == bolt)
w.set_org(0); app.processEvents()

print("== Check CVEs in Global")
asked = []
def answers(dev, version, cve, record, exploited):
    asked.append((dev["vendor"], version, cve))
    if cve == "CVE-2024-0002":
        return advisories.NA, "Cannot tell", ""
    return (advisories.FAIL, "Affected", "") if version == "v7.0.10" else (advisories.OK, "Not affected", "")
advisories.check_cve = answers
db.set_setting("scan_enabled", True)
w.go("Scanning"); w.scanning.check_cves(); c = w.scanning.cve_dialog
check("the button says it looks in every organization", "each organization" in w.scanning.cve_btn.toolTip(), w.scanning.cve_btn.toolTip())
check("it says every organization is checked", "Every organization" in c.prompt.text())
c.box.setPlainText("CVE-2024-0001"); c.go.click()
check("while it runs it can be stopped", c.halt.isVisibleTo(c) and not c.go.isEnabled())
until(lambda: not c.running() and c.go.isEnabled())
got = [[r[k] for k in ("name", "affected", "unsure", "checked", "details")] for r in c.rows]
check("a row for each, the most affected first, Global's own too, archived ones not", got == [["Bolt", 2, 1, 3, "CVE-2024-0001: 2"], ["Acme", 1, 2, 3, "CVE-2024-0001: 1"], ["Global", 0, 1, 2, ""]], got)
check("...with their headings, and the sum", [c.table.model().horizontalHeaderItem(i).text() for i in range(5)] == ["Organization", "Affected", "Cannot tell", "Devices", "Details"]
      and c.info.text() == "3 affected devices in 2 organizations. Double-click one for its devices. Toner cannot tell for 4 devices.", c.info.text())
check("each software version is asked about once, however many run it", len(asked) == len(set(asked)) == 2, asked)
check("nothing about the devices is kept", not any("device" in r or "bolt-fw" in str(r) for r in c.rows))
c._open(c.table.model().index(0, 0)); app.processEvents()
until(lambda: not c.running() and c.go.isEnabled())
check("a double-click goes there and lists its devices", db.home() == bolt and sorted((r["device"], r["status"]) for r in c.rows) == [("bolt-fw", "FAIL"), ("bolt-fw2", "FAIL"), ("bolt-new", "N/A")], c.rows)
w.set_org(0); app.processEvents()
c.check(own=True); until(lambda: not c.running() and c.go.isEnabled())
check("Global's row lists Global's own", {r["device"] for r in c.rows} == {"edge-fw", "hq-core"}, c.rows)
def failing(*a): raise advisories.LookupError_("NVD: did not answer")
advisories.check_cve = failing
c.check(); until(lambda: not c.running() and c.go.isEnabled())
check("when a source does not answer the row says so", "NVD: did not answer" in next(r for r in c.rows if r["name"] == "Bolt")["details"] and c.info.text().startswith("No affected devices were found. Toner cannot tell for "), c.rows)
def slow_answer(*a): time.sleep(0.4); return advisories.OK, "Not affected", ""
advisories.check_cve = slow_answer
c.box.setPlainText(" ".join(f"CVE-2024-{i:04d}" for i in range(1, 9))); c.check(); QTest.qWait(200); c.halt.click()
t0 = time.monotonic(); until(lambda: not c.running() and c.go.isEnabled())
check("Stop ends it after the device it is at", time.monotonic() - t0 < 6 and c.info.text().startswith("Stopped."), (time.monotonic() - t0, c.info.text()))
c.hide()

print("== closing Toner while they run")
findall.devices = slowly
w.go("Overview"); d.find_device(); f.box.setText("bolt"); c.check(); worker = c.worker; until(lambda: f.search.reader is not None); r = f.search.reader
w.background_mode = lambda: False; w._quitting = True
w.close(); app.processEvents()
check("both are told to stop, and have ended", worker.wait(8000) and r.wait(8000) and c.stopped and r.n < 3 and f.search.reader is None, (r.n, c.stopped))

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
