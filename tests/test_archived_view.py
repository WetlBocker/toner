# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# An archived organization: hidden on the Overview until Show archived is ticked; opening one lets you look at it and change nothing.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":          # the offscreen platform finds no fonts on Windows by itself
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "archived%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingarchived%d" % int(time.time()))
from core import db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from drivers.base import Result
from PySide6.QtWidgets import QApplication, QMenu, QMessageBox
app = QApplication([])
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
import app as A
A.apply_look(app)
from core import backup, orgs, sessions
from ui import orgboard, viewonly
import ui.inventory as INV

def dev(name, org=None):
    db.save_device(dict(name=name, vendor="cisco", host="10.0.0.%d" % (len(name) + 1), port=0, platform="cisco_ios", username="u", site="default",
                        verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None, org=org))

acme, old = orgs.create("Acme", "ACME", "#e91e63"), orgs.create("Old Mill", "MILL", "#3f51b5")
dev("own-sw"); dev("acme-sw", acme); dev("mill-sw", old); dev("mill-fw", old)
with db.within(acme): db.save_run([Result("acme-sw", "cpu", "OK", "3%")])
with db.within(old):
    db.save_run([Result("mill-sw", "cpu", "FAIL", "99%"), Result("mill-fw", "cpu", "OK", "3%")])
    db.set_setting("schedule_enabled", True)
    for text in ("hostname a\n", "hostname b\n"): backup.store("mill-sw", text, mask=False)
    sessions.save({"name": "mill-ssh", "kind": "ssh", "host": "10.0.0.9", "port": 22, "username": "u", "folder_id": None, "options": {}})
w = A.Main(); w.resize(1440, 900); w.show(); app.processEvents(); w.go("Overview"); app.processEvents()
d, b = w.dashboard, w.dashboard.org_board
def settle(ms=20000):
    end = time.monotonic() + ms / 1000
    app.processEvents()
    while b.busy() and time.monotonic() < end:
        time.sleep(0.005); app.processEvents()
def rows():
    return {b.tree.topLevelItem(i).data(0, orgboard.OID): b.tree.topLevelItem(i) for i in range(b.tree.topLevelItemCount())}

print("== the Overview: hidden until Show archived")
settle()
check("no tick box while nothing is archived", not b.old.isVisibleTo(d) and set(rows()) == {0, acme, old})
before = []
b.totals.connect(before.append)
orgs.set_archived(old, True); w.settings.orgs_changed.emit(); app.processEvents(); settle()
check("an archived organization is not listed, and the tick box is there", set(rows()) == {0, acme} and b.old.isVisibleTo(d) and not b.old.isChecked(), rows().keys())
totals, words = before[-1], b.summary
b.old.setChecked(True); app.processEvents(); settle()
row = rows().get(old)
check("Show archived lists it last, its status the word archived, in grey", row is not None and b.tree.topLevelItem(b.tree.topLevelItemCount() - 1) is row
      and row.text(1) == "archived" and row.foreground(1).color() == row.foreground(0).color() and not row.font(0).bold(), row and row.text(1))
check("...with its devices, and no numbers that ask for work", [row.text(i) for i in (2, 3, 4, 5)] == ["", "", "", "2"] and row.childCount() == 0, [row.text(i) for i in range(7)])
check("the cards and the count leave it out", before[-1] == totals and totals["devices"] == 2 and b.summary == words, (before[-1], totals, b.summary, words))
b.tree.header().setSortIndicator(5, INV.Qt.SortOrder.DescendingOrder); app.processEvents()
check("sorting works with it there", b.tree.topLevelItemCount() == 3)

print("== opening it")
b._open(rows()[old]); app.processEvents()
check("its row opens it", db.home() == old)
check("the switcher says (archived)", w.tabs.org.currentText() == "Old Mill (archived)" and w.tabs.org.currentData() == old, w.tabs.org.currentText())
check("...and so does the title of every section", {h.org.text() for h in (*w.headers.values(), d.header, w.results.header, w.scanning.header)} == {"Old Mill (archived)"}, {h.org.text() for h in w.headers.values()})
off = lambda *bs: [x.text() for x in bs if x.isEnabled() or x.toolTip() != viewonly.TIP]
check("Overview: Run checks and Back up configs are off, and say why", off(d.run_btn, d.backup_btn) == [], off(d.run_btn, d.backup_btn))
check("...its problems can still be read, not put aside or checked", d.names == ["mill-sw"] and d.row_actions(0)["run"] is None and d.row_actions(0)["open"] is not None, d.names)
d.attention.selectRow(0); d._attention_buttons()
check("...Acknowledge and Snooze are off", off(d.act_ack) == [] and not d.act_snooze.isEnabled())
texts = [a.text() for a in d._menu_for_current().actions()]
check("...nor from its menu", "Open device" in texts and not {"Run checks on this device", "Acknowledge", "Snooze"} & set(texts), texts)

print("== Inventory")
w.go("Inventory"); app.processEvents()
inv = w.inventory
check("it lists the organization's devices", {x["name"] for k, x in inv.payload.items() if k.startswith("device:")} == {"mill-sw", "mill-fw"})
inv.select_device(next(x["id"] for x in db.list_devices() if x["name"] == "mill-sw"), old); app.processEvents()
check("Add, Edit, Delete and New folder are off", not any(inv.buttons[x].isEnabled() for x in ("Add", "Edit", "Delete", "New folder")) and inv.buttons["Details"].isEnabled()
      and inv.buttons["Add"].toolTip() == viewonly.TIP)
check("Import is off, Export is not", not inv.more_actions["Import..."].isEnabled() and inv.more_actions["Export..."].isEnabled())
check("the details pane: Run checks and Edit are off", off(inv.pane.buttons["run"], inv.pane.buttons["edit"]) == [])
menus = []
class FakeMenu(QMenu):
    def exec(self, *a): menus.append([x.text() for x in self.actions() if x.text()]); return None
INV.QMenu = FakeMenu
inv.show_menu(inv.table.visualItemRect(inv.table.selectedItems()[0]).center())
check("the right-click menu offers nothing that changes or checks it", "Details..." in menus[-1] and not
      {"Edit...", "Run Checks", "Scan for vulnerabilities", "Move to organization...", "Delete...", "Move to folder", "Detect vendors for selected..."} & set(menus[-1]), menus)
INV.QMenu = QMenu
def no(*a, **k): raise AssertionError("opened")
real, INV.DeviceDialog = INV.DeviceDialog, no
inv.add({"name": "x"}); inv.edit(); inv.delete()
check("Add (from the topology map too), Edit and Delete do nothing", len(db.list_devices()) == 2)
INV.DeviceDialog = real

print("== running")
for tab, name in ((w.results, "Results"), (w.scanning, "Scanning")):
    w.go(name); app.processEvents()
    tab.run_devices(["mill-sw"]); tab.start(); tab.start_scheduled([])
    check(f"{name}: its button is off and nothing starts, whoever asks", off(tab.run_btn) == [] and not tab.running())
check("...its results can be read", {r.device for r in w.results.results} == {"mill-sw", "mill-fw"}, w.results.results)
w.go("Configs"); app.processEvents()
w.configs.devs.selectRow([w.configs.devs.item(i, 0).text() for i in range(w.configs.devs.rowCount())].index("mill-sw")); app.processEvents()
w.configs.start(); w.configs.start_scheduled([]); w.configs.prune()
check("Configs: backing up and deleting are off, nothing starts", off(w.configs.run_btn, w.configs.one_btn, w.configs.prune_btn) == [] and not w.configs.running()
      and len(backup.list_backups("mill-sw")) == 2, off(w.configs.run_btn, w.configs.one_btn, w.configs.prune_btn))
check("...its backups can be read", len(w.configs.versions) == 2)
w.go("Sessions"); app.processEvents()
check("Sessions: a new one can't be made, the old ones are listed", not w.sessions.new_btn.isEnabled() and w.sessions.tree.topLevelItemCount() == 1)
w.sessions.new_session("ssh")
check("...from anywhere", len(sessions.list_sessions()) == 1)
w.open_device_view(db.find_device("mill-sw")); app.processEvents()
view = next(iter(w.views.values()))
check("the device's window: Run checks, Back up and Edit are off", off(view.buttons["checks"], view.buttons["backup"], view.buttons["edit"]) == [])
view.act("checks"); view.act("backup")
check("...and nothing starts", view.job is None)
view.close()

print("== the pages that write to its file by themselves")
with db.connect() as c:
    c.execute("INSERT INTO agent_reports(device, token_hash, received_at, source, version, report, token_org) VALUES('mill-sw','h','2026-12-28T00:00:00+00:00','x','2.0','{}',?)", (old,))
w.go("Inventory"); inv.show_view("agents"); app.processEvents()
f = inv.fleet; f.refresh(); f.table.selectRow(0); app.processEvents()
check("Agents: listed, and Revoke and Remove are off", f.table.rowCount() == 1 and off(f.revoke, f.remove) == [], (f.table.rowCount(), off(f.revoke, f.remove)))
f._revoke(); f._remove()
with db.connect() as c: kept = [r[0] for r in c.execute("SELECT token_hash FROM agent_reports")]
check("...and do nothing", kept == ["h"] and len(db.list_devices()) == 2, kept)
inv.show_view("devices"); disc = w.tools.discovery; w.go("Tools"); w.tools.refresh(); app.processEvents()
disc.checked_rows = lambda: [dict(ip="10.9.9.9", name="found-sw", vendor="cisco", platform="", descr="", hostname="", community="", ports=[], hint="")]
disc.add()
check("Find devices can look, not add", off(disc.add_btn) == [] and disc.go.isEnabled() and len(db.list_devices()) == 2, [x["name"] for x in db.list_devices()])
del disc.checked_rows
topo = w.tools.topology
topo.start(); topo.auto.setCurrentIndex(1); topo._schedule()
check("Topology: Discover and its schedule are off, the map stays", off(topo.go, topo.auto, topo.show_macs) == [] and not topo.running() and not db.overridden("topology_schedule"),
      off(topo.go, topo.auto, topo.show_macs))

print("== reports on a schedule")
from core import audit, notify, trends
folder = os.path.join(SP, "reports"); os.makedirs(folder)
sent, real_mail = [], notify.mail_files
notify.mail_files = lambda to, subject, body, files: (sent.append((to, [os.path.basename(x) for x in files])), (True, "sent"))[1]
with db.within(0):
    for k, v in (("report_folder", folder), ("trend_schedule", "weekly"), ("trend_last", "2020-01-01 00:00:00"), ("trend_email", "me@msp.example")): db.set_setting(k, v)
from core import globalreports, schedreports
seen, real_gather = [], globalreports.gather
def gather(*a, **k): seen.extend(r["name"] for r in real_gather(*a, **k)); return real_gather(*a, **k)
globalreports.gather = gather
w.do_housekeeping(); schedreports.wait()
with db.within(0): due = trends.due()
check("Global's report is made meanwhile, over every organization but that one", len(sent) == 1 and len(seen) > 1 and not due and db.org_name(db.home()) not in seen, (sent, seen, due))
check("...and none is made of the archived one", not db.overridden("trend_last") and not [e for e in audit.recent(50) if "report" in e["action"]], audit.recent(5))
notify.mail_files, globalreports.gather = real_mail, real_gather
with db.within(0): db.set_setting("trend_schedule", "")

print("== Settings")
w.go("Settings"); app.processEvents()
st = w.settings
check("every page is read-only, and the line at the top says so", st.scope_note.isVisibleTo(st) and st.scope_note.text() == viewonly.TIP
      and not any(p.isEnabled() for p in st.pages if not hasattr(p, "tabs")), [p.title for p in st.pages if p.isEnabled()])

print("== schedules")
from core import jobs
from datetime import datetime, timedelta
asked = []
eng = jobs.Engine(here=lambda *a: asked.append(a) or True)
eng.step(); eng.step(datetime.now() + timedelta(days=2))
check("nothing is due for it while it is on screen", eng.next_at(old, "checks") is None and not [k for k in eng.active() if k[0] == old] and not asked, (eng.active(), asked))
eng.stop(1)

print("== the next start, and leaving it")
check("the next start opens Global", orgs.current() == 0 and db.home() == old)
w.set_org(acme); app.processEvents()
check("back in another organization the switcher does not offer it", w.tabs.org.findData(old) < 0 and w.tabs.org.currentText() == "Acme" and w.tabs.org.count() == 2)
check("...and everything can be used again", d.run_btn.isEnabled() and w.results.run_btn.isEnabled() and w.scanning.run_btn.isEnabled() and w.configs.run_btn.isEnabled()
      and disc.add_btn.isEnabled() and topo.go.isEnabled() and topo.auto.isEnabled() and w.sessions.new_btn.isEnabled() and inv.buttons["Add"].isEnabled() and inv.more_actions["Import..."].isEnabled() and w.results.run_btn.toolTip() != viewonly.TIP)
check("...the settings of its own too", next(p for p in st.pages if p.title == "Thresholds").isEnabled() and st.scope_note.text().startswith("Changes here"))
check("an organization that is gone is not opened", (w.set_org(999), db.home())[1] == acme)

print("== archiving the organization on screen goes to Global")
orgs.set_archived(acme, True); w.settings.orgs_changed.emit(); app.processEvents()
check("Global is shown", db.home() == 0 and w.tabs.org.currentData() == 0)
w.go("Overview"); app.processEvents(); b.old.setChecked(True); settle()
check("with every organization archived they are still listed", {acme, old} <= set(rows()), rows().keys())
orgs.set_archived(old, False); w.settings.orgs_changed.emit(); app.processEvents(); settle()
check("a restored one is an ordinary row again", rows()[old].text(1) == "FAIL", rows()[old].text(1))
b.shutdown()
w.close()
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
