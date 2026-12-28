# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Global with organizations: the Overview is the list of organizations, one row each, with cards that add them up; a row switches Toner
# to that organization. The panels about single devices cover Global's own, and are gone while it has none.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":          # the offscreen platform finds no fonts on Windows by itself
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "orgview%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingorgview%d" % int(time.time()))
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
from PySide6.QtCore import QPoint, Qt
from PySide6.QtWidgets import QApplication, QMessageBox
from PySide6.QtTest import QTest
app = QApplication([])
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
import app as A
A.apply_look(app)
from core import orgs

def dev(name, org=None, vendor="cisco"):
    db.save_device(dict(name=name, vendor=vendor, host="10.0.0.%d" % (len(name) + 1), port=0, platform="cisco_ios", username="u", site="default",
                        verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None, org=org))

print("== one organization's view is as before")
dev("core-sw1")
db.save_run([Result("core-sw1", "cpu", "WARN", "86%")])
w = A.Main(); w.resize(1440, 900); w.show(); app.processEvents(); w.go("Overview"); app.processEvents()
d = w.dashboard
check("without organizations: Network at a glance as before", d.names == ["core-sw1"] and d.map_panel.isVisibleTo(d) and not d.org_panel.isVisibleTo(d))

print("== Global with organizations")
acme = orgs.create("Acme Charter", "ACME", "#e91e63")
bolt = orgs.create("Bolt Logistics", "BOLT", "#3f51b5")
calm = orgs.create("Calm Dental", "CALM", "#009688")
for n in ("acme-fw", "acme-sw"): dev(n, acme)
for n in ("bolt-core", "bolt-ap"): dev(n, bolt)
dev("calm-sw", calm)
with db.within(acme):
    db.save_run([Result("acme-fw", "ha", "FAIL", "1/2", "Peer unit is not in sync"), Result("acme-sw", "cpu", "WARN", "88%")])
with db.within(bolt):
    db.save_run([Result("bolt-core", "connection", "ERROR", "", "timeout"), Result("bolt-ap", "cpu", "OK", "5%")])
with db.within(calm):
    db.save_run([Result("calm-sw", "cpu", "OK", "3%")])
w.tabs.set_orgs([(o["id"], o["name"], o["colour"]) for o in orgs.list_orgs(archived=False)], 0)
d.refresh(); app.processEvents()
t = d.attention
check("Needs attention lists Global's own devices, and says so", d.names == ["core-sw1"] and d.attention_panel.title.text() == "Needs attention (Global's own devices)", d.names)
check("the badge on Results counts the same", w.tabs.item_for(w.results).toolTip().endswith("1 device needs attention: 1 with a warning"), w.tabs.item_for(w.results).toolTip())
opened = []
d.open_device.connect(opened.append)
w.activateWindow(); QTest.qWaitForWindowActive(w, 3000)
t.setFocus(); t.setCurrentCell(0, 1); t.selectRow(0); QTest.keyClick(t, Qt.Key.Key_Return); app.processEvents()
check("Enter on a device opens it", opened == ["core-sw1"], opened)
check("a device row keeps its own buttons", d.row_actions(0)["open"].text() == "Open" and d.row_actions(0)["more"] is not None)

print("== Organizations, in the map's place")
check("on Global the panel replaces Network at a glance", d.org_panel.isVisibleTo(d) and not d.map_panel.isVisibleTo(d))
b = d.org_board
def settle(ms=20000):
    """Wait until every summary has been read, worked out where it did not match, and drawn."""
    end = time.monotonic() + ms / 1000
    app.processEvents()
    while b.busy() and time.monotonic() < end: QTest.qWait(10)
    app.processEvents()
    return not b.busy()
def tops(): return [b.tree.topLevelItem(i) for i in range(b.tree.topLevelItemCount())]
def table(): return [[it.text(c) for c in range(7)] for it in tops()]
def lines(it):
    was = it.isExpanded(); it.setExpanded(True)
    out = [it.child(i).text(0) for i in range(it.childCount())]
    it.setExpanded(was); return out
def fresh(): d.refresh(); return settle()
check("the summaries are read and worked out in the background", settle())
rows = table()
check("one row each, worst off first, then the quiet ones", [r[0] for r in rows] == ["Bolt Logistics (BOLT)", "Acme Charter (ACME)", "Global", "Calm Dental (CALM)"], rows)
check("its columns", [b.tree.headerItem().text(c) for c in range(7)] == ["Organization", "Status", "Down", "Failing", "Warnings", "Devices", "Last run"])
check("status and counts per organization", rows[0][1:6] == ["ERROR", "1", "0", "0", "2"] and rows[1][1:6] == ["FAIL", "0", "1", "1", "2"]
      and rows[3][1:6] == ["OK", "0", "0", "0", "1"] and rows[0][6] == "just now", rows)
from ui import orgboard
from core import acks, orgsummary
fm = b.tree.fontMetrics()
check("the number columns are as narrow as their headings, so the names have the room", all(b.tree.columnWidth(c) < 100 for c in orgboard.NUMBERS)
      and b.tree.columnWidth(0) >= fm.horizontalAdvance("Bolt Logistics (BOLT)"), [b.tree.columnWidth(c) for c in range(7)])
T = tops()
check("an organization with a failure stands out (bold); one with only warnings stays quiet, like the healthy ones",
      T[0].font(0).bold() and not T[2].font(0).bold() and T[2].text(0) == "Global"
      and T[2].foreground(0).color().name() == T[3].foreground(0).color().name() != T[0].foreground(0).color().name() or T[0].foreground(0).style() == Qt.BrushStyle.NoBrush, [i.text(0) for i in T])
check("the title counts the ones that need attention", d.org_panel.count.text() == "3 of 4 need attention", d.org_panel.count.text())
check("a row says where a click goes", T[0].toolTip(0) == "Switch Toner to Bolt Logistics (BOLT)")
b.find.setText("calm"); app.processEvents()
check("the search box narrows the list by name or code", [i.isHidden() for i in tops()] == [True, True, True, False] and not b.hint.isVisible())
b.find.setText("zzz"); app.processEvents()
check("...and says when nothing matches", all(i.isHidden() for i in tops()) and b.hint.isVisibleTo(b) and b.hint.head.text() == "No organizations match")
b.find.clear(); app.processEvents()

print("== the cards add up every organization")
def cards(): return {k: d.cards[k].value.text() for k in ("devices", "ok", "warn", "fail")}
def full():
    """The same counted the long way, from every device's results."""
    n = {"devices": 0, "ok": 0, "warn": 0, "fail": 0}
    with db.everywhere():
        n["devices"] = len(db.list_devices())
        for v in db.device_health().values():
            n["ok"] += v["status"] == "OK"; n["fail"] += v["status"] in ("FAIL", "ERROR"); n["warn"] += any(s == "WARN" for _c, s, _m in v["problems"])
    return {k: str(x) for k, x in n.items()}
check("they equal a full count", cards() == full() == {"devices": "6", "ok": "2", "warn": "2", "fail": "2"}, (cards(), full()))
check("...and say of how many", d.cards["fail"].sub.text() == "of 6 devices" and d.cards["devices"].sub.text() == "in every organization", d.cards["fail"].sub.text())
check("config changes, which no summary has, is not there", not d.cards["changes"].isVisibleTo(d))
check("the page says when the newest run was", "Last run" in d.when.text(), d.when.text())
went, shown = [], []
d.goto.connect(went.append); d.show_results.connect(shown.append)
d.cards["devices"].clicked.emit(); app.processEvents()
check("a click on Devices sorts the list by them, instead of opening Global's own", b.tree.header().sortIndicatorSection() == 5 and tops()[0].text(5) == "2" and not went)
d.cards["fail"].clicked.emit(); app.processEvents()
check("...on Failing by those", b.tree.header().sortIndicatorSection() == 3 and tops()[0].text(0).startswith("Acme") and not shown)
d.cards["ok"].clicked.emit(); app.processEvents()
check("...on Healthy worst first again", [r[0][:4] for r in table()] == ["Bolt", "Acme", "Glob", "Calm"], table())
check("their tooltips say so", d.cards["warn"].toolTip().startswith("Sort the organizations by their warnings"), d.cards["warn"].toolTip())
kept = b.known.pop(acme); b.add_up()
check("while one is still being counted, the card says so", d.cards["devices"].sub.text() == "1 organization still to count" and cards()["devices"] == "4", d.cards["devices"].sub.text())
b.known[acme] = kept; b.add_up()

print("== a row unfolds to its worst problems")
T = tops()
check("they are there, folded away, and a row without problems has none", lines(T[1]) == ["acme-fw: HA: Peer unit is not in sync", "acme-sw: CPU: 88%"]
      and not T[1].isExpanded() and T[3].childIndicatorPolicy() != T[1].childIndicatorPolicy(), [lines(i) for i in tops()])
check("a device that is down says for how long", lines(T[0]) == ["bolt-core: down for 1 min"], lines(T[0]))
h0, opened_by = b.tree.height(), []
b.open_org.connect(opened_by.append)
w.activateWindow(); QTest.qWaitForWindowActive(w, 3000)
b.tree.setFocus(); b.tree.setCurrentItem(T[1]); QTest.keyClick(b.tree, Qt.Key.Key_Right); app.processEvents()
check("the Right key unfolds it, and the list grows", T[1].isExpanded() and b.tree.height() > h0 and not opened_by)
r = b.tree.visualItemRect(T[1]); QTest.mouseClick(b.tree.viewport(), Qt.MouseButton.LeftButton, pos=QPoint(8, r.center().y())); app.processEvents()
check("a click on its arrow folds it again and opens nothing", not T[1].isExpanded() and not opened_by and b.tree.height() == h0, opened_by)
T[1].setExpanded(True)
with db.within(calm): db.save_run([Result("calm-sw", "cpu", "WARN", "91%")])
fresh()
check("what was unfolded stays so when the list is drawn again", [i.isExpanded() for i in tops()] == [False, True, False, False] and table()[2][:2] == ["Calm Dental (CALM)", "WARN"], table())
hh = b.tree.header()
hh.setSortIndicator(5, Qt.SortOrder.DescendingOrder); app.processEvents()
check("a heading sorts by number, not by text", [i.text(5) for i in tops()] == ["2", "2", "1", "1"], table())
check("...with the problems under their own row, in their order", lines(next(i for i in tops() if i.text(0).startswith("Acme"))) == ["acme-fw: HA: Peer unit is not in sync", "acme-sw: CPU: 88%"])
hh.setSortIndicator(0, Qt.SortOrder.AscendingOrder); app.processEvents()
check("...ascending too", lines(tops()[0]) == ["acme-fw: HA: Peer unit is not in sync", "acme-sw: CPU: 88%"] and tops()[0].text(0).startswith("Acme"))
with db.within(calm): db.save_run([Result("calm-sw", "cpu", "OK", "3%")])
fresh()
check("a chosen order stays when the list is drawn again", [i.text(0)[:4] for i in tops()] == ["Acme", "Bolt", "Calm", "Glob"], table())
hh.setSortIndicator(-1, Qt.SortOrder.AscendingOrder); app.processEvents()
check("with none chosen, it is worst first again", [i.text(0)[:4] for i in tops()] == ["Bolt", "Acme", "Glob", "Calm"], table())
b.unfolded.clear(); b.open_org.disconnect(opened_by.append)

print("== the statuses")
WIN = "Microsoft Windows 11 Pro (build 26100)"
def pc(name, org, system=WIN):
    dev(name, org, "windows")
    with db.within(org): db.set_software(next(x for x in db.list_devices() if x["name"] == name), {"version": system})
def rowof(start): return next(i for i in tops() if i.text(0).startswith(start))
pc("calm-pc", calm); pc("calm-srv", calm, "Microsoft Windows Server 2022 Standard (build 20348)")
with db.within(calm): db.save_run([Result("calm-pc", "connection", "ERROR", "", "timeout"), Result("calm-srv", "cpu", "OK", "3%")])
fresh()
check("a PC that is down leaves its organization OK, counted under Down", table()[3][:6] == ["Calm Dental (CALM)", "OK", "1", "0", "0", "3"], table())
check("...and is shown last and quiet, as a PC", lines(rowof("Calm")) == ["calm-pc (PC): down for 1 min"])
with db.within(calm): db.save_run([Result("calm-srv", "reachability", "FAIL", "last report 3.0 h ago", "the agent has stopped reporting")])
fresh()
check("a server whose agent is silent counts as down: ERROR", rowof("Calm").text(1) == "ERROR" and rowof("Calm").text(2) == "2", table())
with db.within(calm):
    db.save_run([Result("calm-pc", "cpu", "OK", "3%"), Result("calm-srv", "cpu", "OK", "3%")])
empty = orgs.create("Empty Co", "NIL"); fresh()
check("an organization without results: Not checked, last, never run", table()[-1] == ["Empty Co (NIL)", "Not checked", "0", "0", "0", "0", "never"], table())
from PySide6.QtCore import QThread
real_update, seen_on = orgsummary.update, []
def slowly(now=None):
    seen_on.append(QThread.currentThread() is app.thread()); time.sleep(2); return real_update(now)
orgsummary.update = slowly
with db.within(calm): db.save_run([Result("calm-sw", "cpu", "FAIL", "99%")])
d.refresh(); QTest.qWait(200)
check("the old numbers stay until the new ones are ready", rowof("Calm").text(1) == "OK" and b.busy(), rowof("Calm").text(1))
settle()
check("...then the row changes", rowof("Calm").text(1) == "FAIL" and seen_on == [False], (rowof("Calm").text(1), seen_on))
real_list, lists = db.list_devices, []
db.list_devices = lambda *a, **k: (lists.append(1), real_list(*a, **k))[1]
b.fill(); settle(); db.list_devices = real_list
check("the list never reads the devices", lists == [])
other = orgs.create("Other Co", "OTH")
b.fill(); settle()
real_exists = db.org_path(other); orgs.remove(other)
check("(its file is gone)", not real_exists.exists())
b.look([other, calm]); settle()
check("an organization removed on the way: no empty file is made, and the rest is read", not real_exists.exists())
orgsummary.update = lambda now=None: (_ for _ in ()).throw(RuntimeError("no"))
with db.within(calm): db.save_run([Result("calm-sw", "cpu", "OK", "3%")])
with db.within(acme): db.save_run([Result("acme-sw", "cpu", "WARN", "88%")])
import logging; logging.getLogger("ui.orgboard").disabled = True
check("one that cannot be worked out keeps its old numbers, and it does not go on trying", fresh() and rowof("Calm").text(1) == "FAIL")
logging.getLogger("ui.orgboard").disabled = False
orgsummary.update = real_update
def overtaken(now=None):
    if db.target() != calm: return real_update(now)
    orgsummary.update = real_update; out = real_update(now)
    db.save_run([Result("calm-sw", "cpu", "WARN", "91%")]); return out
orgsummary.update = overtaken
d.refresh(); settle()
check("a run stored just as its summary was being kept: the list ends on the newest, not a minute later", rowof("Calm").text(1) == "WARN", rowof("Calm").text(1))
with db.within(calm): db.save_run([Result("calm-sw", "cpu", "OK", "3%")])
fresh()
clicked = []
b.open_org.connect(clicked.append); target = rowof("Calm")
at = b.tree.visualItemRect(target).center()
d.open_org.disconnect()
QTest.mousePress(b.tree.viewport(), Qt.MouseButton.LeftButton, pos=at)
with db.within(calm): db.save_run([Result("calm-sw", "cpu", "WARN", "91%")])
b.look([calm]); QTest.qWait(600)
QTest.mouseRelease(b.tree.viewport(), Qt.MouseButton.LeftButton, pos=at); app.processEvents()
check("a click is not lost when new numbers arrive between press and release", clicked == [calm], clicked)
settle(); check("...and they are drawn after it", rowof("Calm").text(1) == "WARN")
b.open_org.disconnect(clicked.append); d.open_org.connect(lambda oid: w.tabs.org.setCurrentIndex(max(0, w.tabs.org.findData(oid))))
with db.within(calm): db.save_run([Result("calm-sw", "cpu", "OK", "3%")])
orgs.remove(empty); fresh()
check("...and it is right again the next time", rowof("Calm").text(1) == "OK" and len(tops()) == 4, table())

print("== switching")
picked = []
d.open_org.connect(picked.append)
b.open_org.emit(bolt); app.processEvents()
check("a row switches Toner to the organization (as the switcher does)", picked == [bolt] and db.home() == bolt, (picked, db.home()))
check("in an organization's own view the map is back, and the cards are its own", d.map_panel.isVisibleTo(d) and not d.org_panel.isVisibleTo(d) and cards()["devices"] == "2"
      and d.cards["changes"].isVisibleTo(d) and d.cards["fail"].toolTip().startswith("Click to show FAIL and ERROR") and d.attention_panel.title.text() == "Needs attention", cards())
d.cards["fail"].clicked.emit()
check("...and a click on one shows the results again", shown == ["fail"], shown)
w.tabs.org.setCurrentIndex(0); w.go("Overview"); app.processEvents()
check("back on Global, with everybody's numbers", db.home() == 0 and d.org_panel.isVisibleTo(d) and settle() and cards() == full(), (cards(), full()))
w.activateWindow(); QTest.qWaitForWindowActive(w, 3000)
b.tree.setFocus(); b.tree.setCurrentItem(rowof("Calm")); app.processEvents()      # (focus settles before the key)
QTest.keyClick(b.tree, Qt.Key.Key_Return); app.processEvents()
check("Enter on a row in Organizations switches too", db.home() == calm, db.home())
w.tabs.org.setCurrentIndex(0); app.processEvents()

print("== a long list")
from ui import dashboard as D
many = orgs.create("Many Sites", "MANY", "#795548")
with db.within(many):
    for i in range(60): dev(f"many-{i:02d}")
    db.save_run([Result(f"many-{i:02d}", "cpu", "FAIL", "99%") for i in range(60)])
w.tabs.set_orgs([(o["id"], o["name"], o["colour"]) for o in orgs.list_orgs(archived=False)], 0)
w.set_org(many); w.go("Overview"); app.processEvents()
check(f"the worst {D.ATTENTION_ALL} devices, then a row for the rest", len([n for n in d.names if n]) == D.ATTENTION_ALL and d.more_row == D.ATTENTION_ALL
      and t.item(d.more_row, 0).text() == "Show 10 more" and t.columnSpan(d.more_row, 0) == 5, (len(d.names), d.more_row))
t.cellClicked.emit(d.more_row, 0); app.processEvents()
check("a click on it lists them all, and it stays that way", len([n for n in d.names if n]) == 60 and d.more_row == -1)
d.refresh(); app.processEvents()
check("...after a refresh too", len([n for n in d.names if n]) == 60)
w.set_org(0); app.processEvents()

print("== all well")
for oid, names in ((acme, ("acme-fw", "acme-sw")), (bolt, ("bolt-core", "bolt-ap")), (many, [f"many-{i:02d}" for i in range(60)])):
    with db.within(oid):
        db.save_run([Result(n, "cpu", "OK", "5%") for n in names])
db.save_run([Result("core-sw1", "cpu", "OK", "5%")])
fresh()
check("nothing needs attention: every organization quiet, the title says so", d.names == [] and d.org_panel.count.text() == "all 5 OK", d.org_panel.count.text())

print("== Global without devices of its own")
db.delete_device(next(x for x in db.list_devices() if x["name"] == "core-sw1")["id"]); fresh()
check("the panels about single devices are gone, and the buttons that would run on them", not any(x.isVisibleTo(d) for x in (d.attention_panel, d.right_col, d.run_btn, d.backup_btn))
      and d.org_panel.isVisibleTo(d) and d.check_orgs_btn.isVisibleTo(d))
check("...and nothing says to add the first device", not d.step_buttons["devices"][0].isVisibleTo(d))

print("== other organizations' runs")
refreshed, looked = [], []
real_refresh, real_look = d.refresh, b.look
d.refresh = lambda *a: (refreshed.append(1), real_refresh())[1]
b.look = lambda ids: (looked.append(list(ids)), real_look(ids))[1]
b._again.stop()                                          # (its own look every few seconds)
w.on_background_run(bolt, [], []); w.on_background_run(acme, [], [])
QTest.qWait(w.SOON + 300)
check("Global reads the summary of each that finished, and nothing else", looked == [[bolt], [acme]] and refreshed == [], (looked, refreshed))
w.set_org(bolt); app.processEvents(); refreshed.clear(); looked.clear()
for _ in range(10): w.on_background_run(bolt, [], [])
w.on_background_run(acme, [], [])
check("the one on screen is not refreshed at each run", refreshed == [])
QTest.qWait(w.SOON + 300)
check("...but once, a moment after the first, and not for another's", refreshed == [1], refreshed)
d.refresh, b.look = real_refresh, real_look

print("== Open in Tools, from a device's menu")
with db.within(acme):
    db.save_run([Result("acme-fw", "ha", "FAIL", "1/2", "Peer unit is not in sync")])
w.set_org(acme); w.go("Overview"); d.refresh(); app.processEvents()
r = d.names.index("acme-fw")
t.selectRow(r)
menu = d._menu_for_current()
sub = next((a.menu() for a in menu.actions() if a.text() == "Open in Tools"), None)
check("Needs attention's menu has Open in Tools, with the tools that take a device", sub is not None
      and [a.text() for a in sub.actions()] == ["Live Ping", "Path Monitor (MTR)", "TLS Certificates", "SNMP"], [a.text() for a in menu.actions()])
next(a for a in sub.actions() if a.text() == "TLS Certificates").trigger(); app.processEvents()
check("...and one opens that tool with the device filled in", w.tabs.currentWidget() is w.tools and w.tools.tabs.currentWidget() is w.tools.tls
      and w.tools.tls.host.text() == db.find_device("acme-fw")["host"], (w.tools.tabs.currentWidget(), w.tools.tls.host.text()))
w.inventory.tool_requested.emit("mtr", db.find_device("acme-sw")); app.processEvents()
check("Inventory's menu opens them the same way", w.tools.tabs.currentWidget() is w.tools.mtr)

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
