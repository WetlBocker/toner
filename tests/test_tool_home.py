# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Tools' home page (ui/toolhome.py): every tool on a card, the search, the list that drops from the open tool's name, the way back, and
# that a role sees only its own tools in each of them. Also that every tool's form fits its page.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":                            # off-screen text widths are wrong without the fonts
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "toolhome%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingth%d" % int(time.time()))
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
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QScrollArea
app = QApplication([])
import app as A
db.set_setting("motion", "Off")
A.apply_look(app)
w = A.Main(); w.resize(1280, 800); w.show()
def settle(n=8):
    for _ in range(n): app.processEvents()
settle()
T, tabs = w.tools, w.tools.tabs
home, picker, head = tabs.home, tabs.picker, w.headers["tools"]

print("== the home page")
w.go("Tools"); settle()
check("Tools opens on it", tabs.currentIndex() == -1 and tabs.currentWidget() is None and home.isVisible() and head.words() == "Tools" and head.title.isVisible() and not head.pick.isVisible())
check("every tool is on a card with a name and what it is for", [c.name for c in home.cards] == [tabs.tabText(i) for i in range(tabs.count())] and len(home.shown()) == tabs.count() and all(c.about.endswith(".") for c in home.cards))
check("in the groups they were in", [h.text() for h, *_x in home.groups] == ["Connect", "Diagnose", "Discover", "SNMP and logs", "File transfer", "Crypto", "Automation", "Utilities"])
check("a screen reader gets both", home.cards[0].accessibleName() == home.cards[0].name and home.cards[0].accessibleDescription() == home.cards[0].about)
def lines(card):
    from PySide6.QtCore import QRect
    from PySide6.QtGui import QFontMetrics
    return QFontMetrics(card._fonts()[1]).boundingRect(QRect(0, 0, card.width() - 32, 1000), int(Qt.TextFlag.TextWordWrap), card.about).height() / QFontMetrics(card._fonts()[1]).lineSpacing()
check("no card's words are cut", all(lines(c) <= c.LINES + 0.2 for c in home.cards), [(c.name, lines(c)) for c in home.cards if lines(c) > c.LINES + 0.2])
check("the page only scrolls down", home.area.horizontalScrollBar().maximum() == 0)

print("== the search")
home.search.setText("cert"); settle()
check("it finds by name and by purpose", [c.name for c in home.shown()] == ["TLS Certificates", "OpenSSL"], [c.name for c in home.shown()])
check("a group with nothing left goes", [h.text() for h, *_x in home.groups if h.isVisible()] == ["Crypto"])
QTest.keyClick(home.search, Qt.Key.Key_Return); settle()
check("Enter opens the first", tabs.currentWidget() is T.tls and head.words() == "Tools > TLS Certificates" and head.context.text() == tabs.about())
tabs.go_home(); home.search.setText("no such thing"); settle()
check("nothing found is said", home.none.isVisible() and "no such thing" in home.none.text() and not home.shown())
QTest.keyClick(home.search, Qt.Key.Key_Escape); settle()
check("Esc clears it", home.search.text() == "" and len(home.shown()) == tabs.count() and not home.none.isVisible())

print("== the keyboard")
home.search.setFocus(); QTest.keyClick(home.search, Qt.Key.Key_Down); settle()
check("Down goes to the first card", home.cards[0].hasFocus())
QTest.keyClick(home.cards[0], Qt.Key.Key_Right); check("Right to the next", home.cards[1].hasFocus())
QTest.keyClick(home.cards[1], Qt.Key.Key_Down); now = app.focusWidget()
check("Down to the row below, in the same column", now in home.cards and now.x() == home.cards[1].x() and tabs.tabText(home.cards.index(now)) == "Live Ping", getattr(now, "name", now))
QTest.keyClick(now, Qt.Key.Key_Return); settle()
check("Enter opens it", tabs.currentWidget() is T.liveping)
T.liveping.host.setFocus(); tabs.go_home(); settle()
check("going back returns to its card", home.isVisible() and now.hasFocus())
QTest.keyClick(now, Qt.Key.Key_Up); QTest.keyClick(app.focusWidget(), Qt.Key.Key_Up); check("Up from the top row goes to the search", home.search.hasFocus())

print("== the open tool's name")
seen = []; tabs.currentChanged.connect(seen.append)
home.cards[tabs.indexOf(T.subnet)].click(); settle()
check("a click on a card opens it", tabs.currentWidget() is T.subnet and seen == [tabs.indexOf(T.subnet)])
check("the name is a button that offers the others", head.pick.isVisible() and head.pick.text() == "Subnet Calculator" and not head.title.isVisible() and "Choose another" in head.pick.accessibleName())
head.pick.click(); settle()
check("it drops the list, at the open tool", picker.isVisible() and picker.list.currentItem().text() == "Subnet Calculator" and picker.box.hasFocus())
QTest.keyClicks(picker.box, "ping"); settle()
rows = lambda: [picker.list.item(r).text() for r in picker.rows if not picker.list.isRowHidden(r)]
check("typing narrows it", rows() == ["Ping / Traceroute / DNS", "Live Ping"], rows())
QTest.keyClick(picker.box, Qt.Key.Key_Down); QTest.keyClick(picker.box, Qt.Key.Key_Return); settle()
check("arrows and Enter choose", not picker.isVisible() and tabs.currentWidget() is T.liveping and head.pick.text() == "Live Ping")
head.pick.click(); settle(); QTest.keyClick(picker.box, Qt.Key.Key_Escape); settle()
check("Esc leaves things as they are", not picker.isVisible() and tabs.currentWidget() is T.liveping)
head.up.click(); settle(); check("the section's name goes back to every tool", tabs.currentIndex() == -1 and home.isVisible())
tabs.setCurrentWidget(T.mtr); w.go("Inventory"); w.go("Tools"); settle(); check("leaving the section and coming back keeps the tool", tabs.currentWidget() is T.mtr)
QTest.keyClick(T.mtr.host, Qt.Key.Key_Left, Qt.KeyboardModifier.AltModifier); settle(); check("Alt+Left goes back too", tabs.currentIndex() == -1)

print("== what a role may use")
tabs.setCurrentWidget(T.snmp); i = tabs.indexOf(T.snmp)
tabs.setTabVisible(T.snmp, False); settle()
check("a tool that is taken away gives way to the home page", tabs.currentIndex() == -1 and not home.cards[i].isVisible())
home.search.setText("snmp"); settle(); check("the search doesn't bring it back", "SNMP" not in [c.name for c in home.shown()])
home.search.clear(); picker.box.clear(); check("nor is it in the list", "SNMP" not in rows() and "Syslog and Traps" in rows())
tabs.setCurrentWidget(T.snmp); tabs.setCurrentIndex(i); check("nor can it be opened", tabs.currentIndex() == -1)
tabs.setTabVisible(T.snmp, True); tabs.setCurrentWidget(T.snmp); check("allowed again, it can", tabs.currentWidget() is T.snmp)

print("== every tool fits its page")
for size in ((1280, 800), (1000, 700)):
    w.resize(*size); settle(); wide = []
    for i in range(tabs.count()):
        tabs.setCurrentIndex(i); settle(4)
        area = tabs.stack.currentWidget()
        if area.horizontalScrollBar().maximum() > 0: wide.append((tabs.tabText(i), area.horizontalScrollBar().maximum()))
    check(f"none scrolls sideways at {size[0]} x {size[1]}", not wide, wide)

print("== Find Devices")
d = T.discovery; tabs.setCurrentWidget(d); settle()
check("how to add them is asked once there are some to add", not d.filing.isVisible() and not d.all_btn.isVisible())
d.table.setRowCount(2); settle(); check("...then it is", d.filing.isVisible() and d.all_btn.isVisible() and d.folder.isVisible())
d.table.setRowCount(0); settle(); check("...and gone with them", not d.filing.isVisible())

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
