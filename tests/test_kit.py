# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The parts pages are built from (ui/kit.py): where they put things as the window narrows, what they tell a screen reader, and that a
# switch is a check box to everything that uses one. Also the toast, and that every box and button is as high as the next.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":                            # off-screen text widths are wrong without the fonts
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "kit%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingkit%d" % int(time.time()))
from core import db
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QColor, QFont, QFontMetrics
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDateEdit, QDoubleSpinBox, QHBoxLayout, QLineEdit, QListWidget, QPushButton, QScrollArea,
                               QSpinBox, QToolButton, QWidget)
app = QApplication([])
from ui import kit, motion, theme, themes
from ui.theme import SPACE
from ui.toast import toast
from ui.widgets import KeyboardAccess
early = kit.Switch("Early"); early.setChecked(True)
check("a part drawn before any look is applied still draws", not early.grab().isNull() and theme.now()["r_card"] == 8)
theme.apply(app, "Light")
keys = KeyboardAccess(app); app.installEventFilter(keys)

def settle(n=6):
    for _ in range(n): app.processEvents()

print("== every control is as high as the next, at any text size")
row = QWidget(); lay = QHBoxLayout(row)
combo = QComboBox(); combo.addItem("One")
menu_btn = QToolButton(); menu_btn.setText("Snooze")
controls = [QLineEdit(), combo, QSpinBox(), QDoubleSpinBox(), QDateEdit(), QPushButton("Run"), menu_btn]
for c in controls: lay.addWidget(c)
row.resize(1000, 200); row.show()
for points in (0, 9, 12, 16):
    theme.apply(app, "Light", points); settle()
    got = {type(c).__name__: c.height() for c in controls}
    check(f"text size {points or 'default'}: one height", len(set(got.values())) == 1, got)
    check("...32 px at the usual sizes, more when the text needs it", got["QLineEdit"] == 32 if points < 12 else got["QLineEdit"] > 32, got)
theme.apply(app, "Light"); row.close()

print("== views side by side as tabs: the chosen one is bold, and its name still fits")
def words(button, weight):
    font = QFont(button.font()); font.setWeight(weight)
    return QFontMetrics(font).size(Qt.TextFlag.TextShowMnemonic, button.text()).width()
def room(button):                                       # inside pad_tab's 12 px at each side and the 2 px between tabs
    return button.width() - 2 - 2 * int(theme.SHAPE["pad_tab"].split()[1][:-2])
vulns, hard = kit.ViewTab("Vulnerabilities (4)"), kit.ViewTab("Hardening (5)")
views = kit.ViewSwitch(vulns, hard); views.resize(700, 60); views.show()
for points in (0, 9, 12, 16):
    theme.apply(app, "Light", points); vulns.click(); settle()
    before = [b.geometry() for b in (vulns, hard)]
    plain = QPushButton(hard.text()); plain.setProperty("view", True); plain.ensurePolished()
    wider = words(hard, QFont.Weight.DemiBold) - words(hard, QFont.Weight.Normal)
    check(f"text size {points or 'default'}: a tab is wider than its plain name asks for by what bold adds", wider > 0 and hard.width() == plain.sizeHint().width() + wider, (hard.width(), plain.sizeHint().width(), wider))
    hard.click(); settle()
    check("...so the chosen name fits", all(room(b) >= words(b, QFont.Weight.DemiBold) for b in (vulns, hard)), [(room(b), words(b, QFont.Weight.DemiBold)) for b in (vulns, hard)])
    check("...and choosing it moves nothing", [b.geometry() for b in (vulns, hard)] == before, before)
hard.setText("Hardening (1250)"); settle()
check("a longer name fits too", room(hard) >= words(hard, QFont.Weight.DemiBold), (room(hard), words(hard, QFont.Weight.DemiBold)))
theme.apply(app, "Light"); views.close()

print("== the command bar")
bar = kit.CommandBar(); run, export, search, filt = QPushButton("Run checks"), QPushButton("Export"), QLineEdit(), QPushButton("Filter")
search.setMaximumWidth(280); search.setMinimumWidth(180)
bar.add(run, export, main=True).add_right(search, filt)
bar.resize(900, bar.heightForWidth(900)); bar.show(); settle()
check("the main button is first and is the only one", run.x() == 0 and run.property("primary") and not export.property("primary"))
check("wide: one line, search and filter against the right edge", run.y() == filt.y() and filt.geometry().right() == bar.width() - 1, (run.geometry(), filt.geometry()))
check("...the search box as wide as it may be", search.width() == 280, search.width())
bar.resize(420, bar.heightForWidth(420)); settle()
check("narrow: search and filter go under the buttons, nothing overlaps or is cut", search.y() >= run.geometry().bottom() and filt.geometry().right() < bar.width()
      and filt.geometry().bottom() < bar.height(), (run.geometry(), search.geometry(), filt.geometry(), bar.height()))
filt.hide(); settle(); bar.resize(900, 32); settle()
check("a hidden one leaves no gap", search.geometry().right() == bar.width() - 1)

print("== forms")
form = kit.FormGrid()
host = form.add("&Host", QLineEdit(), "A name or an address", span=2)
port = form.add("Port", QSpinBox())
proto = form.add("Protocol", QComboBox())
user = form.add("User", QLineEdit())
go = QPushButton("Connect"); end = form.actions(go, QPushButton("Clear"))
area = QScrollArea(); area.setWidgetResizable(True); area.setFrameShape(QScrollArea.Shape.NoFrame); area.setWidget(form); area.resize(1000, 400); area.show(); settle()
check("wide: four columns, the wide field takes two", port.x() > host.geometry().right() and port.y() == host.y() == proto.y() and user.y() > host.y(), (host.geometry(), port.geometry(), user.geometry()))
area.resize(3000, 400); settle()
check("a very wide window does not stretch the boxes: a column stops growing", port.width() == kit.FormGrid.WIDEST and host.width() == 2 * kit.FormGrid.WIDEST + SPACE["gap"], (port.width(), host.width()))
area.resize(1000, 400); settle()
check("columns line up", user.x() == host.x() and abs(host.width() - 2 * port.width() - SPACE["gap"]) <= 2, (host.width(), port.width()))
check("the buttons end the form, the main one first: beside the last field when they fit there, level with its box",
      end.x() == round((form.width() + SPACE["gap"]) / 4) and go.property("primary") and go.x() == 0 and abs(end.y() - user.y() - user.control.y()) <= 1, (end.geometry(), user.geometry(), form.width()))
tick = QCheckBox("Keep"); kit_row = kit.FormGrid(); a_box = kit_row.add("Name", QLineEdit()); kit_row.add_widget(tick, span=1); kit_row.resize(600, 80); kit_row.show(); settle()
check("a tick box is level with the box beside it", abs((tick.y() + tick.height() / 2) - (a_box.y() + a_box.control.y() + a_box.control.height() / 2)) <= 1, (tick.geometry(), a_box.geometry()))
joined = kit.Joined(QLineEdit(), QPushButton("Browse...")); one = kit.FormGrid(); pair = one.add("Folder", joined)
check("a box with a button beside it is one control: the label names the box", joined.box.accessibleName() == "Folder" and pair.label.buddy() is joined.box and joined.focusProxy() is joined.box)
words = kit.StatusText(); holder = QWidget(); QHBoxLayout(holder).addWidget(words); holder.show(); settle(); empty = words.isVisible()
words.setText("Scanning 10.0.0.0/24"); settle(); shown = words.isVisible(); words.setText(""); settle()
check("words about the work take no room while there are none", not empty and shown and not words.isVisible())
area.resize(300, 200); settle()                  # (well under the form's height with any font: 300 was not, with Windows' own)
check("narrow: one column, in order, and the page scrolls down, never sideways", host.y() < port.y() < proto.y() < user.y() < end.y()
      and area.horizontalScrollBar().maximum() == 0 and area.verticalScrollBar().maximum() > 0,
      (form.size(), form.minimumSizeHint(), area.horizontalScrollBar().maximum(), area.verticalScrollBar().maximum()))
check("the label names its box for a screen reader, the hint describes it", host.control.accessibleName() == "Host" and host.control.accessibleDescription() == "A name or an address"
      and host.label.buddy() is host.control)
host.set_error("Fill in a host")
check("an error takes the hint's place, in the FAIL colour", host.hint.text() == "Fill in a host" == host.control.accessibleDescription()
      and host.hint.palette().color(host.hint.foregroundRole()) == QColor(theme.current()["fail"]))
host.set_error("")
check("...and the hint comes back", host.hint.text() == "A name or an address" and host.hint.palette().color(host.hint.foregroundRole()) == QColor(theme.current()["muted"]))
proto.hide(); area.resize(1000, 400); settle()
check("a field that is hidden gives its place to the next", user.y() == host.y())
proto.show(); settle(); proto.control.hide(); settle()
check("...and hiding its box hides its label too", not proto.isVisible() and user.y() == host.y()); proto.control.show(); settle(); check("...until the box is shown again", proto.isVisible())

print("== the switch")
group = kit.SettingGroup("Checks"); sw = kit.Switch(); said = []
row1 = group.add("Run on a schedule", sw, "While Toner is open"); pick = QComboBox(); pick.addItem("Every 5 minutes"); pick.setMinimumWidth(180)
row2 = group.add("How often", pick)
sw.toggled.connect(said.append); group.resize(700, 160); group.show(); settle()
check("it is a check box to the code that saves settings", isinstance(sw, QCheckBox) and not sw.isChecked())
QTest.mouseClick(sw, Qt.MouseButton.LeftButton, pos=QPoint(20, 12))
check("a click turns it on", sw.isChecked() and said == [True] and sw.at == 1.0)
sw.setFocus(Qt.FocusReason.TabFocusReason); QTest.keyClick(sw, Qt.Key.Key_Space)
check("so does the space bar", not sw.isChecked() and said == [True, False] and sw.at == 0.0)
off = sw.grab().toImage(); sw.setChecked(True); settle(); on = sw.grab().toImage()
check("on and off look different", on != off)
sw.setEnabled(False); settle(); check("so does one that can't be used", sw.grab().toImage() != on); sw.setEnabled(True)
motion.force("Subtle"); sw.setChecked(False)
check("with motion on it slides", 0.0 < sw.at <= 1.0); QTest.qWait(250)
check("...and lands", sw.at == 0.0, sw.at); motion.force(None)
check("the setting's name and note are the switch's", sw.accessibleName() == "Run on a schedule" and sw.accessibleDescription() == "While Toner is open")
check("the control is on the right of its row", pick.x() > row2.title.geometry().right() and pick.geometry().right() == row2.width() - SPACE["card"] - 1, pick.geometry())
group.resize(320, 260); settle()
check("...and under the words when the row is narrow", pick.y() > row2.title.y() and pick.x() == SPACE["card"], pick.geometry())
check("but a switch stays beside them", sw.x() > row1.title.x() + 100)

print("== a message on the page")
page = kit.PageFrame("Results", "3 devices"); listing = QListWidget(); page.body.addWidget(listing, 1); page.resize(800, 500); page.show(); settle()
top = listing.y()
check("a page has its margin, and no empty rows for a bar or a message it doesn't have", listing.x() == SPACE["page"] and not page.message.isVisible() and page._bar is None)
tried, gone = [], []
page.message.closed.connect(lambda: gone.append(1))
page.message.say("fail", "No answer from 10.0.0.1.", [("Try again", lambda: tried.append(1))]); settle()
check("the message shows above the content and moves it down", page.message.isVisible() and listing.y() > top and page.message.geometry().bottom() < listing.y())
page.message.buttons[0].click()
check("its button does its job", tried == [1])
page.message.say("info", "x"); settle()
check("a new message takes the old one's buttons away", not page.message.buttons and page.message.property("kind") == "info")
page.message.close_btn.click(); settle()
check("dismissing it gives the room back", not page.message.isVisible() and listing.y() == top and gone == [1])
page.bar.add(QPushButton("Run checks"), main=True); settle()
check("the command bar comes between the title and the content", page.header.y() < page.bar.y() < listing.y())
for name in ("Light", "Dark"):
    for contrast in ("Normal", "More", "Most"):
        t = theme.tokens({"theme": name, "contrast": contrast, "motion": "Off"})
        low = min(themes.contrast(t["text"], t[k + "_soft"]) for k in ("info", "ok", "warn", "fail"))
        check(f"{name}, contrast {contrast}: the words read on every message's colour (7:1)", low >= 7, round(low, 2))

print("== waiting")
load = kit.LoadingRows(listing); load.start(); settle()
check("placeholder rows don't flash for a list that fills at once", not load.isVisible())
load.stop(); QTest.qWait(load.WAIT_MS + 80); check("...not even later", not load.isVisible())
load.start(); QTest.qWait(load.WAIT_MS + 80)
check("a slow one shows them over the whole list", load.isVisible() and load.geometry() == listing.viewport().rect())
listing.resize(500, 200); settle(); check("and they follow its size", load.size() == listing.viewport().size())
load.stop(); check("they go when it has filled", not load.isVisible())
motion.force("Subtle"); spin = kit.Spinner(); spin.show(); settle(); was = spin.turn.isActive(); spin.hide()
check("the spinner turns only while it shows", was and not spin.turn.isActive()); motion.force("Off"); spin.show(); check("and stands still with motion off", not spin.turn.isActive()); motion.force(None)

print("== the toast")
t = toast(page, "Changed 3 devices."); settle()
check("it is wide enough for its words on one line", t.height() < 80 and t.width() < 400, t.size())
img = t.grab().toImage()
check("a card in the theme's own colours", img.pixelColor(img.width() - 24, img.height() // 2).name() == theme.current()["surface"].lower(), img.pixelColor(img.width() - 24, img.height() // 2).name())
theme.apply(app, "Dark"); settle(); img = t.grab().toImage()
check("...also after a change to dark", img.pixelColor(img.width() - 24, img.height() // 2).name() == theme.current()["surface"].lower())

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
