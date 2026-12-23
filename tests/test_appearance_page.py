# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Settings > Appearance: the theme cards, the knobs, the preview, the unsaved mark and Cancel.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "appear%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingappear%d" % int(time.time()))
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
from PySide6.QtWidgets import QApplication, QMessageBox
from ui.widgets import widget_at
app = QApplication([])
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
import app as A
from ui import theme, themes
A.apply_look(app)
w = A.Main(); w.resize(1300, 860); w.show(); app.processEvents()
w.go("Settings"); w.settings.select_page("Appearance"); app.processEvents()
page = next(p for p in w.settings.pages if p.title == "Appearance")
shown = []
w.settings.look_preview.connect(lambda look: shown.append(dict(look)))
def settle():
    """Until the page's preview timer has fired (a slow machine's Windows timer can wait behind queued events), at most 10 s."""
    app.processEvents(); time.sleep(0.2)
    end = time.time() + 10
    while True:
        app.processEvents()
        if not page._debounce.isActive() or time.time() > end:
            break
        time.sleep(0.02)
    app.processEvents()

print("== the cards")
check("three cards: System, Light and Dark, System first and chosen", list(page.grid.cards) == ["System", "Light", "Dark"] and page.grid.cards["System"].isChecked())
check("every card says what it is and explains itself on hover", all(c.toolTip() == themes.note(n) and c.accessibleName().startswith(n) for n, c in page.grid.cards.items()))
check("a card is not a setting of its own (the page reports the theme itself)", all(c.property("notSetting") for c in page.grid.cards.values()) and page.describe_extra() == [("Theme", "System")])
labels = [x.text() for x in (widget_at(page.form, i, page.form.ItemRole.LabelRole) for i in range(page.form.rowCount())) if x and x.text()]
check("the page is Theme, Contrast, Text size, Motion, status colours and icons, and nothing of the old looks", labels == ["Theme", "Contrast", "Text size", "Motion", "Status colours", "One status", "Vendor icons folder"], labels)
card = page.grid.cards["Dark"]
QTest.mouseClick(card, Qt.MouseButton.LeftButton); settle()
check("clicking a card previews that theme, once", card.isChecked() and page.grid.current() == "Dark" and len(shown) == 1 and shown[-1]["theme"] == "Dark"
      and theme.current()["name"] == "Dark" and theme.current()["bg"] == themes.FIXED["Dark"]["bg"], (len(shown), theme.current().get("name")))
w.settings.check_dirty()
check("the page is marked unsaved, naming the theme", w.settings.unsaved_count() == 1 and ("Theme", "System", "Dark") in [r for t, rows in w.settings.pending_changes() if t == "Appearance" for r in rows],
      w.settings.pending_changes())
img = card.grab().toImage()
check("the chosen card wears the accent edge", any(img.pixelColor(x, y).name() == theme.current()["accent"] for y in range(0, 3) for x in range(20, 140)))
img = page.grid.cards["System"].grab().toImage()
check("System's picture is half light, half dark", img.pixelColor(75, 12).name() == themes.FIXED["Light"]["bg"] and img.pixelColor(100, 12).name() == themes.FIXED["Dark"]["bg"],
      (img.pixelColor(75, 12).name(), img.pixelColor(100, 12).name()))
w.relook()                                                     # the minute timer or a light/dark switch
check("an unsaved preview is kept when the window looks at Windows again", theme.current()["name"] == "Dark", theme.current()["name"])
card.setFocus(Qt.FocusReason.TabFocusReason); QTest.keyClick(card, Qt.Key.Key_Left); settle()
check("the arrow keys move the choice, and it previews", page.grid.current() == "Light" and shown[-1]["theme"] == "Light" and not theme.current()["dark"], page.grid.current())

print("== the knobs")
n = len(shown)
page.contrast.setCurrentText("Most"); page.motion.setCurrentText("Off"); settle()
check("a quick run through the boxes restyles the window once, with all of them", len(shown) == n + 1 and shown[-1]["contrast"] == "Most" and shown[-1]["motion"] == "Off", (len(shown) - n, shown[-1]))
check("...and the window has them", theme.current()["contrast"] == "Most" and theme.current()["motion"] == "Off")
w.settings.check_dirty()
names = [r[0] for t, rows in w.settings.pending_changes() if t == "Appearance" for r in rows]
check("each is listed for Save by its label", all(x in names for x in ("Theme", "Contrast", "Motion")), names)

print("== Cancel and Save")
w.settings.cancel(); settle()
check("Cancel puts everything back", theme.current()["name"] == "System" and theme.current()["contrast"] == "Normal" and page.grid.current() == "System" and page.contrast.currentText() == "Normal"
      and w.settings.unsaved_count() == 0, (theme.current().get("name"), theme.current().get("contrast")))
page.grid.set_current("Dark", emit=True); page.contrast.setCurrentText("More"); page.motion.setCurrentText("Lively"); settle()
w.settings.save(); settle()
check("Save keeps the theme and the knobs", db.get_setting("theme") == "Dark" and db.get_setting("contrast") == "More" and db.get_setting("motion") == "Lively"
      and theme.current()["name"] == "Dark" and theme.current()["motion"] == "Lively")
w.settings.reload(); settle()
check("...and the page shows them after a reload", page.grid.current() == "Dark" and page.contrast.currentText() == "More" and page.motion.currentText() == "Lively")
check("the three cards sit side by side", len({c.y() for c in page.grid.cards.values()}) == 1, page.grid.width())
page.grid.setParent(None); page.grid.resize(200, 500); page.grid.show(); app.processEvents()
page.grid.cards["System"].setFocus(); page.grid.cards["System"].click()
for want in ("Light", "Dark", "Dark"):
    QTest.keyClick(page.grid.cards[page.grid.current()], Qt.Key.Key_Right)
    check(f"in a narrow window, where the cards wrap, the right arrow still goes on ({want})", page.grid.current() == want, page.grid.current())

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
