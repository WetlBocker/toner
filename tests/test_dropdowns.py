"""Drop-down lists: up to ten rows are shown whole, also when the box was clicked and so has the focus ring; more than ten scroll."""
# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys
if sys.platform == "win32":                              # (off screen, Qt for Windows finds no fonts by itself)
    os.environ.setdefault("QT_QPA_FONTDIR", os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QComboBox, QLineEdit, QVBoxLayout, QWidget
app = QApplication([])
from ui import theme
from ui.widgets import MenuPlacer
placer = MenuPlacer(app); app.installEventFilter(placer)       # as app.py does

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)


def opened(box):
    """(the height the list shows, the height its rows take, whether it scrolls)"""
    box.showPopup(); app.processEvents()
    v, m = box.view(), box.model()
    got = (v.viewport().height(), sum(v.visualRect(m.index(i, 0)).height() for i in range(box.count())), v.verticalScrollBar().maximum() > 0)
    box.hidePopup(); app.processEvents()
    return got


for look, points in (("Light", 0), ("Dark", 0), ("Dark", 8), ("Dark", 12), ("Light", 16), ("Dark", 20)):
    theme.apply(app, {"theme": look}, points)
    print(f"== {look}, text size {points or 'default'}")
    win = QWidget(); win.resize(400, 400)
    lay = QVBoxLayout(win); lay.setAlignment(Qt.AlignmentFlag.AlignTop)
    other = QLineEdit(); lay.addWidget(other)
    boxes = []
    for rows, typed in ((1, False), (2, False), (10, False), (3, True)):
        box = QComboBox(); box.setEditable(typed)
        box.addItems(["The one before"] + [f"2026-12-24 16:{i:02d}" for i in range(1, rows)])
        lay.addWidget(box); boxes.append((rows, typed, box))
    win.show(); app.processEvents()
    for rows, typed, box in boxes:
        name = f"{rows} row{'s' if rows > 1 else ''}{', a box to type in' if typed else ''}"
        other.setFocus(); app.processEvents()
        size = box.height(), box.sizeHint().height()
        shown, needs, scrolls = opened(box)
        check(f"{name}: whole when the box has no focus", shown >= needs and not scrolls, (shown, needs, scrolls))
        box.setFocus(Qt.FocusReason.MouseFocusReason); app.processEvents()
        check(f"{name}: (the box has the focus)", box.hasFocus())
        shown, needs, scrolls = opened(box)
        check(f"{name}: whole when the box was clicked", shown >= needs and not scrolls, (shown, needs, scrolls))
        check(f"{name}: the ring does not change the box's size", (box.height(), box.sizeHint().height()) == size, (size, box.height(), box.sizeHint().height()))
    for rows, typed in ((11, False), (40, False), (40, True)):
        box = QComboBox(); box.setEditable(typed)
        box.addItems([f"2026-12-24 16:{i:02d}" for i in range(rows)]); box.setCurrentIndex(rows - 1)
        lay.addWidget(box); app.processEvents()
        box.setFocus(Qt.FocusReason.MouseFocusReason); app.processEvents()
        box.showPopup(); app.processEvents()
        v, m, bar = box.view(), box.model(), box.view().verticalScrollBar()
        row = v.visualRect(m.index(rows - 1, 0))
        room = app.primaryScreen().availableGeometry().height() / 2 > 11 * row.height()       # (large text on this test's low screen has less)
        name = f"{rows} rows{', a box to type in' if typed else ''}"
        check(f"{name}: ten of them show, and a scroll bar", (v.viewport().height() == 10 * row.height() or not room) and bar.isVisible() and bar.maximum() >= rows - 10,
              (v.viewport().height(), row.height(), bar.isVisible(), bar.maximum()))
        check(f"{name}: it ends at a whole row", v.viewport().height() % row.height() == 0, (v.viewport().height(), row.height()))
        check(f"{name}: it opens at the choice made", v.viewport().rect().contains(row), (v.viewport().rect(), row))
        check(f"{name}: under the box, which stays in sight", v.window().y() >= box.mapToGlobal(box.rect().bottomLeft()).y(), (v.window().y(), box.mapToGlobal(box.rect().bottomLeft()).y()))
        box.hidePopup(); app.processEvents()
        lay.removeWidget(box); box.deleteLater()
    for rows in (2, 30):                                 # a narrow box with a long name in it
        box = QComboBox(); box.setFixedWidth(120)
        box.addItems(["(none)"] + [f"core-switch-{i:02d}.example.com" for i in range(1, rows)])
        lay.addWidget(box); app.processEvents()
        box.showPopup(); app.processEvents()
        v, screen = box.view(), app.primaryScreen().availableGeometry()
        check(f"{rows} rows in a narrow box: the longest line fits", v.viewport().width() >= v.sizeHintForColumn(0), (v.viewport().width(), v.sizeHintForColumn(0)))
        check(f"{rows} rows in a narrow box: the list is on the screen", screen.contains(v.window().geometry()), (screen, v.window().geometry()))
        box.hidePopup(); app.processEvents()
        lay.removeWidget(box); box.deleteLater()
    win.close()

print("== a box low on the screen, with no room for the whole list on either side")
screen = app.primaryScreen().availableGeometry()
for where in ("above", "below"):
    win = QWidget(); box = QComboBox(win); box.setGeometry(10, 10, 200, 40)
    box.addItems([f"row {i}" for i in range(20)]); box.setMaxVisibleItems(20)      # (more than half the screen holds, in any font)
    win.resize(240, 60); win.move(50, screen.center().y() + (10 if where == "above" else -70)); win.show(); app.processEvents()
    box.showPopup(); app.processEvents()
    v = box.view(); g, row = v.window().geometry(), v.sizeHintForRow(0); top = box.mapToGlobal(box.rect().topLeft()).y()
    check(f"{where}: it ends at a whole row and scrolls", 0 < v.viewport().height() < 20 * row and v.viewport().height() % row == 0 and v.verticalScrollBar().isVisible(), (v.viewport().height(), row))
    check(f"{where}: it touches the box and stays on the screen", screen.contains(g) and (abs(g.bottom() - top) <= 4 if where == "above" else abs(g.top() - top - box.height()) <= 4), (g, top))
    box.hidePopup(); win.close()

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
