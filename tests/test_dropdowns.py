"""Drop-down lists: the open list shows every row it has room for, also when the box was clicked and so has the focus ring."""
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
    for rows, typed in ((1, False), (2, False), (7, False), (3, True)):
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
    win.close()

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
