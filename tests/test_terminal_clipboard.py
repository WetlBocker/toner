"""Copy and paste in the terminal: Ctrl+C and Ctrl+V, beside Ctrl+Shift+C and Ctrl+Shift+V, in SSH, Telnet and Serial sessions."""
# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
from _leave import leave
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = SP + (r"\tc%d.db").replace("\\", os.sep) % int(time.time()); os.environ["APPDATA"] = SP
from core import db
db.init()
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
app = QApplication([])
import ui.sessions as S

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

CTRL, SHIFT = Qt.KeyboardModifier.ControlModifier, Qt.KeyboardModifier.ShiftModifier
clip = QApplication.clipboard()

class Remote:
    """Stands in for the connected SSH, Telnet or Serial session: keeps what it is sent."""
    def __init__(self): self.sent = []
    def send(self, data): self.sent.append(data)
    def resize(self, *_): pass
    def close(self): pass

for kind in ("ssh", "telnet", "serial"):
    print("==", kind)
    pane = S.SessionPane({"kind": kind, "name": kind, "host": "192.0.2.1", "port": 22, "username": "u"})
    pane.resize(900, 500); pane.show(); app.processEvents()
    t = pane.term; t.reset(); t.feed(b"router# show version\r\nsecond line"); t.setFocus()
    pane.session, pane.up = Remote(), True
    sent = pane.session.sent

    clip.setText("before"); t.sel = None
    QTest.keyClick(t, Qt.Key.Key_C, CTRL)
    check("Ctrl+C with nothing selected interrupts the device, and leaves the clipboard alone", sent == [b"\x03"] and clip.text() == "before", (sent, clip.text()))
    sent.clear(); t.sel = ((0, 60), (0, 70))
    QTest.keyClick(t, Qt.Key.Key_C, CTRL)
    check("a selection of blank cells is nothing to copy: Ctrl+C interrupts", sent == [b"\x03"] and clip.text() == "before", (sent, clip.text()))

    sent.clear(); t.sel = ((0, 8), (0, 19))
    QTest.keyClick(t, Qt.Key.Key_C, CTRL)
    check("Ctrl+C with text selected copies it, and sends the device nothing", clip.text() == "show version" and sent == [], (sent, clip.text()))
    QTest.keyClick(t, Qt.Key.Key_C, CTRL)
    check("the copy drops the selection, so a second Ctrl+C interrupts", t.sel is None and sent == [b"\x03"], (t.sel, sent))

    sent.clear(); clip.setText("conf t\r\nhostname R2\n")
    QTest.keyClick(t, Qt.Key.Key_V, CTRL)
    check("Ctrl+V pastes the clipboard, once, with Enter for each line end", sent == [b"conf t\rhostname R2\r"], sent)
    sent.clear(); clip.clear()
    QTest.keyClick(t, Qt.Key.Key_V, CTRL)
    check("Ctrl+V with an empty clipboard sends nothing", sent == [], sent)

    clip.setText("before"); t.sel = ((0, 8), (0, 19))
    QTest.keyClick(t, Qt.Key.Key_C, CTRL | SHIFT)
    check("Ctrl+Shift+C still copies", clip.text() == "show version" and sent == [], (sent, clip.text()))
    t.sel = None
    QTest.keyClick(t, Qt.Key.Key_C, CTRL | SHIFT)
    check("Ctrl+Shift+C with nothing selected never interrupts", sent == [], sent)
    QTest.keyClick(t, Qt.Key.Key_V, CTRL | SHIFT)
    check("Ctrl+Shift+V still pastes", sent == [b"show version"], sent)
    sent.clear()
    QTest.keyClick(t, Qt.Key.Key_X, CTRL); QTest.keyClick(t, Qt.Key.Key_Z, CTRL)
    check("the other Ctrl keys still go to the device", sent == [b"\x18", b"\x1a"], sent)
    pane.up = False; pane.hide()

print(f"\n{ok} passed, {bad} failed")
leave(1 if bad else 0)
