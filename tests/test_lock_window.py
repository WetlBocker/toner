# Run directly (python tests/test_lock_window.py). A locked Toner's window is an ordinary window: with a dialog open when it locked (and
# its exec() waiting) it still minimises, moves and closes, the dialog is off the screen and comes back with what was typed, and closing
# from the lock ends every wait. Input: any mouse movement counts as use, shortcuts do nothing while locked, and the click that finds Toner
# idle for too long goes no further than the lock. On Windows it runs again with real windows, asking Windows itself, and with a file picker open.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_os.environ.setdefault("TONER_NO_WEBCHARTS", "1")
import os, subprocess, sys, time
from _leave import leave
CASES = [("offscreen", c) for c in ("dialog", "discard", "input")]
if sys.platform == "win32":
    CASES += [("windows", c) for c in ("dialog", "discard", "picker")]
if len(sys.argv) < 2:
    ok = bad = 0
    for platform, c in CASES:
        try:
            r = subprocess.run([sys.executable, "-u", os.path.abspath(__file__), c], capture_output=True, text=True, timeout=90,
                               env=dict(os.environ, QT_QPA_PLATFORM=platform))
            out = r.stdout + (f"  FAIL {platform} {c}: exit code {r.returncode} {r.stderr[-600:]}\n" if r.returncode else "")
        except subprocess.TimeoutExpired as e:
            so_far = e.stdout or ""                          # (text on Windows, bytes elsewhere)
            out = (so_far if isinstance(so_far, str) else so_far.decode("utf-8", "replace")) + f"  FAIL {platform} {c}: hung\n"
        print(out, end="")
        ok += out.count("  ok  "); bad += out.count("  FAIL") + (0 if "  ok  " in out or "  FAIL" in out else 1)
    print(f"\n{ok} passed, {bad} failed"); sys.exit(1 if bad else 0)
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "lw%d.db" % int(time.time() * 1000)); os.environ["APPDATA"] = SP
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u))
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from core import datakey, db, session
PW = "correct horse battery 42"
datakey.create("Admin", PW); db.init()
session.sign_out(); session.sign_in("admin", PW)
from PySide6.QtCore import QPoint, QTimer, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QLabel, QLineEdit, QPushButton
app = QApplication([])
import app as A
A.apply_look(app)
case, native = sys.argv[1], app.platformName() == "windows"
def check(name, cond, extra=""):
    print("  ok  " if cond else "  FAIL", f"{app.platformName()} {case}: {name}", "" if cond else extra, flush=True)
if native:
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    for f in (user32.IsWindowEnabled, user32.IsWindowVisible, user32.IsIconic):
        f.argtypes = [wintypes.HWND]
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    def title_bar(what):                                     # what a click on the title bar's button sends
        user32.PostMessageW(int(w.winId()), 0x0112, what, 0)     # WM_SYSCOMMAND

w = A.Main(); w.resize(1200, 760); w.show()
lock = w.lock_screen
form, ended = QDialog(w), []
form.setWindowTitle("Edit device"); form.resize(420, 220)
typed = QLineEdit(form)

def input_steps():
    """Keys and the mouse as the system sends them: to the window, not to a widget."""
    ctrl, win, pages = Qt.KeyboardModifier.ControlModifier, w.windowHandle(), w.tabs
    clicked, button = [], QPushButton("here", w.desk)
    button.setGeometry(500, 300, 90, 32); button.raise_(); button.show(); button.clicked.connect(lambda: clicked.append(1))
    at = button.mapTo(w, QPoint(20, 10))
    plain = QLabel("", w.desk); plain.setGeometry(620, 300, 200, 80); plain.raise_(); plain.show()      # asks for no mouse movement: only the window hears it
    over = plain.mapTo(w, QPoint(40, 40))
    w.activateWindow()
    yield 200
    QTest.mouseMove(win, over)
    yield 200
    lock.last = before = time.time() - 30
    QTest.mouseMove(win, over + QPoint(9, 5))
    yield 200
    check("the mouse moving anywhere over Toner counts as use", lock.last > before)
    QTest.keyClick(win, Qt.Key.Key_3, ctrl)
    yield 300
    check("set-up: a shortcut works while unlocked", pages.currentIndex() == 2, pages.currentIndex())
    QTest.mouseClick(win, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, at)
    yield 200
    check("set-up: so does the button", clicked == [1], clicked)
    session.lock()
    yield 300
    QTest.keyClick(win, Qt.Key.Key_1, ctrl); QTest.keyClick(win, Qt.Key.Key_K, ctrl)
    yield 300
    check("locked: the window's shortcuts do nothing", lock.locked and pages.currentIndex() == 2 and QApplication.activePopupWidget() is None,
          (pages.currentIndex(), QApplication.activePopupWidget()))
    QTest.keyClicks(lock.pw, "abc")
    check("...and the password can be typed", lock.pw.text() == "abc", lock.pw.text())
    session.unlock(PW)
    yield 300
    QTest.keyClick(win, Qt.Key.Key_1, ctrl)
    yield 300
    check("unlocked: they work again", pages.currentIndex() == 0, pages.currentIndex())
    db.set_setting("signin_idle_minutes", 5)
    lock.last = time.time() - 3600                               # the computer slept
    QTest.mouseClick(win, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, at)
    yield 300
    check("the click that finds it idle too long locks it, and goes no further", lock.locked and clicked == [1], (lock.locked, clicked))

def steps():
    """Each yield lets the event loop run that many milliseconds."""
    yield 500
    if case == "input":
        yield from input_steps()
        app.exit(0)
        return
    if case == "picker":
        QTimer.singleShot(0, lambda: ended.append(QFileDialog.getOpenFileName(w, "Open", SP)[0]))
        yield 3000
        check("set-up: Windows' file picker holds the window", not user32.IsWindowEnabled(int(w.winId())))
    else:
        QTimer.singleShot(0, lambda: ended.append(form.exec()))
        yield 500
        typed.setText("half typed")
        if native:
            check("set-up: an open dialog holds the window, as in any program", not user32.IsWindowEnabled(int(w.winId())))
    session.lock()
    yield 2000 if case == "picker" else 500
    check("the lock is up", lock.locked and lock.isVisible())
    check("no dialog holds Toner's window", QApplication.activeModalWidget() is None, QApplication.activeModalWidget())
    check("no other Toner window is on the screen", [x for x in QApplication.topLevelWidgets() if x.isVisible() and x is not w] == [])
    if native:
        check("Windows says its title bar works", bool(user32.IsWindowEnabled(int(w.winId()))))
        title_bar(0xF020)                                        # SC_MINIMIZE
        yield 500
        check("it minimises", bool(user32.IsIconic(int(w.winId()))))
        title_bar(0xF120)                                        # SC_RESTORE
        yield 500
        check("...and comes back, still locked", not user32.IsIconic(int(w.winId())) and lock.isVisible())
        if case != "picker":
            check("the dialog isn't on the screen", not user32.IsWindowVisible(int(form.winId())))
    w.move(60, 70)
    yield 200
    check("it moves", w.pos().toTuple() == (60, 70), w.pos())
    if case == "picker":
        check("the file picker was cancelled", ended == [""], ended)
    elif case == "dialog":
        check("nobody answered the dialog", ended == [], ended)
        session.unlock(PW)
        yield 500
        check("unlocked: the dialog is back with what was typed", form.isVisible() and QApplication.activeModalWidget() is form
              and typed.text() == "half typed")
        form.accept()
        yield 200
        check("...and its exec() ends with its answer", ended == [int(QDialog.DialogCode.Accepted)], ended)
    if case == "discard":
        title_bar(0xF060) if native else w.close()               # SC_CLOSE
        yield 500
        check("close: the lock says what is in the way, and offers to discard it", w.isVisible() and not lock.discard.isHidden()
              and lock.error.text() == "Unlock to close Toner: a dialog is still open.", lock.error.text())
        lock.discard.click()                                     # the last window: the app quits
        yield 5000
        check("Toner closed", False, "still running")
    app.exit(0)

going = steps()
def step():
    try:
        QTimer.singleShot(next(going), step)
    except StopIteration:
        pass
QTimer.singleShot(0, step)
app.exec()
if case == "discard":
    check("discarded: Toner closed, and the dialog's wait ended unanswered", not w.isVisible() and ended == [0], ended)
leave()
