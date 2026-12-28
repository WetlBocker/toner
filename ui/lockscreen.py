"""The lock (layout B of the sign-in mockups): while the session is locked Toner's window holds this page, which asks the signed-in
account's password again, in place of everything it held. It also runs the idle lock: no mouse or key input for Settings'
signin_idle_minutes locks.

Nothing is laid over anything. The window's own contents (app.Main.desk) are swapped for this page, and every other Toner window,
dialogs included, is hidden until unlock, as is one that opens meanwhile. So there is nothing underneath to see, click or type in,
and Toner's window is an ordinary one: it moves, resizes, minimises and closes. A hidden dialog's exec() goes on waiting and what
was typed in it is kept (ui/modals.py); only an open file picker, the system's own window, is cancelled.

Locking keeps the data key open (core/session.py), so scheduled checks and backups go on; only the windows are hidden.
An account with security keys touches one after its password or PIN (ui/keyask.py): the unlock runs on a Job meanwhile."""
import time

from PySide6.QtCore import QEvent, Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QLabel, QLineEdit, QVBoxLayout, QWidget
from shiboken6 import Shiboken

from core import datakey, db, dirpin, dirsignin, fidokey, pinslot, session
from ui import modals, theme, watch
from ui.keyask import KeyAsk
from ui.widgets import while_alive
from ui.signinwindow import (DAMAGED, DAMAGED_ERRORS, KEY_TEXT, KEY_TITLE, Job, Wait, card, centred, error_label, heading, link, primary,
                             say, show_name, words)

_now = time.time                                         # wall-clock: it keeps counting while the computer sleeps (the tests move it)
_INPUT = {QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress, QEvent.Type.MouseMove, QEvent.Type.Wheel, QEvent.Type.TouchBegin}
_HANDLE = (QEvent.Type.Show, QEvent.Type.WinIdChange)     # when a widget has its QWindow, or a new one
_NOT_WINDOWS = (Qt.WindowType.Popup, Qt.WindowType.ToolTip, Qt.WindowType.Desktop)    # menus, drop-downs and tips
LOCKED = "Toner is locked"
NOT_TOUCHED = "The key wasn't touched. Try again."


class LockScreen(QWidget):
    changed = Signal()                                   # the session changed (on any thread): followed on the window's thread

    def __init__(self, main, swap):
        """swap: the QStackedWidget that fills Toner's window; the page it shows now is what the lock takes the place of."""
        super().__init__()
        modals.install()
        self.main, self.swap, self.desk = main, swap, swap.currentWidget()
        swap.addWidget(self)
        self.setObjectName("lockScreen")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        frame, lay = card()
        self.avatar = QLabel()
        self.avatar.setFixedSize(44, 44)
        self.avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.avatar)
        lay.addSpacing(6)
        self.head = heading(LOCKED)
        lay.addWidget(self.head)
        self.reason = words()
        lay.addWidget(self.reason)
        self.who = words()
        lay.addSpacing(8)
        lay.addWidget(self.who)
        self.pw = QLineEdit()                            # the mockup: the account above, "Password" inside the box
        self.pw.setPlaceholderText("Password")
        self.pw.setAccessibleName("Password")
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.who.setBuddy(self.pw)
        lay.addSpacing(4)
        lay.addWidget(self.pw)
        self.error = error_label()
        self.unlock = primary("Unlock")
        self.other = link("Sign in as someone else")
        self.discard = link("Discard changes and close")     # shown with the "unlock to close" line when only unsaved changes block it
        self.discard.hide()
        self.again = primary("Sign in")                  # after the session, with the directory reachable: the full sign-in
        self.again.hide()
        lay.addWidget(self.error)
        lay.addSpacing(10)
        lay.addWidget(self.unlock)
        lay.addWidget(self.again)
        lay.addSpacing(6)
        lay.addWidget(self.other, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(self.discard, 0, Qt.AlignmentFlag.AlignLeft)
        self.discard.clicked.connect(lambda: self.main.discard_and_close())
        self.pw.returnPressed.connect(self.unlock.click)
        self.unlock.clicked.connect(self._unlock)
        self.other.clicked.connect(self._sign_out)
        self.again.clicked.connect(self._sign_out)
        self._locks = 0                                  # counts the locks: a probe's answer belongs to the lock that asked
        self._jobs = set()                               # the directory probes running off this thread
        self.wait = Wait(self.error, self.unlock)
        self.keyask, self._reason = KeyAsk(self), ("", "")
        self.keyask.touching.connect(self._touching)
        # shortcut: no key-PIN step here yet, so a key that asks for its PIN at unlock ends as not touched; upgrade with that step
        self.keyask.pin_wanted.connect(lambda: self.keyask.give_pin(None))
        centred(frame, QVBoxLayout(self))
        self.idle = QTimer(self)                         # checks now and then; input moves `last` (eventFilter)
        self.idle.setInterval(15000)
        self.idle.timeout.connect(self.check_idle)
        self.last = _now()
        self._idle_minutes = None                        # set when the idle lock is what locked
        self.away = []                                   # the windows the lock hid, in the order they come back
        self._had_focus = None                           # the box the person was in, which gets the focus back
        self.locked = False                              # the lock is up (Toner's window itself may be in the tray)
        self._passing = False                            # Sign in as someone else: Main's closing questions must show
        watch.add(self)
        for w in QApplication.topLevelWidgets():
            self._hear(w)
        self.changed.connect(self.follow)
        while_alive(self, session.on_change, session.off_change, lambda _state: self.changed.emit())
        self.follow()

    def eventFilter(self, obj, event):
        kind = event.type()
        if kind in _HANDLE and isinstance(obj, QWidget):
            self._hear(obj)
        if kind in _INPUT:
            now = _now()
            if now - self.last > 60 and session.state() == "open":
                self.check_idle()                        # waking from sleep: the idle timer may not have run yet
                if session.state() == "locked":
                    self.last = now
                    return True                          # the key or click that woke it doesn't reach the window underneath
            self.last = now
        if not self.locked or self._passing:
            return False
        if kind == QEvent.Type.ShortcutOverride:
            event.accept()                               # the key is no shortcut now (the window's own, Ctrl+K, Ctrl+1...): the lock has none
            return True
        if kind == QEvent.Type.Show and isinstance(obj, QWidget) and obj.isWindow() and obj is not self.main \
                and obj.windowType() not in _NOT_WINDOWS:
            obj.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)     # never drawn: this comes before it is on the screen
            QTimer.singleShot(0, obj, lambda: self._opened(obj))
        elif kind == QEvent.Type.WindowActivate and obj is self.main:
            QTimer.singleShot(0, self, self._focus)      # (Qt gives it to whatever hidden box asked for it last)
        elif kind == QEvent.Type.Close:
            modals.forget(obj)                           # closed by its own code while hidden: it doesn't come back
        return False

    def _hear(self, w):
        """The system hands a window's input to its QWindow first: the mouse moving over a part of the page that does not ask for it,
        which is use too, reaches nothing else."""
        handle = w.windowHandle()
        if handle is not None:
            handle.installEventFilter(self)              # (again does nothing more)

    def _focus(self):
        if self.locked and not self._passing:
            (self.pw if not self.pw.isHidden() and self.pw.isEnabled() else self).setFocus()

    # ---------------------------------------------------------------- following the session
    def follow(self):
        """Read the state (callbacks can arrive out of order): open puts the window's contents back and runs the idle timer; locked swaps them out."""
        state = session.state()
        if state == "open":
            self.last = _now()
            self.idle.start()
            if self.locked:
                self._swap_out()
        else:
            self.idle.stop()
        if state == "locked" and not self.locked:
            self.show_locked()
        elif state == "locked" and session.refused():
            self._arrange("refused")                     # the directory refused the account while the lock was up

    def check_idle(self):
        if session.state() != "open" or session.user() is None:
            return
        now = _now()
        if now < self.last:                              # the clock went back: count from now
            self.last = now
            return
        minutes = int(db.get_setting("signin_idle_minutes") or 0)
        if minutes > 0 and now - self.last >= minutes * 60:      # (a jump forward, a sleep, counts as time without use)
            self._idle_minutes = minutes
            session.lock()

    def _reason_is(self, text, tip=""):
        """The line under the title: a sentence (it wraps), with the tip of a name cut short when it was put aside with one."""
        self.reason.setText(text)
        self.reason.setToolTip(tip)
        self.reason.setAccessibleName(tip)

    def show_locked(self):
        user = session.user() or ""
        self._locks += 1
        for w in (self.pw, self.unlock, self.other):
            w.setEnabled(True)
        minutes, self._idle_minutes = self._idle_minutes, None
        if minutes:
            self._reason_is(f"Locked after {minutes} minute{'' if minutes == 1 else 's'} without use.")
        else:                                            # a very long name has nowhere to wrap: cut in the middle, whole in the tip,
            show_name(self.reason, f"Locked by {user}.")  # as the name under it is
        directory_user = session.kind() == "directory"
        show_name(self.who, user if directory_user else f"{user}, local account")
        self.avatar.setText("".join(w[0] for w in user.split()[:2]).upper())
        t = theme.current()
        self.setStyleSheet(f"QWidget#lockScreen {{ background: {t.get('bg', '#081420')}; }}")
        self.avatar.setStyleSheet(f"background: {t.get('surface2', '#12283d')}; border: 1px solid {t.get('edge', '#3d5a76')}; "
                                  f"border-radius: 22px; color: {t.get('accent_ink', '#22d3ee')}; font-weight: 600;")
        say(self.error, "")
        self.discard.hide()
        self.pw.setText("")
        self._arrange("refused" if session.refused() else "directory" if directory_user else "local")
        self.locked = True
        self._swap_in()

    def _arrange(self, mode):
        """What the screen shows: "local" (password), "directory" (PIN), "again" (the session is over and the directory is
        reachable: sign in in full) or "refused" (only the sentence and the way out)."""
        full = mode in ("local", "directory")
        self.head.setText(LOCKED)                        # (not "Touch your security key" left from a wait this ends)
        label = "PIN" if mode == "directory" else "Password"
        self.pw.setPlaceholderText(label)
        self.pw.setAccessibleName(label)
        self.wait.error = pinslot.PinLocked if mode == "directory" else datakey.Throttled
        for w in (self.avatar, self.head, self.who, self.pw, self.unlock):
            w.setVisible(full)
        self.again.setVisible(mode == "again")
        self.other.setVisible(mode != "again")
        if not full:
            self.discard.hide()
            self.wait.timer.stop()                       # (a PIN countdown doesn't go on over these screens)
            say(self.error, "")
            self.pw.setText("")
            self._reason_is(dirsignin.refused_text() if mode == "refused" else "Please sign in again.")

    # ---------------------------------------------------------------- the swap
    def _swap_in(self):
        """This page in place of the window's contents, and every other Toner window hidden."""
        while (menu := QApplication.activePopupWidget()) is not None and menu.close():
            pass
        in_use = QApplication.activeWindow() is not None
        self._had_focus = self.main.focusWidget()
        self.swap.setCurrentWidget(self)
        dialogs = []                                     # the modal ones, newest first: they come back oldest first, after the others
        while (d := QApplication.activeModalWidget()) is not None and d not in dialogs:
            dialogs.append(d)
            self._put_away(d)
        for w in QApplication.topLevelWidgets():
            if w is not self.main and w not in dialogs and w.isVisible() and w.windowType() not in _NOT_WINDOWS:
                self._put_away(w)
        self.away.sort(key=lambda w: dialogs[::-1].index(w) if w in dialogs else -1)
        if in_use:                                       # (Toner in the background stays there)
            self.main.activateWindow()
        self._focus()

    def _opened(self, w):
        """A window that opened while locked: hidden before it was drawn, and there after unlocking."""
        opened = w.isVisible()                           # (closed again at once: nothing to hide)
        if opened:
            self._put_away(w)
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, False)
        if opened and (not self.locked or self._passing):         # unlocked in the meantime
            self.away.remove(w)
            modals.bring_back(w)
        elif opened and isinstance(w, QDialog) and not self.main.isVisible():
            self.main.show_window()                      # scheduled work has a question (a proxy's code) and Toner is in the tray

    def _put_away(self, w):
        if isinstance(w, QFileDialog):
            w.reject()                                   # the system's own window: it can't be hidden and shown again
            return
        if not w.isModal() and not w.windowState():
            w.move(w.pos())                              # where the person put it (a dialog never moved by Toner would be centred again)
        if w not in self.away:
            self.away.append(w)
        modals.put_away(w)

    def waiting(self):
        """Is a dialog hidden here that still wants its answer?"""
        return any(modals.is_away(w) and Shiboken.isValid(w) and w.isModal() for w in self.away)

    def _swap_out(self):
        self.locked = False
        self.pw.setText("")
        say(self.error, "")
        self.discard.hide()
        self.swap.setCurrentWidget(self.desk)
        if self._had_focus is not None and Shiboken.isValid(self._had_focus):
            self._had_focus.setFocus()
        self._had_focus = None
        away, self.away = self.away, []
        for w in away:
            modals.bring_back(w)

    def ask_unlock(self, reason, pending=False):
        say(self.error, f"Unlock to close Toner: {reason}")
        self.discard.setVisible(pending)

    def release(self):
        """Toner is closing: nothing comes back, and what was behind the lock isn't shown on the way out."""
        self._end_jobs()
        self.idle.stop()
        self.locked = False

    def _unlock(self):
        pw = self.pw.text()
        self.pw.setText("")
        if session.kind() == "directory":
            return self._unlock_pin(pw)
        self._try(session.unlock, pw)

    def _unlock_pin(self, pin):
        """After the session a reachable directory means a full sign-in, so the PIN isn't tried (and not counted); the
        probe runs on a Job, with the field off meanwhile."""
        if not session.session_over():
            return self._try(session.unlock_pin, pin)
        name, turn = session.user(), self._locks

        def probe():
            """Fails closed: a changed directories list or a missing config counts as reachable, so the full sign-in (which
            pauses with its own words) decides."""
            rec = datakey.directory_account(name)
            dirs = datakey.read().get("directories") or []
            cfg = next((d for d in dirs if d.get("id") == (rec or {}).get("directory")), None)
            return cfg is None or dirpin.changed(dirs) or dirsignin.reachable(cfg)     # (SSO: the provider)

        def landed(job, up, _error):                     # (an error: no config to probe, so not reachable)
            job.wait()
            job.fn = None
            self._jobs.discard(job)
            if turn != self._locks or session.state() != "locked":
                return                                   # a later lock (or none) owns the screen now
            for w in (self.pw, self.unlock, self.other):
                w.setEnabled(True)
            if session.refused():
                self._arrange("refused")
            elif up is True:
                self._arrange("again")
            else:
                self._try(session.unlock_pin, pin)
        job = Job(probe)
        job.ask = None
        job.done.connect(landed, Qt.ConnectionType.QueuedConnection)
        for w in (self.pw, self.unlock, self.other):
            w.setEnabled(False)
        self._jobs.add(job)
        job.start()

    def _try(self, unlock, secret):
        """The unlock on a Job, the field off meanwhile: a keyed account's touch waits there (Sign in as someone else stays on)."""
        turn, ask = self._locks, self.keyask.arm()

        def landed(job, _r, e):
            job.wait()
            job.fn = None
            self._jobs.discard(job)
            if self.head.text() == KEY_TITLE:
                self.head.setText(LOCKED)
                self._reason_is(*self._reason)
            for w in (self.pw, self.unlock, self.other):
                w.setEnabled(True)
            if self.locked:
                self._focus()                            # (turning the field off moved the focus away)
            if e is None or turn != self._locks or session.state() != "locked":
                return                                   # open: follow() uncovers (changed); or signed out, or a later lock
            try:
                raise e
            except (datakey.Throttled, pinslot.PinLocked) as e:
                self.wait.start(e.seconds)
            except (datakey.WrongPassword, pinslot.WrongPin) as e:
                say(self.error, str(e))
            except session.Refused:
                self._arrange("refused")
            except RuntimeError:
                self.follow()                            # unlocked already (from elsewhere)
            except fidokey.NotTouched:
                say(self.error, NOT_TOUCHED)
            except fidokey.Failed as e:
                say(self.error, e.text)
            except DAMAGED_ERRORS:
                say(self.error, DAMAGED)
        job = Job(lambda: unlock(secret, present=self.keyask.present))
        job.ask = ask
        job.done.connect(landed, Qt.ConnectionType.QueuedConnection)
        for w in (self.pw, self.unlock, self.other):
            w.setEnabled(False)
        self._jobs.add(job)
        job.start()

    def _touching(self):
        """The password or PIN was right and the account has keys: say to touch one; the way out stays open meanwhile."""
        if not any(j.ask is not None and j.ask.asked and not j.ask.cancel.is_set() for j in self._jobs):
            return                                       # (a wait already cancelled)
        self._reason = (self.reason.text(), self.reason.toolTip())
        self.head.setText(KEY_TITLE)
        self._reason_is(KEY_TEXT)
        self.other.setEnabled(True)

    def _end_jobs(self):
        """Release a key's wait, then let every Job end (one must not outlive the window, as SignInWindow._stop)."""
        self.keyask.cancel()
        for j in list(self._jobs):
            j.wait()

    def _sign_out(self):
        """Sign in as someone else: Main's closing questions (unsaved settings, a running playbook) must be answerable, so they show
        over this page; if one is refused, the lock goes on."""
        self._end_jobs()
        self._passing = True
        self.pw.setText("")
        try:
            self.main.sign_out()
        finally:
            self._passing = False
