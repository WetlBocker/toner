"""A dialog's exec() that goes on waiting while the lock has the dialog out of sight (ui/lockscreen.py).

Qt's own exec() ends, as if the person had cancelled, the moment its dialog is hidden. The lock hides every dialog, and the question
or the half-filled form must be there again after unlocking. So here a dialog put away with put_away() keeps its exec() waiting until
bring_back(). Everything else is as Qt has it: an answer, a hide() by its own code and the app quitting all end the wait.

The one-line questions (QMessageBox.question, QInputDialog.getText, ...) run Qt's exec() inside Qt, so they are made here too.
A file picker is the system's own window and keeps Qt's exec(): the lock cancels it."""
import types

from PySide6.QtCore import QEvent, QEventLoop, QObject, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QColorDialog, QDialog, QFileDialog, QInputDialog, QLineEdit, QMessageBox
from shiboken6 import Shiboken

_away = {}                                               # each window put away -> what listens for its answer
_qt_exec = QDialog.exec
_B, _I = QMessageBox.StandardButton, QMessageBox.Icon


def is_away(window):
    return window in _away


def put_away(window):
    """Hide it, to come back with bring_back() unless it is answered or closed meanwhile."""
    if window not in _away:
        _away[window] = answered = lambda *_: forget(window)
        if isinstance(window, QDialog):
            window.finished.connect(answered)
    window.hide()


def bring_back(window):
    if forget(window) and Shiboken.isValid(window):
        window.show()


def forget(window):
    """It won't come back by itself now. True when it was away."""
    answered = _away.pop(window, None)
    if answered is not None and Shiboken.isValid(window) and isinstance(window, QDialog):
        window.finished.disconnect(answered)
    return answered is not None


class _Hidden(QObject):
    """Ends the wait when the dialog is hidden by anything but the lock."""

    def __init__(self, loop):
        super().__init__()
        self.loop = loop

    def eventFilter(self, dialog, event):
        if event.type() == QEvent.Type.Hide and not event.spontaneous() and dialog not in _away:
            self.loop.quit()
        return False


def _exec(self):
    if isinstance(self, QFileDialog):
        return _qt_exec(self)
    loop, ended = QEventLoop(), []

    def end(*_):
        ended.append(True)
        loop.quit()
    hidden = _Hidden(loop)
    self.installEventFilter(hidden)
    self.finished.connect(end)
    self.destroyed.connect(end)
    delete, modal = (self.testAttribute(a) for a in (Qt.WidgetAttribute.WA_DeleteOnClose, Qt.WidgetAttribute.WA_ShowModal))
    self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, False)        # (not before its result has been read)
    self.setAttribute(Qt.WidgetAttribute.WA_ShowModal, True)
    self.setResult(0)
    self.show()
    if not ended:
        loop.exec(QEventLoop.ProcessEventsFlag.DialogExec)
    if not Shiboken.isValid(self):
        return 0
    self.removeEventFilter(hidden)
    self.finished.disconnect(end)
    self.destroyed.disconnect(end)
    self.setAttribute(Qt.WidgetAttribute.WA_ShowModal, modal)
    result = self.result()
    if delete:
        self.deleteLater()
    return result


def _box(icon, usual):
    def ask(parent, title, text, buttons=usual, defaultButton=_B.NoButton):
        box = QMessageBox(icon, title, text, buttons, parent)
        if defaultButton != _B.NoButton:
            box.setDefaultButton(defaultButton)
        box.exec()
        if not Shiboken.isValid(box):
            return _B.Cancel
        pressed = box.clickedButton()
        answer = box.standardButton(pressed) if pressed is not None else _B.Cancel     # (none: Toner quit with the question open)
        box.deleteLater()
        return answer
    return ask


def _value(dialog, value):
    """(what was entered, True), or (what Qt gives for a cancelled one, False)."""
    ok = dialog.exec() == QDialog.DialogCode.Accepted and Shiboken.isValid(dialog)
    out = value(dialog) if ok else None
    if Shiboken.isValid(dialog):
        dialog.deleteLater()
    return out, ok


def _get_text(parent, title, label, echo=QLineEdit.EchoMode.Normal, text=""):
    d = QInputDialog(parent)
    d.setWindowTitle(title)
    d.setLabelText(label)
    d.setTextValue(text)
    d.setTextEchoMode(echo)
    out, ok = _value(d, QInputDialog.textValue)
    return (out if ok else ""), ok


def _get_int(parent, title, label, value=0, minValue=-2147483647, maxValue=2147483647, step=1):
    d = QInputDialog(parent)
    d.setWindowTitle(title)
    d.setLabelText(label)
    d.setIntRange(minValue, maxValue)
    d.setIntValue(value)
    d.setIntStep(step)
    out, ok = _value(d, QInputDialog.intValue)
    return (out if ok else value), ok


def _get_color(initial=Qt.GlobalColor.white, parent=None, title=""):
    d = QColorDialog(QColor(initial), parent)
    if title:
        d.setWindowTitle(title)
    out, ok = _value(d, QColorDialog.selectedColor)
    return out if ok else QColor()


def install():
    """Put these in place of Qt's (safe to call again). One that something else has replaced already, as the tests do, is left."""
    QDialog.exec = _exec
    for cls, name, ours in ((QMessageBox, "question", _box(_I.Question, _B.Yes | _B.No)), (QMessageBox, "information", _box(_I.Information, _B.Ok)),
                            (QMessageBox, "warning", _box(_I.Warning, _B.Ok)), (QMessageBox, "critical", _box(_I.Critical, _B.Ok)),
                            (QInputDialog, "getText", _get_text), (QInputDialog, "getInt", _get_int), (QColorDialog, "getColor", _get_color)):
        if isinstance(getattr(cls, name), types.BuiltinFunctionType):
            setattr(cls, name, staticmethod(ours))
