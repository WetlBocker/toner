"""One frame for every dialog and message box, put on as each first shows: the page's margins, room between the content and its buttons,
labels in line with their boxes, and Toner's own marks in message boxes. A dialog that lays itself out (the sign-in card, the command
palette, a device's window) says so with setProperty("ownFrame", True)."""
from PySide6.QtCore import QEvent, QObject, Qt, QTimer
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QBoxLayout, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QLabel, QLayout,
                               QMessageBox, QPlainTextEdit, QPushButton, QTextEdit, QTreeView, QVBoxLayout)
from shiboken6 import Shiboken
from ui import icons, status as st, theme
from ui.theme import SPACE

LEAST = 400                         # no dialog is narrower: its title and its boxes can be read
MARKS = {QMessageBox.Icon.Information: ("about", None), QMessageBox.Icon.Question: ("about", None),
         QMessageBox.Icon.Warning: ("warn-fill", "WARN"), QMessageBox.Icon.Critical: ("fail-fill", "FAIL")}


def _forms(lay):
    """Every form in the layout, however deep."""
    if isinstance(lay, QFormLayout):
        yield lay
    for i in range(lay.count()):
        it = lay.itemAt(i)
        inner = it.layout() if it is not None else None
        if inner is None and it is not None and it.widget() is not None and not it.widget().property("ownFrame"):
            inner = it.widget().layout() if type(it.widget()).__name__ in ("QWidget", "QFrame", "QStackedWidget") else None
        if isinstance(inner, QLayout):
            yield from _forms(inner)


def _is_buttons(item):
    if item is None:
        return False
    if isinstance(item.widget(), QDialogButtonBox):
        return True
    row = item.layout()
    return isinstance(row, QBoxLayout) and any(isinstance(row.itemAt(i).widget(), QPushButton) for i in range(row.count()))


def frame(dialog):
    """The shared frame on one dialog, as it is about to show."""
    lay = dialog.layout()
    if lay is None:
        return
    m, forms = lay.contentsMargins(), [] if isinstance(dialog, QMessageBox) else list(_forms(lay))
    wider = 2 * SPACE["page"] - m.left() - m.right() + (SPACE["gap"] - max(0, forms[0].horizontalSpacing()) if forms else 0)
    taller = 2 * SPACE["gap"] - m.top() - m.bottom() + SPACE["control"]
    lay.setContentsMargins(SPACE["page"], SPACE["gap"], SPACE["page"], SPACE["gap"])
    if isinstance(dialog, QMessageBox):
        return
    if isinstance(lay, QBoxLayout) and lay.count() > 1 and lay.spacing() < SPACE["gap"]:
        last = lay.itemAt(lay.count() - 1)
        if _is_buttons(last):                                       # the buttons stand apart from what they answer
            box = last.widget() or last.layout()
            m = box.contentsMargins()
            box.setContentsMargins(m.left(), max(m.top(), SPACE["control"]), m.right(), m.bottom())
    for form in forms:
        form.setHorizontalSpacing(SPACE["gap"])
        form.setVerticalSpacing(SPACE["control"])
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    if dialog.minimumWidth() < dialog.maximumWidth():               # the room the frame takes is added, not taken from the content
        if dialog.minimumWidth():
            dialog.setMinimumWidth(dialog.minimumWidth() + max(0, wider))
        if dialog.testAttribute(Qt.WidgetAttribute.WA_Resized):
            dialog.resize(dialog.width() + max(0, wider), dialog.height() + max(0, taller))
    if isinstance(lay, QVBoxLayout) and dialog.minimumWidth() < LEAST < dialog.maximumWidth():
        lay.addStrut(LEAST - 2 * SPACE["page"])                      # (a minimum set on the dialog would replace what its content needs)


def mark(box):
    """A message box with Toner's mark for what it says, in place of the system's picture."""
    name, status = MARKS.get(box.icon(), (None, None))
    if name:
        t = theme.now()
        shown = box.findChild(QLabel, "qt_msgboxex_icon_label")           # (its picture only: the box still knows its kind, and so does Windows)
        if shown is not None:
            shown.setPixmap(icons.icon(name, st.ink(status) if status else t["accent_ink"]).pixmap(32, 32))


def focus(dialog):
    """A dialog that opens on a list or on text to read starts at its main button, so Enter answers it and no ring is drawn round the list."""
    here = dialog.focusWidget()
    if isinstance(here, QAbstractItemView) or isinstance(here, (QPlainTextEdit, QTextEdit)) and here.isReadOnly():
        main = next((b for b in dialog.findChildren(QPushButton) if b.isDefault() and b.isEnabled() and b.isVisibleTo(dialog)), None)
        if main is not None:
            main.setFocus(Qt.FocusReason.OtherFocusReason)


class _Everywhere(QObject):
    WATCHED = (QEvent.Type.Polish, QEvent.Type.Show, QEvent.Type.WindowActivate)

    def eventFilter(self, o, e):
        t = e.type()
        if t not in self.WATCHED or not isinstance(o, QDialog) or isinstance(o, QFileDialog) or o.property("ownFrame"):
            return False
        if t == QEvent.Type.Show:
            o.setProperty("opening", True)
            for tree in o.findChildren(QTreeView):              # rows measured before the look was on them were as tall as their words
                tree.scheduleDelayedItemsLayout()
        elif t == QEvent.Type.WindowActivate:
            if o.property("opening"):                           # (Qt picks where a dialog starts just after this, once per opening)
                o.setProperty("opening", False)
                QTimer.singleShot(0, lambda: Shiboken.isValid(o) and focus(o))
        elif not o.property("framed"):
            o.setProperty("framed", True)
            frame(o)
            if isinstance(o, QMessageBox):
                mark(o)
        return False


def install_everywhere(app: QApplication):
    app._dialogframe = _Everywhere(app)
    app.installEventFilter(app._dialogframe)
