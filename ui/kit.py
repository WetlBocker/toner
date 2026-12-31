"""The parts every page is built from, so that a title, a row of buttons, a form or a message looks and works the same wherever it is:

    PageFrame      a page: title and status line, a message when there is one, the command bar, then the content
    CommandBar     one row of actions: the main button first, search and filters on the right
    FormGrid       fields in columns that line up, each with its label above it; Field is one of them
    SettingGroup   settings in one card: name and explanation on the left, the control on the right
    CardForm       a page of those, filled the way a QFormLayout is
    Switch         on or off, for a setting (a QCheckBox, so whatever works with one works with it)
    InlineMessage  a problem or a note that belongs to the page, shown on it instead of in a message box
    LoadingRows    placeholder rows over a list that is still filling; Spinner is the small ring for a short wait

Sizes and gaps come from theme.SPACE and colours from the theme, so nothing here sets its own. What the parts do is told by their
signals and by the widgets handed to them: no part knows about devices, checks or settings."""
from PySide6.QtCore import QEvent, QRect, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QAccessible, QAccessibleAnnouncementEvent, QColor, QFont, QFontMetrics, QLinearGradient, QPainter, QPen
from PySide6.QtWidgets import (QAbstractSpinBox, QBoxLayout, QCheckBox, QComboBox, QFormLayout, QFrame, QHBoxLayout, QLabel, QLayout, QLineEdit, QPushButton,
                               QSizePolicy, QToolButton, QVBoxLayout, QWidget)

from ui import icons, motion, status as st, theme
from ui.theme import SPACE
from ui.widgets import EmptyHint, FlowLayout, SectionHeader

WIDE = 16777215                                               # Qt's "no maximum"


def announce(widget, text, urgent=False):
    """Have a screen reader say `text`: for words that appear by themselves, where nothing takes the focus."""
    if text and QAccessible.isActive():
        event = QAccessibleAnnouncementEvent(widget, text)
        if urgent:
            event.setPoliteness(QAccessible.AnnouncementPoliteness.Assertive)
        QAccessible.updateAccessibility(event)


def heading(text):
    """The name of a part of a page."""
    lab = QLabel(text)
    lab.setProperty("heading", True)
    return lab


class StatusText(QLabel):
    """Words that come and go (what is being done, what went wrong). It takes no room while it has none."""

    def __init__(self, text=""):
        super().__init__(text)
        self.setProperty("muted", True)
        self.setWordWrap(True)

    def setText(self, text):
        super().setText(text)
        self._sync()

    def event(self, e):
        if e.type() == QEvent.Type.ParentChange:
            self._sync()
        return super().event(e)

    def _sync(self):
        if self.parentWidget() is not None:                # (without one, showing it would open a window)
            self.setVisible(bool(self.text()))


def when_empty(table, title, detail=""):
    """Say over an empty table what will be in it, or how to fill it. Returns the EmptyHint."""
    hint = EmptyHint(table, title, detail)

    def sync(*_):
        try:
            hint.setVisible(table.rowCount() == 0)
        except RuntimeError:                               # the window is closing and one of them is already gone
            pass
    for sig in (table.model().rowsInserted, table.model().rowsRemoved, table.model().modelReset):
        sig.connect(sync)
    sync()
    return hint


def main_button(button):
    """Mark a button as the page's main one. A page has one of these."""
    button.setProperty("primary", True)
    return button


# ---------- the command bar
class _BarLayout(FlowLayout):
    """The left items, then the right ones against the right edge. When they don't fit on one line the right ones go under the left ones."""

    def __init__(self):
        super().__init__(SPACE["control"], SPACE["control"])
        self.right = []

    def one_line(self):
        """The width everything needs to stand on one line."""
        shown = [it.sizeHint().width() for it in self._items if not it.isEmpty()]
        return sum(shown) + self._h * max(0, len(shown) - 1)

    def takeAt(self, i):
        item = super().takeAt(i)
        self.right = [it for it in self.right if it is not item]
        return item

    def _arrange(self, rect, test, items=None):
        shown = [it for it in self._items if not it.isEmpty()]
        right = [it for it in shown if it in self.right]
        left = [it for it in shown if it not in self.right]
        if not right or not left:
            return super()._arrange(rect, test, shown)
        need = sum(it.sizeHint().width() for it in shown) + self._h * (len(shown) - 1) + SPACE["gap"] - self._h
        if need > rect.width():
            top = super()._arrange(rect, test, left)
            return top + self._v + super()._arrange(rect.adjusted(0, top + self._v, 0, 0), test, right)
        height = max(it.sizeHint().height() for it in shown)
        if not test:
            spare = rect.width() - need
            grow = [it for it in right if self._grows(it)]
            x = rect.x()
            for it in left:
                x = self._put(it, x, rect.y(), it.sizeHint().width(), height)
            widths = {}
            for it in grow:                                   # a search box takes spare room, up to its own maximum
                widths[id(it)] = min(it.maximumSize().width(), it.sizeHint().width() + spare // len(grow))
            total = sum(widths.get(id(it), it.sizeHint().width()) for it in right) + self._h * (len(right) - 1)
            x = rect.right() + 1 - total
            for it in right:
                x = self._put(it, x, rect.y(), widths.get(id(it), it.sizeHint().width()), height)
        return height

    def _put(self, it, x, y, width, line):
        h = it.sizeHint().height()
        it.setGeometry(QRect(x, y + (line - h) // 2, width, h))
        return x + width + self._h


class CommandBar(QWidget):
    """bar.add(run, export) puts actions on the left, in order; bar.add_right(search, filter) the ones that narrow what is shown.
    The first button of the bar is its main one when it is handed over with main=True."""

    def __init__(self):
        super().__init__()
        self.lay = _BarLayout()
        self.setLayout(self.lay)
        policy = QSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)

    def add(self, *widgets, main=False):
        for n, w in enumerate(widgets):
            if main and n == 0:
                main_button(w)
            self.lay.addWidget(w)
        return self

    def insert_after(self, there, widget):
        self.lay.insertWidget(self.lay.indexOf(there) + 1, widget)

    def add_right(self, *widgets):
        for w in widgets:
            self.lay.addWidget(w)
            self.lay.right.append(self.lay.itemAt(self.lay.count() - 1))
        return self


class ViewTab(QPushButton):
    """One of a ViewSwitch's tabs. The chosen one's name is bold (theme.py), which Qt leaves out when it measures a button, so there is room
    for that from the start: the name is never cut off, and choosing a tab moves nothing."""

    def sizeHint(self):
        size = super().sizeHint()
        plain, bold = QFont(self.font()), QFont(self.font())
        plain.setWeight(QFont.Weight.Normal)
        bold.setWeight(QFont.Weight.DemiBold)
        wide = [QFontMetrics(f).size(Qt.TextFlag.TextShowMnemonic, self.text()).width() for f in (plain, bold)]
        return size + QSize(max(0, wide[1] - wide[0]), 0)


class ViewSwitch(QWidget):
    """Two or more views of one page, side by side as tabs: ViewSwitch(devices_tab, agents_tab), each a ViewTab."""

    def __init__(self, *buttons):
        super().__init__()
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        for b in buttons:
            b.setCheckable(True)
            b.setAutoExclusive(True)
            b.setProperty("view", True)
            row.addWidget(b)
        row.addStretch()


# ---------- windows of their own
def dialog_body(dialog, buttons=None, intro=""):
    """The frame every dialog shares: the page's margins, an optional line that says what it is for, the content, and its buttons at the
    end. Returns the layout the content goes in."""
    lay = QVBoxLayout(dialog)
    lay.setContentsMargins(SPACE["page"], SPACE["gap"], SPACE["page"], SPACE["gap"])
    lay.setSpacing(SPACE["gap"])
    if intro:
        words = QLabel(intro)
        words.setWordWrap(True)
        words.setProperty("muted", True)
        lay.addWidget(words)
    body = QVBoxLayout()
    body.setSpacing(SPACE["control"])
    lay.addLayout(body, 1)
    if buttons is not None:
        lay.addWidget(buttons)
    return body


def label_form(widget, top=SPACE["gap"]):
    """Labels beside their boxes, as dialogs have them, kept at the top of `widget` however tall it is. Returns the QFormLayout."""
    outer = QVBoxLayout(widget)
    outer.setContentsMargins(0, top, 0, 0)
    form = QFormLayout()
    outer.addLayout(form)                                  # (before it is filled: PySide would keep its items otherwise)
    outer.addStretch(1)
    form.setContentsMargins(0, 0, 0, 0)
    form.setHorizontalSpacing(SPACE["gap"])
    form.setVerticalSpacing(SPACE["control"])
    form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    return form


# ---------- forms
class _GridLayout(QLayout):
    """Equal columns, as many as fit at `column` px (up to `most`) and never wider than `widest` (0: no limit); each item spans some of
    them and starts at the top of its row."""

    def __init__(self, column, most, widest=0):
        super().__init__()
        self._items, self.spans, self.column, self.most, self.widest = [], [], column, most, widest
        self.setContentsMargins(0, 0, 0, 0)

    INLINE = -1                                              # a span: whatever is left of the row, if that is enough

    def addItem(self, item):
        self._items.append(item)
        self.spans.append(1)

    def count(self):
        return len(self._items)

    def itemAt(self, i):
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):
        if not 0 <= i < len(self._items):
            return None
        self.spans.pop(i)
        return self._items.pop(i)

    def expandingDirections(self):
        return Qt.Orientation.Horizontal

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._arrange(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._arrange(rect, False)

    def minimumSize(self):
        shown = [it.minimumSize() for it in self._items if not it.isEmpty()]
        m = self.contentsMargins()
        return QSize(max((s.width() for s in shown), default=0) + m.left() + m.right(), max((s.height() for s in shown), default=0) + m.top() + m.bottom())

    def sizeHint(self):
        m = self.contentsMargins()
        width = self.column * self.most + SPACE["gap"] * (self.most - 1) + m.left() + m.right()
        return QSize(width, self.heightForWidth(width))

    def columns(self, width):
        """How many columns fit in `width` px (without the margins)."""
        return max(1, min(self.most, (width + SPACE["gap"]) // (self.column + SPACE["gap"])))

    def _arrange(self, rect, test):
        m = self.contentsMargins()
        inner = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        return self._rows(inner, test) + m.top() + m.bottom()

    def _rows(self, rect, test):
        cols, gap = self.columns(rect.width()), SPACE["gap"]
        col_w = (rect.width() - gap * (cols - 1)) / cols
        if self.widest:
            col_w = min(col_w, max(self.widest, self.column))
        rows, row, used = [], [], 0
        for it, span in zip(self._items, self.spans):
            if it.isEmpty():
                continue
            span = cols if span == 0 else min(span, cols)
            if span == self.INLINE:                          # the form's buttons: beside the last fields when they fit there, else under them
                room = (cols - used) * (col_w + gap) - gap
                bar = it.widget()
                need = bar.lay.one_line() if isinstance(bar, CommandBar) else it.sizeHint().width()
                span = cols - used if used and need <= room else cols
            if used + span > cols:
                rows.append(row)
                row, used = [], 0
            row.append((it, used, span))
            used += span
        if row:
            rows.append(row)
        y = rect.y()
        for row in rows:
            sized = []
            for it, at, span in row:
                left, right = round(at * (col_w + gap)), round((at + span) * (col_w + gap) - gap)
                w = right - left
                sized.append((it, left, w, it.heightForWidth(w) if it.hasHeightForWidth() else it.sizeHint().height()))
            fields = [it.widget() for it, *_x in sized if isinstance(it.widget(), Field)]
            # a tick box or a button is level with the boxes beside it, not with their labels; without a box, with each other
            label = fields[0].label.sizeHint().height() + SPACE["half"] if fields else 0
            line = max(f.control.sizeHint().height() for f in fields) if fields else max(h for *_x, h in sized)
            placed = [(it, left, w, 0 if isinstance(it.widget(), Field) or len(sized) == 1 else label + max(0, (line - h) // 2), h)
                      for it, left, w, h in sized]
            if not test:
                for it, left, w, drop, h in placed:
                    it.setGeometry(QRect(rect.x() + left, y + drop, w, h))
            y += max(drop + h for *_x, drop, h in placed) + SPACE["row"]
        return y - SPACE["row"] - rect.y() if rows else 0


class Field(QWidget):
    """A label, its control under it and, when there is one, a hint or an error under that. `control` is the widget handed in."""

    def __init__(self, label, control, hint=""):
        super().__init__()
        self.control = control
        self.box = getattr(control, "box", control)          # (a Joined: the text box in it)
        control.setProperty("inForm", True)                  # its column says how wide it is (theme.py), whatever it holds
        self.label = QLabel(label)
        self.label.setBuddy(self.box)
        self.hint = QLabel()
        self.hint.setProperty("caption", True)
        self.hint.setWordWrap(True)
        self._hint, self._error = hint, ""
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(SPACE["half"])
        lay.addWidget(self.label)
        lay.addWidget(control)
        lay.addWidget(self.hint)
        control.installEventFilter(self)
        if control.isHidden():                               # never shown from here: without a parent yet, it would be a window of its own
            self.hide()
        if label and not self.box.accessibleName():
            self.box.setAccessibleName(label.replace("&", "").rstrip(": "))
        self._say()

    def eventFilter(self, obj, ev):
        """A control that is hidden takes its label with it."""
        if obj is self.control and ev.type() in (QEvent.Type.HideToParent, QEvent.Type.ShowToParent):
            self.setVisible(ev.type() == QEvent.Type.ShowToParent)
        return super().eventFilter(obj, ev)

    def set_hint(self, text):
        self._hint = text
        self._say()

    def set_error(self, text):
        """Say under the field what is wrong with it, in the FAIL colour with its icon; "" goes back to the hint."""
        changed, self._error = text != self._error, text
        self._say()
        if text and changed:
            announce(self, text, urgent=True)

    def error(self):
        return self._error

    def _say(self):
        text = self._error or self._hint
        self.hint.setText(text)
        self.hint.setVisible(bool(text))
        self.box.setAccessibleDescription(text)
        if bool(self.hint.property("error")) != bool(self._error):
            self.hint.setProperty("error", bool(self._error))
            self.hint.style().unpolish(self.hint)
            self.hint.style().polish(self.hint)


class Joined(QWidget):
    """A box and what belongs to it on one line, as one control: Joined(folder, browse, open)."""

    def __init__(self, box, *others):
        super().__init__()
        self.box = box
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(SPACE["control"])
        for w in (box, *others):
            whole = w is box or isinstance(w, QAbstractSpinBox)          # (a range, "from 1 to 9": two boxes of one width)
            lay.addWidget(w, int(whole))
            if whole:
                w.setProperty("inForm", True)
        self.setFocusProxy(box)


class FormGrid(QFrame):
    """form.add("Host", box) puts a field in the next free place; span=2 makes it two columns wide, span=0 the whole row. The columns
    are equal and as many as fit, so labels and boxes line up at any window width. form.actions(run, stop) ends the form: beside the
    last fields when they fit there, else under them. card=True puts the form on a card. In a very wide window the columns stop
    growing at `widest`, so a port number does not get a box half a page long."""
    WIDEST = 320

    def __init__(self, column=220, most=4, card=False, widest=WIDEST):
        super().__init__()
        self.lay = _GridLayout(column, most, widest)
        if card:
            self.setProperty("card", True)
            self.lay.setContentsMargins(SPACE["card"], SPACE["row"], SPACE["card"], SPACE["card"])
        self.setLayout(self.lay)
        policy = QSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)

    def add(self, label, control, hint="", span=1):
        field = Field(label, control, hint)
        self.add_widget(field, span)
        return field

    def add_widget(self, widget, span=0):
        """Anything that is not a labelled field: a row of tick boxes, a note."""
        self.lay.addWidget(widget)
        self.lay.spans[-1] = span
        return widget

    def actions(self, main, *others):
        """The buttons at the end of the form, the main one first."""
        bar = CommandBar().add(main, *others, main=True)
        return self.add_widget(bar, _GridLayout.INLINE)


# ---------- settings
class Switch(QCheckBox):
    """A setting that is on or off. It is a QCheckBox drawn as Windows 11's switch: isChecked, toggled and the keyboard are the same.
    In a SettingRow it is bare: its words are the row's title, so it does not draw them itself."""
    TRACK = QSize(40, 20)
    renamed = Signal(str)

    def __init__(self, text=""):
        super().__init__(text)
        self.bare = False
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.at, self._move = float(self.isChecked()), None
        self.toggled.connect(self._slide)

    def setText(self, text):
        super().setText(text)
        self.renamed.emit(text)

    def words(self):
        return "" if self.bare else self.text()

    def _slide(self, on):
        motion.stop(self._move)
        start, end = self.at, float(on)
        if not self.isVisible():
            self.at = end
            return
        self._move = motion.animate(self, 120, lambda v: self._on_slide(start + (end - start) * v))

    def _on_slide(self, v):
        self.at = float(v)
        self.update()

    def sizeHint(self):
        text = self.fontMetrics().horizontalAdvance(self.words()) + SPACE["control"] if self.words() else 0
        return QSize(self.TRACK.width() + 4 + text, max(self.TRACK.height() + 4, self.fontMetrics().height()))

    def minimumSizeHint(self):
        return self.sizeHint()

    def hitButton(self, pos):
        return self.rect().contains(pos)

    def paintEvent(self, _e):
        t = theme.now()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.TRACK.width(), self.TRACK.height()
        rtl = self.layoutDirection() == Qt.LayoutDirection.RightToLeft
        x = self.width() - w - 2 if rtl else 2
        track = QRectF(x, (self.height() - h) / 2, w, h)
        on, able, hot = self.isChecked(), self.isEnabled(), self.underMouse() and self.isEnabled()
        if on:
            fill = t["accent_hover"] if hot else t["accent"]
            edge, knob = fill, t["accent_text"]
        else:
            fill, edge, knob = t["hover"] if hot else t["input"], t["edge"], t["muted"]
        if not able:
            fill, edge, knob = (t["scroll"], t["scroll"], t["surface"]) if on else (t["bg"], t["scroll"], t["scroll"])
        p.setPen(QPen(QColor(edge), 1))
        p.setBrush(QColor(fill))
        p.drawRoundedRect(track.adjusted(0.5, 0.5, -0.5, -0.5), h / 2 - 0.5, h / 2 - 0.5)
        r = 7 if hot else 6
        at = 1 - self.at if rtl else self.at
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(knob))
        cx = track.x() + h / 2 + at * (w - h)
        p.drawEllipse(QRectF(cx - r, track.center().y() - r, 2 * r, 2 * r))
        if self.property("kbfocus"):
            p.setPen(QPen(QColor(t["ring"]), 2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(track.adjusted(-1, -1, 1, 1), h / 2 + 1, h / 2 + 1)
        if self.words():
            p.setPen(QColor(t["text"] if able else t["muted"]))
            gap = w + 4 + SPACE["control"]
            box = self.rect().adjusted(0, 0, -gap, 0) if rtl else self.rect().adjusted(gap, 0, 0, 0)
            p.drawText(box, int(Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignRight if rtl else Qt.AlignmentFlag.AlignLeft) | Qt.TextFlag.TextShowMnemonic), self.text())


def _takes_text(control):
    """Whether a control has a box to type in, which wants more room than a drop-down."""
    boxes = [control] if isinstance(control, QLineEdit) else control.findChildren(QLineEdit)
    return any(not isinstance(b.parentWidget(), (QAbstractSpinBox, QComboBox)) for b in boxes)


class SettingRow(QWidget):
    """One setting: its name, what it does in a line under the name, and its control on the right (under them when the row is narrow, or
    always with wide=True: a table, a list, a row of cards). It hides with its control, and is dimmed while the control is off."""
    NARROW = 520
    BOX = 140                                                # drop-downs and number boxes under each other start at one width
    TEXT_BOX = 420                                           # the most a box to type in takes of a wide row

    def __init__(self, title, control=None, note="", wide=False):
        super().__init__()
        wide = wide or isinstance(control, QLabel)            # (words want the whole line)
        self.control, self.wide = control, wide
        self.title = QLabel(title)
        self.title.setWordWrap(True)
        self.note = QLabel(note)
        self.note.setProperty("caption", True)
        self.note.setWordWrap(True)
        for lab, words in ((self.title, title), (self.note, note)):
            if not words:                                     # (never shown from here: without a parent yet, it would open as a window)
                lab.hide()
        self.lay = QBoxLayout(QBoxLayout.Direction.LeftToRight, self)
        self.lay.setContentsMargins(SPACE["card"], SPACE["control"], SPACE["card"], SPACE["control"])
        self.lay.setSpacing(SPACE["gap"])
        self.words = QVBoxLayout()
        self.lay.addLayout(self.words, 1)                     # (before it is filled: nothing in it has to be moved)
        self.words.setSpacing(2)
        self.words.addStretch(1)
        self.words.addWidget(self.title)
        self.words.addWidget(self.note)
        self.words.addStretch(1)
        self.setMinimumHeight(48)
        if control is None:
            return
        self.typed = _takes_text(control)
        if isinstance(control, (QComboBox, QAbstractSpinBox)):
            control.setMinimumWidth(max(control.minimumWidth(), self.BOX))
        if self.typed and not wide:
            control.setMaximumWidth(self.TEXT_BOX)
        self.lay.addWidget(control, 1 if self.typed or wide else 0, Qt.AlignmentFlag(0) if self.typed or wide else Qt.AlignmentFlag.AlignVCenter)
        if wide:
            self.lay.setDirection(QBoxLayout.Direction.TopToBottom)
            self.lay.setSpacing(SPACE["control"])
        if isinstance(control, Switch):
            control.bare = True
            control.renamed.connect(self.title.setText)
        self.title.setBuddy(control)
        for w in [control] + [c for kind in (QLineEdit, QComboBox, QAbstractSpinBox) for c in control.findChildren(kind)]:
            if not w.accessibleName():
                w.setAccessibleName(title)
        if note:
            control.setAccessibleDescription(note)
        control.installEventFilter(self)
        if control.isHidden():
            self.hide()
        self.title.setEnabled(control.isEnabled())

    def add_note(self, label):
        """Another line under the name, kept by the page because its words change."""
        label.setProperty("caption", True)
        label.setProperty("muted", None)
        label.setWordWrap(True)
        self.words.insertWidget(self.words.count() - 1, label)
        return label

    def set_note(self, text):
        self.note.setText(text)
        self.note.setVisible(bool(text))
        if self.control is not None:
            self.control.setAccessibleDescription(text)

    def eventFilter(self, obj, ev):
        if obj is self.control:
            if ev.type() in (QEvent.Type.HideToParent, QEvent.Type.ShowToParent):
                self.setVisible(ev.type() == QEvent.Type.ShowToParent)
            elif ev.type() == QEvent.Type.EnabledChange:
                self.title.setEnabled(obj.isEnabled())
        return super().eventFilter(obj, ev)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if self.wide or self.control is None:
            return
        narrow = self.width() < self.NARROW and (self.typed or self.control.width() > self.width() * 0.4)
        way = QBoxLayout.Direction.TopToBottom if narrow else QBoxLayout.Direction.LeftToRight
        if self.lay.direction() != way:
            self.lay.setDirection(way)
            self.lay.setSpacing(SPACE["control"] if narrow else SPACE["gap"])


class SettingGroup(QWidget):
    """A heading and a card with one row per setting, a line between them. It hides when none of its rows shows."""

    def __init__(self, heading="", note=""):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(SPACE["control"])
        self.heading = QLabel(heading)
        self.heading.setProperty("heading", True)
        self.note = QLabel(note)
        self.note.setProperty("caption", True)
        self.note.setWordWrap(True)
        for lab, words in ((self.heading, heading), (self.note, note)):
            if not words:
                lab.hide()
        self.card = QFrame()
        self.card.setProperty("card", True)
        self.rows = QVBoxLayout(self.card)
        self.rows.setContentsMargins(1, 1, 1, 1)
        self.rows.setSpacing(0)
        self.shown = []                                       # (the line above a row, the row)
        for w in (self.heading, self.note, self.card):
            lay.addWidget(w)

    def title(self):
        return self.heading.text()

    def add(self, title, control=None, note="", wide=False):
        return self.add_widget(SettingRow(title, control, note, wide))

    def add_widget(self, widget):
        """A row of its own making (a table, a picker): it keeps its own margins."""
        line = QFrame()
        line.setProperty("divider", True)
        line.setFixedHeight(1)
        self.rows.addWidget(line)
        self.rows.addWidget(widget)
        self.shown.append((line, widget))
        widget.installEventFilter(self)
        self._lines()
        return widget

    def eventFilter(self, obj, ev):
        if ev.type() in (QEvent.Type.HideToParent, QEvent.Type.ShowToParent):
            self._lines()
        return super().eventFilter(obj, ev)

    def _lines(self):
        """A line over every row that shows, but the first."""
        first = True
        for line, row in self.shown:
            line.setVisible(not first and not row.isHidden())
            first = first and row.isHidden()
        if self.parentWidget() is not None:
            self.setVisible(not first)


class _Column(QVBoxLayout):
    """The rows of a form that stops growing at `widest`. A wider parent asks how tall it is at the parent's own width, where fewer lines
    wrap than in the width the form gets, and then cuts off the last line; so the answer is for the width it gets."""

    def __init__(self, widget, widest):
        super().__init__(widget)
        self.widest = widest

    def heightForWidth(self, width):
        return super().heightForWidth(min(width, self.widest))

    def minimumHeightForWidth(self, width):
        return super().minimumHeightForWidth(min(width, self.widest))


class CardForm(QWidget):
    """A page of settings in cards, filled like a QFormLayout: section("Stored data") starts a card, addRow("Keep run history", box) adds
    a row to it. add() is addRow with the explanation under the name. A tick box or a Switch is named by its own words; a note without a
    name goes under the row before it. rowCount, itemAt, labelForField, getWidgetPosition, setRowVisible and isRowVisible answer as a
    QFormLayout's do."""
    ItemRole = QFormLayout.ItemRole
    WIDEST = 1000                                             # Windows' own Settings stops growing here

    class _Item:
        def __init__(self, widget):
            self._widget = widget

        def widget(self):
            return self._widget

        def layout(self):
            return None

    def __init__(self):
        super().__init__()
        self.lay = _Column(self, self.WIDEST)
        self.lay.setContentsMargins(0, 0, 0, 0)
        self.lay.setSpacing(SPACE["page"])
        self.setMaximumWidth(self.WIDEST)
        self.entries = []                                     # (its name's label or None, the widget, what shows and hides, across the row)
        self.group, self.last = None, None

    # ---- filling it
    def section(self, heading="", note=""):
        self.group, self.last = SettingGroup(heading, note), None
        self.lay.addWidget(self.group)
        return self.group

    def add(self, title, control=None, note="", wide=False):
        """One setting. note: words, or a label the page keeps because its words change."""
        self._wake()
        own = isinstance(control, QCheckBox) and not title
        if own:
            title = control.text()
        words = note if isinstance(note, str) else ""
        self.last = (self.group or self.section()).add(title, control, words, wide)
        self.entries.append((None if own else self.last.title, control, self.last, False))
        if isinstance(note, QLabel):
            self._note(note)
        return self.last

    def addRow(self, label, field=None):
        if field is None:
            return self._across(label)
        if isinstance(field, QLayout):
            holder = QWidget()
            field.setContentsMargins(0, 0, 0, 0)
            holder.setLayout(field)
            field = holder
        text = label.text() if isinstance(label, QLabel) else label or ""
        if not text and isinstance(field, QLabel) and self.last is not None:
            return self._note(field)
        return self.add(text, field)

    def _wake(self):
        """A page hides its form while there is nothing in it."""
        if self.isHidden() and self.parentWidget() is not None:
            self.show()

    def _note(self, label):
        self.last.add_note(label)
        self.entries.append((None, label, label, False))

    def _across(self, widget):
        """A whole row: a tick box, words, or something wide."""
        if isinstance(widget, QCheckBox):
            return self.add("", widget)
        if isinstance(widget, QLayout):
            holder = QWidget()
            holder.setLayout(widget)
            widget = holder
        if isinstance(widget, QLabel) and self.last is not None:
            return self._note(widget)
        self._wake()
        self.last = (self.group or self.section()).add("", widget, wide=True)
        self.entries.append((None, widget, self.last, True))
        return self.last

    # ---- as a QFormLayout
    def rowCount(self):
        return len(self.entries)

    def itemAt(self, row, role=None):
        if not 0 <= row < len(self.entries):
            return None
        label, field, _holder, across = self.entries[row]
        R = self.ItemRole
        found = {R.LabelRole: label, R.FieldRole: None if across else field, R.SpanningRole: field if across else None}.get(role)
        return self._Item(found) if found is not None else None

    def _row(self, which):
        if isinstance(which, int):
            return which
        return next((i for i, (_l, field, holder, _a) in enumerate(self.entries) if which is field or which is holder), -1)

    def indexOf(self, widget):
        return self._row(widget)

    def getWidgetPosition(self, widget):
        row = self._row(widget)
        return row, None if row < 0 else self.ItemRole.SpanningRole if self.entries[row][3] else self.ItemRole.FieldRole

    def labelForField(self, widget):
        row = self._row(widget)
        return self.entries[row][0] if row >= 0 else None

    def setRowVisible(self, which, on):
        row = self._row(which)
        if row >= 0:
            self.entries[row][2].setVisible(on)

    def isRowVisible(self, which):
        row = self._row(which)
        return row >= 0 and not self.entries[row][2].isHidden()


# ---------- messages
class InlineMessage(QFrame):
    """A bar on the page that says what is wrong, or what to know, with up to a few buttons to do something about it. It takes no room until
    it has something to say. message.say("fail", "No answer from 10.0.0.1.", [("Try again", fn)]); message.clear()."""
    KINDS = {"info": ("about", None), "ok": ("ok-fill", "OK"), "warn": ("warn-fill", "WARN"), "fail": ("fail-fill", "FAIL")}
    closed = Signal()

    def __init__(self):
        super().__init__()
        self.setObjectName("message")
        self.kind = "info"
        self.icon = QLabel()
        self.icon.setFixedSize(20, 20)
        self.text = QLabel()
        self.text.setWordWrap(True)
        self.text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.text.setMinimumWidth(120)
        self.bar = QHBoxLayout()
        self.bar.setSpacing(SPACE["control"])
        self.close_btn = QToolButton()
        self.close_btn.setProperty("quiet", True)
        self.close_btn.setToolTip("Dismiss this message")
        self.close_btn.setAccessibleName("Dismiss this message")
        self.close_btn.clicked.connect(self._dismiss)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(SPACE["row"], SPACE["control"], SPACE["control"], SPACE["control"])
        lay.setSpacing(SPACE["row"])
        lay.addWidget(self.icon)
        lay.addWidget(self.text, 1)
        lay.addLayout(self.bar)
        lay.addWidget(self.close_btn)
        self.buttons, self._inks = [], None
        self.hide()

    def say(self, kind, text, actions=(), closable=True):
        """Show `text` as "info", "ok", "warn" or "fail". actions: [(words, callable)]."""
        self.kind = kind if kind in self.KINDS else "info"
        self.setProperty("kind", self.kind)
        self.style().unpolish(self)
        self.style().polish(self)
        self.text.setText(text)
        self._drop_buttons()
        for words, fn in actions:
            b = QPushButton(words)
            b.setAutoDefault(False)
            b.clicked.connect(lambda _=False, fn=fn: fn())
            self.bar.addWidget(b)
            self.buttons.append(b)
        self.close_btn.setVisible(closable)
        self._inks = None
        self._tint()
        self.show()
        announce(self, text, urgent=self.kind == "fail")

    def clear(self):
        self.hide()
        self.text.setText("")
        self._drop_buttons()

    def _dismiss(self):
        self.clear()
        self.closed.emit()

    def _drop_buttons(self):
        for b in self.buttons:
            b.hide()
            self.bar.removeWidget(b)
            b.deleteLater()
        self.buttons = []

    def _tint(self):
        name, status = self.KINDS[self.kind]
        t = theme.now()
        inks = (st.ink(status) if status else t["accent_ink"], t["muted"], t["text"])
        if inks != self._inks:
            self._inks = inks
            self.icon.setPixmap(icons.icon(name, inks[0]).pixmap(20, 20))
            self.close_btn.setIcon(icons.icon("close", inks[1], inks[2]))

    def paintEvent(self, e):
        self._tint()                                          # (the theme may have changed since)
        super().paintEvent(e)


# ---------- waiting
class Spinner(QWidget):
    """A small turning ring, for a wait of unknown length. With motion off it stands still, so put words beside it."""

    def __init__(self, size=20):
        super().__init__()
        self.setFixedSize(size, size)
        self.phase = 0.0
        self.turn = motion.Phase(self, 1000, self._on_phase, fps=30)
        self.setAccessibleName("Working")

    def _on_phase(self, v):
        self.phase = v
        self.update()

    def showEvent(self, e):
        super().showEvent(e)
        if motion.enabled():
            self.turn.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self.turn.stop()

    def paintEvent(self, _e):
        t = theme.now()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        thick = max(2.0, self.width() / 9)
        box = QRectF(self.rect()).adjusted(thick, thick, -thick, -thick)
        p.setPen(QPen(QColor(t["surface2"]), thick))
        p.drawEllipse(box)
        pen = QPen(QColor(t["accent"]), thick)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.drawArc(box, int((90 - self.phase * 360) * 16), -100 * 16)


class LoadingRows(QWidget):
    """Grey bars where a list's rows will be, laid over the list while it fills for the first time. start() waits a moment first, so a list
    that fills at once never flashes them; stop() takes them away. The list under it is not touched."""
    WAIT_MS = 250
    WIDTHS = (0.62, 0.44, 0.55, 0.38, 0.5)                    # so the bars look like text of different lengths

    def __init__(self, view, text="Loading"):
        super().__init__(view.viewport())
        self.view, self.phase = view, 0.0
        self.setAccessibleName(text)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.sweep = motion.Phase(self, 1400, self._on_phase, fps=30)
        self.wait = QTimer(self)
        self.wait.setSingleShot(True)
        self.wait.setInterval(self.WAIT_MS)
        self.wait.timeout.connect(self._show)
        view.viewport().installEventFilter(self)
        self.hide()

    def start(self):
        if not self.isVisible():
            self.wait.start()

    def stop(self):
        self.wait.stop()
        self.hide()

    def _show(self):
        self.setGeometry(self.view.viewport().rect())
        self.show()
        self.raise_()
        announce(self, self.accessibleName())

    def _on_phase(self, v):
        self.phase = v
        self.update()

    def showEvent(self, e):
        super().showEvent(e)
        if motion.enabled():
            self.sweep.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self.sweep.stop()

    def eventFilter(self, obj, ev):
        if ev.type() == QEvent.Type.Resize and self.isVisible():
            self.setGeometry(self.view.viewport().rect())
        return False

    def paintEvent(self, _e):
        t = theme.now()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(t["surface"]))
        p.drawRoundedRect(self.rect(), t["r_list"], t["r_list"])          # (the list's own corners are round)
        row, pad, w = SPACE["list_row"], SPACE["row"], self.width()
        bar = QColor(t["surface2"])
        if self.sweep.isActive():
            at = self.phase * 1.6 - 0.3
            brush = QLinearGradient((at - 0.2) * w, 0, (at + 0.2) * w, 0)
            brush.setColorAt(0.0, bar)
            brush.setColorAt(0.5, QColor(t["row_hover"]))
            brush.setColorAt(1.0, bar)
        else:
            brush = bar
        p.setBrush(brush)
        for i in range(self.height() // row):
            y = i * row + row / 2 - 6
            p.drawRoundedRect(QRectF(pad, y, (w - 2 * pad) * self.WIDTHS[i % len(self.WIDTHS)], 12), 4, 4)
            p.drawRoundedRect(QRectF(w * 0.78, y, w * 0.22 - pad, 12), 4, 4)


# ---------- the page
class PageFrame(QWidget):
    """Every page's outline, top to bottom: header (the title, one line of status), message (hidden until there is one), bar (hidden until
    something is added), then whatever is put in body."""

    def __init__(self, title, context=""):
        super().__init__()
        self.lay = QVBoxLayout(self)
        m = SPACE["page"]
        self.lay.setContentsMargins(m, SPACE["gap"], m, m)
        self.lay.setSpacing(SPACE["row"])
        self.header = SectionHeader(title, context)
        self.message = InlineMessage()
        self._bar = None
        self.body = QVBoxLayout()
        self.body.setSpacing(SPACE["gap"])
        self.lay.addWidget(self.header)
        self.lay.addWidget(self.message)
        self.lay.addLayout(self.body, 1)

    @property
    def bar(self):
        """The command bar, made the first time it is asked for: a page without actions has no empty row."""
        if self._bar is None:
            self._bar = CommandBar()
            self.lay.insertWidget(2, self._bar)
        return self._bar
