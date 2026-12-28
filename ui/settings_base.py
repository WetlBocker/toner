"""What every Settings page shares: the page base class and a few small helpers."""

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtWidgets import QDoubleSpinBox, QHBoxLayout, QMenu, QPushButton, QSpinBox, QToolButton, QVBoxLayout, QWidget

from ui.kit import CardForm, CommandBar, StatusText, heading
from ui.theme import SPACE

CHOICE_ARROW = 24                     # the drop-down arrow of a number box with common values, as wide as a drop-down's (ui/theme.py)


class TrimSpin(QDoubleSpinBox):
    """A decimal box that shows 70 for 70.0 and 0.5 for 0.5 (it still accepts decimals)."""

    def __init__(self, decimals=2):
        super().__init__()
        self.setDecimals(decimals)

    def textFromValue(self, value):
        text = f"{value:.{self.decimals()}f}"
        return text.rstrip("0").rstrip(".") if "." in text else text



class Choices(QObject):
    """Common values for a number box (offer): its two small arrows become one drop-down arrow that lists them, in the box's own
    words ("30 days"). Any other number can still be typed, and the arrow keys still step."""

    def __init__(self, box, values, text=None):
        super().__init__(box)
        self.words = text                                     # for a box whose own words change with its number ("1 minute", "5 minutes")
        self.box, self.values = box, [v for v in values if box.minimum() <= v <= box.maximum()]
        box.setProperty("choices", True)                      # the theme draws the one arrow
        box.installEventFilter(self)

    def text(self, value):
        b = self.box
        if self.words:
            return self.words(value)
        if value == b.minimum() and b.specialValueText():
            return b.specialValueText()
        return b.prefix() + b.textFromValue(value) + b.suffix()

    def menu(self):
        m = QMenu(self.box)
        for v in self.values:
            m.addAction(self.text(v), lambda v=v: self.box.setValue(v))
        m.setMinimumWidth(self.box.width())
        return m

    def open(self):
        self.menu().exec(self.box.mapToGlobal(self.box.rect().bottomLeft()))

    def eventFilter(self, obj, e):
        kind = e.type()
        if self.words and kind in (QEvent.Type.Polish, QEvent.Type.StyleChange):       # wide enough for its longest words
            longest = max(obj.fontMetrics().horizontalAdvance(self.words(v)) for v in (*self.values, obj.maximum()))
            obj.setMinimumWidth(longest + CHOICE_ARROW + 2 * SPACE["control"] + 8)
        on_arrow = kind in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonDblClick) and e.position().x() >= obj.width() - CHOICE_ARROW
        by_key = kind == QEvent.Type.KeyPress and (e.key() == Qt.Key.Key_F4 or (e.key() == Qt.Key.Key_Down and e.modifiers() & Qt.KeyboardModifier.AltModifier))
        if on_arrow or by_key:                                # (F4 and Alt+Down: as on a drop-down)
            self.open()
            return True
        return False


def offer(box, values, text=None):
    """Give a number box a list of common values to pick from. Returns the box."""
    Choices(box, values, text)
    return box


def choices_menu(box):
    """The list a box made with offer() opens."""
    return box.findChild(Choices).menu()


def spin(lo, hi, suffix="", choices=()):
    s = QSpinBox()
    s.setRange(lo, hi)
    if suffix:
        s.setSuffix(suffix)
    return offer(s, choices) if choices else s



def note(text=""):
    """Words that explain; they take no room while there are none (a result that is still to come)."""
    return StatusText(text)


def actions(*pairs, main=True):
    """A row of buttons, the first one the main one: actions(("New...", self.add), ("Delete", self.delete))."""
    made = []
    for text, fn in pairs:
        b = QPushButton(text)
        b.clicked.connect(lambda _=False, fn=fn: fn())
        made.append(b)
    return CommandBar().add(*made, main=main)


def result_line():
    """Where a page says how a test went: like a note, and its words can be copied."""
    lab = StatusText()
    lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lab



def row_of(*widgets):
    w = QWidget()
    h = QHBoxLayout(w)
    h.setContentsMargins(0, 0, 0, 0)
    for x in widgets:
        h.addWidget(x)
    return w



def compact_row(*widgets):
    """Widgets side by side at their own size, left aligned, with the spare room at the end (not spread between them)."""
    w = QWidget()
    h = QHBoxLayout(w)
    h.setContentsMargins(0, 0, 0, 0)
    for x in widgets:
        h.addWidget(x)
    h.addStretch(1)
    return w


def tidy(page, combo_min=360):
    """Stop buttons and boxes from stretching across a wide window: a drop-down, a number box or a button is only as wide as what it says.
    Text boxes and tables are left alone, so they still take the room."""
    from PySide6.QtWidgets import QComboBox, QDoubleSpinBox, QPushButton, QToolButton
    from ui.kit import Field, Joined, SettingRow
    free = lambda w: not isinstance(w.parentWidget(), (Field, Joined, SettingRow))      # (those say how wide themselves)
    for w in filter(free, page.findChildren(QComboBox)):
        w.setMaximumWidth(max(combo_min, w.sizeHint().width() + 40))
    for w in filter(free, page.findChildren(QSpinBox) + page.findChildren(QDoubleSpinBox)):
        w.setMaximumWidth(max(180, w.sizeHint().width() + 30))
    for w in page.findChildren(QPushButton) + page.findChildren(QToolButton):
        if hasattr(w, "set_labels"):                      # a group picker: its text changes with what is ticked
            continue
        if w.maximumWidth() >= 16777215 and w.text():
            w.setMaximumWidth(w.sizeHint().width() + 60)


class Collapsible(QWidget):
    """A heading with an arrow that shows or hides what is under it, for the details most people never need to change."""

    def __init__(self, title, content, opened=False):
        super().__init__()
        self.toggle = QToolButton()
        self.toggle.setText(title)
        self.toggle.setCheckable(True)
        self.toggle.setProperty("notSetting", True)                    # opening a section is not a change to the settings
        self.toggle.setChecked(opened)
        self.toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.toggle.setProperty("expander", True)
        self.toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.content = content
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.toggle, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(content)
        self.toggle.toggled.connect(self._show)
        self._show(opened)

    def _show(self, on):
        self.toggle.setArrowType(Qt.ArrowType.DownArrow if on else Qt.ArrowType.RightArrow)
        self.content.setVisible(on)

    def open(self):
        self.toggle.setChecked(True)


class Page(QWidget):
    title = ""
    acts = "Nothing changes until you press Save changes."        # said beside the page's title
    NOW = "Changes here happen right away."                       # (acts, for a page whose buttons change things themselves)
    track = True                                  # False: the boxes on this page are not settings, so Save and the unsaved marks ignore them

    def __init__(self):
        super().__init__()
        self.form = CardForm()
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(0, 0, SPACE["row"], 0)             # (the room the scroll bar takes)
        self.lay.setSpacing(SPACE["row"])
        self.lay.addWidget(self.form)
        self.form.hide()                                              # (shown with its first setting)
        self.lay.addStretch()

    def put(self, *widgets, title="", stretch=0):
        """Add to the page, under what it has: a table with its buttons over it. title: a heading first. stretch: the last one takes the
        room that is left."""
        at = self.lay.count() - 1                                     # (the empty room at the end stays last)
        head = [heading(title)] if title else []
        for lab in head:
            lab.setContentsMargins(0, SPACE["row"], 0, 0)             # (as far from what is above it as two cards are)
        for w in head + list(widgets):
            self.lay.insertWidget(at, w, stretch if w is widgets[-1] else 0)
            at += 1

    every_org = False                 # with Global picked it reads every organization's file: only while it is on screen

    def load(self):
        """Show the stored values."""

    def validate(self):
        """Return a list of problems that stop a save."""
        return []

    def save(self):
        """Write the shown values."""

    def refresh(self):
        """Inventory or data changed elsewhere; update lists that depend on it."""
