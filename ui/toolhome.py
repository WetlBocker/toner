"""The Tools section's pages: a home page with every tool on a card, a list that drops from the open tool's name to change to another,
and each tool at the section's full width.

ToolBook offers addSection, addTab, setTabVisible, setCurrentWidget, currentWidget, indexOf, count and tabText like nav.PageStack. The home
page is not one of the tabs: while it shows, currentIndex() is -1, currentWidget() is None and page_name() is empty."""
from PySide6.QtCore import QEvent, QPoint, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QKeySequence, QPainter, QPen, QShortcut
from PySide6.QtWidgets import (QAbstractButton, QFrame, QLabel, QListWidget, QListWidgetItem, QScrollArea, QSizePolicy, QStackedWidget,
                               QVBoxLayout, QWidget)

from ui import theme
from ui.finder import SearchBox
from ui.kit import FormGrid
from ui.nav import NAV_ITEM, PageDelegate, add_heading, see_through
from ui.theme import SPACE, TYPE


class ToolCard(QAbstractButton):
    """One tool: its name and what it is for. Click it, or press Enter or Space on it."""
    LINES = 2                                                  # of explanation; the rest is in the tooltip

    def __init__(self, name, about):
        super().__init__()
        self.name, self.about = name, about
        self.setText(name)
        self.setAccessibleName(name)
        self.setAccessibleDescription(about)
        self.setToolTip(about)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def _fonts(self):
        bold, small = QFont(self.font()), QFont(self.font())
        bold.setWeight(QFont.Weight.DemiBold)
        small.setPointSizeF(max(6.0, self.font().pointSizeF() * TYPE["caption_pt"]))
        return bold, small

    def sizeHint(self):
        bold, small = self._fonts()
        return QSize(220, 2 * SPACE["row"] + QFontMetrics(bold).height() + 2 + self.LINES * QFontMetrics(small).lineSpacing())

    def minimumSizeHint(self):
        return QSize(160, self.sizeHint().height())

    def keyPressEvent(self, e):
        if e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.click()
        else:
            super().keyPressEvent(e)

    def paintEvent(self, _e):
        t = theme.now()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        ring = bool(self.property("kbfocus"))
        back = t["pressed"] if self.isDown() else t["hover"] if self.underMouse() else t["surface"]
        width = 2 if ring else 1
        p.setPen(QPen(QColor(t["ring"] if ring else t["border"]), width))
        p.setBrush(QColor(back))
        r = theme.SHAPE["r_card"]
        p.drawRoundedRect(QRectF(self.rect()).adjusted(width / 2, width / 2, -width / 2, -width / 2), r, r)
        bold, small = self._fonts()
        box = self.rect().adjusted(SPACE["card"], SPACE["row"], -SPACE["card"], -SPACE["row"])
        p.setFont(bold)
        p.setPen(QColor(t["text"]))
        fm = QFontMetrics(bold)
        p.drawText(box, int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop), fm.elidedText(self.name, Qt.TextElideMode.ElideRight, box.width()))
        p.setFont(small)
        p.setPen(QColor(t["muted"]))
        p.drawText(box.adjusted(0, fm.height() + 2, 0, 0), int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop | Qt.TextFlag.TextWordWrap), self.about)


class ToolHome(QWidget):
    """Every tool the signed-in role may use, in its groups, with a box to search them."""
    chosen = Signal(int)

    def __init__(self):
        super().__init__()
        self.cards, self.groups, self.off = [], [], set()      # groups: (heading, grid, [card numbers])
        self.search = SearchBox("Search tools", "Type part of a tool's name or of what it does. Enter opens the first one.", page=self)
        self.search.setMaximumWidth(360)
        self.search.setMinimumWidth(240)
        self.none = QLabel()
        self.none.setProperty("muted", True)
        self.none.setWordWrap(True)
        self.none.hide()
        self.inner = QWidget()
        self.lay = QVBoxLayout(self.inner)
        self.lay.setContentsMargins(0, 0, SPACE["row"], SPACE["gap"])
        self.lay.setSpacing(SPACE["control"])
        self.lay.addWidget(self.none)
        self.lay.addStretch(1)
        self.area = QScrollArea()
        self.area.setWidgetResizable(True)
        self.area.setFrameShape(QFrame.Shape.NoFrame)
        self.area.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.area.setWidget(self.inner)
        see_through(self.area)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(SPACE["row"])
        lay.addWidget(self.search)
        lay.addWidget(self.area, 1)
        self.search.textChanged.connect(self.filter)
        self.search.returnPressed.connect(self._open_first)
        self.search.installEventFilter(self)

    def add_group(self, title):
        head = QLabel(title)
        head.setProperty("heading", True)
        head.setContentsMargins(0, SPACE["control"] if self.groups else 0, 0, 0)
        grid = FormGrid(column=240, most=4, widest=0)
        at = self.lay.count() - 1                              # before the stretch
        self.lay.insertWidget(at, head)
        self.lay.insertWidget(at + 1, grid)
        self.groups.append((head, grid, []))

    def add_card(self, name, about):
        if not self.groups:
            self.add_group("")
        n = len(self.cards)
        card = ToolCard(name, about)
        card.clicked.connect(lambda: self.chosen.emit(n))
        card.installEventFilter(self)
        self.cards.append(card)
        self.groups[-1][1].add_widget(card, span=1)
        self.groups[-1][2].append(n)

    def set_allowed(self, n, on):
        (self.off.discard if on else self.off.add)(n)
        self.filter()

    def filter(self, *_):
        left = 0
        for head, grid, numbers in self.groups:
            here = 0
            for n in numbers:
                card = self.cards[n]
                on = n not in self.off and self.search.matches(card.name, card.about, head.text())
                card.setVisible(on)
                here += on
            head.setVisible(bool(here and head.text()))
            grid.setVisible(bool(here))
            left += here
        self.none.setText(f"No tool matches \"{self.search.text().strip()}\"." if self.search.words() else "Your role has no tools.")
        self.none.setVisible(not left)

    def shown(self):
        """The cards on the page, in order."""
        return [c for c in self.cards if not c.isHidden()]

    def _open_first(self):
        if self.search.words() and self.shown():
            self.shown()[0].click()

    def eventFilter(self, obj, ev):
        if ev.type() == QEvent.Type.KeyPress and not ev.modifiers() & (Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.AltModifier):
            if obj is self.search:
                if ev.key() == Qt.Key.Key_Down and self.shown():
                    return self._focus(self.shown()[0])
                if ev.key() == Qt.Key.Key_Escape and self.search.text():
                    self.search.clear()
                    return True
            elif ev.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Up, Qt.Key.Key_Down):
                return self._step(obj, ev.key())
        elif ev.type() == QEvent.Type.FocusIn and obj is not self.search:
            self.area.ensureWidgetVisible(obj, 0, SPACE["page"])
        return super().eventFilter(obj, ev)

    def _focus(self, card):
        card.setFocus(Qt.FocusReason.TabFocusReason)
        return True

    def _step(self, card, key):
        """The arrows move between cards as they are laid out."""
        cards = self.shown()
        if key in (Qt.Key.Key_Left, Qt.Key.Key_Right):
            i = cards.index(card) + (1 if key == Qt.Key.Key_Right else -1)
            return self._focus(cards[i]) if 0 <= i < len(cards) else True
        at = {c: c.mapTo(self.inner, QPoint(0, 0)) for c in cards}
        x, y, up = at[card].x(), at[card].y(), key == Qt.Key.Key_Up
        rows = {p.y() for p in at.values() if (p.y() < y if up else p.y() > y)}
        if not rows:
            if up:
                self.search.setFocus(Qt.FocusReason.TabFocusReason)
            return True
        row = max(rows) if up else min(rows)
        return self._focus(min((c for c in cards if at[c].y() == row), key=lambda c: abs(at[c].x() - x)))


class ToolPicker(QFrame):
    """The list that drops from the open tool's name: type to narrow it, Enter or a click opens a tool, Esc closes it."""
    chosen = Signal(int)
    HEIGHT = 460

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
        self.setProperty("flyout", True)
        self.box = SearchBox("Search tools")
        self.box.setPlaceholderText("Search tools")
        self.box.setMaximumWidth(16777215)
        self.list = QListWidget()
        self.list.setObjectName("settingsNav")
        self.list.setAccessibleName("Tools")
        self.list.setItemDelegate(PageDelegate(self.list))
        self.list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.rows, self.about, self.off = [], [], set()       # tab number -> list row, what it is for
        lay = QVBoxLayout(self)
        lay.setContentsMargins(SPACE["control"], SPACE["control"], SPACE["control"], SPACE["control"])
        lay.setSpacing(SPACE["control"])
        lay.addWidget(self.box)
        lay.addWidget(self.list, 1)
        self.box.textChanged.connect(self.filter)
        self.box.installEventFilter(self)
        self.list.itemClicked.connect(self._choose)

    def add_group(self, title):
        add_heading(self.list, title)

    def add_row(self, name, about):
        item = QListWidgetItem(name)
        item.setSizeHint(QSize(0, NAV_ITEM))
        item.setToolTip(about)
        self.list.addItem(item)
        self.rows.append(self.list.count() - 1)
        self.about.append(about)

    def set_allowed(self, n, on):
        (self.off.discard if on else self.off.add)(n)
        self.filter()

    def filter(self, *_):
        """Show the rows that match, and each group name with one under it."""
        numbers = {row: n for n, row in enumerate(self.rows)}
        head, group, used, first = None, "", False, None
        for r in range(self.list.count()):
            if r not in numbers:
                if head is not None:
                    self.list.setRowHidden(head, not used)
                head, group, used = r, self.list.item(r).text(), False
                continue
            on = numbers[r] not in self.off and self.box.matches(self.list.item(r).text(), self.about[numbers[r]], group)
            self.list.setRowHidden(r, not on)
            used = used or on
            if on and first is None:
                first = r
        if head is not None:
            self.list.setRowHidden(head, not used)
        if self.box.words():
            self.list.setCurrentRow(-1 if first is None else first)

    def open_at(self, widget, current):
        self.box.clear()
        self.list.setCurrentRow(self.rows[current] if current >= 0 else -1)
        at = widget.mapToGlobal(QPoint(0, widget.height() + SPACE["half"]))
        screen = widget.screen().availableGeometry()
        self.resize(300, min(self.HEIGHT, max(200, screen.bottom() - at.y() - SPACE["control"])))
        self.move(max(screen.left(), min(at.x(), screen.right() - self.width())), at.y())
        self.show()
        self.box.setFocus()
        if self.list.currentItem():
            self.list.scrollToItem(self.list.currentItem(), QListWidget.ScrollHint.PositionAtCenter)

    def _choose(self, item):
        row = self.list.row(item) if item is not None else -1
        if row in self.rows and not self.list.isRowHidden(row):
            self.hide()
            self.chosen.emit(self.rows.index(row))

    def eventFilter(self, obj, ev):
        if obj is self.box and ev.type() == QEvent.Type.KeyPress:
            if ev.key() in (Qt.Key.Key_Down, Qt.Key.Key_Up):
                shown = [r for r in self.rows if not self.list.isRowHidden(r)]
                if shown:
                    now, step = self.list.currentRow(), 1 if ev.key() == Qt.Key.Key_Down else -1
                    i = shown.index(now) + step if now in shown else 0
                    self.list.setCurrentRow(shown[max(0, min(len(shown) - 1, i))])
                return True
            if ev.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self._choose(self.list.currentItem())
                return True
        return super().eventFilter(obj, ev)


class ToolBook(QWidget):
    """The home page and the tools, one at a time. Alt+Left goes back to the home page."""
    currentChanged = Signal(int)

    def __init__(self):
        super().__init__()
        self.home, self.picker = ToolHome(), ToolPicker(self)
        self.list = self.picker.list
        self.stack = QStackedWidget()
        self.stack.addWidget(self.home)
        self._pages, self._names, self._about = [], [], []
        self._off = set()                                     # tabs hidden for the signed-in role
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.stack)
        self.home.chosen.connect(self.setCurrentIndex)
        self.picker.chosen.connect(self.setCurrentIndex)
        QShortcut(QKeySequence("Alt+Left"), self, activated=self.go_home, context=Qt.ShortcutContext.WidgetWithChildrenShortcut)

    def addSection(self, title):
        self.home.add_group(title)
        self.picker.add_group(title)

    def addTab(self, widget, label, about=""):
        """Each tool sits in a scroll area, so a window smaller than it needs scrolls instead of squeezing the controls together."""
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        if widget.layout() is not None:
            widget.layout().setContentsMargins(0, 0, 0, 0)      # the page frame has the margins
        area.setWidget(widget)
        see_through(area)
        self.stack.addWidget(area)
        self._pages.append(widget)
        self._names.append(label)
        self._about.append(about)
        self.home.add_card(label, about)
        self.picker.add_row(label, about)

    def setTabVisible(self, widget, on):
        """Offer a tool or not, on the home page and in the list. One that is open when it is taken away gives way to the home page."""
        i = self.indexOf(widget)
        if i < 0:
            return
        (self._off.discard if on else self._off.add)(i)
        self.home.set_allowed(i, on)
        self.picker.set_allowed(i, on)
        if not on and self.currentIndex() == i:
            self.go_home()

    def count(self):
        return len(self._pages)

    def indexOf(self, widget):
        return self._pages.index(widget) if widget in self._pages else -1

    def tabText(self, i):
        return self._names[i]

    def currentIndex(self):
        return self.stack.currentIndex() - 1

    def currentWidget(self):
        i = self.currentIndex()
        return self._pages[i] if i >= 0 else None

    def page_name(self):
        i = self.currentIndex()
        return self._names[i] if i >= 0 else ""

    def about(self):
        """What the open tool is for, "" on the home page."""
        i = self.currentIndex()
        return self._about[i] if i >= 0 else ""

    def setCurrentWidget(self, widget):
        i = self.indexOf(widget)
        if i >= 0:
            self.setCurrentIndex(i)

    def setCurrentIndex(self, i):
        if 0 <= i < len(self._pages) and i not in self._off and i != self.currentIndex():
            self._show(i)

    def go_home(self):
        if self.currentIndex() >= 0:
            card = self.home.cards[self.currentIndex()]
            inside = self.stack.isAncestorOf(self.focusWidget()) if self.focusWidget() else False
            self._show(-1)
            if inside and not card.isHidden():
                card.setFocus(Qt.FocusReason.OtherFocusReason)     # back where the person came from

    def _show(self, i):
        self.stack.setCurrentIndex(i + 1)
        self.currentChanged.emit(i)

    def pick(self, widget):
        """Drop the list of tools from `widget`."""
        self.picker.open_at(widget, self.currentIndex())
