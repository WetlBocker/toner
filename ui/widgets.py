from PySide6.QtCore import QEvent, QObject, QPoint, QPointF, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QIcon, QIconEngine, QPainter, QPalette, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import (QAbstractButton, QAbstractSpinBox, QApplication, QCheckBox, QComboBox, QHBoxLayout, QHeaderView, QLabel, QLayout, QLineEdit,
                               QAbstractItemView, QFormLayout, QMenu, QPushButton, QSizePolicy, QStyle, QStyledItemDelegate, QStyleOptionToolButton,
                               QStyleOptionViewItem, QStylePainter, QToolButton,
                               QVBoxLayout, QWidget, QWidgetAction)
import types
from contextlib import contextmanager

from shiboken6 import Shiboken
from core import db, perms, quiet, reports
from ui import status as st, theme, winlook


def while_alive(owner, register, unregister, fn):
    """register(fn) now and unregister(fn) when `owner` is destroyed: a callback kept in a core list (session.on_change, ...) must
    not outlive its window, which goes at Sign out while Toner stays open."""
    register(fn)
    owner.destroyed.connect(lambda *_: unregister(fn))
    return fn


def remember_sizes(splitter, key):
    """Start a splitter at the sizes it had last time on this computer (the 'splitters' setting, one entry per pane), and keep
    the new sizes once it has been dragged. A wider window keeps the proportions."""
    saved = (db.get_setting("splitters") or {}).get(key)
    if saved and len(saved) == splitter.count():
        splitter.setSizes([int(s) for s in saved])
    timer = QTimer(splitter)
    timer.setSingleShot(True)
    timer.setInterval(400)                                   # one write per drag, not one per pixel
    timer.timeout.connect(lambda: db.set_setting("splitters", {**(db.get_setting("splitters") or {}), key: splitter.sizes()}))
    splitter.splitterMoved.connect(lambda *_: timer.start())


class FlowLayout(QLayout):
    """A row of controls that wraps onto more lines when the window is too narrow, instead of squeezing or overlapping.
    On a wide window it looks like an ordinary row: boxes that can grow (text fields) share the spare width."""

    def __init__(self, hspacing=8, vspacing=8, even=False):
        super().__init__()
        self._items, self._h, self._v, self._even = [], hspacing, vspacing, even      # even: tiles wrap 3 + 2, not 4 + 1
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):
        self._items.append(item)

    def insertWidget(self, i, w):
        self.addWidget(w)                            # adopts it into the layout's widget
        self._items.insert(i, self._items.pop())

    def addStretch(self, *_):                      # accepted so it can stand in for a QHBoxLayout; the row just ends there
        pass

    def count(self):
        return len(self._items)

    def itemAt(self, i):
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def expandingDirections(self):
        return Qt.Orientation(0)

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._arrange(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._arrange(rect, False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        size = QSize()
        for it in self._items:
            size = size.expandedTo(it.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    @staticmethod
    def _grows(item):
        """Whether an item takes a share of the spare width. A widget says so with its own size policy: a pair whose box is capped
        (a country code) must not grow just because the line edit inside it would."""
        w = item.widget()
        policy = w.sizePolicy().expandingDirections() if w is not None else item.expandingDirections()
        return bool(policy & Qt.Orientation.Horizontal)

    def _arrange(self, rect, test, items=None):
        m = self.contentsMargins()
        eff = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        avail = max(1, eff.width())
        lines, line, used = [], [], 0
        for it in self._items if items is None else items:
            if it.isEmpty():
                continue
            w = max(min(it.sizeHint().width(), avail), min(it.minimumSize().width(), avail))
            need = w + (self._h if line else 0)
            if line and used + need > avail:
                lines.append(line)
                line, used, need = [], 0, w
            line.append([it, w])
            used += need
        if line:
            lines.append(line)
        if self._even and len(lines) > 1:              # the same number on each line (the last may have fewer), all one width
            flat = [it for ln in lines for it, _w in ln]
            per = -(-len(flat) // len(lines))
            width = (avail - self._h * (per - 1)) // per
            if all(it.minimumSize().width() <= width for it in flat):
                lines = [[[it, width] for it in flat[i:i + per]] for i in range(0, len(flat), per)]
        y = eff.y()
        for line in lines:
            height = max(it.sizeHint().height() for it, _ in line)
            extra = avail - sum(w for _, w in line) - self._h * (len(line) - 1)
            grow = [] if self._even and len(lines) > 1 else [e for e in line if self._grows(e[0])]
            if extra > 0 and grow:
                share, rest = divmod(extra, len(grow))
                for k, e in enumerate(grow):
                    e[1] += share + (1 if k < rest else 0)
            x = eff.x()
            for it, w in line:
                if not test:
                    ih = it.sizeHint().height()
                    it.setGeometry(QRect(x, y + (height - ih) // 2, w, ih))
                x += w + self._h
            y += height + self._v
        return (y - self._v - eff.y() if lines else 0) + m.top() + m.bottom()


def _pair(label, widget):
    """A caption and its box kept together, so a wrap never separates them."""
    box = QWidget()
    h = QHBoxLayout(box)
    h.setContentsMargins(0, 0, 0, 0)
    h.setSpacing(6)
    lab = label if isinstance(label, QLabel) else QLabel(label)
    grows = bool(widget.sizePolicy().expandingDirections() & Qt.Orientation.Horizontal) and widget.maximumWidth() >= 16777215   # a box capped in width (a country code) keeps its size
    h.addWidget(lab)
    h.addWidget(widget, 1 if grows else 0)
    box.setSizePolicy(QSizePolicy.Policy.Expanding if grows else QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
    return box


def flow(*items):
    """A wrapping row. Text (or a QLabel) followed by a box is a caption for that box and stays with it; everything else
    (buttons, tick boxes, a lone label) is its own item."""
    row = FlowLayout()
    items = list(items)
    i = 0
    while i < len(items):
        it = items[i]
        nxt = items[i + 1] if i + 1 < len(items) else None
        is_caption = isinstance(it, str) or (isinstance(it, QLabel) and it.parent() is None)
        if is_caption and nxt is not None and not isinstance(nxt, (str, QLabel)) and isinstance(nxt, QWidget):
            row.addWidget(_pair(it, nxt))
            i += 2
        else:
            row.addWidget(QLabel(it) if isinstance(it, str) else it)
            i += 1
    return row


class _FunnelEngine(QIconEngine):
    """Draws the funnel when it is shown, in the palette's text colour then, so it follows a change of theme."""

    def paint(self, painter, rect, mode, state):
        c = QApplication.palette().text().color()
        if mode == QIcon.Mode.Disabled:
            c = QApplication.palette().color(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        k = min(rect.width(), rect.height()) / 32.0
        painter.translate(rect.x() + (rect.width() - 32 * k) / 2, rect.y() + (rect.height() - 32 * k) / 2)
        painter.scale(k, k)
        painter.setPen(QPen(c, 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPolygon(QPolygonF([QPointF(5, 7), QPointF(27, 7), QPointF(18, 17), QPointF(18, 26), QPointF(14, 24),
                                       QPointF(14, 17)]))
        painter.restore()

    def pixmap(self, size, mode, state):
        pm = QPixmap(size)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        self.paint(p, pm.rect(), mode, state)
        p.end()
        return pm

    def clone(self):
        return _FunnelEngine()


def filter_icon():
    """The funnel used by every filter button."""
    return QIcon(_FunnelEngine())


class FunnelButton(QToolButton):
    """What every funnel button shares: the icon, a menu that is rebuilt each time it opens, tick boxes that keep the menu
    open while ticking, the count of ticked values on the button and the ticked values in its tooltip, and Clear filter.
    Subclasses keep the ticks their own way and fill the menu in `build()`; `ticked_labels()` names what is ticked.
    `FilterButton` here (a dict of sections) and `ui.finder.FilterButton` (sections read from the data each time) both
    build on it, so the look and behaviour cannot drift apart."""
    changed = Signal()

    def __init__(self, tip="Filter"):
        super().__init__()
        self.tip = tip
        self.setIcon(filter_icon())
        self.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.setProperty("funnel", True)
        self.menu = QMenu(self)
        self.menu.aboutToShow.connect(self.build)
        self.setMenu(self.menu)
        self.setAccessibleName(tip)

    def build(self):
        """Fill `self.menu` (it has been cleared). Subclasses override; call `finish_menu()` last."""
        self.menu.clear()

    def finish_menu(self):
        self.menu.addSeparator()
        self.menu.addAction("Clear filter", self.clear).setEnabled(self.filtering())

    @staticmethod
    def add_box(sub, text, checked, slot):
        """A tick box inside a submenu (a widget action keeps the menu open while ticking). Returns the box."""
        box = QCheckBox(text)
        box.setChecked(checked)
        box.toggled.connect(slot)
        act = QWidgetAction(sub)
        act.setDefaultWidget(box)
        sub.addAction(act)
        return box

    def ticked_labels(self):
        """The shown text of every ticked value, in menu order."""
        return []

    def filtering(self):
        return bool(self.ticked_labels())

    def clear(self):
        raise NotImplementedError

    def _update(self):
        labels = self.ticked_labels()
        self.setToolTip("Filter: " + self.describe() if labels else self.tip)
        self.setText(f" {len(labels)}" if labels else "")
        self.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon if labels else Qt.ToolButtonStyle.ToolButtonIconOnly)

    def describe(self):
        return ", ".join(self.ticked_labels())


class FilterButton(FunnelButton):
    """A funnel button that opens a menu with one submenu of tick boxes per kind of filter (Status, Location, ...).
    Ticking several values in one submenu means 'any of these'; different submenus must all match. The button shows
    how many values are ticked. It looks and behaves like the filter button on the Inventory tab."""

    def __init__(self, tip="Filter"):
        self.sections = {}                        # title -> [(shown text, value)]
        self.picked = {}                          # title -> set of ticked values
        super().__init__(tip)
        self._update()

    def set_sections(self, sections):
        """sections: {title: [(shown text, value), ...]}. Ticks for values that no longer exist are dropped.
        Does not emit."""
        self.sections = {k: list(v) for k, v in sections.items()}
        for title in list(self.picked):
            have = {val for _, val in self.sections.get(title, [])}
            self.picked[title] = self.picked[title] & have
        self._update()

    def selected(self, title):
        return set(self.picked.get(title, ()))

    def filtering(self):
        return any(self.picked.values())

    def clear(self):
        self.picked = {}
        self._update()
        self.changed.emit()

    def ticked_labels(self):
        return [text for title, opts in self.sections.items() for text, val in opts if val in self.picked.get(title, ())]

    def describe(self):
        """'Status: FAIL; Location: Chicago, Denver' for the ticked values, in menu order."""
        parts = []
        for title, opts in self.sections.items():
            names = [text for text, val in opts if val in self.picked.get(title, ())]
            if names:
                parts.append(f"{title}: {', '.join(names)}")
        return "; ".join(parts)

    def build(self):
        self.menu.clear()
        for title, opts in self.sections.items():
            sub = self.menu.addMenu(title)
            if not opts:
                sub.setEnabled(False)
            for text, val in opts:
                self.add_box(sub, text, val in self.picked.get(title, ()), lambda on, title=title, val=val: self._toggle(title, val, on))
        self.finish_menu()

    _build = build                                # the name the tests and older callers know

    def _toggle(self, title, val, on):
        s = self.picked.setdefault(title, set())
        (s.add if on else s.discard)(val)
        self._update()
        self.changed.emit()


@contextmanager
def waiting():
    """A wait cursor while a call keeps the window's thread (one not moved to a Job yet): the window shows it is working. Gone
    again before anything is said about how it went."""
    QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
    try:
        yield
    finally:
        QApplication.restoreOverrideCursor()


class CentredCheck(QStyledItemDelegate):
    """A tick box in the middle of its cell, under its column's name, drawn as the theme draws the lists' boxes. A click anywhere in
    the cell, or Space, ticks or unticks it."""

    def paint(self, p, opt, index):
        o = QStyleOptionViewItem(opt)
        self.initStyleOption(o, index)
        checked = o.checkState == Qt.CheckState.Checked
        o.features &= ~QStyleOptionViewItem.ViewItemFeature.HasCheckIndicator
        style = o.widget.style() if o.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, o, p, o.widget)
        side = int((theme.current() or {}).get("check_px", 16))
        box = QStyleOptionViewItem(o)
        box.rect = QRect(o.rect.center().x() - side // 2 + 1, o.rect.center().y() - side // 2 + 1, side, side)
        box.state = (o.state & ~QStyle.StateFlag.State_HasFocus) | (QStyle.StateFlag.State_On if checked else QStyle.StateFlag.State_Off)
        style.drawPrimitive(QStyle.PrimitiveElement.PE_IndicatorItemViewItemCheck, box, p, o.widget)
        ring = (theme.current() or {}).get("ring")
        if ring and o.state & QStyle.StateFlag.State_HasFocus:   # the theme draws no focus outline, and such a table selects nothing:
            p.save()                                              # the box the arrow keys and Space act on is ringed
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            p.setPen(QPen(QColor(ring), 1.5))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(box.rect.adjusted(-4, -4, 3, 3), 5, 5)
            p.restore()

    def editorEvent(self, event, model, opt, index):
        flags = index.flags()
        if not (flags & Qt.ItemFlag.ItemIsUserCheckable and flags & Qt.ItemFlag.ItemIsEnabled):
            return False
        kind = event.type()
        if kind in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonDblClick):
            return event.button() == Qt.MouseButton.LeftButton                   # the release ticks it
        hit = (kind == QEvent.Type.MouseButtonRelease and event.button() == Qt.MouseButton.LeftButton
               and opt.rect.contains(event.position().toPoint()))
        key = kind == QEvent.Type.KeyPress and event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Select)
        if not (hit or key):
            return False
        now = Qt.CheckState(index.data(Qt.ItemDataRole.CheckStateRole)) == Qt.CheckState.Checked
        return model.setData(index, Qt.CheckState.Unchecked if now else Qt.CheckState.Checked, Qt.ItemDataRole.CheckStateRole)


class StatusChip(QLabel):
    """A status word as a soft chip: a faint tint of the status colour behind a small icon and the word in the readable ink. Every
    list draws the same one (StatusDelegate); this is the chip on its own. text() is the status."""
    GLYPH, PAD, GAP = 10, 9, 5

    @staticmethod
    def font_of(font):
        font = QFont(font)
        font.setBold(True)
        font.setPointSizeF(max(7.0, font.pointSizeF() - 1))
        return font

    @classmethod
    def size_of(cls, fm, status):
        return QSize(fm.horizontalAdvance(status) + cls.PAD * 2 + cls.GLYPH + cls.GAP, fm.height() + 4)

    @classmethod
    def draw(cls, painter, left, middle, status, font):
        """Draw it with its left edge at `left`, centred on `middle`."""
        painter.save()
        painter.setFont(cls.font_of(font))
        size = cls.size_of(painter.fontMetrics(), status)
        w, h = size.width(), size.height()
        r = QRect(left, middle - h // 2, w, h)
        bg, ink = st.chip(status)
        rad = min(st.radius(), h / 2)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(bg)
        painter.drawRoundedRect(r, rad, rad)
        pm = st.glyph(status, cls.GLYPH, ink.name())
        if pm:
            painter.drawPixmap(r.left() + cls.PAD, r.center().y() - cls.GLYPH // 2 + 1, pm)
        painter.setPen(ink)
        word = cls.PAD + cls.GLYPH + cls.GAP
        painter.drawText(QRect(r.left() + word, r.top(), w - word - cls.PAD, h), Qt.AlignmentFlag.AlignCenter, status)
        painter.restore()

    def sizeHint(self):
        return self.size_of(QFontMetrics(self.font_of(self.font())), self.text())

    minimumSizeHint = sizeHint

    def paintEvent(self, _e):
        if self.text():
            p = QPainter(self)
            self.draw(p, 0, self.rect().center().y(), self.text(), self.font())
            p.end()


class StatusDelegate(QStyledItemDelegate):
    """Draws a status word (OK / WARN / FAIL / ERROR) as a soft chip (StatusChip). Colours are looked up when painting, so a change in
    Settings > Appearance shows immediately."""

    def paint(self, painter, option, index):
        status = index.data(Qt.ItemDataRole.DisplayRole)
        if not reports.COLORS.get(status):
            return super().paint(painter, option, index)
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.text = ""
        style = opt.widget.style() if opt.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        StatusChip.draw(painter, option.rect.left() + 6, option.rect.center().y(), status, option.font)

    def sizeHint(self, option, index):
        s = super().sizeHint(option, index)
        return QSize(s.width() + 34, s.height())


class _Chip(QLabel):
    clicked = Signal()

    def mousePressEvent(self, e):
        self.clicked.emit()


class StatChips(QWidget):
    """The counts as chips: All, OK, WARN, FAIL, ERROR. Click one to show only those rows (picked), click it again for all.
    `noun`: what the rows are ("checks": "All 9 checks"), or "" for just "All 9"."""
    ORDER = ["OK", "WARN", "FAIL", "ERROR"]
    KEYS = ["ALL"] + ORDER
    TIPS = {"ALL": "Show every result", "OK": "OK: the check passed", "WARN": "WARN: over a warning limit",
            "FAIL": "FAIL: the check ran and the device failed it", "ERROR": "ERROR: Toner couldn't run the check"}
    picked = Signal(str)                                  # "ALL", "OK", "WARN", "FAIL" or "ERROR"

    def __init__(self, noun=""):
        super().__init__()
        self.noun = noun
        self.counts = {s: 0 for s in self.ORDER}
        self.current = "ALL"
        self.labels = {s: _Chip() for s in self.KEYS}
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        for key, lab in self.labels.items():
            lab.setToolTip(self.TIPS[key])
            lab.setCursor(Qt.CursorShape.PointingHandCursor)
            lab.clicked.connect(lambda k=key: self.pick(k))
            lay.addWidget(lab)
        lay.addStretch(1)
        self.setFixedHeight(32)                               # as tall as a button
        self.set_counts({})

    def pick(self, key):
        self.current = "ALL" if key == self.current and key != "ALL" else key
        self.restyle()
        self.picked.emit(self.current)

    def set_counts(self, counts):
        self.counts = {s: int(counts.get(s, 0)) for s in self.ORDER}
        self.restyle()

    def restyle(self):
        total = sum(self.counts.values())
        t = theme.current() or {}
        for key, lab in self.labels.items():
            n = total if key == "ALL" else self.counts[key]
            noun = (self.noun[:-1] if n == 1 and self.noun.endswith("s") else self.noun) if self.noun else ""
            lab.setText((f"All {n} {noun}" if noun else f"All {n}") if key == "ALL" else f"{n} {key}")
            on = key == self.current
            ring = f" border:1px solid {t.get('accent', '#2563eb')};" if on else ""
            if key == "ALL":
                lab.setStyleSheet(f"background:{t.get('accent_soft', 'transparent') if on else 'transparent'}; color:{t.get('text', 'palette(text)')}; "
                                  f"border-radius:{st.radius()}px; padding:1px 10px; font-weight:600;{ring or ' border:1px solid palette(mid);'}")
            elif n:
                lab.setStyleSheet(st.chip_css(key) + ring)
            else:                                         # nothing of this kind: show it, but quietly
                lab.setStyleSheet(f"background:transparent; color:palette(placeholder-text); border-radius:{st.radius()}px; "
                                  "padding:0px 9px; border:1px solid palette(mid);")


class RefreshButton(QPushButton):
    """The round-arrow button at the top of a section: reads the page again from what Toner has stored (a run from the tray, the
    service or a device window may have moved things on). Its icon follows the theme."""
    TIP = "Refresh: read this page again from what Toner has stored"

    def __init__(self, fn):
        super().__init__()
        self.setProperty("ghost", True)
        self.setObjectName("refresh")
        self.setFixedSize(32, 32)
        self.setToolTip(self.TIP)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.clicked.connect(lambda: fn())
        self._tint = None

    def paintEvent(self, e):
        from ui import icons, theme
        t = theme.current() or {}
        tint = (t.get("icon", t.get("muted", "")), t.get("text", ""))
        if tint != self._tint and tint[0]:
            self._tint = tint
            self.setIcon(icons.icon("refresh", tint[0], tint[1]))
            self.setIconSize(QSize(18, 18))
        super().paintEvent(e)


class SectionHeader(QWidget):
    """The top line of a section: its name, one line of context ("8 devices, 2 failing") and, on the right, Refresh and what counts the
    rows. What acts on the page is in the command bar under it (ui.kit.CommandBar). Every section has one, so where to look is the same."""

    def __init__(self, title, context=""):
        super().__init__()
        self.title = QLabel(title)
        self.title.setProperty("title", True)
        self.context = QLabel(context)
        self.context.setProperty("muted", True)
        self.context.setWordWrap(True)                     # a long line wraps under itself instead of pushing the actions off
        self.context.setMinimumWidth(80)
        self.outer = QVBoxLayout(self)
        self.outer.setContentsMargins(0, 0, 0, 4)
        self.outer.setSpacing(0)
        self.org = QLabel()                                # the organization, over the title while the sidebar is too narrow to name it
        self.org.setProperty("caption", True)
        self.org.hide()
        self.outer.addWidget(self.org)
        self.lay = QHBoxLayout()                           # the line: the title, the context, the actions
        self.lay.setSpacing(10)
        self.outer.addLayout(self.lay)
        self.lay.addWidget(self.title)
        self.lay.addWidget(self.context, 1)
        self._under = False
        self.section, self.up, self.pick, self._always_under = title, None, None, False

    def set_page(self, page):
        """The page of the section that is open: "Tools > Subnet Calculator". "" is the section itself."""
        if self.up is None and page:
            self._add_crumb()
        if self.up is not None:
            self.crumb.setVisible(bool(page))
        switch = self.pick is not None and bool(page)
        self.title.setText(page or self.section)
        self.title.setVisible(not switch)
        if self.pick is not None:
            self.pick.setVisible(switch)
            self.pick.setText(page)
            self.pick.setAccessibleName(f"{page}. Choose another page of {self.section}")
        self._always_under = switch                       # what the page is for reads as a line under its name
        self._place()

    def words(self):
        """The title as it reads: "Tools > Subnet Calculator"."""
        if self.up is None or self.crumb.isHidden():
            return self.title.text()
        return f"{self.section} > {self.title.text()}"

    def offer_pages(self, choose, home):
        """Make the page's name a button that calls choose(button) to offer the others, and the section's name one that calls home()."""
        self._add_crumb()
        self.up.clicked.connect(lambda: home())
        self.up.setToolTip(f"Back to {self.section}  (Alt+Left)")
        self.up.setEnabled(True)
        self.pick = QToolButton()
        self.pick.setProperty("titlemenu", True)
        self.pick.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.pick.setLayoutDirection(Qt.LayoutDirection.RightToLeft)      # the arrow (theme.py) after the name
        self.pick.setIconSize(QSize(12, 12))
        self.pick.setCursor(Qt.CursorShape.PointingHandCursor)
        self.pick.setToolTip("Choose another tool")
        self.pick.clicked.connect(lambda: choose(self.pick))
        self.pick.hide()
        self.lay.insertWidget(self.lay.indexOf(self.title) + 1, self.pick)

    def _add_crumb(self):
        if self.up is not None:
            return
        self.up = QPushButton(self.section)
        self.up.setAutoDefault(False)
        self.up.setProperty("crumb", True)
        self.up.setEnabled(False)                          # a word, until there is somewhere to go back to
        self.crumb = QWidget()
        row = QHBoxLayout(self.crumb)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        mark = QLabel("\u203a")
        mark.setProperty("crumb", True)
        row.addWidget(self.up)
        row.addWidget(mark)
        self.crumb.hide()
        self.lay.insertWidget(0, self.crumb)

    def set_org(self, name):
        """Name the organization over the title, or "" for none."""
        self.org.setText(name)
        self.org.setVisible(bool(name))

    def set_context(self, text):
        self.context.setText(text)
        self._place()

    def add(self, *widgets):
        for w in widgets:
            self.lay.addWidget(w)
        return self

    ROOM = 240                                             # with less than this beside the title, the context goes under the line

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._place()

    def _place(self):
        """The context beside the title while it has room to read there. When the actions leave it a narrow strip (it wrapped into a
        column of single words and made the header as tall as a panel), it goes under the line, at full width."""
        line = [self.lay.itemAt(i).widget() for i in range(self.lay.count())]
        taken = sum(min(max(w.sizeHint().width(), w.minimumWidth()), w.maximumWidth()) + self.lay.spacing()
                    for w in line if w is not None and w is not self.context and not w.isHidden())
        under = bool(self.context.text()) and (self._always_under or self.width() - taken < self.ROOM)
        if under == self._under:
            return
        self._under = under
        if under:
            self.lay.removeWidget(self.context)
            self.lay.insertStretch(self._after_title(), 1)
            self.outer.addWidget(self.context)
        else:
            self.outer.removeWidget(self.context)
            self.lay.takeAt(self._after_title())           # the stretch that stood in for it
            self.lay.insertWidget(self._after_title(), self.context, 1)

    def _after_title(self):
        return self.lay.indexOf(self.pick or self.title) + 1


class filling:
    """`with filling(table):` refill a table without it measuring itself again after every cell. Columns that fit their contents
    are held at their width while the cells go in, then fitted once at the end. Without this, replacing the cells of a table
    that already has a few hundred rows takes seconds: Qt measures every row again after each cell."""

    def __init__(self, table):
        self.table = table

    def __enter__(self):
        hh = self.table.horizontalHeader()
        self.fit = [i for i in range(hh.count()) if hh.sectionResizeMode(i) == QHeaderView.ResizeMode.ResizeToContents]
        for i in self.fit:
            hh.setSectionResizeMode(i, QHeaderView.ResizeMode.Fixed)
        return self.table

    def __exit__(self, *exc):
        hh = self.table.horizontalHeader()
        for i in self.fit:
            hh.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
        return False


class EmptyHint(QWidget):
    """A centred message laid over an empty list or table, with optional buttons for the next step. Show or hide it as the view fills."""
    LINE = 480                                               # the longest line of it, in px

    def __init__(self, view, title, detail="", actions=(), wrap=True):
        super().__init__(view.viewport())
        self.view = view
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.head = QLabel(title)
        self.head.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.head.setWordWrap(wrap)                          # in a narrow list the title wraps instead of being cut off
        self.head.setProperty("hint", True)
        self.sub = QLabel(detail)
        self.sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sub.setProperty("muted", True)
        self.sub.setStyleSheet("background: transparent;")
        self.sub.setWordWrap(wrap)
        lay.addWidget(self.head)
        lay.addWidget(self.sub)
        self.bar = QHBoxLayout()
        self.bar.setSpacing(8)
        self.bar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addSpacing(6)
        lay.addLayout(self.bar)
        self.buttons = []
        self.set_actions(actions)
        view.viewport().installEventFilter(self)
        self._place()

    def set_text(self, title, detail=""):
        self.head.setText(title)
        self.sub.setText(detail)
        self._place()

    def set_actions(self, actions):
        """[(text, callable)] or [(text, callable, primary)]: buttons under the message. The first one is the main one unless said."""
        for b in self.buttons:
            b.hide()
            self.bar.removeWidget(b)
            b.setParent(None)
            b.deleteLater()
        self.buttons = []
        for n, spec in enumerate(actions or ()):
            text, fn = spec[0], spec[1]
            b = QPushButton(text)
            b.setProperty("primary", bool(spec[2]) if len(spec) > 2 else n == 0)
            b.setAutoDefault(False)
            b.clicked.connect(lambda _=False, fn=fn: fn())
            self.bar.addWidget(b)
            self.buttons.append(b)
        # without buttons the hint lets clicks through to the view (right-click, drops); with them it takes only its own rectangle
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, not self.buttons)
        self._place()

    def _place(self):
        r = self.view.viewport().rect()
        self.ensurePolished()                                # measured in the fonts it will be shown in
        m = self.layout().contentsMargins()
        room = r.width() - m.left() - m.right()
        for lab in (self.head, self.sub):                    # a wrapping label is as wide as its text, until it has to wrap
            if lab.wordWrap():
                lab.setMinimumWidth(min(lab.fontMetrics().horizontalAdvance(lab.text()) + 4, max(0, room), self.LINE))
        if not self.buttons:
            self.setGeometry(r)
            return
        hint = self.sizeHint()
        w = min(r.width(), max(hint.width(), 360))
        h = min(r.height(), self.heightForWidth(w) if self.hasHeightForWidth() else hint.height())
        self.setGeometry(r.x() + (r.width() - w) // 2, r.y() + (r.height() - h) // 2, w, h)

    def eventFilter(self, obj, ev):
        if obj is self.view.viewport() and ev.type() == QEvent.Type.Resize:
            self._place()
        return False

class GroupPicker(QToolButton):
    """Drop-down of checkboxes. Nothing ticked means 'everything'; several ticked = union."""
    changed = Signal()

    def __init__(self, all_text="All devices", noun="groups", clear_text=None):
        super().__init__()
        self.all_text, self.noun = all_text, noun
        self.clear_text = clear_text or f"{all_text} (clear selection)"
        self.setProperty("oneSetting", True)                                # what is ticked in it is one setting, however many are offered
        self.boxes = {}
        self.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.setMinimumWidth(170)
        self.menu = QMenu(self)
        self.setMenu(self.menu)
        self._update_text()

    def paintEvent(self, _e):
        """Its words start at the left, as a drop-down's do (a tool button centres them)."""
        p, o = QStylePainter(self), QStyleOptionToolButton()
        self.initStyleOption(o)
        words, o.text = o.text, ""
        p.drawComplexControl(QStyle.ComplexControl.CC_ToolButton, o)
        r = self.rect().adjusted(9, 0, -26, 0)                              # (a drop-down's padding; 26: the arrow)
        role = o.palette.ColorRole.ButtonText
        p.drawItemText(r, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, o.palette, self.isEnabled(),
                       self.fontMetrics().elidedText(words, Qt.TextElideMode.ElideRight, r.width()), role)

    def set_labels(self, labels):
        """Rebuild the list, keeping ticks for labels that still exist. Does not emit."""
        keep = {k for k, b in self.boxes.items() if b.isChecked()} & set(labels)
        self.menu.clear()
        self.boxes = {}
        clear = self.menu.addAction(self.clear_text)
        clear.triggered.connect(self.clear)
        self.menu.addSeparator()
        for label in labels:
            box = QCheckBox(label)
            box.setChecked(label in keep)
            box.toggled.connect(self._toggled)
            act = QWidgetAction(self.menu)
            act.setDefaultWidget(box)             # a widget action keeps the menu open on click
            self.menu.addAction(act)
            self.boxes[label] = box
        self._update_text()

    def selected(self):
        return [k for k, b in self.boxes.items() if b.isChecked()]

    def set_selected(self, labels):
        """Tick exactly these labels (unknown ones are ignored). Does not emit."""
        for k, b in self.boxes.items():
            b.blockSignals(True)
            b.setChecked(k in labels)
            b.blockSignals(False)
        self._update_text()

    def clear(self):
        for b in self.boxes.values():
            b.blockSignals(True)
            b.setChecked(False)
            b.blockSignals(False)
        self._toggled()

    def _toggled(self, *_):
        self._update_text()
        self.changed.emit()

    def _update_text(self):
        sel = self.selected()
        text = ", ".join(sel) if sel else self.all_text
        self.setText(text if len(text) <= 32 else f"{len(sel)} {self.noun} selected")
        self.setToolTip(", ".join(sel) if sel else self.all_text)


class MenuPlacer(QObject):
    """A menu that drops down from a button (New session, More, Add channel, the filters) opens above the button when there is
    not room for it below, inside Toner's window as well as on the screen. Qt only checks the screen, and under WSLg (and some
    Linux desktops) the screen it is told about is not the one shown, so a menu near the bottom was cut off.
    A window or dialog gets its title bar in the page's colour here too, as it first shows (Windows 11), and a drop-down's list its size."""

    def eventFilter(self, obj, event):
        if event.type() != QEvent.Type.Show:
            return False
        if isinstance(obj, QWidget) and obj.isWindow() and obj.windowType() in (Qt.WindowType.Window, Qt.WindowType.Dialog):
            winlook.paint_title_bar(obj, theme.current())
        if isinstance(obj, QMenu):
            button = obj.parentWidget()
            if isinstance(button, QAbstractButton) and button.isVisible():
                place_menu(obj, button)
        elif isinstance(obj, QWidget) and obj.windowType() == Qt.WindowType.Popup and isinstance(obj.parentWidget(), QComboBox):
            fit_list(obj, obj.parentWidget())
        return False


TOOL_ACTIONS = (("ping", "Live Ping"), ("mtr", "Path Monitor (MTR)"), ("tls", "TLS Certificates"), ("snmp", "SNMP"))   # (Tools' names)


def add_tools_menu(menu, dev, emit):
    """A device's menu: "Open in Tools" with the tools that take a device; emit(tool key, device) opens one with it filled in."""
    keys = {"ping": "live-ping", "mtr": "path-monitor", "tls": "tls", "snmp": "snmp"}
    shown = [(k, label) for k, label in TOOL_ACTIONS if perms.allowed("tool:" + keys[k])]
    if not shown:
        return None
    sub = menu.addMenu("Open in Tools")
    for key, label in shown:
        sub.addAction(label, lambda k=key: emit(k, dev))
    return sub


def can_connect(kind):
    """Whether the signed-in role may open an SSH ('ssh') or Remote Desktop ('rdp') session."""
    return perms.allowed("tool:rdp" if kind == "rdp" else "tool:sessions")


class KeyboardAccess(QObject):
    """Every widget as it is first shown: Tab leaves a list that cannot be edited (Qt's tables move from cell to cell, so Tab
    never got out of Needs attention), a button that is only an icon is called by its tooltip, and a box is called by the
    label beside it (else its placeholder). Screen readers read those names; nothing on screen changes.

    A button, a tick box or a page list shows the focus ring only when the keyboard brought the focus there (the property kbfocus, in the stylesheet),
    as Windows does: a click does not leave a ring behind."""
    BY_KEYS = (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason, Qt.FocusReason.ShortcutFocusReason)

    def eventFilter(self, obj, event):
        try:
            kind = event.type()
            if kind in (QEvent.Type.FocusIn, QEvent.Type.FocusOut):
                if isinstance(obj, QAbstractButton) or obj.objectName() in ("nav", "settingsNav"):
                    self._ring(obj, kind == QEvent.Type.FocusIn and event.reason() in self.BY_KEYS)
            else:
                self._name(obj, kind)
        except RuntimeError:                       # a widget already deleted (it happens mid-teardown): a filter on everything that
            quiet.ignored()                        # raises makes Qt report it at every later event, as a growing pop-up
        return False

    @staticmethod
    def _ring(w, on):
        if bool(w.property("kbfocus")) != on:
            w.setProperty("kbfocus", on)
            w.style().unpolish(w)
            w.style().polish(w)
            w.update()

    def _name(self, obj, kind):
        if kind == QEvent.Type.Polish:
            if isinstance(obj, QAbstractItemView) and obj.editTriggers() == QAbstractItemView.EditTrigger.NoEditTriggers:
                obj.setTabKeyNavigation(False)
            elif isinstance(obj, QAbstractButton):
                self._name_button(obj)
            elif isinstance(obj, (QLineEdit, QComboBox, QAbstractSpinBox)) and not obj.accessibleName():
                name = form_label(obj) or (obj.placeholderText() if isinstance(obj, QLineEdit) else "")
                if name:
                    obj.setAccessibleName(name)
        elif kind == QEvent.Type.ToolTipChange and isinstance(obj, QAbstractButton) and obj.property("tipName"):
            self._name_button(obj)                                           # the fold button says the other thing once used

    @staticmethod
    def _name_button(b):
        if b.text() or (b.accessibleName() and not b.property("tipName")) or not b.toolTip():
            return
        b.setAccessibleName(b.toolTip().split("\n")[0].split("   (")[0].strip())
        b.setProperty("tipName", True)


def _item(lay, i, role):
    return lay.itemAt(i) if role is None else lay.itemAt(i, role)


def _let_go(lay, item):
    """PySide keeps the wrapper itemAt returns for as long as the layout lives, and is not told when C++ deletes the item (removeRow,
    a widget deleted): a new object at that address would come back as the dead item, or crash. A nested layout is a QObject (PySide
    hears when it goes), and a layout written in Python (FlowLayout) keeps its items in a list of its own: both are left alone."""
    if item is not None and not isinstance(item, QObject) and not isinstance(type(lay).itemAt, types.FunctionType):
        Shiboken.invalidate(item)


def widget_at(lay, i, role=None):
    """The widget a layout holds at i (on a QFormLayout: row i, role), or None. Use this, not lay.itemAt(i).widget() (see _let_go)."""
    item = _item(lay, i, role)
    w = item.widget() if item is not None else None
    _let_go(lay, item)
    return w


def layout_at(lay, i, role=None):
    """The layout a layout holds at i (on a QFormLayout: row i, role), or None. Use this, not lay.itemAt(i).layout() (see _let_go)."""
    item = _item(lay, i, role)
    child = item.layout() if item is not None else None
    _let_go(lay, item)
    return child


def form_label(w):
    """The text of the label a form shows beside `w`, without its colon (or "")."""
    p = w.parentWidget()
    top = p.layout() if p is not None else None
    for lay in [top] + top.findChildren(QFormLayout) if top is not None else []:   # nested layouts are the top one's children
        if isinstance(lay, QFormLayout):
            lab = lay.labelForField(w)
            if isinstance(lab, QLabel) and lab.text():
                return lab.text().replace("&", "").rstrip(": ").strip()
    return ""


def place_menu(menu, button):
    """Put `menu` below `button`, or above it when it would not fit below (in the window and on the screen)."""
    win = button.window()
    top_left = button.mapToGlobal(QPoint(0, 0))
    below, above = top_left.y() + button.height(), top_left.y()
    h = menu.sizeHint().height()
    bounds = win.geometry() if win is not None else None
    screen = button.screen().availableGeometry() if button.screen() else None
    limit = min(r.bottom() for r in (bounds, screen) if r is not None) if (bounds or screen) else None
    if limit is not None and below + h > limit and above - h >= ((screen.top() if screen else 0)):
        menu.move(menu.x(), above - h)


def fit_list(popup, box):
    """A drop-down's open list, as it shows: as wide as its longest line (Qt makes it as wide as the box, which cuts a long device name), and
    ending at a whole row where the screen has no room for all of them."""
    view, screen = box.view(), box.screen().availableGeometry()
    want = view.sizeHintForColumn(box.modelColumn()) + popup.width() - view.width() + 2 * view.frameWidth()
    if box.count() > box.maxVisibleItems():
        want += view.verticalScrollBar().sizeHint().width()
    g = popup.geometry()
    if want > g.width():
        want = min(want, screen.width())
        g = QRect(max(screen.left(), min(g.x(), screen.right() + 1 - want)), g.y(), want, g.height())
    inside, row = view.height() - 2 * view.frameWidth(), view.sizeHintForRow(0)
    if row > 0 and row < inside < row * min(box.count(), box.maxVisibleItems()):
        part = inside % row
        g.setHeight(g.height() - part)
        if g.y() < box.mapToGlobal(QPoint(0, 0)).y():               # it opened above the box: it stays against it
            g.translate(0, part)
    if g != popup.geometry():
        popup.setGeometry(g)


def gate_push(btn, enabled=True, needed=True):
    """Enable a button that writes to a device only when `enabled` and the role has "push"; the tooltip says why when it's the role."""
    blocked = needed and not perms.allowed("push")
    if not hasattr(btn, "_base_tip"):
        btn._base_tip = btn.toolTip()
    btn.setEnabled(enabled and not blocked)
    btn.setToolTip(perms.REASON if blocked else btn._base_tip)
