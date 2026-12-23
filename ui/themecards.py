"""Settings > Appearance > Theme: System, Light and Dark, each a small picture of the window in it. Clicking one previews it at once;
Save keeps it."""
from PySide6.QtCore import QRect, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QAbstractButton, QButtonGroup, QWidget
from ui import theme, themes, winlook
from ui.widgets import FlowLayout

CARD_W, CARD_H = 152, 124
PICTURE = QRect(8, 8, CARD_W - 16, 80)


class ThemeCard(QAbstractButton):
    """One theme: a mini window (sidebar, a card, a list, a main button) in its colours over its name. System is half light, half dark.
    Checked = the chosen theme (a 2 px accent edge and a filled radio mark)."""

    def __init__(self, name):
        super().__init__()
        self.name = name
        self.setCheckable(True)
        self.setProperty("notSetting", True)                 # the page tells Settings about the choice itself (describe_extra)
        self.setFixedSize(CARD_W, CARD_H)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)
        self.setToolTip(themes.note(name))
        self.setAccessibleName(f"{name} theme")

    def sizeHint(self):
        return QSize(CARD_W, CARD_H)

    def keyPressEvent(self, e):
        if e.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Up, Qt.Key.Key_Down):
            return e.ignore()                                # the row of cards moves the choice (ThemeGrid)
        super().keyPressEvent(e)

    def _picture(self, p, t):
        """The mini window, in one theme's colours."""
        x, y = PICTURE.left(), PICTURE.top()
        p.setPen(Qt.PenStyle.NoPen)

        def bar(left, top, width, height, colour, radius=2):
            p.setBrush(QColor(colour))
            p.drawRoundedRect(QRectF(x + left, y + top, width, height), radius, radius)
        p.fillRect(PICTURE, QColor(t["bg"]))
        bar(6, 12, 26, 8, t["nav_on"])
        bar(6, 13, 2, 6, t["accent"], 1)
        for top in (14, 26, 36):
            bar(11, top, 16, 4, t["muted"])
        p.fillRect(QRect(x + 38, y, 1, PICTURE.height()), QColor(t["border"]))
        bar(46, 9, 40, 6, t["text"])
        bar(102, 7, 26, 10, t["accent"])
        p.setPen(QPen(QColor(t["border"]), 1))
        bar(46.5, 24.5, 81, 48, t["surface"], 4)
        p.setPen(Qt.PenStyle.NoPen)
        for top, status in ((32, "ok"), (45, "warn"), (58, "fail")):
            bar(53, top, 6, 6, t[status], 3)
            bar(64, top + 1, 50, 4, t["muted"])

    def paintEvent(self, _e):
        cur = theme.current() or theme.tokens()
        accent = winlook.accent()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        on, focus = self.isChecked(), bool(self.property("kbfocus"))
        width = 2 if on or focus else 1
        p.setPen(QPen(QColor(cur["ring"] if focus else cur["accent"] if on else cur["border"]), width))
        p.setBrush(QColor(cur["hover"] if self.underMouse() else cur["surface"]))
        edge = width / 2
        p.drawRoundedRect(QRectF(edge, edge, CARD_W - width, CARD_H - width), 8, 8)
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(PICTURE), 4, 4)
        halves = [(themes.LIGHT, 0, 0.5), (themes.DARK, 0.5, 1)] if self.name == themes.SYSTEM else [(self.name, 0, 1)]
        for name, start, end in halves:
            part = QPainterPath()
            part.addRect(QRectF(PICTURE.left() + PICTURE.width() * start, PICTURE.top(), PICTURE.width() * (end - start), PICTURE.height()))
            p.save()
            p.setClipPath(clip.intersected(part))
            self._picture(p, theme.tokens(name, dict(accent=accent)))
            p.restore()
        p.setPen(QPen(QColor(cur["border"]), 1))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(clip)
        # the choice: a radio mark and the name
        mid = (PICTURE.bottom() + CARD_H) / 2 + 1
        p.setPen(QPen(QColor(cur["accent"] if on else cur["edge"]), 5 if on else 1))
        p.setBrush(QColor(cur["input"]))
        r = 5 if on else 7
        p.drawEllipse(QRectF(17 - r, mid - r, 2 * r, 2 * r))
        p.setPen(QColor(cur["text"]))
        p.drawText(QRectF(32, mid - 12, CARD_W - 40, 24), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self.name)


class ThemeGrid(QWidget):
    """The three cards. picked(name) when one is chosen, by a click or an arrow key."""
    picked = Signal(str)

    def __init__(self):
        super().__init__()
        self.cards = {}
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        flow = FlowLayout(8, 8)
        self.setLayout(flow)
        for name in themes.NAMES:
            card = self.cards[name] = ThemeCard(name)
            self.group.addButton(card)
            flow.addWidget(card)
        self.group.buttonClicked.connect(lambda b: self.picked.emit(b.name))

    def set_current(self, name, emit=False):
        card = self.cards.get(name) or self.cards[themes.SYSTEM]
        card.setChecked(True)
        self.restyle()
        if emit:
            self.picked.emit(card.name)

    def keyPressEvent(self, e):
        """An arrow key moves the choice to the card before or after, however the cards are laid out (they wrap in a narrow window)."""
        step = {Qt.Key.Key_Left: -1, Qt.Key.Key_Up: -1, Qt.Key.Key_Right: 1, Qt.Key.Key_Down: 1}.get(e.key())
        if step is None:
            return super().keyPressEvent(e)
        cards = list(self.cards.values())
        at = next((i for i, c in enumerate(cards) if c.hasFocus()), 0) + step
        if 0 <= at < len(cards):
            cards[at].setFocus(Qt.FocusReason.TabFocusReason)
            cards[at].click()

    def current(self):
        b = self.group.checkedButton()
        return b.name if b else themes.SYSTEM

    def restyle(self):
        for c in self.cards.values():
            c.update()
