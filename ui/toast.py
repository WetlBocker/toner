"""A short confirmation that fades by itself ("Saved", "Changed 3 devices"), for results that need no click to acknowledge.
Anything the person must read carefully (where a secret was written, a list of what an import skipped) stays a message box, and a
problem that belongs to the page is an InlineMessage on it (ui/kit.py)."""
from PySide6.QtCore import QPropertyAnimation, QRectF, QTimer, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QGraphicsOpacityEffect, QLabel

from ui import icons, status as st, theme
from ui.theme import SPACE

SHOWN_MS = 4000
PROBLEM_MS = 7000                             # a problem stays longer: it is read, not glanced at
history = []                                  # the last few texts shown, newest last (what the tests read)
FADE_MS = 400
SHADOW = 12                                   # the room round the card for its shadow
ICON = 20
LEFT, RIGHT, ABOVE = SHADOW + SPACE["card"] + ICON + SPACE["row"], SHADOW + SPACE["card"], SHADOW + SPACE["row"]      # from the edges to the words


class Toast(QLabel):
    """A card in the theme's colours with a shadow, an icon and the words."""

    def __init__(self, window):
        super().__init__(window)
        self.problem = False
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)      # never in the way of what is underneath
        self.setWordWrap(True)
        self.setObjectName("toast")
        self.effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.effect)
        self.fade = QPropertyAnimation(self.effect, b"opacity", self)
        self.fade.setDuration(FADE_MS)
        self.fade.finished.connect(self._faded)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._start_fade)
        self.hide()

    def show_text(self, text, problem=False):
        from ui.kit import announce
        self.problem = problem
        self.setText(text)
        self.fade.stop()
        self.effect.setOpacity(1.0)
        self.ensurePolished()                                                      # measured in the font it is shown in
        room = max(240, min(560, self.parentWidget().width() - 48))
        wide = self.fontMetrics().horizontalAdvance(text) + 4 + LEFT + RIGHT                 # one line if it fits, else wrapped at the room there is
        self.setFixedWidth(max(140, min(room, wide)))
        inner = self.width() - LEFT - RIGHT
        high = self.fontMetrics().boundingRect(0, 0, inner, 10000, int(Qt.TextFlag.TextWordWrap), text).height()
        self.setFixedHeight(max(high, ICON) + 2 * ABOVE)
        self.place()
        self.show()
        self.raise_()
        announce(self, text, urgent=problem)
        self.timer.start(PROBLEM_MS if problem else SHOWN_MS)

    def paintEvent(self, _e):
        t = theme.now()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        card, r = QRectF(self.rect()).adjusted(SHADOW, SHADOW, -SHADOW, -SHADOW), t["r_card"]
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(SHADOW, 0, -2):                        # rings of a faint black, each a little smaller: a soft shadow, lower than the card
            p.setBrush(QColor(0, 0, 0, 14 if t["dark"] else 7))
            p.drawRoundedRect(card.adjusted(-i, -i + 4, i, min(i + 4, SHADOW)), r + i, r + i)
        p.setPen(QPen(QColor(t["border"]), 1))
        p.setBrush(QColor(t["surface"]))
        p.drawRoundedRect(card.adjusted(0.5, 0.5, -0.5, -0.5), r, r)
        name, ink = ("fail-fill", st.ink("FAIL")) if self.problem else ("ok-fill", t["accent_ink"])
        icons.icon(name, ink).paint(p, int(card.x()) + SPACE["card"], int(card.center().y() - ICON / 2), ICON, ICON)
        p.setPen(QColor(t["text"]))
        p.drawText(self.rect().adjusted(LEFT, ABOVE, -RIGHT, -ABOVE), int(Qt.AlignmentFlag.AlignVCenter | Qt.TextFlag.TextWordWrap), self.text())

    def place(self):
        p = self.parentWidget()
        self.move((p.width() - self.width()) // 2, p.height() - self.height() - 28 + SHADOW)

    def _start_fade(self):
        self.fade.setStartValue(1.0)
        self.fade.setEndValue(0.0)
        self.fade.start()

    def _faded(self):
        if self.effect.opacity() == 0.0:
            self.hide()


def toast(widget, text, problem=False):
    """Show `text` at the bottom of the window that holds `widget` (one at a time: a new one replaces the last)."""
    win = widget.window() if widget is not None else None
    if win is None:
        return None
    from core import session
    if session.state() == "locked":
        return None                               # nobody could read it (ui/lockscreen.py)
    win = getattr(win, "desk", win)               # Toner's own window: on what the lock swaps out, never over the lock
    t = win.findChild(Toast, "toast", Qt.FindChildOption.FindDirectChildrenOnly)
    if t is None:
        t = Toast(win)
    t.show_text(text, problem)
    history.append(text)
    del history[:-20]
    return t
