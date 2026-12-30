"""The window for a link that a person adds to the topology map, and a note as it stands on the map (core/byhand.py keeps both)."""
from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QFontMetricsF, QPainter, QPen
from PySide6.QtWidgets import QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QGraphicsItem, QGraphicsObject, QInputDialog, QLabel, QLineEdit, QMessageBox

from core import byhand
from ui import status as st


class HandLinkDialog(QDialog):
    """A link's two ends, each a tile of the map, a device of the inventory or a name of your own, with their ports and what it is."""
    def __init__(self, places, link=None, parent=None):
        """places: [(what it is called, what its tile goes by)]."""
        super().__init__(parent)
        self.link = dict(link or {})
        self.setWindowTitle("Edit link" if self.link.get("id") else "Add a link")
        self.setMinimumWidth(440)
        form = QFormLayout(self)
        about = QLabel("For a link that no device tells of. Pick a device, or type a name for something Toner can't see, such as a provider's box. Discoveries leave it alone.")
        about.setWordWrap(True)
        about.setProperty("muted", True)
        form.addRow(about)
        self.ends, self.ports = {}, {}
        for s, what in (("a", "Device"), ("b", "Other end")):
            box, port = QComboBox(), QLineEdit(self.link.get(f"{s}_port") or "")
            box.setEditable(True)
            box.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
            box.completer().setFilterMode(Qt.MatchFlag.MatchContains)
            box.completer().setCompletionMode(box.completer().CompletionMode.PopupCompletion)
            for text, key in places:
                box.addItem(text, key)
            at = box.findData(self.link.get(s)) if self.link.get(s) else -1
            box.setCurrentIndex(at)
            if at < 0:
                box.setEditText(self.link.get(s) or "")
            box.setAccessibleName(what)
            port.setPlaceholderText("Optional, e.g. Gi1/0/24")
            port.setAccessibleName(f"{what}: port")
            form.addRow(what, box)
            form.addRow("Its port", port)
            self.ends[s], self.ports[s] = box, port
        self.text = QLineEdit(self.link.get("text") or "")
        self.text.setMaxLength(byhand.LONGEST)
        self.text.setPlaceholderText("Optional, e.g. Dark fibre to the annex")
        self.text.setAccessibleName("What it is")
        form.addRow("What it is", self.text)
        self.wireless = QCheckBox("Wireless")
        self.wireless.setChecked(bool(self.link.get("wireless")))
        form.addRow("", self.wireless)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)
        self.ends["b" if self.link.get("a") and not self.link.get("b") else "a"].setFocus()

    def _end(self, s):
        """What the end's tile goes by: that of the entry with this very text, else the text."""
        box = self.ends[s]
        text = box.currentText().strip()
        i = box.currentIndex()
        if i < 0 or box.itemText(i) != text:                           # two entries may be called the same: the one that was picked counts
            i = box.findText(text, Qt.MatchFlag.MatchFixedString)
        return box.itemData(i) if i >= 0 else text

    def values(self):
        return {**self.link, "a": self._end("a"), "b": self._end("b"), "a_port": self.ports["a"].text(), "b_port": self.ports["b"].text(), "text": self.text.text(), "wireless": self.wireless.isChecked()}

    def _save(self):
        try:
            byhand.save_link(self.values())
        except ValueError as e:
            QMessageBox.warning(self, self.windowTitle(), str(e))
            return
        self.accept()


def ask_note(parent, about, text=""):
    """The text of a note, or None when the window was closed."""
    said, ok = QInputDialog.getMultiLineText(parent, "Note", f"Note about {about}:" if about else "A note that stands on the map:", text)
    return said if ok else None


PAPER = {False: ("#FFF3BF", "#D9B740", "#4A3B08"), True: ("#4A4018", "#8F7A2C", "#F6E7AE")}      # a note's ground, edge and text on a light and a dark theme


class NoteItem(QGraphicsObject):
    """A note on the map: a slip with its text, which can be dragged, edited with a double-click and removed with a right-click."""
    WIDTH = 220

    def __init__(self, note, view):
        super().__init__()
        self.note, self.view, self.text = note, view, note["text"]
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable, True)
        self.setPos(note["x"], note["y"])
        self.setZValue(3)
        self.setCursor(Qt.CursorShape.SizeAllCursor)
        self.setToolTip("Drag to move, double-click to edit, right-click for actions")
        self._font = QFont()
        self._font.setPointSizeF(9.0)
        fm = QFontMetricsF(self._font)
        long = any(fm.horizontalAdvance(w) > self.WIDTH for w in self.text.split())      # only a word that does not fit is broken
        self._wrap = int(Qt.TextFlag.TextWordWrap) | (int(Qt.TextFlag.TextWrapAnywhere) if long else 0)
        box = fm.boundingRect(QRectF(0, 0, self.WIDTH, 10000), self._wrap, self.text)
        self.size = (box.width() + 20, box.height() + 14)

    def boundingRect(self):
        return QRectF(-1, -1, self.size[0] + 2, self.size[1] + 2)

    def paint(self, p, option, widget=None):
        ground, edge, ink = PAPER[st.dark()]
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor(edge), 1.2))
        p.setBrush(QBrush(QColor(ground)))
        p.drawRoundedRect(QRectF(0, 0, *self.size), 5, 5)
        p.setPen(QColor(ink))
        p.setFont(self._font)
        p.drawText(QRectF(10, 7, self.size[0] - 18, self.size[1] - 12), self._wrap, self.text)

    def moved(self):
        return (self.pos().x(), self.pos().y()) != (self.note["x"], self.note["y"])

    def mouseDoubleClickEvent(self, e):
        e.accept()
        if self.view.on_note:
            self.view.on_note(self.note)
