"""Ctrl+K: type to jump to a section, tool, device, setting, check or action. With Global picked, the devices of every organization are
looked for as well, from two letters on (ui/finddevice.Search); they come after the rest."""
from PySide6.QtCore import QEvent, Qt
from PySide6.QtWidgets import QDialog, QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout
from ui import watch
from ui.theme import SPACE

FOUND = 50                              # an organization's devices listed at most (Find a device has the rest)


class CommandPalette(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)      # a popup: a click anywhere else, or Esc, closes it
        self.setProperty("ownFrame", True)      # (ui.dialogframe: a small panel, not a window)
        self.setMinimumWidth(560)
        self.entries = []                       # (label, hint, callable)
        self.search, self.open_found, self.n_found = None, None, 0
        self.box = QLineEdit()
        self.box.setPlaceholderText("Go to a section, tool, device or setting, or run an action...")
        self.list = QListWidget()
        self.list.setMinimumHeight(320)
        self.list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(SPACE["row"], SPACE["row"], SPACE["row"], SPACE["row"])
        lay.setSpacing(SPACE["control"])
        lay.addWidget(self.box)
        lay.addWidget(self.list)
        self.box.textChanged.connect(self.filter)
        self.box.installEventFilter(self)
        self.list.itemActivated.connect(self.run_item)
        self.list.itemClicked.connect(self.run_item)

    def set_entries(self, entries, open_found=None):
        """open_found(organization, device name): also look for devices in every organization."""
        self.entries, self.open_found = entries, open_found
        if open_found and self.search is None:
            from ui.finddevice import Search
            self.search = Search(self, own=False)          # (Global's own are among the entries)
            self.search.found.connect(self._found)

    def popup(self):
        self.box.clear()
        self.filter("")
        if self.parent():
            g = self.parent().geometry()
            self.move(g.center().x() - self.width() // 2, g.top() + 90)
        watch.add(self)                         # to see a click anywhere else in Toner
        self.show()
        self.raise_()
        self.activateWindow()
        self.box.setFocus()

    def hideEvent(self, e):
        watch.remove(self)
        if self.search:
            self.search.stop()
        super().hideEvent(e)

    def filter(self, text):
        words = text.lower().split()
        self.list.clear()
        shown = 0
        for label, hint, fn in self.entries:
            hay = f"{label} {hint}".lower()
            if all(w in hay for w in words):
                it = QListWidgetItem(f"{label}    {hint}" if hint else label)
                it.setData(Qt.ItemDataRole.UserRole, fn)
                self.list.addItem(it)
                shown += 1
                if shown >= 60:
                    break
        if self.list.count():
            self.list.setCurrentRow(0)
        self.n_found = 0
        if self.search:
            self.search.look(text if self.open_found and len(text.strip()) >= 2 else "")

    def _found(self, part):
        from core import db
        for m in part[:max(0, FOUND - self.n_found)]:
            it = QListWidgetItem(f"Device: {m['name']}    {m['host']}, {db.org_name(m['org'])}")
            it.setData(Qt.ItemDataRole.UserRole, lambda m=m: self.open_found(m["org"], m["name"]))
            self.list.addItem(it)
            self.n_found += 1
        if self.n_found >= FOUND:
            self.search.stop()
        if self.list.currentRow() < 0:
            self.list.setCurrentRow(0)

    def run_item(self, item):
        fn = item.data(Qt.ItemDataRole.UserRole)
        self.hide()
        if fn:
            fn()

    def eventFilter(self, obj, ev):
        if self.isVisible() and ev.type() == QEvent.Type.MouseButtonPress and hasattr(ev, "globalPosition"):
            if not self.frameGeometry().contains(ev.globalPosition().toPoint()):      # a click outside the search closes it (the click still goes through)
                self.hide()
            return False
        if obj is self.box and ev.type() == QEvent.Type.KeyPress:
            k = ev.key()
            if k in (Qt.Key.Key_Down, Qt.Key.Key_Up):
                row = self.list.currentRow() + (1 if k == Qt.Key.Key_Down else -1)
                self.list.setCurrentRow(max(0, min(self.list.count() - 1, row)))
                return True
            if k in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                if self.list.currentItem():
                    self.run_item(self.list.currentItem())
                return True
            if k == Qt.Key.Key_Escape:
                self.hide()
                return True
        return super().eventFilter(obj, ev)
