"""Find a device (Global, on the Overview): the device with this name or address, whichever organization it is in. Matches turn up as the
organizations' files are read, one after another, on a thread; opening one goes to its organization. Ctrl+K lists the same matches."""
from PySide6.QtCore import QEvent, QObject, QTimer, Qt, Signal
from PySide6.QtWidgets import QAbstractItemView, QDialog, QLabel, QLineEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout

from core import db, display, findall, orgs
from core.threads import Thread
from ui import orgboard

ROLE = Qt.ItemDataRole.UserRole
PAUSE = 200                                    # ms without typing before the files are read


class _Reader(Thread):
    found = Signal(object, list)               # itself, more matches
    ended = Signal(object)

    def __init__(self, text, own):
        super().__init__()
        self.text, self.own, self.n = text, own, 0

    def run(self):
        part, org = [], None                   # handed over an organization at a time
        for m in findall.devices(self.text, stop=self.isInterruptionRequested, own=self.own):
            if self.isInterruptionRequested():
                return
            if m["org"] != org and part:
                self.found.emit(self, part)
                part = []
            org = m["org"]
            part.append(m)
            self.n += 1
        if part:
            self.found.emit(self, part)
        self.ended.emit(self)


class Search(QObject):
    """One search at a time: look(text) ends the one before it, whose matches no longer count."""
    found = Signal(list)                       # more matches: [{org, id, name, host, vendor, location}]
    done = Signal(int)                         # all files read (or enough found): how many there were

    def __init__(self, parent=None, own=True):
        super().__init__(parent)
        self.own, self.reader, self.text = own, None, ""
        self._soon = QTimer(self)
        self._soon.setSingleShot(True)
        self._soon.setInterval(PAUSE)
        self._soon.timeout.connect(self._start)

    def look(self, text):
        self.stop()
        self.text = text.strip()
        if self.text:
            self._soon.start()

    def busy(self):
        return self._soon.isActive() or self.reader is not None

    def stop(self):
        self._soon.stop()
        if self.reader is not None:
            self.reader.requestInterruption()
            self.reader = None                 # (core.threads keeps it until it has ended; what it still finds is not for this search)

    def _start(self):
        r = self.reader = _Reader(self.text, self.own)
        r.found.connect(self._got)
        r.ended.connect(self._ended)
        r.start()

    def _got(self, r, part):
        if r is self.reader:
            self.found.emit(part)

    def _ended(self, r):
        if r is self.reader:
            self.reader = None
            self.done.emit(r.n)


class FindDevice(QDialog):
    open_device = Signal(int, str)             # organization, the device's name there

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Find a device")
        self.resize(720, 460)
        self.box = QLineEdit()
        self.box.setPlaceholderText("Name, address, vendor or location")
        self.box.setClearButtonEnabled(True)
        self.box.setAccessibleName("Find a device")
        self.box.setToolTip("Looks in every organization. Several words must all match.")
        self.tree = QTreeWidget()
        self.tree.setAccessibleName("Devices found")
        self.tree.setHeaderLabels(["Device", "Address", "Vendor", "Location", "Organization"])
        self.tree.setRootIsDecorated(False)
        self.tree.setUniformRowHeights(True)
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.itemActivated.connect(lambda it, _c: self._open(it))        # Enter, or a double-click
        self.info = QLabel("")
        self.info.setProperty("muted", True)
        lay = QVBoxLayout(self)
        lay.addWidget(self.box)
        lay.addWidget(self.tree, 1)
        lay.addWidget(self.info)
        self.search = Search(self)
        self.search.found.connect(self._add)
        self.search.done.connect(self._done)
        self.box.textChanged.connect(self._typed)
        self.box.returnPressed.connect(lambda: self._open(self.tree.currentItem()))
        self.box.installEventFilter(self)
        self._typed("")

    def eventFilter(self, obj, e):
        """The arrow keys go through the matches while typing."""
        if e.type() == QEvent.Type.KeyPress and e.key() in (Qt.Key.Key_Down, Qt.Key.Key_Up) and self.tree.topLevelItemCount():
            at = self.tree.indexOfTopLevelItem(self.tree.currentItem()) + (1 if e.key() == Qt.Key.Key_Down else -1)
            self.tree.setCurrentItem(self.tree.topLevelItem(max(0, min(self.tree.topLevelItemCount() - 1, at))))
            return True
        return super().eventFilter(obj, e)

    def popup(self):
        self.show()
        self.raise_()
        self.activateWindow()
        self.box.setFocus()
        self.box.selectAll()
        if self.box.text().strip():                              # closing it ended the search: look again
            self._typed(self.box.text())

    def _typed(self, text):
        self.tree.clear()
        self.colours = {o["id"]: o["colour"] for o in orgs.list_orgs()}
        self.info.setText("Looking..." if text.strip() else "Looks in every organization, one after another. Enter opens the device in its organization.")
        self.search.look(text)

    def _add(self, part):
        for m in part:
            it = QTreeWidgetItem([m["name"], m["host"], display.vendor_name(m["vendor"]) if m["vendor"] else "", m["location"], db.org_name(m["org"])])
            it.setData(0, ROLE, (m["org"], m["name"]))
            it.setIcon(4, orgboard.dot(self.colours.get(m["org"], "")))
            self.tree.addTopLevelItem(it)
        if self.tree.currentItem() is None:
            self.tree.setCurrentItem(self.tree.topLevelItem(0))

    def _done(self, n):
        self.info.setText("No device matches." if not n else f"The first {n} matches. Type more to narrow them down." if n >= findall.LIMIT
                          else f"{n} device{'s' if n != 1 else ''}.")

    def _open(self, item):
        if item is not None:
            self.open_device.emit(*item.data(0, ROLE))

    def hideEvent(self, e):
        self.search.stop()
        super().hideEvent(e)
