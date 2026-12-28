"""Check organizations: which ones to check now (the Overview, with Global picked). They go through the same queue as the schedules
(core/jobs.py), a few at once, ahead of those that are only due."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QDialog, QDialogButtonBox, QLabel, QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout

from core import db, orgs
from ui import orgboard


class CheckOrgs(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Check organizations")
        self.resize(420, 480)
        with db.within(db.GLOBAL):
            n = int(db.get_setting("checks_at_once"))
        self.note = QLabel(f"Runs the checks of every enabled device in the organizations you tick, {n} organization{'s' if n != 1 else ''} at a time.")
        self.note.setWordWrap(True)
        self.find = QLineEdit()
        self.find.setPlaceholderText("Search organizations")
        self.find.setClearButtonEnabled(True)
        self.all = QCheckBox("Select all")
        self.list = QListWidget()
        self.list.setAccessibleName("Organizations")
        for o in orgs.list_orgs(archived=False):
            it = QListWidgetItem(orgboard.dot(o["colour"]), o["name"] + (f" ({o['code']})" if o.get("code") else ""))
            it.setData(Qt.ItemDataRole.UserRole, o["id"])
            it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            it.setCheckState(Qt.CheckState.Unchecked)
            self.list.addItem(it)
        buttons = QDialogButtonBox()
        self.go = buttons.addButton("Check", QDialogButtonBox.ButtonRole.AcceptRole)
        self.go.setProperty("primary", True)
        buttons.addButton("Cancel", QDialogButtonBox.ButtonRole.RejectRole)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.find.textChanged.connect(self._filter)
        self.all.clicked.connect(self._tick_all)
        self.list.itemChanged.connect(lambda _it: self._count())
        lay = QVBoxLayout(self)
        for w in (self.note, self.find, self.all):
            lay.addWidget(w)
        lay.addWidget(self.list, 1)
        lay.addWidget(buttons)
        self._count()
        self.find.setFocus()

    def _items(self):
        return [self.list.item(i) for i in range(self.list.count())]

    def _filter(self, text):
        words = text.lower().split()
        for it in self._items():
            it.setHidden(not all(w in it.text().lower() for w in words))
        self._count()

    def _tick_all(self, on):
        """Those the search shows; the others stay as they are."""
        self.list.blockSignals(True)
        for it in self._items():
            if not it.isHidden():
                it.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)
        self.list.blockSignals(False)
        self.list.viewport().update()
        self._count()

    def _count(self):
        n, shown = len(self.chosen()), [it for it in self._items() if not it.isHidden()]
        self.go.setText(f"Check {n} organization{'s' if n != 1 else ''}" if n else "Check")
        self.go.setEnabled(bool(n))
        self.all.setChecked(bool(shown) and all(it.checkState() == Qt.CheckState.Checked for it in shown))

    def chosen(self):
        """The organizations ticked (their ids), hidden by the search or not."""
        return [it.data(Qt.ItemDataRole.UserRole) for it in self._items() if it.checkState() == Qt.CheckState.Checked]
