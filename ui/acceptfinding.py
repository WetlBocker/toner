"""Scanning > right-click a hardening finding > Accept this finding...: until when, and why (core/accepted.py)."""
from datetime import date, timedelta

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QDialog, QDialogButtonBox, QFormLayout, QLabel, QPlainTextEdit, QVBoxLayout

from core import accepted, db
from ui.settings_base import note, result_line

SPANS = ((30, "30 days"), (90, "90 days"), (180, "180 days"), (365, "1 year"))
LISTED = 8                                    # findings named in the dialog; more are counted


class AcceptDialog(QDialog):
    def __init__(self, rows, parent=None):
        super().__init__(parent)
        self.rows = rows
        one = len(rows) == 1
        self.setWindowTitle("Accept this finding" if one else f"Accept {len(rows)} findings")
        self.setMinimumWidth(520)
        lines = [f"{db.label(r.device)}: {r.check[len(accepted.PREFIX):]}. {r.message}" for r in rows[:LISTED]]
        what = QLabel("\n".join(lines + ([f"and {len(rows) - LISTED} more"] if len(rows) > LISTED else [])))
        what.setTextFormat(Qt.TextFormat.PlainText)                # a device's words, never markup
        what.setWordWrap(True)
        self.reason = QPlainTextEdit()
        self.reason.setPlaceholderText("Such as: the old NMS needs it until it is replaced, ticket 1234")
        self.reason.setAccessibleName("Reason")
        self.reason.setMaximumHeight(90)
        self.reason.setTabChangesFocus(True)
        self.span = QComboBox()
        for days, text in SPANS:
            self.span.addItem(f"{text}, until {date.today() + timedelta(days=days):%Y-%m-%d}", days)
        self.span.setCurrentIndex(1)
        form = QFormLayout()
        form.addRow("Reason", self.reason)
        form.addRow("For", self.span)
        self.result = result_line()
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.ok = self.buttons.addButton("Accept", QDialogButtonBox.ButtonRole.AcceptRole)
        self.buttons.accepted.connect(self.save)
        self.buttons.rejected.connect(self.reject)
        self.reason.textChanged.connect(self._typed)
        lay = QVBoxLayout(self)
        lay.addWidget(what)
        before = accepted.entry_for(rows[0]) if one else None      # it was accepted once, and that ended
        if before:
            over = before["until"] < date.today().isoformat()
            lay.addWidget(note(f"Accepted before by {before['who']}, until {before['until']}. " +
                               ("That day has passed." if over else "The scan has found something else since.")))
            self.reason.setPlainText(before["reason"])
        lay.addLayout(form)
        lay.addWidget(note("It no longer counts as a problem, and the reports list it as accepted, with your name and the reason. It comes back after "
                           "the last day, or sooner if a scan finds something worse or something else. The audit log keeps a line."))
        lay.addWidget(self.result)
        lay.addWidget(self.buttons)
        self._typed()

    def _typed(self):
        self.ok.setEnabled(bool(self.reason.toPlainText().strip()))

    def save(self):
        try:
            accepted.accept(self.rows, self.reason.toPlainText(), date.today() + timedelta(days=self.span.currentData()))
        except accepted.Refused as e:
            self.result.setText(str(e))
            return
        self.accept()
