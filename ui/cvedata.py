"""Settings > Scanning: the CVE database on this computer (core/cvedb.py). Which day's it is, whether anything is wrong with it, and a
button to fetch the newest one now. The button acts at once, not on Save changes."""
from datetime import datetime, timezone

from PySide6.QtCore import QCoreApplication
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget

from core import cvedb, db
from ui.geodata import Download, _running

EVERY = (("scan", "Before every scan"), ("daily", "Once a day"), ("weekly", "Once a week"), ("manual", "Only when I press Update now"))


def _local(text):
    """The stored UTC time in this computer's own, or ''."""
    try:
        return datetime.strptime(text or "", cvedb.FMT).replace(tzinfo=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return ""


class CveDatabase(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.button = QPushButton("Update now")
        self.button.setProperty("notSetting", True)
        self.button.setAutoDefault(False)
        self.bar = QProgressBar()
        self.bar.hide()
        self.worker = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        row.addWidget(self.status, 1)
        row.addWidget(self.button)
        lay.addLayout(row)
        lay.addWidget(self.bar)
        self.button.clicked.connect(self.start)

    def refresh(self):
        day, checked, error = cvedb.date(), _local(db.get_setting("cve_checked")), db.get_setting("cve_error")
        if day:
            said = [f"Built {day}.", f"Last looked for a newer one {checked}." if checked else "", "It is out of date." if cvedb.stale() else ""]
        elif db.get_setting("cve_update") == "manual":
            said = ["Not downloaded. Until it is, scans ask NIST's database online."]
        else:
            said = ["Not downloaded yet. The next scan downloads it."]
        self.status.setText(" ".join(filter(None, said + [f"The last update failed: {error}" if error else ""])))

    def start(self):
        if self.worker is not None:
            return
        self.button.setEnabled(False)
        self.bar.setRange(0, 0)
        self.bar.show()
        self.worker = w = Download(cvedb.update)
        _running.add(w)
        w.progress.connect(self._progress)
        w.finished.connect(self._finished)
        w.finished.connect(lambda: _running.discard(w))
        QCoreApplication.instance().aboutToQuit.connect(w.stop)
        w.start()

    def _progress(self, got, total):
        self.bar.setRange(0, 1000 if total else 0)
        if total:
            self.bar.setValue(int(got * 1000 / total))

    def _finished(self):
        error, self.worker = self.worker.error, None
        self.bar.hide()
        self.button.setEnabled(True)
        self.refresh()
        if error and error not in self.status.text():
            self.status.setText(f"{self.status.text()} The last update failed: {error}")
