"""The offer to download DB-IP's location data (core/geodb.py), where a place could be shown without it: WHOIS Lookup, the Subnet
Calculator and Settings > Connections."""
import threading

from PySide6.QtCore import QCoreApplication, QThread, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget

from core import geodb, updates

OFFER = ("Toner can show where a public address is without an API key, from DB-IP's free database: a 60 MB download that takes 125 MB on "
         "this computer and refreshes itself monthly. Places are then found on this computer, without asking anyone.")
_running = set()                                             # downloads outlive the window that started them


class Download(QThread):
    progress = Signal(int, int)

    def __init__(self, fetch):
        """fetch(progress, cancel) is run off the window's thread: geodb.download here, cvedb.update for the CVE database (ui/cvedata.py)."""
        super().__init__()
        self.fetch = fetch
        self.error, self.cancel = "", threading.Event()

    def stop(self):
        """Toner is closing: let go of the download (what was fetched so far is discarded)."""
        self.cancel.set()
        self.wait(3000)

    def run(self):
        try:
            self.fetch(progress=self.progress.emit, cancel=self.cancel)
        except updates.UpdateError as e:
            self.error = str(e)
        except Exception as e:                               # said beside the button, never a download that ends in silence
            self.error = f"{type(e).__name__}: {e}"


class GetData(QWidget):
    """The offer, its button and the progress. `done` is sent once the data is here."""
    done = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.button = QPushButton("Download location data")
        self.status = QLabel(OFFER)
        self.status.setProperty("muted", True)
        self.status.setWordWrap(True)
        self.bar = QProgressBar()
        self.bar.hide()
        self.worker = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        row.addWidget(self.button)
        row.addStretch(1)
        lay.addWidget(self.status)
        lay.addLayout(row)
        lay.addWidget(self.bar)
        self.button.clicked.connect(self.start)

    def start(self):
        if self.worker is not None:
            return
        self.button.setEnabled(False)
        self.bar.setRange(0, 0)
        self.bar.show()
        self.worker = w = Download(geodb.download)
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
        self.status.setText(error or OFFER)
        if not error:
            self.done.emit()


class LocationData(QWidget):
    """Settings > Connections: which month's data is here, with buttons to fetch or remove it. They act at once, not on Save changes."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.get = GetData()
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.credit = QLabel(geodb.CREDIT)
        self.credit.setOpenExternalLinks(True)
        self.remove = QPushButton("Remove")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        row.addWidget(self.status, 1)
        row.addWidget(self.remove)
        lay.addLayout(row)
        lay.addWidget(self.credit)
        lay.addWidget(self.get)
        self.get.done.connect(self.refresh)
        self.remove.clicked.connect(self._remove)
        self.refresh()

    def refresh(self):
        month, due = geodb.month_name(), geodb.stale()
        self.status.setText(f"DB-IP City Lite, {month}. Used when no API key is saved." if month else "Not downloaded.")
        self.remove.setVisible(bool(month))
        self.credit.setVisible(bool(month))
        self.get.setVisible(not month or due)
        self.get.button.setText("Update location data" if due else "Download location data")

    def _remove(self):
        try:
            geodb.remove()
        except OSError as e:
            self.status.setText(f"Could not be removed: {e.strerror or e}")
            return
        self.refresh()
