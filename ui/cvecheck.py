"""Check CVEs (the Scanning page): whether the devices shown are affected by CVEs the user enters, from the same sources as Scan
(core.advisories.check_all). The answers show here only: they are not saved and not part of the Scanning list or its reports.
With Global picked it goes through every organization instead (check_orgs): a row for each, with how many of its devices are affected."""
from PySide6.QtCore import QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout

from core import advisories, db
from core.threads import Thread
from ui.detaillist import DetailList

TITLE = "Check CVEs"
PROMPT = "Enter or paste CVE IDs. Toner picks out each one, such as CVE-2024-55591."
NONE_ENTERED = "No CVE IDs found in what you entered."
NO_DEVICES = "No enabled devices are shown."
PROMPT_ORGS = PROMPT + " Every organization is checked, one after another."
ORG_COLUMNS = [("name", "Organization"), ("affected", "Affected"), ("unsure", "Cannot tell"), ("checked", "Devices"), ("details", "Details")]
COLUMNS = [("device", "Device"), ("cve", "CVE"), ("status", "Status"), ("details", "Details")]


def checking(cves, devices):
    n, m = len(cves), len(devices)
    return f"Checking {n} CVE{'s' if n != 1 else ''} on {m} device{'s' if m != 1 else ''}..."


class CheckWorker(Thread):
    batch = Signal(object, list)               # itself, more rows

    def __init__(self, devices, cves):
        super().__init__()
        self.devices, self.cves = devices, cves

    def run(self):
        advisories.check_all(self.devices, self.cves, on_rows=lambda rows: self.batch.emit(self, rows), stop=self.isInterruptionRequested)


class OrgsWorker(Thread):
    batch = Signal(object, list)

    def __init__(self, cves):
        super().__init__()
        self.cves = cves

    def run(self):
        advisories.check_orgs(self.cves, lambda n: self.batch.emit(self, [n]), stop=self.isInterruptionRequested)


def org_row(n):
    """What check_orgs says of one organization, as a row."""
    details = ", ".join(f"{cve}: {k:,}" for cve, k in sorted(n["cves"].items(), key=lambda x: -x[1]))
    return {**n, "name": db.org_name(n["org"]), "details": "; ".join(x for x in (details, n["why"]) if x) or ("Not affected" if n["checked"] and not n["unsure"] else ""), "link": ""}


class CveCheckDialog(QDialog):
    open_org = Signal(int)                       # Global: an organization's row was double-clicked

    def __init__(self, devices_shown, parent=None):
        """devices_shown() gives the devices to check, asked each time Check is pressed (the search and filter may have changed)."""
        super().__init__(parent)
        self.devices_shown, self.worker, self.rows = devices_shown, None, []
        self.setWindowTitle(TITLE)
        self.resize(860, 520)
        self.columns = COLUMNS                   # of the rows in the list: the devices', or the organizations'
        self.prompt = prompt = QLabel(PROMPT)
        prompt.setWordWrap(True)
        self.box = QPlainTextEdit()
        self.box.setAccessibleName("CVE IDs")
        self.box.setFixedHeight(72)
        self.go = QPushButton("Check")
        self.go.setProperty("primary", True)
        self.go.clicked.connect(self.check)
        self.halt = QPushButton("Stop")
        self.halt.clicked.connect(self.stop)
        self.halt.hide()
        self.info = QLabel("")
        self.info.setProperty("muted", True)
        self.table = DetailList()
        self.table.setAccessibleName(TITLE)
        self.table.doubleClicked.connect(self._open)
        row = QHBoxLayout()
        row.addWidget(self.info, 1)
        row.addWidget(self.halt)
        row.addWidget(self.go)
        lay = QVBoxLayout(self)
        lay.addWidget(prompt)
        lay.addWidget(self.box)
        lay.addLayout(row)
        lay.addWidget(self.table, 1)

    def showEvent(self, e):
        super().showEvent(e)
        self.prompt.setText(PROMPT_ORGS if db.above_orgs() else PROMPT)

    def stop(self):
        if self.worker:
            self.stopped = True
            self.worker.requestInterruption()
            self.halt.setEnabled(False)

    def running(self):
        return bool(self.worker and self.worker.isRunning())

    def check(self, _=False, own=False):
        """own: in Global too, only the devices shown (Global's row was opened)."""
        if self.running():
            return
        cves = advisories.cve_ids(self.box.toPlainText())
        if not cves:
            self.info.setText(NONE_ENTERED)
            return
        orgs = len(db.each_org()) if db.above_orgs() and not own else 0
        devices = [] if orgs else self.devices_shown()
        if not orgs and not devices:
            self.info.setText(NO_DEVICES)
            return
        self.stopped = False
        self.rows, self.columns = [], ORG_COLUMNS if orgs else COLUMNS
        self.table.show_rows([], self.columns)
        self.says = f"Checking {len(cves)} CVE{'s' if len(cves) != 1 else ''} in {orgs - 1} organization{'s' if orgs != 2 else ''}" if orgs else ""
        self.info.setText(self.says + "..." if orgs else checking(cves, devices))
        self.go.setEnabled(False)
        self.halt.setEnabled(True)
        self.halt.setVisible(bool(orgs))
        self.worker = OrgsWorker(cves) if orgs else CheckWorker(devices, cves)
        self.worker.batch.connect(self._add)
        self.worker.finished.connect(self._done)
        self.worker.start()

    def reset(self):
        """Another organization was picked: a check still going stops, and what it found goes with it. The CVEs typed stay."""
        if self.running():
            self.worker.requestInterruption()
        self.worker, self.rows, self.columns = None, [], COLUMNS
        self.table.show_rows([], self.columns)
        self.prompt.setText(PROMPT_ORGS if db.above_orgs() else PROMPT)
        self.info.setText("")
        self.halt.hide()
        self.go.setEnabled(True)

    def _add(self, worker, rows):
        if worker is not self.worker:                            # of the organization before
            return
        if self.columns is ORG_COLUMNS:                          # (Global itself has no row without devices of its own)
            self.rows += [org_row(n) for n in rows if n["org"] or n["checked"]]
            self.rows.sort(key=lambda r: (-r["affected"], -r["unsure"], r["name"].lower()))
            self.info.setText(f"{self.says}: {sum(1 for r in self.rows if r['org'])} done")
        else:
            self.rows += rows
        self.table.show_rows(self.rows, self.columns)

    def _done(self):
        if self.worker is None or self.worker.isRunning():       # (the one before has ended)
            return
        text = ""
        if self.columns is ORG_COLUMNS:
            hit, n = sum(1 for r in self.rows if r["affected"]), sum(r["affected"] for r in self.rows)
            text = (f"{n:,} affected device{'s' if n != 1 else ''} in {hit} organization{'s' if hit != 1 else ''}. Double-click one for its devices." if hit
                    else "No affected devices were found.")
            unsure = sum(r["unsure"] for r in self.rows)
            if unsure:
                text += f" Toner cannot tell for {unsure:,} device{'s' if unsure != 1 else ''}."
            if self.stopped:
                text = "Stopped. " + text
        self.info.setText(text)
        self.halt.hide()
        self.go.setEnabled(True)

    def _open(self, index):
        r = self.table.row_at(index)
        if r and self.columns is ORG_COLUMNS:
            self.open_org.emit(r["org"])
        elif r and r["link"]:
            QDesktopServices.openUrl(QUrl(r["link"]))
