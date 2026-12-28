"""Settings > Agents with Global picked: a row per organization with how many computers report to it through an agent, how many are
silent and how many use an older script. Counted on a thread, one organization after another, without reading the reports."""
import logging

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget

from core import agents, db
from core.threads import Thread
from ui.panels import fit_rows

log = logging.getLogger(__name__)
COLS = ["Organization", "Computers", "Silent", "Older scripts"]


class _Count(Thread):
    counted = Signal(object)                     # [(organization, name, tally)]

    def run(self):
        rows = []
        for org in db.each_org():
            if self.isInterruptionRequested():
                return
            try:
                with db.within(org):
                    rows.append((org, db.org_name(org), agents.tally()))
            except Exception:
                if not org or db.org_path(org).exists():
                    log.exception("organization %s: its agents could not be counted", org)
        self.counted.emit(rows)


class AgentCounts(QWidget):
    totals = Signal(object)                      # every organization's added up

    def __init__(self):
        super().__init__()
        t = self.table = QTableWidget(0, len(COLS))
        t.setHorizontalHeaderLabels(COLS)
        for c in range(len(COLS)):
            t.horizontalHeaderItem(c).setTextAlignment((Qt.AlignmentFlag.AlignRight if c else Qt.AlignmentFlag.AlignLeft) | Qt.AlignmentFlag.AlignVCenter)
        t.setAccessibleName("Agents by organization")
        t.verticalHeader().setVisible(False)
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        t.setShowGrid(False)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        t.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(t)
        self.worker, self.sums = None, None
        self.hide()

    def count(self):
        """Count again (nothing while a count is going on)."""
        if self.worker is not None:
            return
        self.worker = _Count()
        self.worker.counted.connect(self._show)
        self.worker.finished.connect(self._ended)
        self.worker.start()

    def _ended(self):
        self.worker = None

    def _show(self, rows):
        if not db.above_orgs():                                                # an organization was picked while they were counted
            return
        self.sums = {k: sum(r[2][k] for r in rows) for k in ("agents", "silent", "old_scripts")}
        rows = [r for r in rows if r[2]["agents"]]                             # those with none say nothing
        self.table.setRowCount(len(rows))
        for i, (_org, name, n) in enumerate(rows):
            for c, text in enumerate((name, n["agents"], n["silent"] or "", n["old_scripts"] or "")):
                item = QTableWidgetItem(str(text))
                if c:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.table.setItem(i, c, item)
        fit_rows(self.table)
        if rows:
            self.table.setMinimumHeight(self.table.maximumHeight())            # (a page of settings is as long as what is on it)
        self.setVisible(bool(rows))
        self.totals.emit(self.sums)

    def shutdown(self):
        if self.worker is not None:
            self.worker.requestInterruption()
            self.worker.wait(3000)
