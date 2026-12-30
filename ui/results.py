import time

from PySide6.QtCore import QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QFont, QFontMetrics, QKeySequence, QPalette, QShortcut
from PySide6.QtWidgets import QAbstractItemView, QLabel, QPushButton, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget
from core import db, display, reports, scope
from core.findall import text_of
from core.alerts import base as device_of
from core.runner import run_all
from core.threads import Thread
from drivers.base import SEVERITY, Result, is_problem
from ui.columns import ColumnChooser
from ui import status as st
from ui import motion
from ui import theme, viewonly
from ui.kit import CommandBar
from ui.widgets import EmptyHint, RefreshButton, SectionHeader, StatChips, StatusChip, StatusDelegate
from ui.panels import fit_rows


class ResultDelegate(StatusDelegate):
    """The Result column: the status chip, then the check's value after it (the Value column's text) in the data font."""

    def paint(self, painter, option, index):
        super().paint(painter, option, index)
        value = index.sibling(index.row(), ResultsTab.VALUE).data(Qt.ItemDataRole.DisplayRole) or ""
        if not value or not reports.COLORS.get(index.data(Qt.ItemDataRole.DisplayRole)):
            return
        painter.save()
        painter.setPen(QColor((theme.current() or {}).get("text", "#000000")))
        chip_w = self._chip_width(option, index)
        painter.drawText(option.rect.adjusted(chip_w + 14, 0, -4, 0), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                         option.fontMetrics.elidedText(str(value), Qt.TextElideMode.ElideRight, option.rect.width() - chip_w - 18))
        painter.restore()

    def _chip_width(self, option, index):
        status = index.data(Qt.ItemDataRole.DisplayRole)
        return StatusChip.size_of(QFontMetrics(StatusChip.font_of(option.font)), status).width()

    def sizeHint(self, option, index):
        s = super().sizeHint(option, index)
        value = index.sibling(index.row(), ResultsTab.VALUE).data(Qt.ItemDataRole.DisplayRole) or ""
        extra = option.fontMetrics.horizontalAdvance(str(value)) + 14 if value else 0
        return QSize(s.width() + extra, s.height())
from ui.finder import FilterButton, SearchBox, Section, device_ok, device_sections, shown_devices
from ui.toast import toast


ROLE = Qt.ItemDataRole.UserRole
URL_ROLE = Qt.ItemDataRole.UserRole + 1          # on an advisory row's Check cell: the page its id opens
ROW_ROLE = Qt.ItemDataRole.UserRole + 2          # on a check row's Check cell: its Result, as listed
OPEN_TIP = "Double-click to open the advisory page"
AUTO_OPEN = 0                        # devices opened by themselves when a run ends or the page loads: none, every row starts closed (the user's wish)


class Worker(Thread):
    batch = Signal(list)
    check = Signal(str, str)                   # (device name, check): a row is made (from a pool thread; Qt queues it to the window)

    def __init__(self, devices, thresholds, workers, opts):
        super().__init__()
        self.devices, self.th, self.workers, self.opts = devices, thresholds, workers, opts

    def run(self):
        run_all(self.devices, self.th, on_results=self.batch.emit, workers=self.workers, opts=self.opts, on_check=self.check.emit)


class ResultsTab(QWidget):
    run_finished = Signal()
    progress = Signal(int, int)                # devices done, devices in the run (for the status strip)
    run_started = Signal(list)                 # the devices a run has just started on
    device_done = Signal(str)                  # a device's results are all in
    check_done = Signal(str, str)              # (device name, check): one more check of a device has its row (the Inventory pane's line)
    open_device = Signal(str)
    COLS = ["Device", "Check", "Result", "Value", "Message"]      # Result draws the status chip and the value together
    VALUE = 3                                                                    # (Value stays a column, hidden unless chosen, for a plain copy)
    EXPLAIN = "FAIL means the check ran and the device failed it. ERROR means Toner couldn't run the check, for example the device didn't answer."
    NA_BUNDLE = "Checks that do not apply to this device, folded away; open the row to see them"
    MESSAGE = 4
    FILTERS = ["All results", "Problems only", "Warnings", "Failing", "Healthy devices"]
    FILTER_KEYS = {"all": 0, "problems": 1, "warn": 2, "fail": 3, "healthy": 4}
    # what the Scanning section says and does differently (ui/scanning.py)
    TITLE, RUN, RUN_TIP, COLUMNS_KEY = "Results", "Run checks", "Runs the checks of the devices shown", "results_columns"
    HINT = ("No results yet", "Choose devices and press Run checks")
    CHIP_NOUN = "checks"                         # the All chip: "All 9 checks"
    LATEST, FRESH = "Latest results for", "Run checks for fresh ones."

    def __init__(self):
        super().__init__()
        self.results = []                        # what is listed: a run's rows as they come, or the stored ones
        self.ran, self.org = [], None            # the rows of the run going now (or the last one), and whose it is
        self._active = False                     # a run is in progress (rows keep arrival order)
        self.expanded = set()                    # devices whose checks are open; survives live updates
        self._building = False
        self.table = QTreeWidget()               # one row per device; its checks are the children
        self.table.setAccessibleName(type(self).__name__.replace("Tab", "") + " by device")       # "Results by device", "Scanning by device"
        self.table.setColumnCount(len(self.COLS))
        self.table.setHeaderLabels(self.COLS)
        self.table.header().setStretchLastSection(False)
        self.table.fit_fill = self.MESSAGE       # the message takes the width the others leave (ui.tablefit)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setUniformRowHeights(True)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_menu)
        self.table.setItemDelegateForColumn(2, ResultDelegate(self.table))
        self.columns = ColumnChooser(self.table, self.table.header(), self.COLUMNS_KEY, self.COLS, locked=(0, 2),
                                     auto=lambda: {self.VALUE})                   # right-click a heading; Value is in the Result column already
        self.table.setIndentation(18)
        self.table.setAlternatingRowColors(False)
        self.hint = EmptyHint(self.table, *self.HINT, actions=[(self.RUN, lambda: self.start())])
        for key in ("Return", "Enter"):                          # Enter opens the selected device's window
            QShortcut(QKeySequence(key), self.table, activated=self._enter, context=Qt.ShortcutContext.WidgetWithChildrenShortcut)
        self.table.itemExpanded.connect(lambda it: self._remember(it, True))
        self.table.itemCollapsed.connect(lambda it: self._remember(it, False))
        self.run_btn = QPushButton(self.RUN)
        self.run_btn.setProperty("primary", True)
        self.run_btn.setAccessibleName(self.RUN)
        self.run_btn.clicked.connect(self.start)
        self.run_btn.setToolTip(self.RUN_TIP)
        self.find = SearchBox("Search results", "Type part of a device's name, address, vendor or location, or of a check or its "
                                                "message. Several words must all match.", page=self)
        self.funnel = FilterButton(self._sections)
        self.find.textChanged.connect(lambda _t: self.repopulate())
        self.funnel.changed.connect(self.repopulate)
        self.chips = StatChips(self.CHIP_NOUN)
        self.chips.picked.connect(self.set_chip)
        self.chip = "ALL"                        # the chip picked above the table: only rows of that status are listed
        self.explain = QLabel(self.EXPLAIN)      # what FAIL and ERROR mean, under the table while either is shown
        self.explain.setProperty("muted", True)
        self.explain.setWordWrap(True)
        self.explain.hide()
        self.summary = QLabel("Ready")
        self.summary.setProperty("muted", True)
        self.last_ran, self.last_scheduled = [], False
        self.schedule_note = QLabel("")
        self.schedule_note.setToolTip("Scheduled runs happen while Toner or its background service is running (Settings > Checks > Schedule)")
        self.worker = None
        self.header = SectionHeader(self.TITLE)
        self.header.lay.replaceWidget(self.header.context, self.summary)          # the context line is the run's summary
        self.header.context.hide()
        self.header.context.setParent(None)          # gone now, not when Qt gets round to it
        self.header.context.deleteLater()
        self.header.context = self.summary
        self.summary.setWordWrap(True)
        self.summary.setMinimumWidth(80)
        folds = []
        for text, fn in (("Expand all", self.expand_all), ("Collapse all", lambda: self.table.collapseAll())):
            b = QPushButton(text)
            b.clicked.connect(lambda _=False, fn=fn: fn())
            folds.append(b)
        self.bar = CommandBar().add(self.run_btn, *folds, self.schedule_note, main=True).add_right(self.find, self.funnel)
        self.refresh_btn = RefreshButton(self.reload)
        self.header.add(self.refresh_btn)
        lay = QVBoxLayout(self)
        lay.addWidget(self.header)
        lay.addWidget(self.bar)
        lay.addWidget(self.chips)
        lay.addWidget(self.table, 1)
        lay.addWidget(self.explain)
        lay.addStretch(0)                        # the list grows to its rows (fit_rows caps it); the page's spare height stays empty below
        self.table.itemExpanded.connect(lambda _it: self._fit())
        self.table.itemCollapsed.connect(lambda _it: self._fit())
        self.stored = False                      # what is shown is the latest stored results, not a run from this session
        self.load_stored()

    def _fit(self):
        """The list ends under its last row, as the Overview's panels do; a long list scrolls as before."""
        if not self._building:
            fit_rows(self.table)

    def reload(self):
        """The Refresh button: every device's latest stored results again (a run from the tray, the service or a device window
        may have moved them on). A run going now is left alone."""
        if self._here():
            return
        self.results, self.stored = [], False
        self.load_stored(anyway=True)
        self.repopulate()

    def load_stored(self, anyway=False):
        """Show every device's latest stored results, so the section is not empty after a restart. A run started here replaces them."""
        if not anyway and (self._here() or (self.results and not self.stored)):
            return
        rows, at = self._stored()
        self.results = [Result(r["device"], r["check_name"], r["status"], r["value"] or "", r["message"] or "", r.get("numeric"), org=r.get("org"))
                        for r in rows]
        self.results.sort(key=lambda r: (-SEVERITY.get(r.status, 0), r.device, r.check))
        self.stored = bool(self.results)
        if not self._active:
            self.last_ran = []
        counts = {}
        for r in self.results:
            counts[r.status] = counts.get(r.status, 0) + 1
        self.chips.set_counts(counts)
        if self.stored:
            n = len([g for g in self._everything().values() if g])
            self.summary.setText(f"{self.LATEST} {n} device{'s' if n != 1 else ''}, from {at[:16]} ({display.ago(at)}). {self.FRESH}")
            self.summary.setToolTip("Each device shows the newest run that included it.")
            worst_first = list(dict.fromkeys(device_of(r.device) for r in self.results if is_problem(r.status)))
            self.expanded = set(worst_first[:AUTO_OPEN])
        self.repopulate()

    def reset_view(self):
        """Another organization was picked: show its stored results. A run still going finishes and is kept where it belongs; back in
        its organization its rows are listed again."""
        if self._active:
            if db.home() == self.org:
                self.results, self.stored = self.ran, False
                self.summary.setText(f"running {len(self.last_ran)} device(s)...")
                self.repopulate()
                return
            self.results, self.stored = [], False
            self.load_stored(anyway=True)
            self.run_btn.setToolTip(f"A run in {db.org_name(self.org)} is still going")
            return
        viewonly.gate(self.run_btn)
        self.results, self.stored = [], False
        self.load_stored()

    def showEvent(self, e):
        super().showEvent(e)
        if self.stored:                           # stored results may have moved on (a run from the tray, the service, the device window)
            self.load_stored()

    def entered(self):
        """Results came into view: the rows fly up and fade in."""
        motion.reveal(self.table)

    def _enter(self):
        item = self.table.currentItem()
        if item is not None:
            self.open_device.emit(self.device_key(item))

    def expand_all(self):
        self.table.expandAll()

    def link_for(self, r):
        """The page a row's check opens, or '' (the Scanning tab's advisory rows have one)."""
        return ""

    def _link(self, item, r, col=1):
        """`item` shows the row `r`: its page, when it has one, opens from the cell that names it (`col`)."""
        item.setData(1, ROW_ROLE, r)
        url = self.link_for(r)
        if url:
            item.setData(1, URL_ROLE, url)
            item.setToolTip(col, OPEN_TIP)
            item.setForeground(col, self.table.palette().color(QPalette.ColorRole.Link))      # looks like the link it is
            font = item.font(col)
            font.setUnderline(True)
            item.setFont(col, font)

    def open_link(self, item):
        """Open the row's advisory page; True when it had one."""
        url = item.data(1, URL_ROLE) if item is not None else ""
        if url:
            QDesktopServices.openUrl(QUrl(url))
        return bool(url)

    def refresh_groups(self):
        """The inventory changed: the funnel's choices are read when it opens, so only the list needs drawing again."""
        self.repopulate()

    def _sections(self):
        return device_sections(db.list_devices()) + [Section("status", "Status", list(zip(self.FILTERS, range(5))), exclusive=True)]

    def status_mode(self):
        """0 All results, 1 Problems only, 2 Warnings, 3 Failing, 4 Healthy devices (the funnel's Status menu)."""
        return next(iter(self.funnel.selected("status")), 0)

    def _show(self, r):
        return self.status_mode() == 0 or is_problem(r.status)

    def show_filter(self, key):
        """Show only what an Overview card counted: 'warn', 'fail', 'healthy', 'problems' or 'all'."""
        mode = self.FILTER_KEYS.get(key, 0)
        self.funnel.set("status", {mode} if mode else set())

    def set_chip(self, key):
        """A chip above the table was clicked: list only that status ("ALL" lists everything)."""
        self.chip = key
        if self.chips.current != key:
            self.chips.current = key
            self.chips.restyle()
        self.repopulate()

    def show_all(self):
        """Clear the search box, the funnel and the chip."""
        self.find.clear()
        self.funnel.clear()
        if self.chip != "ALL":
            self.set_chip("ALL")

    def _searched(self, groups):
        """The devices and rows the search box and the funnel leave: a device that matches shows all its rows; otherwise only
        the rows whose check, value or message match."""
        if not self.find.words() and not any(self.funnel.selected(k) for k in ("vendor", "location", "folder", "tag")):
            return groups
        devs, paths = {d["key"]: d for d in db.list_devices()}, None
        out = {}
        for name, rows in groups.items():
            d = devs.get(name)
            if d is None or not device_ok(d, self.funnel, paths):
                continue
            if self.find.matches(text_of(d)):
                out[name] = rows
                continue
            hits = [r for r in rows if self.find.matches(r.device, r.check, r.value, r.message)]
            if hits:
                out[name] = hits
        return out

    def shown_names(self):
        """The devices on screen; with no Status choice, also those that pass the search and the funnel but have no results yet."""
        names = {self.table.topLevelItem(i).data(0, ROLE) for i in range(self.table.topLevelItemCount())}
        if self.status_mode() == 0:
            names |= {d["key"] for d in shown_devices(db.list_devices(), self.find, self.funnel)}
        return names

    def _rows_for(self, rows):
        """(include this device?, the rows to list under it) for the chosen filter: the funnel's Status choice, then the chip."""
        include, rows = self._rows_for_mode(rows)
        if not include or self.chip == "ALL":
            return include, rows
        shown = [r for r in rows if r.status == self.chip]
        return bool(shown), shown

    def _rows_for_mode(self, rows):
        mode = self.status_mode()
        if mode == 0:
            return True, rows
        if mode == 4:                                           # healthy devices: nothing worse than OK, every check listed
            return bool(rows) and not any(is_problem(r.status) for r in rows) and not reports.unconfirmed(rows), rows
        want = {1: ("WARN", "FAIL", "ERROR"), 2: ("WARN",), 3: ("FAIL", "ERROR")}[mode]
        shown = [r for r in rows if r.status in want]
        return bool(shown), shown

    def show_menu(self, pos):
        """Right-click a row: copy it, open the device, or see the raw output of a check that failed to parse."""
        from PySide6.QtWidgets import QApplication, QMenu
        item = self.table.itemAt(pos)
        if item is None:
            return
        device, row = self.device_key(item), item.data(1, ROW_ROLE)
        check = row.check if row else item.text(1) if item.parent() and item.data(1, ROLE) != "device" else ""
        menu = QMenu(self)
        menu.addAction("Copy row", lambda: QApplication.clipboard().setText(
            "\t".join(item.text(i) for i in range(self.table.columnCount()))))
        if device:
            menu.addAction("Open device details", lambda: self.open_device.emit(device))
        dev = db.find_device(device) if device else None
        if dev and dev.get("host"):
            from ui.pingpop import ping_popup
            menu.addAction("Ping", lambda: ping_popup(self, dev["name"], dev["host"]))
        if item.data(1, URL_ROLE):
            menu.addAction("Open advisory page", lambda: self.open_link(item))
        self._more_menu(menu, item)
        diag = db.get_diagnostics(device, check or None, 1) if device else None
        if diag:
            menu.addSeparator()
            menu.addAction("Show raw device output...", lambda: self.show_diagnostic(device, diag[0]))
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _more_menu(self, menu, item):
        """What a section adds to the right-click menu of `item` (ui/scanning.py)."""

    def _all_ok(self, rows):
        """What the row of a device without a problem says."""
        return "all OK"

    def show_diagnostic(self, device, diag):
        from PySide6.QtWidgets import QApplication, QDialog, QDialogButtonBox, QPlainTextEdit
        from PySide6.QtGui import QFontDatabase
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Raw output - {db.label(device)} / {diag['check_name']}")
        dlg.resize(780, 520)
        box = QPlainTextEdit(f"Captured {diag['at']}. Passwords and keys are masked.\n"
                             "Send this text with a bug report if a check says 'unexpected output'.\n\n" + diag["body"])
        box.setReadOnly(True)
        box.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        copy = buttons.addButton("Copy", QDialogButtonBox.ButtonRole.ActionRole)
        copy.clicked.connect(lambda: QApplication.clipboard().setText(box.toPlainText()))
        buttons.rejected.connect(dlg.reject)
        lay = QVBoxLayout(dlg)
        lay.addWidget(box)
        lay.addWidget(buttons)
        dlg.exec()

    def _remember(self, item, open_):
        if self._building:
            return
        (self.expanded.add if open_ else self.expanded.discard)(item.data(0, ROLE))

    @staticmethod
    def _paint(item, status, cols):
        if not reports.COLORS.get(status):
            return
        bg, ink = st.chip(status, solid=False)
        for i in cols:
            item.setBackground(i, bg)
            item.setForeground(i, ink)

    def _group(self):
        """Results grouped by the inventory device they belong to (UniFi rows are 'controller / device'), for the client being looked at."""
        names = scope.names()
        groups = {name: [] for name in self.last_ran if names is None or name in names}    # a device that was checked is listed even with no rows
        for r in self.results:
            if names is None or device_of(r.device) in names:
                groups.setdefault(device_of(r.device), []).append(r)
        return groups

    def _everything(self):
        """_group's rows whatever part of them a section lists (ui/scanning.py)."""
        return self._group()

    def visible_counts(self):
        """OK / WARN / FAIL / ERROR counts of what is shown (the client's devices)."""
        counts = {}
        for rows in self._group().values():
            for r in rows:
                counts[r.status] = counts.get(r.status, 0) + 1
        return counts

    def check_text(self, check):
        """How a row's check is named in the list."""
        return check

    def _fill(self):
        """The list's rows: a device's worst status, and its checks under it."""
        groups = self._searched(self._group())
        worst = lambda rs: max((SEVERITY.get(r.status, 0) for r in rs), default=-1)
        order = list(groups) if self._active else sorted(groups, key=lambda n: (-worst(groups[n]), n.lower()))
        bold = QFont()
        bold.setBold(True)
        for name in order:
            rows = sorted(groups[name], key=lambda r: (-SEVERITY.get(r.status, 0), r.status == "N/A", r.device, r.check))
            bad = [r for r in rows if is_problem(r.status)]
            include, listed = self._rows_for(rows)
            if not include and not (self._active and not rows):
                continue
            top = QTreeWidgetItem([db.label(name), "", "", "", ""])
            top.setData(0, ROLE, name)
            top.setFont(0, bold)
            if rows:
                status = max(rows, key=lambda r: (SEVERITY.get(r.status, 0), r.status != "N/A")).status    # OK over N/A
                counts = {}
                for r in rows:
                    counts[r.status] = counts.get(r.status, 0) + 1
                top.setText(1, f"{len(rows)} check{'s' if len(rows) != 1 else ''}")
                if status == "OK" and reports.unconfirmed(rows):      # a version Toner could not look up is not a clean one
                    status = "N/A"
                top.setText(2, status)
                if bad:                                   # say what is wrong, so a collapsed row is readable without opening it
                    first = bad[0]
                    what = self.check_text(first.check)
                    if device_of(first.device) != first.device:
                        what = f"{first.device.split(' / ', 1)[1]}: {what}"
                    detail = first.message or first.value
                    top.setText(4, display.said(what, detail))
                    if len(bad) > 1:
                        top.setText(4, top.text(4) + f"   (+{len(bad) - 1} more)")
                    top.setToolTip(4, ", ".join(f"{counts[s]} {s}" for s in ("ERROR", "FAIL", "WARN") if s in counts))
                else:
                    unsure = reports.unconfirmed(rows)
                    top.setText(4, unsure.message if unsure else self._all_ok(rows))
            else:
                top.setText(2, "Running..." if self._active else "No results")
            self.table.addTopLevelItem(top)
            if len(rows) == 1 and len(listed) == 1:           # one check: the device row says it all, with nothing to open
                only = listed[0]
                called = self.check_text(only.check)
                top.setText(1, called if device_of(only.device) == only.device else f"{only.device.split(' / ', 1)[1]}: {called}")
                top.setData(1, ROLE, "check")                  # the right-click menu treats this row as the check it carries
                top.setText(3, only.value)
                top.setText(4, only.message if only.message else ("" if only.status in ("OK", "N/A") else only.value))
                self._link(top, only)
                listed = []
            own, subs = [], {}                                 # a UniFi console's devices each get a row of their own under it, as in the Inventory
            for r in listed:
                (own.append(r) if device_of(r.device) == r.device else subs.setdefault(r.device.split(" / ", 1)[1], []).append(r))
            self._add_checks(top, own, name)
            for label in sorted(subs, key=lambda l: (-worst(subs[l]), l.lower())):
                self._add_sub_device(top, name, label, subs[label])
            top.setExpanded(name in self.expanded)

    def repopulate(self):
        self._building = True
        self.table.setUpdatesEnabled(False)
        self.table.invisibleRootItem().takeChildren()      # the old rows go to Python, which deletes them once: clear() deleted them behind its
                                                           # back, and an item still referenced was deleted again later (a crash on Linux)
        self._fill()
        if not self._active:
            self.chips.set_counts(self.visible_counts())
        self.columns.apply()
        self.table.setUpdatesEnabled(True)
        self._building = False
        empty = self.table.topLevelItemCount() == 0
        shown_bad = any(self.table.topLevelItem(i).text(2) in ("FAIL", "ERROR") for i in range(self.table.topLevelItemCount()))
        self.explain.setVisible(shown_bad)
        if empty and self.results and (self.funnel.active() or self.find.words() or self.chip != "ALL"):
            self.hint.set_text("Nothing matches this filter", "Every device is listed under All results")
            self.hint.set_actions([("Show all results", self.show_all)])
        else:
            self.hint.set_text(*self._nothing())
            self.hint.set_actions([] if self._active else [(self.RUN, lambda: self.start())])
        self.hint.setVisible(empty)
        self.chips.restyle()
        self._fit()

    def _nothing(self):
        """(headline, line under it) for a list with no rows."""
        return self.HINT

    def _add_checks(self, parent, rows, key):
        """rows' check rows under `parent`; two or more that do not apply are folded into one row that opens."""
        na = [r for r in rows if r.status == "N/A"]
        for r in (rows if len(na) < 2 else [r for r in rows if r.status != "N/A"]):
            parent.addChild(self._check_row(r))
        if len(na) >= 2:
            bundle = QTreeWidgetItem(["", f"{len(na)} checks do not apply", "N/A", "", self.NA_BUNDLE, ""])
            bundle.setData(0, ROLE, f"{key}\x00na")
            bundle.setToolTip(1, "Open the row to see them")
            for r in na:
                bundle.addChild(self._check_row(r))
            parent.addChild(bundle)
            bundle.setExpanded(f"{key}\x00na" in self.expanded)

    def _add_sub_device(self, top, name, label, rows):
        """One of a console's devices (a UniFi access point or switch) under it, as the Inventory lists them: its worst status, and its
        checks below it when opened. A device with one check shows it on its own row."""
        status = max(rows, key=lambda r: (SEVERITY.get(r.status, 0), r.status != "N/A")).status
        node = QTreeWidgetItem([label, f"{len(rows)} check{'s' if len(rows) != 1 else ''}", status, "", "", ""])
        key = f"{name}\x00{label}"
        node.setData(0, ROLE, key)
        node.setData(1, ROLE, "device")
        top.addChild(node)
        if len(rows) == 1:
            only = rows[0]
            node.setText(1, self.check_text(only.check))
            node.setData(1, ROLE, "check")
            node.setText(3, only.value)
            node.setText(4, only.message if only.message else ("" if only.status in ("OK", "N/A") else only.value))
            self._link(node, only)
            return
        bad = [r for r in rows if is_problem(r.status)]
        if bad:
            node.setText(4, display.said(self.check_text(bad[0].check), bad[0].message or bad[0].value) + (f"   (+{len(bad) - 1} more)" if len(bad) > 1 else ""))
        else:
            node.setText(4, "all OK")
        self._add_checks(node, rows, key)
        node.setExpanded(key in self.expanded)

    def _check_row(self, r):
        """One check's row under its device (or under one of a console's devices)."""
        child = QTreeWidgetItem(["", self.check_text(r.check), r.status, r.value, r.message, ""])
        self._link(child, r)
        return child

    @staticmethod
    def device_row(item):
        """The device row an item belongs to (itself, or the row above the check or the N/A bundle it sits in)."""
        while item.parent() is not None:
            item = item.parent()
        return item

    def device_key(self, item):
        """The device an item is about, or '' (a row of the Scanning page that is about several)."""
        return self.device_row(item).data(0, ROLE)

    def running(self):
        return bool(self.worker and self.worker.isRunning())

    def _here(self):
        """A run of the organization on screen is going on."""
        return (self._active or self.running()) and self.org == db.home()

    def shutdown(self):
        """The window is closing: a run still going is waited for, as the Configs section waits for a backup (Sign out closes the data)."""
        if self.running():
            self.worker.wait(30000)

    def start(self):
        """Run the devices shown (the search box and the funnel decide; with neither, every device)."""
        if not self.find.words() and not self.funnel.active():
            self._start([], scheduled=False)
            return
        names = self.shown_names()
        self._start([f"Device: {n}" for n in sorted(names)], scheduled=False, label="the devices shown", none_shown=not names)

    def run_devices(self, names):
        """Run checks on just these devices (the Overview's "Run checks" on a problem)."""
        self._start([f"Device: {n}" for n in names], scheduled=False)

    def start_scheduled(self, labels):
        """Run on a timer. Skips quietly (no dialogs) if a run is already going or nothing matches."""
        if not self.running():
            self._start(labels, scheduled=True)

    def _start(self, picked, scheduled, label=None, none_shown=False):
        if self.running() or (viewonly.looking() if scheduled else viewonly.refused(self)):
            if not scheduled and self._active and self.org != db.home():
                toast(self, f"A run in {db.org_name(self.org)} is still going. Try again when it has ended.")
            return
        label = label or ", ".join(picked) or db.ALL_DEVICES
        devices = [] if none_shown else [d for d in db.list_devices(enabled_only=True) if db.in_groups(d, picked)]
        if scheduled:                                        # a schedule covers the organization's own devices (Global's: its own and Shared)
            devices = [d for d in devices if d.get("org", db.home()) == db.home()]
        if not scheduled:                                    # a run started here covers the client being looked at; a scheduled one, its own groups
            devices = scope.keep(devices)
        if not devices:
            if not scheduled:
                toast(self, "No enabled devices are shown." if label == "the devices shown" else
                      "No enabled devices in this group. Add or enable devices on the Inventory tab.")
            return
        self.last_ran, self.last_scheduled = [d["key"] for d in devices], scheduled   # for notifications
        self.org = db.home()
        self.ran = self.results = []
        self.stored = False
        self.summary.setToolTip("")
        self.chips.set_counts({})
        self.expanded = set()
        self.run_btn.setEnabled(False)
        self.summary.setText(f"{'Scheduled run: ' if scheduled else ''}running "
                             + (f"the {len(devices)} device(s) shown..." if label == "the devices shown" else f"{len(devices)} device(s) in '{label}'..."))
        self.worker = self._worker(devices)
        self._active = True
        self.repopulate()
        self._done_devices = set()
        self.progress.emit(0, len(self.last_ran))
        self.run_started.emit(list(self.last_ran))
        self.worker.batch.connect(self.add)
        if hasattr(self.worker, "check"):
            self.worker.check.connect(self._check_done)
        self.worker.finished.connect(self.done)
        self.worker.start()

    def _check_done(self, name, check):
        if self.org == db.home():                            # (another organization can have a device of the same name)
            self.check_done.emit(name, check)

    def add(self, batch):
        self.ran.extend(batch)
        here = self.org == db.home()
        if here:
            self._repopulate_soon()
        for name in {device_of(r.device) for r in batch} & set(self.last_ran):
            if name not in getattr(self, "_done_devices", set()):
                self._done_devices = getattr(self, "_done_devices", set()) | {name}
                if here:
                    self.device_done.emit(name)
        done = len(getattr(self, "_done_devices", ()))                       # the devices with a row so far (not a pass over every row per batch)
        self.progress.emit(min(done, len(self.last_ran) - 1), len(self.last_ran))     # the end is announced by done()

    REDRAW = 0.3                     # while a run goes, the list is drawn again at most this often (seconds)

    def _repopulate_soon(self):
        """Draw the list again now, or once at the end of REDRAW when it was drawn just now: once per finished device made a
        2,000-device run spend minutes redrawing (each redraw is the whole list)."""
        wait = getattr(self, "_drawn_at", 0.0) + self.REDRAW - time.monotonic()
        if wait <= 0:
            self._redraw()
            return
        if getattr(self, "_redraw_timer", None) is None:          # the list's own timer: it goes with the list (a pending
            self._redraw_timer = QTimer(self)                      # QTimer.singleShot outliving it crashed on Linux)
            self._redraw_timer.setSingleShot(True)
            self._redraw_timer.timeout.connect(self._redraw)
        if not self._redraw_timer.isActive():
            self._redraw_timer.start(int(wait * 1000) + 1)

    def _redraw(self):
        if self._active and self.org == db.home():                 # (after the run, done() has drawn it)
            self.repopulate()
        self._drawn_at = time.monotonic()                 # when it ended: a slow redraw (thousands of rows) must not be followed by another at once

    def done(self):
        self._active = False
        if self.org != db.home():                                  # another organization is on screen: only kept
            self._save()
            self.run_btn.setToolTip(self.RUN_TIP)
            viewonly.gate(self.run_btn)
            self.progress.emit(len(self.last_ran), len(self.last_ran))
            self.run_finished.emit()
            return
        self.results.sort(key=lambda r: (-SEVERITY[r.status], r.device, r.check))
        worst_first = list(dict.fromkeys(device_of(r.device) for r in self.results if is_problem(r.status)))
        self.expanded |= set(worst_first[:AUTO_OPEN])      # what needs a look is already open (not hundreds of rows at once)
        self.repopulate()
        self._save()
        self.chips.set_counts(self.visible_counts())             # what is shown: the client being looked at
        devices = len({device_of(r.device) for r in self.results})
        self.summary.setText(f"{devices} device{'s' if devices != 1 else ''}, {len(self.results)} checks")
        viewonly.gate(self.run_btn)
        self.progress.emit(len(self.last_ran), len(self.last_ran))
        self.run_finished.emit()

    # ---------- what a scan does differently (ui/scanning.py overrides these three)
    def _stored(self):
        return db.latest_results()

    def _worker(self, devices):
        # Read settings here, in the GUI thread, and hand the worker plain values.
        base, rules = db.get_thresholds(), db.get_setting("threshold_overrides")
        per_device = {d["key"]: db.thresholds_for(d, base, rules) for d in devices}
        return Worker(devices, lambda d: per_device[d["key"]], int(db.get_setting("workers")), db.runtime_options())

    def _save(self):
        db.save_run(self.ran)

    def screen_context(self):
        """What the Assistant is told about this page: the selected devices and their rows (every row shown when nothing is selected)."""
        picked = []
        for it in self.table.selectedItems():
            top = it.parent() or it
            if top not in picked:
                picked.append(top)
        tops = picked or [self.table.topLevelItem(i) for i in range(min(self.table.topLevelItemCount(), 60))]
        rows = []
        for top in tops:
            name = db.label(top.data(0, ROLE) or top.text(0))
            kids = [top.child(k) for k in range(top.childCount())] or [top]
            for ch in kids:
                rows.append({"device": name, "check": ch.text(1), "status": ch.text(2), "value": ch.text(3), "message": ch.text(4)})
        return {"page": self.TITLE, "selected_devices": [db.label(t.data(0, ROLE) or t.text(0)) for t in picked], "summary": self.summary.text(),
                "filter": self.FILTERS[self.status_mode()] if 0 <= self.status_mode() < len(self.FILTERS) else "", "rows": rows[:400]}
