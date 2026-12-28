"""More Tools: discovery, topology, live ping and MTR, command runner, TLS certificates, listeners, MAC utilities."""
import socket
import threading
import time
from collections import deque
from datetime import datetime

import pyqtgraph as pg
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
                               QListWidget, QListWidgetItem, QDialog, QDialogButtonBox, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QSplitter,
                               QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget, QFrame)
from core import audit, cmdrun, custom, db, discovery, listeners, nettools, oui, perms, pinger, profiles, reach, snmp
from core import proxy, topology, vendors
from core.threads import Thread
from ui import plots, viewonly
from ui.kit import CommandBar, Joined, StatusText, heading, when_empty
from ui.tools import DevicePicker, reset_button, tool_form, tool_page
from ui.panels import fit_rows
from ui.widgets import EmptyHint, _pair
from ui.finder import FilterButton, SearchBox, device_sections, shown_devices
from ui.pingworker import PingWorker
from ui.toast import toast
from ui import status as st
from ui.settings_base import offer


def _table(cols, stretch_last=True):
    t = QTableWidget(0, len(cols))
    t.setHorizontalHeaderLabels(cols)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.verticalHeader().setVisible(False)
    t.setShowGrid(False)
    t.horizontalHeader().setStretchLastSection(stretch_last)
    return t


def _muted(text=""):
    if not text:
        return StatusText()                                # filled as the tool works
    lab = QLabel(text)
    lab.setProperty("muted", True)
    lab.setWordWrap(True)
    return lab


def _primary(text):
    b = QPushButton(text)
    b.setProperty("primary", True)
    return b


# =============================================================================== Discovery
class DiscoveryWorker(Thread):
    found = Signal(dict)
    progress = Signal(int, int)
    done = Signal(list)

    def __init__(self, addresses, communities, ports):
        super().__init__()
        self.addresses, self.communities, self.ports = addresses, communities, ports
        self.cancel = threading.Event()

    def run(self):
        res = discovery.scan(self.addresses, self.communities, self.ports, on_found=self.found.emit,
                             on_progress=self.progress.emit, cancel=self.cancel)
        self.done.emit(res)


class DiscoveryTab(QWidget):
    VENDOR_CHOICES = [("(skip)", "")] + [(v["name"], k) for k, v in vendors.VENDORS.items()]

    def __init__(self):
        super().__init__()
        self.worker = None
        self.rows = []
        self.target = QLineEdit()
        self.target.setPlaceholderText("10.0.0.0/24   or   10.0.0.1-50   or   192.168.1.10, 192.168.1.20")
        self.communities = QLineEdit("public")
        self.communities.setPlaceholderText("SNMP communities to try, comma separated")
        self.ports = QLineEdit("22,443")
        self.go, self.stop, self.reset = _primary("Scan"), QPushButton("Stop"), reset_button()
        self.stop.setEnabled(False)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        self.status = _muted("")
        self.table = _table(["Add", "Address", "Name", "Vendor", "Platform", "What it looks like", "Open ports"])
        when_empty(self.table, "No devices found yet", "Type the addresses to look at and press Scan.")
        self.table.setProperty("cellWidgets", True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.DoubleClicked)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.resizeColumnsToContents()                               # each heading fits before the first scan ("What it looks like" was cut short)
        self.folder, self.profile = QComboBox(), QComboBox()
        self.folder.addItem("(top level)", None)
        self.profile.addItem("(none)", None)
        self.location, self.tags = QLineEdit(), QLineEdit()
        self.location.setPlaceholderText("optional")
        self.tags.setPlaceholderText("optional, comma separated")
        self.group = QComboBox()
        for key, label in discovery.GROUPINGS:
            self.group.addItem(label, key)
        self.group.setToolTip("File the devices in subfolders of the folder chosen, made as needed, so a scan of a whole site comes out tidy.")
        self.add_btn = QPushButton("Add checked to inventory")
        self.all_btn, self.none_btn = QPushButton("Check all"), QPushButton("Check none")
        form = tool_form()
        form.add("Addresses", self.target, "Scan only networks you are responsible for.", span=2)
        form.add("SNMP communities", self.communities)
        form.add("Ports", self.ports)
        form.actions(self.go, self.stop, self.reset)
        self.filing = tool_form(150)                          # how the checked ones are added: there once a scan has found some
        self.filing.add("Folder", self.folder)
        self.filing.add("How to file them", self.group)
        self.filing.add("Credential profile", self.profile)
        self.filing.add("Location", self.location)
        self.filing.add("Tags", self.tags)
        self.filing.actions(self.add_btn)
        self.found = CommandBar().add(self.status).add_right(self.all_btn, self.none_btn)
        for sig in (self.table.model().rowsInserted, self.table.model().rowsRemoved, self.table.model().modelReset):
            sig.connect(self._sync_filing)
        self._sync_filing()
        lay = tool_page(self)
        lay.addWidget(form)
        lay.addWidget(self.bar)
        lay.addWidget(self.found)
        lay.addWidget(self.table, 1)
        lay.addWidget(self.filing)
        lay.addStretch(0)                                  # the list ends under its rows (fit_rows), the Add form right under it
        self.go.clicked.connect(self.start)
        self.stop.clicked.connect(self.halt)
        self.reset.clicked.connect(self.clear)
        self.add_btn.clicked.connect(self.add)
        self.all_btn.clicked.connect(lambda: self._check_all(True))
        self.none_btn.clicked.connect(lambda: self._check_all(False))
        self.target.returnPressed.connect(self.start)
        self.refresh()

    def _sync_filing(self, *_):
        some = self.table.rowCount() > 0
        for w in (self.filing, self.all_btn, self.none_btn):
            w.setVisible(some)

    def refresh(self):
        viewonly.gate(self.add_btn)
        keep_f, keep_p = self.folder.currentData(), self.profile.currentData()
        self.folder.clear()
        self.folder.addItem("(top level)", None)
        for fid, path in sorted(db.folder_paths().items(), key=lambda kv: kv[1].lower()):
            self.folder.addItem(path, fid)
        self.profile.clear()
        self.profile.addItem("(none)", None)
        for p in profiles.list_profiles():
            self.profile.addItem(p["name"], p["id"])
        self.folder.setCurrentIndex(max(0, self.folder.findData(keep_f)))
        self.profile.setCurrentIndex(max(0, self.profile.findData(keep_p)))

    def running(self):
        return bool(self.worker and self.worker.isRunning())

    def start(self):
        if self.running():
            return
        try:
            addrs = discovery.targets(self.target.text())
            ports = nettools.parse_ports(self.ports.text()) if self.ports.text().strip() else [22, 443]
        except ValueError as e:
            self.status.setText(str(e))
            return
        limit = int(db.get_setting("scan_confirm_over"))
        if limit and len(addrs) > limit and QMessageBox.question(
                self, "Large scan", f"This covers {len(addrs):,} addresses, more than the {limit:,} you asked to be "
                "warned about (Settings > General).\n\nScan anyway?") != QMessageBox.StandardButton.Yes:
            return
        comms = [c.strip() for c in self.communities.text().split(",") if c.strip()]
        self.known = discovery.known_hosts()
        self.table.setRowCount(0)
        self.rows = []
        self.go.setEnabled(False)
        self.stop.setEnabled(True)
        self.bar.setRange(0, len(addrs))
        self.bar.setValue(0)
        self.status.setText(f"Scanning {len(addrs):,} address(es)...")
        audit.log("discovery scan", f"{self.target.text().strip()} ({len(addrs)} addresses)")
        self.worker = DiscoveryWorker(addrs, comms, ports)
        self.worker.found.connect(self._found)
        self.worker.progress.connect(lambda d, n: self.bar.setValue(d))
        self.worker.done.connect(self._done)
        self.worker.start()

    def halt(self):
        if self.running():
            self.worker.cancel.set()
            self.status.setText("Stopping...")

    def clear(self):
        """Reset: the scan stops and its results go; the addresses, communities and ports typed stay."""
        self.halt()
        self.table.setRowCount(0)
        self.rows = []
        self.bar.setValue(0)
        self.status.setText("")
        fit_rows(self.table)

    def _found(self, r):
        i = len(self.rows)
        self.rows.append(r)
        self.table.insertRow(i)
        known = r["ip"] in self.known
        check = QTableWidgetItem("")
        check.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
        check.setCheckState(Qt.CheckState.Unchecked if known or not r["vendor"] else Qt.CheckState.Checked)
        self.table.setItem(i, 0, check)
        name = QTableWidgetItem(r["name"])
        self.table.setItem(i, 2, name)
        combo = QComboBox()
        for label, key in self.VENDOR_CHOICES:
            combo.addItem(label, key)
        combo.setCurrentIndex(max(0, combo.findData(r["vendor"])))
        self.table.setCellWidget(i, 3, combo)
        self.table.setRowHeight(i, combo.sizeHint().height() + 4)         # the drop-down fits its row instead of running past it
        desc = r["descr"] or r["banner"] or r["cert"] or r["hint"]
        for col, text in ((1, r["ip"] + ("   (already in inventory)" if known else "")), (4, r["platform"]),
                          (5, desc), (6, ", ".join(map(str, r["ports"])) + (", SNMP" if r["snmp"] else ""))):
            it = QTableWidgetItem(text)
            it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.table.setItem(i, col, it)
        self.table.resizeColumnsToContents()
        fit_rows(self.table)                                               # the list ends under its rows, not at the bottom of the page

    def _done(self, found):
        self.go.setEnabled(True)
        self.stop.setEnabled(False)
        self.status.setText(f"Found {len(found)} device(s).  Unticked rows are already in the inventory or could not be identified.")
        fit_rows(self.table)

    def _check_all(self, on):
        for i in range(self.table.rowCount()):
            self.table.item(i, 0).setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)

    def checked_rows(self):
        out = []
        for i, r in enumerate(self.rows):
            if i < self.table.rowCount() and self.table.item(i, 0).checkState() == Qt.CheckState.Checked:
                row = dict(r)
                row["name"] = self.table.item(i, 2).text().strip() or r["ip"]
                row["vendor"] = self.table.cellWidget(i, 3).currentData()
                row["platform"] = r["platform"] if row["vendor"] == r["vendor"] else vendors.default_platform(row["vendor"])
                out.append(row)
        return out

    def add(self):
        if viewonly.refused(self):
            return
        rows = self.checked_rows()
        if not rows:
            toast(self, "Tick the devices to add first.")
            return
        added, skipped = discovery.add_to_inventory(rows, self.folder.currentData(), self.profile.currentData(),
                                                    self.location.text().strip(), self.tags.text().strip(), self.group.currentData())
        audit.log("devices added by discovery", ", ".join(added))
        msg = f"Added {len(added)} device(s)."
        if skipped:
            msg += "\n\nNot added:\n" + "\n".join(skipped)
        msg += ("\n\nThe SNMP community that answered was stored for each device. Add SSH or API credentials with a "
                "credential profile (Settings > Credentials) or in each device.") if added else ""
        QMessageBox.information(self, "Discovery", msg)
        self.known = discovery.known_hosts()
        for i in range(self.table.rowCount()):
            if self.table.item(i, 0).checkState() == Qt.CheckState.Checked and self.rows[i]["name"] is not None:
                self.table.item(i, 0).setCheckState(Qt.CheckState.Unchecked)
        self.inventory_changed()

    def inventory_changed(self):
        """Overridden by the Tools tab so other parts of the app notice new devices."""

    def shutdown(self):
        self.halt()
        if self.worker:
            self.worker.wait(3000)


# =============================================================================== Topology: ui/topology.py (the names stay importable from here)
from ui.topology import EdgeItem, NodeItem, TopologyTab, TopologyWorker  # noqa: E402


# =============================================================================== Live ping / MTR
def picked_device(picker, host):
    """The device chosen in the picker, when the target is still its address (its proxy is used); else None."""
    d = picker.currentData()
    return d if isinstance(d, dict) and d.get("host") == host else None


class LatencyGraph(QFrame):
    """The live ping graph, drawn with pyqtgraph: one point per reply, the newest at the right; a lost reply is a red tick on the
    floor and breaks the line."""

    def __init__(self):
        super().__init__()
        self.samples = deque(maxlen=300)
        self.setMinimumHeight(220)
        self.empty = QLabel("Press Start")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.setProperty("muted", True)
        self.plot = plots.plot_widget()
        self.plot.setMouseEnabled(x=False, y=False)              # it moves by itself: nothing to zoom while it runs
        self.plot.hideAxis("bottom")                             # the newest reply is at the right; no time scale to read
        self.plot.getAxis("left").setWidth(56)                   # room for '120 ms'
        self.line = self.plot.plot(connect="finite")
        self.lost = pg.ScatterPlotItem(symbol="s", size=4)
        self.plot.addItem(self.lost)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.addWidget(self.empty)
        lay.addWidget(self.plot, 1)
        self.redraw()

    def add(self, ms):
        self.samples.append(ms)
        self.redraw()

    def clear(self):
        self.samples.clear()
        self.redraw()

    def redraw(self):
        plots.card_style(self, "latencyGraph")
        _surface, _border, _muted = plots.restyle(self.plot)
        accent = plots.colours()[4]
        has = bool(self.samples)
        self.empty.setVisible(not has)
        self.plot.setVisible(has)
        if not has:
            return
        n = self.samples.maxlen
        first = n - len(self.samples)                            # the newest sample sits at the right edge
        xs = list(range(first, n))
        ys = [float("nan") if s is None else s for s in self.samples]
        self.line.setData(xs, ys, pen=pg.mkPen(accent, width=2))
        gone = [x for x, s in zip(xs, self.samples) if s is None]
        self.lost.setData(gone, [0] * len(gone), pen=None, brush=pg.mkBrush("#d32f2f"), symbol="s", size=6)
        vals = [s for s in self.samples if s is not None]
        hi = max(10.0, (max(vals) if vals else 10.0) * 1.2)
        self.plot.setXRange(0, n - 1, padding=0.01)
        self.plot.setYRange(0, hi, padding=0.04)
        self.plot.getAxis("left").setTicks([[(hi * f, f"{hi * f:.0f} ms") for f in (0, 0.5, 1)]])


class LivePingTab(QWidget):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.picker = DevicePicker()
        self.host = QLineEdit()
        self.host.setPlaceholderText("hostname or IP address")
        self.interval, self.timeout = QSpinBox(), QSpinBox()
        self.interval.setRange(1, 60)
        self.interval.setValue(1)
        self.interval.setSuffix(" s")
        self.timeout.setRange(100, 10000)
        self.timeout.setValue(1000)
        self.timeout.setSuffix(" ms")
        offer(self.interval, (1, 2, 5, 10, 30))
        offer(self.timeout, (500, 1000, 2000, 5000))
        self.go, self.stop, self.clear = _primary("Start"), QPushButton("Stop"), QPushButton("Reset")
        self.stop.setEnabled(False)
        self.via_proxy = QCheckBox("Through the proxy (TCP)")
        self.graph = LatencyGraph()
        self.stats = QLabel("")
        self.stats.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.reset_stats()
        form = tool_form()
        form.add("Device", self.picker)
        form.add("Host", self.host)
        form.add("Every", self.interval)
        form.add("Wait for an answer", self.timeout)
        form.add_widget(self.via_proxy, span=1)
        form.actions(self.go, self.stop, self.clear)
        lay = tool_page(self)
        lay.addWidget(form)
        lay.addWidget(self.graph, 1)
        lay.addWidget(self.stats)
        self.go.clicked.connect(self.start)
        self.stop.clicked.connect(self.halt)
        self.clear.clicked.connect(self.reset_stats)
        self.host.returnPressed.connect(self.start)
        self.picker.currentIndexChanged.connect(lambda: self.picker.currentData() and self.host.setText(self.picker.currentData()["host"]))

    def reset_stats(self):
        self.sent = self.lost = 0
        self.vals = []
        self.graph.clear()
        self.show_stats()

    def show_stats(self):
        if not self.sent:
            self.stats.setText("")
            return
        v = self.vals
        jitter = sum(abs(a - b) for a, b in zip(v, v[1:])) / (len(v) - 1) if len(v) > 1 else 0.0
        self.stats.setText(f"sent {self.sent}   lost {self.lost} ({self.lost / self.sent * 100:.1f}%)   "
                           + (f"min {min(v):.0f}   avg {sum(v) / len(v):.1f}   max {max(v):.0f}   jitter {jitter:.1f} ms" if v else "no replies yet"))

    def running(self):
        return bool(self.worker and self.worker.isRunning())

    def start(self):
        if self.running():
            return
        try:
            host = nettools.check_target(self.host.text())
        except ValueError as e:
            self.stats.setText(str(e))
            return
        self.reset_stats()
        self.go.setEnabled(False)
        self.stop.setEnabled(True)
        tcp_dev = (picked_device(self.picker, host) or {}) if self.via_proxy.isChecked() else None
        self.worker = PingWorker(host, interval=self.interval.value(), timeout_ms=self.timeout.value(), tcp_dev=tcp_dev)
        self.worker.sample.connect(lambda _n, ms: self._sample(ms))
        self.worker.start()

    def _sample(self, ms):
        self.sent += 1
        if ms is None:
            self.lost += 1
        else:
            self.vals.append(ms)
            del self.vals[:-3000]
        self.graph.add(ms)
        self.show_stats()

    def halt(self):
        if self.running():
            self.worker.stop_event.set()
            self.worker.wait(4000)
        self.go.setEnabled(True)
        self.stop.setEnabled(False)

    def shutdown(self):
        self.halt()


class MtrTab(QWidget):
    COLS = ["Hop", "Address", "Loss %", "Sent", "Last", "Avg", "Best", "Worst"]
    updated = Signal()

    def __init__(self):
        super().__init__()
        self.mtr = None
        self.picker = DevicePicker()
        self.host = QLineEdit()
        self.host.setPlaceholderText("hostname or IP address")
        self.go, self.stop, self.reset = _primary("Start"), QPushButton("Stop"), reset_button()
        self.stop.setEnabled(False)
        self.via_proxy = QCheckBox("Through the proxy (TCP)")
        self.via_proxy.toggled.connect(self._mode)
        self.status = _muted("")
        self.table = _table(self.COLS)                     # the last column takes the rest of the row, so the header's rule runs the whole width
        when_empty(self.table, "No route yet", "Choose a device or type its address, then press Start.")
        form = tool_form()
        form.add("Device", self.picker)
        form.add("Host", self.host)
        form.add_widget(self.via_proxy, span=1)
        form.actions(self.go, self.stop, self.reset)
        lay = tool_page(self)
        lay.addWidget(form)
        lay.addWidget(_muted("Loss that starts at one hop and continues to the end is real. Loss at a single hop only usually means that router ignores pings."))
        lay.addWidget(self.status)
        lay.addWidget(self.table, 1)
        self.go.clicked.connect(self.start)
        self.stop.clicked.connect(self.halt)
        self.reset.clicked.connect(self.clear)
        self.host.returnPressed.connect(self.start)
        self.updated.connect(self.show_hops)
        self.picker.currentIndexChanged.connect(lambda: self.picker.currentData() and self.host.setText(self.picker.currentData()["host"]))

    def _mode(self, tcp):
        """A route cannot be traced through a proxy: Start needs ICMP."""
        self.go.setEnabled(not tcp and not self.mtr)
        self.go.setToolTip(reach.TRACE_NEEDS_ICMP if tcp else "")

    def start(self):
        if self.mtr or self.via_proxy.isChecked():
            return
        try:
            host = nettools.check_target(self.host.text())
        except ValueError as e:
            self.status.setText(str(e))
            return
        self.table.setRowCount(0)
        self.status.setText(f"Tracing the route to {host}...")
        self.go.setEnabled(False)
        self.stop.setEnabled(True)
        self.mtr = pinger.Mtr(host)
        self.mtr.start(on_update=self.updated.emit)

    def show_hops(self):
        if not self.mtr:
            return
        hops = self.mtr.snapshot()
        self.status.setText(f"{self.mtr.host}: {len(hops)} hop(s), {self.mtr.cycles} round(s)")
        self.table.setRowCount(len(hops))
        fmt = lambda v: "" if v is None else f"{v:.0f}"
        for i, h in enumerate(hops):
            cells = [str(h.number), h.address, f"{h.loss:.0f}", str(h.sent), fmt(h.last), fmt(h.avg), fmt(h.best), fmt(h.worst)]
            for j, v in enumerate(cells):
                it = QTableWidgetItem(v)
                if j == 2 and h.loss >= 50 and h.address != "*":
                    it.setForeground(st.qink("FAIL"))
                elif j == 2 and h.loss > 0 and h.address != "*":
                    it.setForeground(st.qink("WARN"))
                self.table.setItem(i, j, it)
        self.table.resizeColumnsToContents()

    def halt(self):
        if self.mtr:
            self.mtr.stop()
            self.mtr = None
        self.go.setEnabled(not self.via_proxy.isChecked())
        self.stop.setEnabled(False)

    def clear(self):
        """Reset: the trace stops and the hops go; the target stays."""
        self.halt()
        self.table.setRowCount(0)
        self.status.setText("")

    def shutdown(self):
        self.halt()


# =============================================================================== Command runner
class CommandWorker(Thread):
    one = Signal(dict)
    done = Signal(list)

    def __init__(self, devices, commands, workers):
        super().__init__()
        self.devices, self.commands, self.workers = devices, commands, workers
        self.cancel = threading.Event()

    def run(self):
        res = cmdrun.run_many(self.devices, self.commands, self.workers, on_result=self.one.emit, cancel=self.cancel)
        self.done.emit(res)


class CommandRunnerTab(QWidget):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.results = {}
        self.find = SearchBox("Search devices", "Type part of a name, address, vendor, location, tag or detail. Several words must all match.",
                              page=self)
        self.funnel = FilterButton(lambda: device_sections(db.list_devices(enabled_only=True)))
        self.find.textChanged.connect(lambda _t: self.fill_devices())
        self.funnel.changed.connect(self.fill_devices)
        self.devs = QListWidget()
        self.devs.setFixedWidth(280)
        self.devs.itemClicked.connect(self._devs_clicked)
        self.devs_hint = EmptyHint(self.devs, "No devices shown take commands", "Try another search or filter, or see Edit device > Access.", wrap=True)
        self.all_btn, self.none_btn = QPushButton("All"), QPushButton("None")
        self.commands = QPlainTextEdit()
        self.commands.setPlaceholderText("one command per line, e.g.\nshow version\nshow ip interface brief\n\nWindows computers take PowerShell, e.g.\nGet-Service | Where-Object { $_.Status -eq 'Stopped' }")
        self.commands.setFixedHeight(110)
        self.commands.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.snippets = QComboBox()
        self.snippets.setMinimumWidth(140)
        self.snip_create, self.snip_save, self.snip_del = QPushButton("Create..."), QPushButton("Save..."), QPushButton("Delete")       # next to "Snippets", so short words are enough
        self.snip_save.setToolTip("Save the commands as a snippet")
        self.snip_del.setToolTip("Delete the chosen snippet")
        self.safe = QCheckBox("Read-only mode")
        self.safe.setChecked(True)
        self.safe.setToolTip("Blocks commands that could change a device: reload, configure, clear, copy ... on network devices and firewalls; "
                             "anything but looking commands (Get-..., hostname, ipconfig ...) in PowerShell")
        self.go, self.stop = _primary("Run"), QPushButton("Stop")
        self.stop.setEnabled(False)
        self.status = _muted("")
        self.table = _table(["Device", "Result", "Seconds", "First line of output"])
        self.table_hint = EmptyHint(self.table, "No results yet", "Tick devices, type a command and press Run", wrap=True)
        for sig in (self.table.model().rowsInserted, self.table.model().rowsRemoved, self.table.model().modelReset):
            sig.connect(self._sync_hint)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.output.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.save_btn, self.copy_btn = QPushButton("Save all output..."), QPushButton("Copy")
        left = QVBoxLayout()
        left.addWidget(heading("Devices"))
        finder = QHBoxLayout()                           # where the "All devices" drop-down was
        finder.addWidget(self.find, 1)
        finder.addWidget(self.funnel)
        left.addLayout(finder)
        left.addWidget(self.devs, 1)
        left.addWidget(CommandBar().add(self.all_btn, self.none_btn))
        right = QVBoxLayout()
        right.addWidget(heading("Commands"))
        right.addWidget(self.commands)
        right.addWidget(CommandBar().add(self.go, self.stop, self.safe, main=True)          # wraps in a narrow window
                        .add_right(_pair("Snippets", self.snippets), self.snip_create, self.snip_save, self.snip_del))
        right.addWidget(self.status)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        box = QWidget()
        bl = QVBoxLayout(box)
        bl.setContentsMargins(0, 0, 0, 0)
        bb = QHBoxLayout()
        bb.addStretch()
        bb.addWidget(self.copy_btn)
        bb.addWidget(self.save_btn)
        bl.addLayout(bb)
        bl.addWidget(self.output, 1)
        split.addWidget(box)
        split.setSizes([200, 320])
        right.addWidget(split, 1)
        for column in (left, right):
            column.setSpacing(8)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)
        lay.addLayout(left)
        lay.addLayout(right, 1)
        self.go.clicked.connect(self.start)
        self.stop.clicked.connect(self.halt)
        self.all_btn.clicked.connect(lambda: self._tick_all(True))
        self.none_btn.clicked.connect(lambda: self._tick_all(False))
        self.table.itemSelectionChanged.connect(self.show_output)
        self.snippets.activated.connect(self.load_snippet)
        self.snip_create.clicked.connect(self.create_snippet)
        self.snip_save.clicked.connect(self.save_snippet)
        self.snip_del.clicked.connect(self.delete_snippet)
        self.copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.output.toPlainText()))
        self.save_btn.clicked.connect(self.save_all)
        self.refresh()


    def _sync_hint(self, *_):
        try:
            self.table_hint.setVisible(self.table.rowCount() == 0)
        except RuntimeError:                       # the window is closing and the table is already gone
            pass

    def refresh(self):
        self.fill_devices()
        self.fill_snippets()

    def candidates(self):
        """Enabled devices the search box and the funnel leave, of a kind that takes commands (whether or not they can be reached that way now)."""
        return [d for d in shown_devices(db.list_devices(enabled_only=True), self.find, self.funnel) if cmdrun.kind_of(d)]

    def ssh_devices(self):
        """The devices commands can be run on now."""
        return [d for d in self.candidates() if cmdrun.runnable(d)[0]]

    GROUP = Qt.ItemDataRole.UserRole + 1                                   # marks the row that holds the devices that cannot take commands

    def fill_devices(self):
        ticked = {self.devs.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.devs.count()) if self.devs.item(i).checkState() == Qt.CheckState.Checked}
        self.devs.clear()
        skipped = []
        for d in self.candidates():
            can, why = cmdrun.runnable(d)
            if not can:
                skipped.append((d, why))
                continue
            it = QListWidgetItem(db.label_org(d["key"]))
            it.setData(Qt.ItemDataRole.UserRole, d["key"])
            it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            it.setCheckState(Qt.CheckState.Checked if d["key"] in ticked else Qt.CheckState.Unchecked)
            it.setToolTip(cmdrun.KINDS[cmdrun.kind_of(d)])
            self.devs.addItem(it)
        if len(skipped) == 1:                                               # one: just show it, greyed, with its reason
            self._add_skipped(*skipped[0], indent=False)
        elif skipped:                                                       # several: one row that opens to show them, so they do not crowd the list
            opened = getattr(self, "_skipped_open", False)
            head = QListWidgetItem(("\u25be " if opened else "\u25b8 ") + f"{len(skipped)} devices cannot take commands")
            head.setData(self.GROUP, True)
            head.setFlags(Qt.ItemFlag.ItemIsEnabled)
            f = head.font()
            f.setBold(True)
            head.setFont(f)
            why_count = {}
            for _d, why in skipped:
                why_count[why] = why_count.get(why, 0) + 1
            head.setToolTip("Click to " + ("hide" if opened else "show") + " them.\n" + "\n".join(f"{n} x {w}" for w, n in sorted(why_count.items())))
            self.devs.addItem(head)
            if opened:
                for d, why in skipped:
                    self._add_skipped(d, why, indent=True)
        self.devs_hint.setVisible(self.devs.count() == 0)

    def _add_skipped(self, d, why, indent):
        it = QListWidgetItem(("    " if indent else "") + f"{db.label_org(d['key'])}  ({why})")
        it.setData(Qt.ItemDataRole.UserRole, d["key"])
        it.setFlags(Qt.ItemFlag.NoItemFlags)                                # shown, greyed, so it is clear why it cannot be ticked
        it.setToolTip(cmdrun.HELP.get(why, why))
        self.devs.addItem(it)

    def _devs_clicked(self, item):
        """The row of devices that cannot take commands opens and closes."""
        if item.data(self.GROUP):
            self._skipped_open = not getattr(self, "_skipped_open", False)
            self.fill_devices()

    def _tick_all(self, on):
        for i in range(self.devs.count()):
            if self.devs.item(i).flags() & Qt.ItemFlag.ItemIsUserCheckable:
                self.devs.item(i).setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)

    def checked_devices(self):
        names = {self.devs.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.devs.count()) if self.devs.item(i).checkState() == Qt.CheckState.Checked}
        return [d for d in self.ssh_devices() if d["key"] in names]

    # ---- snippets
    def fill_snippets(self):
        self.snippets.clear()
        self.snippets.addItem("(choose)", None)
        for s in db.get_setting("snippets"):
            self.snippets.addItem(s["name"], s["commands"])

    def load_snippet(self, _=None):
        c = self.snippets.currentData()
        if c is not None:
            self.commands.setPlainText(c)

    def save_snippet(self):
        from PySide6.QtWidgets import QInputDialog
        text = self.commands.toPlainText().strip()
        if not text:
            return
        name, ok = QInputDialog.getText(self, "Save snippet", "Name:")
        if ok and name.strip():
            self._store_snippet(name, text)

    def _store_snippet(self, name, text):
        name = name.strip()
        snips = [s for s in db.get_setting("snippets") if s["name"].lower() != name.lower()]
        snips.append({"name": name, "commands": text})
        db.set_setting("snippets", sorted(snips, key=lambda s: s["name"].lower()))
        self.fill_snippets()
        self.snippets.setCurrentIndex(self.snippets.findText(name))

    def create_snippet(self):
        dlg = QDialog(self)
        dlg.setWindowTitle("Create snippet")
        name, cmds = QLineEdit(), QPlainTextEdit()
        cmds.setFont(self.commands.font())
        form = QFormLayout()
        form.addRow("Name", name)
        form.addRow("Commands", cmds)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        save = buttons.button(QDialogButtonBox.StandardButton.Save)
        ready = lambda: save.setEnabled(bool(name.text().strip() and cmds.toPlainText().strip()))
        name.textChanged.connect(ready)
        cmds.textChanged.connect(ready)
        ready()
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        lay = QVBoxLayout(dlg)
        lay.addLayout(form)
        lay.addWidget(buttons)
        if dlg.exec():
            self._store_snippet(name.text(), cmds.toPlainText().strip())

    def delete_snippet(self):
        name = self.snippets.currentText()
        if self.snippets.currentData() is not None:
            db.set_setting("snippets", [s for s in db.get_setting("snippets") if s["name"] != name])
            self.fill_snippets()

    # ---- running
    def running(self):
        return bool(self.worker and self.worker.isRunning())

    def start(self):
        if self.running():
            return
        cmds = cmdrun.split_commands(self.commands.toPlainText())
        devs = self.checked_devices()
        if not cmds or not devs:
            self.status.setText("Tick at least one device and enter at least one command.")
            return
        kinds = {cmdrun.kind_of(d) for d in devs}
        if len(kinds) > 1 and QMessageBox.question(
                self, "Different kinds of device",
                "You ticked " + " and ".join(cmdrun.KINDS[k] for k in sorted(kinds)) + ".\n\nEvery device gets the same commands, and each kind has its own: "
                "a command line for network devices and firewalls, PowerShell for Windows. A command meant for one will fail on the other.\n\nRun anyway?") \
                != QMessageBox.StandardButton.Yes:
            return
        try:
            cmdrun.need_push(devs, cmds)                       # the role's refusal, in core's words; read-only commands still run
        except perms.Denied as e:
            self.status.setText(str(e))
            return
        risky = cmdrun.risky_commands(devs, cmds)
        if risky and self.safe.isChecked():
            self.status.setText("Blocked (read-only mode): " + "; ".join(risky[:3]) + ". Untick 'Read-only mode' to allow them.")
            return
        if risky and QMessageBox.question(
                self, "Commands that may change devices",
                f"These commands could change the {len(devs)} selected device(s):\n\n" + "\n".join(risky[:8]) +
                "\n\nRun them anyway?", defaultButton=QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        audit.log("command run", f"{len(devs)} device(s): {'; '.join(cmds)[:300]}")
        self.results = {}
        self.table.setRowCount(0)
        self.output.clear()
        self.go.setEnabled(False)
        self.stop.setEnabled(True)
        self.total = len(devs)
        self.status.setText(f"Running on {len(devs)} device(s)...")
        self.worker = CommandWorker(devs, cmds, min(8, int(db.get_setting("workers"))))
        self.worker.one.connect(self._one)
        self.worker.done.connect(self._done)
        self.worker.start()

    def halt(self):
        if self.running():
            self.worker.cancel.set()
            self.status.setText("Stopping after the devices already running...")

    def _one(self, r):
        self.results[r["device"]] = r
        self.status.setText(f"{len(self.results)} of {self.total} finished...")

    def _done(self, results):
        self.go.setEnabled(True)
        self.stop.setEnabled(False)
        self.table.setRowCount(len(results))
        for i, r in enumerate(results):
            first = r["error"] or next((l for _, out in r["outputs"] for l in out.splitlines() if l.strip()), "")
            for j, v in enumerate([r["device"], "ok" if r["ok"] else "FAILED", f"{r['seconds']:.1f}", first]):
                it = QTableWidgetItem(v)
                if j == 1 and not r["ok"]:
                    it.setForeground(st.qink("FAIL"))
                self.table.setItem(i, j, it)
        self.table.resizeColumnsToContents()
        bad = sum(1 for r in results if not r["ok"])
        self.status.setText(f"Done: {len(results) - bad} succeeded, {bad} failed.")
        if results:
            self.table.selectRow(0)

    def show_output(self):
        rows = {i.row() for i in self.table.selectedItems()}
        if len(rows) != 1:
            return
        r = self.results.get(self.table.item(next(iter(rows)), 0).text())
        if not r:
            return
        if r["error"]:
            self.output.setPlainText(f"FAILED: {r['error']}")
        else:
            self.output.setPlainText("\n\n".join(f"$ {c}\n{o}" for c, o in r["outputs"]))

    def save_all(self):
        if not self.results:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save output", f"command-output-{datetime.now():%Y%m%d-%H%M}.txt", "Text files (*.txt)")
        if path:
            parts = []
            for name in sorted(self.results, key=str.lower):
                r = self.results[name]
                parts.append(f"===== {name} " + ("=" * 40) + "\n" + (f"FAILED: {r['error']}" if r["error"] else "\n\n".join(f"$ {c}\n{o}" for c, o in r["outputs"])))
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n\n".join(parts))

    def shutdown(self):
        self.halt()
        if self.worker:
            self.worker.wait(5000)


# =============================================================================== TLS certificates


    def screen_context(self):
        """What the Assistant is told about this page: the devices ticked, the commands, and the last run's output."""
        out = {"page": "Command Runner", "devices_ticked": [d["name"] for d in self.checked_devices()], "commands": self.commands.toPlainText(),
               "read_only_mode": self.safe.isChecked(), "status": self.status.text()}
        if self.results:
            out["results"] = [{"device": r["device"], "ok": r["ok"], "seconds": round(r.get("seconds", 0), 1), "error": r.get("error") or "",
                               "output": "\n\n".join(f"$ {c}\n{o}" for c, o in r.get("outputs", []))[-8000:]} for r in list(self.results.values())[:40]]
        shown = self.output.toPlainText()
        if shown:
            out["output_shown"] = shown[-20000:]
        return out

class TlsWorker(Thread):
    done = Signal(object)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            self.done.emit(self.fn())
        except Exception as e:
            self.done.emit(e)


def read_certificate(host, port, sni=None, timeout=8):
    """Everything about the certificate a server presents (the chain is not validated)."""
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with proxy.create_connection(None, (host, port), timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni or host) as s:
            der = s.getpeercert(binary_form=True)
            info = custom.cert_info(der)
            info["protocol"] = s.version() or ""
            info["cipher"] = (s.cipher() or ("", "", 0))[0]
    return info


class TlsTab(QWidget):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.picker = DevicePicker()
        self.host = QLineEdit()
        self.host.setPlaceholderText("hostname or IP address")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(443)
        self.sni = QLineEdit()
        self.sni.setPlaceholderText("optional")
        self.go = _primary("Check")
        self.reset = reset_button()
        self.audit_btn = QPushButton("Check every inventory device")
        self.status = _muted("")
        self.details = StatusText()
        self.details.setProperty("muted", False)
        self.details.setTextFormat(Qt.TextFormat.RichText)
        self.details.setWordWrap(True)
        self.details.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.table = _table(["Device", "Address", "Subject", "Expires", "Days left", "Result"])
        when_empty(self.table, "Nothing checked yet", "Check one server above, or every device in the Inventory.")
        self.audited = []                                  # (device, certificate or None, error) per row of the audit, in the table's order
        form = tool_form()
        form.add("Device", self.picker)
        form.add("Host", self.host)
        form.add("Port", self.port)
        form.add("Server name", self.sni)
        form.actions(self.go, self.reset)
        lay = tool_page(self)
        lay.addWidget(form)
        lay.addWidget(self.status)
        lay.addWidget(self.details)
        lay.addWidget(CommandBar().add(heading("Every device")).add_right(self.audit_btn))
        lay.addWidget(self.table, 1)
        lay.addStretch(0)                                  # the list ends under its rows (fit_rows), not at the bottom of the page
        self.go.clicked.connect(self.check)
        self.reset.clicked.connect(self.clear)
        self.host.returnPressed.connect(self.check)
        self.audit_btn.clicked.connect(self.audit)
        self.table.itemSelectionChanged.connect(self._pick_row)
        self.picker.currentIndexChanged.connect(lambda: self.picker.currentData() and self.host.setText(self.picker.currentData()["host"]))

    def clear(self):
        """Reset: the certificate shown and the audit go; the host, port and server name stay."""
        self.status.setText("")
        self.details.setText("")
        self.table.setRowCount(0)
        self.audited = []
        fit_rows(self.table)

    def check(self):
        if self.worker and self.worker.isRunning():
            return
        try:
            host = nettools.check_target(self.host.text())
        except ValueError as e:
            self.status.setText(str(e))
            return
        port, sni = self.port.value(), self.sni.text().strip() or None
        self.status.setText(f"Connecting to {host}:{port}...")
        self.go.setEnabled(False)
        self.worker = TlsWorker(lambda: read_certificate(host, port, sni))
        self.worker.done.connect(self._shown)
        self.worker.start()

    def _shown(self, res):
        self.go.setEnabled(True)
        if isinstance(res, Exception):
            self.status.setText(f"No certificate: {res}")
            self.details.setText("")
            return
        self._show_info(res)

    def _pick_row(self):
        """A row of the audit chosen: the certificate shown above the table is that device's."""
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows or rows[0].row() >= len(self.audited):
            return
        d, info, err = self.audited[rows[0].row()]
        self.host.setText(d["host"])
        if info:
            self.status.setText("")
            self._show_info(info)
        else:
            self.status.setText(f"No certificate: {err or 'the device did not present one'}")
            self.details.setText("")

    def _show_info(self, res):
        d = res["days_left"]
        color = st.ink(st.level(d, 30, 7, lower_is_worse=True))
        esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;")
        self.status.setText("")
        self.details.setText(
            f"<table cellpadding='3'>"
            f"<tr><td><b>Subject</b></td><td>{esc(res['subject'])}</td></tr>"
            f"<tr><td><b>Issuer</b></td><td>{esc(res['issuer'])}</td></tr>"
            f"<tr><td><b>Valid</b></td><td>{res['not_before']:%Y-%m-%d} to {res['not_after']:%Y-%m-%d}</td></tr>"
            f"<tr><td><b>Days left</b></td><td><span style='color:{color}; font-weight:600'>{d}</span>"
            f"{'  (EXPIRED)' if d < 0 else ''}</td></tr>"
            f"<tr><td><b>Names</b></td><td>{esc(', '.join(res['sans']) or '(none)')}</td></tr>"
            f"<tr><td><b>Connection</b></td><td>{esc(res['protocol'])}  {esc(res['cipher'])}</td></tr>"
            f"<tr><td><b>Serial</b></td><td>{esc(res['serial'])}</td></tr></table>")

    def audit(self):
        if self.worker and self.worker.isRunning():
            return
        devs = db.list_devices(enabled_only=True)
        port = self.port.value()
        if not devs:
            return
        self.table.setRowCount(0)
        self.status.setText(f"Checking {len(devs)} device(s) on port {port}...")
        self.audit_btn.setEnabled(False)

        def run():
            from concurrent.futures import ThreadPoolExecutor
            def one(d):
                try:
                    return d, read_certificate(d["host"], port, None, 4), ""
                except Exception as e:
                    return d, None, str(e)[:80]
            with ThreadPoolExecutor(max_workers=16) as pool:
                return list(pool.map(one, devs))
        self.worker = TlsWorker(run)
        self.worker.done.connect(self._audited)
        self.worker.start()

    def _audited(self, res):
        self.audit_btn.setEnabled(True)
        if isinstance(res, Exception):
            self.status.setText(f"Failed: {res}")
            return
        res.sort(key=lambda r: (r[1] is None, r[1]["days_left"] if r[1] else 0))
        self.audited = list(res)
        self.table.setRowCount(len(res))
        for i, (d, info, err) in enumerate(res):
            if info:
                dl = info["days_left"]
                cells = [d["name"], d["host"], info["subject"], f"{info['not_after']:%Y-%m-%d}", str(dl),
                         "EXPIRED" if dl < 0 else "expires soon" if dl < 30 else "ok"]
            else:
                cells = [d["name"], d["host"], "", "", "", err or "no certificate"]
            for j, v in enumerate(cells):
                it = QTableWidgetItem(v)
                if info and j in (4, 5):
                    it.setForeground(st.qink(st.level(info["days_left"], 30, 7, lower_is_worse=True)))
                self.table.setItem(i, j, it)
        self.table.resizeColumnsToContents()
        fit_rows(self.table)
        self.status.setText(f"{sum(1 for r in res if r[1])} of {len(res)} device(s) presented a certificate.")

    def shutdown(self):
        if self.worker:
            self.worker.wait(8000)


# =============================================================================== Listeners (syslog + traps)
class ListenersTab(QWidget):
    message = Signal(dict)
    MAX_ROWS = 5000

    def __init__(self):
        super().__init__()
        self.syslog = self.traps = None
        self.paused = False
        self.rows = []
        self.sys_port, self.trap_port = QSpinBox(), QSpinBox()
        for s, v in ((self.sys_port, 514), (self.trap_port, 162)):
            s.setRange(1, 65535)
            s.setValue(v)
        self.communities = QLineEdit("public")
        self.communities.setPlaceholderText("trap communities, comma separated")
        self.sys_btn, self.trap_btn = QPushButton("Start syslog"), QPushButton("Start trap receiver")
        self.pause, self.clear, self.save = QPushButton("Pause"), QPushButton("Clear"), QPushButton("Save...")
        self.pause.setCheckable(True)
        self.filter = SearchBox("Search messages", "Type part of a message, an address or a device name. Several words must all match.",
                                page=self)
        self.funnel = FilterButton(self._sections, tip="Filter by kind, severity or device")
        self.status = _muted("Not listening. Port 514 and 162 are the standard ones; point devices at this computer's address.")
        self.table = _table(["Time", "Type", "From", "Device", "Severity", "Message"])
        when_empty(self.table, "No messages yet", "Start syslog or the trap receiver, then point your devices at this computer.")
        form = tool_form()
        form.add("Syslog port (UDP)", Joined(self.sys_port, self.sys_btn))
        form.add("Trap port (UDP)", self.trap_port)
        form.add("Trap communities", Joined(self.communities, self.trap_btn), span=2)
        lay = tool_page(self)
        lay.addWidget(form)
        lay.addWidget(CommandBar().add(self.pause, self.clear, self.save).add_right(self.filter, self.funnel))
        lay.addWidget(self.status)
        lay.addWidget(self.table, 1)
        self.sys_btn.clicked.connect(self.toggle_syslog)
        self.trap_btn.clicked.connect(self.toggle_traps)
        self.message.connect(self.on_message)
        self.pause.toggled.connect(lambda on: setattr(self, "paused", on))
        self.clear.clicked.connect(self.clear_rows)
        self.save.clicked.connect(self.save_rows)
        self.funnel.changed.connect(self.repaint_rows)
        self.filter.textChanged.connect(self.repaint_rows)

    # ---- start / stop
    def toggle_syslog(self):
        if self.syslog:
            self.syslog.stop()
            self.syslog = None
        else:
            try:
                self.syslog = listeners.SyslogListener(self.sys_port.value(), on_message=lambda m: self.message.emit({**m, "type": "syslog"}))
                self.syslog.start()
            except OSError as e:
                self.syslog = None
                self.status.setText(f"Could not listen on UDP {self.sys_port.value()}: {e}")
        self._buttons()

    def toggle_traps(self):
        if self.traps:
            self.traps.stop()
            self.traps = None
        else:
            comms = [c.strip() for c in self.communities.text().split(",") if c.strip()]
            try:
                self.traps = listeners.TrapListener(self.trap_port.value(), comms, on_trap=lambda m: self.message.emit({**m, "type": "trap", "severity": "", "severity_no": 6}))
                self.traps.start()
            except OSError as e:
                self.traps = None
                self.status.setText(f"Could not listen on UDP {self.trap_port.value()}: {e}")
        self._buttons()

    def _buttons(self):
        self.sys_btn.setText("Stop syslog" if self.syslog else "Start syslog")
        self.trap_btn.setText("Stop trap receiver" if self.traps else "Start trap receiver")
        for w in (self.sys_port,):
            w.setEnabled(not self.syslog)
        for w in (self.trap_port, self.communities):
            w.setEnabled(not self.traps)
        on = [n for n, o in (("syslog", self.syslog), ("traps", self.traps)) if o]
        if on:
            ips = ", ".join(sorted({i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}))
            self.status.setText(f"Listening for {' and '.join(on)}. Send to: {ips}")
        elif not self.status.text().startswith("Could not"):
            self.status.setText("Not listening.")

    # ---- rows
    def _sections(self):
        from ui.finder import Section
        devs = sorted({m.get("device") for m in self.rows if m.get("device")}, key=str.lower)
        return [Section("kind", "Kind", [("Syslog", "syslog"), ("Traps", "trap")]),
                Section("severity", "Severity", [("Any severity", 7)] + [(f"{name} and worse", n) for n, name in enumerate(listeners.SEVERITIES)],
                        exclusive=True),
                Section("device", "Device", [(d, d) for d in devs] + ([("(not in the inventory)", "")] if any(not m.get("device") for m in self.rows) else []))]

    def wanted(self, m):
        kinds, sev, devs = self.funnel.selected("kind"), self.funnel.selected("severity"), self.funnel.selected("device")
        if kinds and m["type"] not in kinds:
            return False
        if m["type"] == "syslog" and sev and m["severity_no"] > min(sev):
            return False
        if devs and (m.get("device") or "") not in devs:
            return False
        return self.filter.matches(m["text"], m["source"], m.get("device", ""), m.get("trap", ""))

    def _add_row(self, m):
        i = self.table.rowCount()
        self.table.insertRow(i)
        for j, v in enumerate([m["time"], m["type"], m["source"], m.get("device", ""), m.get("severity", ""), m["text"] if m["type"] == "syslog" else (m.get("trap", "") + "  " + m["text"]).strip()]):
            it = QTableWidgetItem(v)
            if j == 4 and m.get("severity_no", 7) <= 3:
                it.setForeground(st.qink("FAIL"))
            elif j == 4 and m.get("severity_no", 7) == 4:
                it.setForeground(st.qink("WARN"))
            self.table.setItem(i, j, it)

    def on_message(self, m):
        if self.paused:
            return
        self.rows.append(m)
        del self.rows[:-self.MAX_ROWS]
        if self.wanted(m):
            self._add_row(m)
            if self.table.rowCount() > self.MAX_ROWS:
                self.table.removeRow(0)
            self.table.scrollToBottom()

    def repaint_rows(self, *_):
        self.table.setRowCount(0)
        for m in self.rows:
            if self.wanted(m):
                self._add_row(m)
        self.table.resizeColumnsToContents()

    def clear_rows(self):
        self.rows.clear()
        self.table.setRowCount(0)

    def save_rows(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save messages", f"messages-{datetime.now():%Y%m%d-%H%M}.txt", "Text files (*.txt)")
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                for m in self.rows:
                    if self.wanted(m):
                        fh.write(f"{m['time']}\t{m['type']}\t{m['source']}\t{m.get('device', '')}\t{m.get('severity', '')}\t{m['text']}\n")

    def shutdown(self):
        for o in (self.syslog, self.traps):
            if o:
                o.stop()
        self.syslog = self.traps = None


# =============================================================================== MAC OUI Lookup, Wake-on-LAN (Utilities)
class MacLookupTab(QWidget):
    """Utilities > MAC OUI Lookup: the maker behind a MAC address, from the IEEE list."""

    def __init__(self):
        super().__init__()
        self.mac = QLineEdit()
        self.mac.setPlaceholderText("AA:BB:CC:DD:EE:FF")
        self.lookup_out = StatusText()
        self.lookup_out.setProperty("muted", False)
        self.lookup_out.setTextFormat(Qt.TextFormat.RichText)
        self.lookup_out.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.update_btn = QPushButton("Update OUI database...")
        self.worker = None
        self.oui_info = _muted("")
        self.reset = reset_button()
        form = tool_form()
        form.add("MAC address", Joined(self.mac, self.reset), "Any common format. The first six digits are enough.", span=2)
        form.add_widget(self.lookup_out)
        self.oui_info.setWordWrap(False)
        lay = tool_page(self)
        lay.addWidget(form)
        lay.addWidget(CommandBar().add(self.update_btn, self.oui_info))
        lay.addStretch()
        self.mac.textChanged.connect(self.show_lookup)
        self.reset.clicked.connect(self.mac.clear)
        self.update_btn.clicked.connect(self.update_db)
        self.show_info()

    def show_info(self):
        p = oui.cache_path()
        self.oui_info.setText(f"Full IEEE list installed ({p.stat().st_size // 1024:,} KB)." if p.exists() else
                              "Using the short built-in list. Update to look up any manufacturer.")

    def show_lookup(self, text):
        text = text.strip()
        if not text:
            self.lookup_out.setText("")
            return
        digits = "".join(c for c in text if c in "0123456789abcdefABCDEF")
        try:
            if len(digits) == 12:
                full = oui.normalize(text)
                vendor = oui.lookup(full) or "unknown manufacturer"
                self.lookup_out.setText(
                    f"<b>{vendor}</b><br><span style='font-family:Consolas'>{oui.pretty(full)}<br>{oui.pretty(full, '-')}<br>"
                    f"{full[:4].lower()}.{full[4:8].lower()}.{full[8:].lower()}<br>{full.lower()}</span>")
            elif len(digits) >= 6:
                vendor = oui.lookup((digits + "000000")[:12]) or "unknown manufacturer"
                self.lookup_out.setText(f"<b>{vendor}</b>")
            else:
                self.lookup_out.setText("")
        except ValueError as e:
            self.lookup_out.setText(str(e))

    def update_db(self):
        if QMessageBox.question(self, "Update OUI database", "This downloads the manufacturer list (about 6 MB) from "
                                "standards-oui.ieee.org.\n\nDownload now?") != QMessageBox.StandardButton.Yes:
            return
        from ui.tools import Call
        self.update_btn.setEnabled(False)                     # the download runs off the window thread (about 6 MB)
        self.oui_info.setText("Downloading the manufacturer list...")
        self.worker = Call(oui.update_from_ieee)
        self.worker.done.connect(self._updated)
        self.worker.start()

    def _updated(self, res):
        self.update_btn.setEnabled(True)
        self.oui_info.setText(f"Update failed: {res}" if isinstance(res, Exception) else f"Updated: {res:,} manufacturers.")
        self.show_lookup(self.mac.text())

    def shutdown(self):
        if self.worker:
            self.worker.wait(3000)


class WolTab(QWidget):
    """Utilities > Wake-on-LAN: a magic packet to a computer's network."""

    def __init__(self):
        super().__init__()
        self.wol_mac, self.wol_bcast = QLineEdit(), QLineEdit("255.255.255.255")
        self.wol_mac.setPlaceholderText("AA:BB:CC:DD:EE:FF")
        self.wol_port = QSpinBox()
        self.wol_port.setRange(1, 65535)
        self.wol_port.setValue(9)
        self.wol_btn = _primary("Send magic packet")
        self.wol_out = _muted("")
        form = tool_form()
        form.add("MAC address", self.wol_mac)
        form.add("Broadcast address", self.wol_bcast)
        form.add("UDP port", self.wol_port)
        form.actions(self.wol_btn)
        lay = tool_page(self)
        lay.addWidget(form)
        lay.addWidget(self.wol_out)
        lay.addWidget(_muted("The computer must be on the same network segment and have Wake-on-LAN switched on in its firmware. "
                             "Toner sends a magic packet to the network's broadcast address."))
        lay.addStretch()
        self.wol_btn.clicked.connect(self.send)

    def send(self):
        try:
            n = oui.send_wol(self.wol_mac.text(), self.wol_bcast.text().strip(), self.wol_port.value())
        except (ValueError, OSError) as e:
            self.wol_out.setText(str(e))
            return
        audit.log("wake-on-lan", self.wol_mac.text())
        self.wol_out.setText(f"Sent a {n}-byte magic packet to {self.wol_bcast.text().strip()}:{self.wol_port.value()}.")

    def shutdown(self):
        pass
