"""Edit device > Checks: this device's own list of checks and its own thresholds. Anything left alone follows Settings > Checks and
Settings > Thresholds, so a device with nothing set here behaves exactly as before. Only the checks and limits that fit the device's
vendor and platform are listed (checks.listed, checks.limits). A monitoring profile's dialog uses the same list and table for the
profile's checks and limits (for_profile)."""
from PySide6.QtCore import QRect, QSize, Qt, QTimer
from PySide6.QtGui import QResizeEvent
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPushButton,
                               QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)
from PySide6.QtWidgets import QMessageBox, QStyledItemDelegate
from core import checks, db, ifaces, runner
from ui.interfacepicker import InterfacePicker
from ui.kit import heading
from ui.settings_base import TrimSpin, note
from ui.theme import SPACE

KEY = Qt.ItemDataRole.UserRole


class _WrappedName(QStyledItemDelegate):
    """A name in a narrow column, on as many lines as it needs: Qt works a row's height out for a slightly wider text than it then draws,
    so a name that just wraps lost its last line."""
    ROOM = 16                                              # the cell's padding and the text's own margins, both sides

    def sizeHint(self, option, index):
        s = super().sizeHint(option, index)
        width = max(40, self.parent().columnWidth(index.column()) - self.ROOM)
        text = option.fontMetrics.boundingRect(QRect(0, 0, width, 10000), Qt.TextFlag.TextWordWrap, str(index.data()))
        return QSize(s.width(), max(s.height(), text.height() + 8))


class DeviceChecks(QWidget):
    def __init__(self, for_profile=False):
        super().__init__()
        self.for_profile = for_profile                     # a monitoring profile's checks and limits: nothing that belongs to one device
        self._profile = None                               # the monitoring profile this device follows, if any
        self.vendor = self.platform = ""
        self._own = None                                   # the device's own list of check keys, or None to follow the global one
        self._limits = {}                                  # threshold key -> {'warn', 'fail'} this device overrides
        self._wan = {}                                     # the interfaces marked WAN: {name: Mbps or None for the port speed}
        self._ifs = []                                     # the interfaces this device is limited to (empty: all of them)
        self.fetch_interfaces = None                       # set by the device dialog: asks the device for its interfaces
        self.own = QCheckBox("Choose which checks run on this device")
        self.own.setToolTip("Off: the list in Settings > Checks decides, like every other device of this type.")
        self.listing = QListWidget()
        self.listing.setMinimumHeight(136)
        self.listing.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.state = QLabel("")
        self.state.setProperty("muted", True)
        self.pick_ifs = QCheckBox("Check only some of this device's interfaces")
        self.pick_ifs.setToolTip("Off: every interface is checked, and any one that is down is a FAIL. On: only the ones you choose are read, "
                                 "so ports that are meant to be empty or unused stop counting.")
        self.if_choose = QPushButton("Choose interfaces...")
        self.if_choose.setAutoDefault(False)
        self.if_summary = QLabel("")
        self.if_summary.setWordWrap(True)
        self.if_summary.setProperty("muted", True)
        self.if_box = QWidget()
        ib = QVBoxLayout(self.if_box)
        ib.setContentsMargins(0, SPACE["control"], 0, SPACE["control"])
        row = QHBoxLayout()
        row.addWidget(self.pick_ifs)
        row.addWidget(self.if_choose)
        row.addStretch()
        ib.addLayout(row)
        ib.addWidget(self.if_summary)
        self.limits = QTableWidget(0, 4)
        self.limits.setHorizontalHeaderLabels(["Own", "Check", "WARN", "FAIL"])
        self.limits.horizontalHeaderItem(0).setToolTip("Ticked: this row has its own limits. Clear: it follows the ones set above it.")
        self.limits.verticalHeader().setVisible(False)
        self.limits.setProperty("fitSkip", True)                     # its columns are sized in _fit_limits (ui/tablefit.py leaves it alone)
        self.limits.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.limits.setMinimumHeight(170)
        self.spins = {}
        for key in db.DEFAULT_THRESHOLDS:
            r = self.limits.rowCount()
            self.limits.insertRow(r)
            box = QTableWidgetItem("")
            box.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
            box.setCheckState(Qt.CheckState.Unchecked)
            box.setData(KEY, key)
            label = QTableWidgetItem(db.THRESHOLD_LABELS.get(key, key))
            label.setFlags(Qt.ItemFlag.ItemIsEnabled)
            warn, fail = TrimSpin(), TrimSpin()
            for s in (warn, fail):
                s.setRange(0, 1_000_000)
                s.setDecimals(0 if key == "port_errors" else 2)
                s.setEnabled(False)
                s.setProperty("incell", True)                      # (less padding: the names beside them need the width)
            self.spins[key] = (warn, fail)
            for col, w in ((0, box), (1, label)):
                self.limits.setItem(r, col, w)
            self.limits.setCellWidget(r, 2, warn)
            self.limits.setCellWidget(r, 3, fail)
        self.limits.setItemDelegateForColumn(1, _WrappedName(self.limits))
        self.limits.itemChanged.connect(self._tick)
        self.refit = QTimer(self)                                         # Check got another width: its names may need more lines, or fewer
        self.refit.setSingleShot(True)
        self.refit.timeout.connect(self.limits.resizeRowsToContents)
        self.limits.horizontalHeader().sectionResized.connect(lambda col, *_: self.refit.start(0) if col == 1 else None)
        reset = QPushButton("Use Global Settings")
        reset.setAutoDefault(False)
        reset.clicked.connect(self.reset)
        self.follows = note("")
        self.follows.hide()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0 if for_profile else SPACE["gap"], 0, 0)
        lay.setSpacing(SPACE["control"])
        if for_profile:
            self.own.setChecked(True)                      # a profile always has its own list
            for w in (self.own, self.if_box, reset):
                w.hide()
            lay.addWidget(heading("Checks that run"))
        else:
            lay.addWidget(note("A device with nothing chosen here uses the global checks and thresholds (Settings > Checks and "
                               "Settings > Thresholds). What you set here applies to this device only."))
            lay.addWidget(self.follows)
        lay.addWidget(self.own)
        lay.addWidget(self.listing, 1 if for_profile else 0)      # in a profile's dialog the list is the main thing: it takes the room
        lay.addWidget(self.state)
        lay.addWidget(self.if_box)
        lay.addWidget(heading("Limits" if for_profile else "Thresholds"))
        if not for_profile:
            lay.addWidget(note("Tick a row to give this device its own limits; the others stay global."))
        lay.addWidget(self.limits, 1)
        bar = QHBoxLayout()
        bar.addWidget(reset)
        bar.addStretch()
        lay.addLayout(bar)
        self.own.toggled.connect(self._own_toggled)
        self.pick_ifs.toggled.connect(self._pick_toggled)
        self.if_choose.clicked.connect(self.choose_interfaces)
        self._refresh_globals()
        self._show_ifs()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        need = self.layout().minimumHeightForWidth(self.width())          # (Qt does not count words that wrap: the last button ended up over the table)
        if need > 0:
            self.setMinimumHeight(need)

    def showEvent(self, e):
        super().showEvent(e)
        self._fit_limits()

    def _fit_limits(self):
        """Rows as tall as their boxes and WARN/FAIL one width, from the boxes once the theme has styled them (WARN/FAIL: the largest value and the arrows, no wider); Check takes the slack."""
        pad = 3                                                           # the theme's row padding would squeeze the boxes (and differs per density): set it here
        self.limits.setStyleSheet(f"QTableView::item {{ padding: {pad}px 6px; border: 0; }}")
        box = self.spins["cpu"][0]
        box.ensurePolished()
        box.resize(200, box.sizeHint().height())                          # (any width: it lays the number field out, so the chrome round it can be read)
        QApplication.sendEvent(box, QResizeEvent(box.size(), box.size()))
        chrome = box.width() - box.lineEdit().width()                     # padding, border and arrows: what the theme puts round the number
        widest = box.fontMetrics().horizontalAdvance(f"{box.maximum():.{box.decimals()}f}") + 8      # the largest value it allows, in full, and the number field's own margins
        v = self.limits.verticalHeader()
        v.setMinimumSectionSize(box.sizeHint().height() + 2 * pad + 1)    # (+1: the grid line)
        v.setSectionResizeMode(v.ResizeMode.ResizeToContents)            # a name that wraps (wider fonts, a narrow window) gets the lines it needs
        self.limits.resizeColumnsToContents()
        h = self.limits.horizontalHeader()
        h.setSectionResizeMode(1, h.ResizeMode.Stretch)
        h.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)       # headings over their text, as ui/tablefit.py does
        for col in (2, 3):
            h.resizeSection(col, max(chrome + widest, h.sectionSizeFromContents(col).width()) + 2 * pad)      # (the heading never cut either)

    # ---------- what is shown
    def _refresh_globals(self):
        """Untouched rows show the global limits, so it is clear what 'follow the global setting' means."""
        base = db.get_thresholds()
        base.update(db.normalize_checkopts({"thresholds": (self._applies() or {}).get("thresholds")}).get("thresholds", {}))
        for key, (warn, fail) in self.spins.items():
            if key not in self._limits:
                warn.setValue(base[key]["warn"])
                fail.setValue(base[key]["fail"])

    def set_vendor(self, vendor, platform=""):
        """The kind of device: its vendor and platform ('' = every platform, for a profile). Another platform of the same vendor keeps the ticks."""
        if vendor and vendor == self.vendor and self.own.isChecked():
            self._own = self._chosen()
        self.vendor, self.platform = vendor, platform or ""
        shown = checks.limits(self.vendor, self.platform) | self._swept()
        for r in range(self.limits.rowCount()):
            self.limits.setRowHidden(r, self.limits.item(r, 0).data(KEY) not in shown)
        self._show_profile()
        self._show_ifs()

    def _swept(self):
        """The certificate limit, while Settings has Toner check the certificates of every device and this kind is one it can reach."""
        on = db.get_setting("tls_sweep") and self.vendor and runner.sweepable({"vendor": self.vendor, "platform": self.platform})
        return {"cert_days"} if on else set()

    # ---------- the monitoring profile the device follows
    def set_profile(self, profile):
        """The profile that applies to this device (db.profile_for), or None. What the device has not set itself then shows the
        profile's checks and limits, which is what it runs with."""
        self._profile = profile
        self._show_profile()

    def _applies(self):
        return self._profile if self._profile and self._profile.get("vendor") == self.vendor else None      # (a profile is for one vendor)

    def _show_profile(self):
        p = self._applies()
        self.follows.setText(f"This device follows the monitoring profile '{p.get('name', '')}'." if p else "")
        self.follows.setVisible(bool(p))
        self._fill_list()
        self._refresh_globals()

    # ---------- which interfaces
    def _show_ifs(self):
        """The interface choice, for the kinds of device that have an interfaces check."""
        self.if_box.setVisible(not self.for_profile and ifaces.available(self.vendor))
        self.if_choose.setEnabled(self.pick_ifs.isChecked() or ifaces.wan_capable(self.vendor))
        n = len(self._ifs)
        self.if_summary.setText(
            ("All interfaces are checked." if not self.pick_ifs.isChecked() else
             "No interface is chosen yet: all of them are checked until you choose." if not n else
             f"{n} chosen: " + ", ".join(self._ifs[:8]) + (f" and {n - 8} more" if n > 8 else "") + ". The others are not read."))

    def _pick_toggled(self, on):
        self._show_ifs()
        if on and not self._ifs:
            self.choose_interfaces()
            if not self._ifs:                              # nothing chosen: back to checking all of them
                self.pick_ifs.blockSignals(True)
                self.pick_ifs.setChecked(False)
                self.pick_ifs.blockSignals(False)
                self._show_ifs()

    def choose_interfaces(self):
        """Ask the device for its interfaces and let the person tick the ones to check."""
        if self.fetch_interfaces is None:
            return
        try:
            found = self.fetch_interfaces()
        except Exception as e:
            QMessageBox.warning(self, "Interfaces", f"Could not get the list of interfaces from the device:\n\n{e}\n\n"
                                "Check the address and login on the General tab first.")
            return
        capable = ifaces.wan_capable(self.vendor)
        dlg = InterfacePicker(found, self._ifs, wan=self._wan if capable else None, choose_checked=self.pick_ifs.isChecked(), parent=self)
        if dlg.exec():
            if self.pick_ifs.isChecked():
                self._ifs = dlg.selected()
            if capable:
                self._wan = dlg.wan()
            self._show_ifs()

    def _fill_list(self):
        base = self._global_list()
        items = checks.listed(self.vendor, self.platform)
        self.listing.clear()
        own = self.own.isChecked()
        for key, label in items:
            it = QListWidgetItem(label)
            # until 'Choose which checks run' is ticked the rows are greyed and can't be ticked, but the list still scrolls
            it.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled if own else Qt.ItemFlag.NoItemFlags)
            on = key in (self._own if own and self._own is not None else base)       # else what it follows today
            it.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)
            it.setData(KEY, key)
            self.listing.addItem(it)
        usable = bool(items)
        self.own.setEnabled(usable)
        self.listing.setEnabled(usable)
        self.state.setText("" if usable else "This kind of device has no checks to choose from.")

    def _chosen(self):
        """The ticked checks, with the stored ones this platform does not run (not listed, so left as they were)."""
        ticks = {self.listing.item(i).data(KEY): self.listing.item(i).checkState() == Qt.CheckState.Checked for i in range(self.listing.count())}
        return [k for k, _label in checks.listed(self.vendor) if ticks.get(k, k in (self._own or ()))]

    def _own_toggled(self, on):
        if on and self._own is None:
            self._own = self._global_list()
        self._fill_list()

    def _global_list(self):
        """What runs when the device has no list of its own: its monitoring profile's checks, else the global list."""
        if self._applies():
            return [str(k) for k in self._applies()["checks"]]
        off = set(db.get_setting("disabled_checks"))
        return [k for k, _l in checks.listed(self.vendor) if checks.key(self.vendor, k) not in off]

    def _tick(self, item):
        if item.column() != 0:
            return
        key = item.data(KEY)
        warn, fail = self.spins[key]
        on = item.checkState() == Qt.CheckState.Checked
        warn.setEnabled(on)
        fail.setEnabled(on)
        if on:
            self._limits[key] = {"warn": warn.value(), "fail": fail.value()}
        else:
            self._limits.pop(key, None)
            self._refresh_globals()

    def reset(self):
        self._own, self._limits, self._ifs, self._wan = None, {}, [], {}
        self.pick_ifs.setChecked(False)
        self.own.setChecked(False)
        for r in range(self.limits.rowCount()):
            self.limits.item(r, 0).setCheckState(Qt.CheckState.Unchecked)
        self._fill_list()
        self._refresh_globals()

    # ---------- the device's values
    def load(self, opts):
        opts = db.normalize_checkopts(opts)
        self._own = list(opts["checks"]) if "checks" in opts else None
        self._limits = {}
        self._ifs = list(opts.get("interfaces", []))
        self._wan = dict(opts.get("wan", {}))
        self.pick_ifs.blockSignals(True)
        self.pick_ifs.setChecked(bool(self._ifs))
        self.pick_ifs.blockSignals(False)
        self._show_ifs()
        self.own.blockSignals(True)
        self.own.setChecked(self.for_profile or self._own is not None)
        self.own.blockSignals(False)
        self._refresh_globals()
        self.limits.blockSignals(True)
        for r in range(self.limits.rowCount()):
            key = self.limits.item(r, 0).data(KEY)
            pair = opts.get("thresholds", {}).get(key)
            warn, fail = self.spins[key]
            self.limits.item(r, 0).setCheckState(Qt.CheckState.Checked if pair else Qt.CheckState.Unchecked)
            warn.setEnabled(bool(pair))
            fail.setEnabled(bool(pair))
            if pair:
                warn.setValue(pair["warn"])
                fail.setValue(pair["fail"])
                self._limits[key] = dict(pair)
        self.limits.blockSignals(False)
        self._fill_list()

    def values(self):
        """The device's own settings, or {} when it follows the global ones."""
        out = {}
        if self.own.isChecked() and checks.CATALOG.get(self.vendor):
            out["checks"] = self._chosen()
        elif self.own.isChecked() and self._own is not None:
            out["checks"] = list(self._own)
        if self.pick_ifs.isChecked() and self._ifs and ifaces.available(self.vendor):
            out["interfaces"] = list(self._ifs)
        if self._wan and ifaces.wan_capable(self.vendor):
            out["wan"] = dict(self._wan)
        th = {}
        fits = checks.limits(self.vendor) | {"cert_days"} if self.vendor else set(self.spins)      # not another vendor's; one hidden for now (the platform, tls_sweep) is kept
        for r in range(self.limits.rowCount()):
            key = self.limits.item(r, 0).data(KEY)
            if key in fits and self.limits.item(r, 0).checkState() == Qt.CheckState.Checked:
                warn, fail = self.spins[key]
                th[key] = {"warn": warn.value(), "fail": fail.value()}
        if th:
            out["thresholds"] = th
        return db.normalize_checkopts(out)

    def problems(self):
        return [f"{db.THRESHOLD_LABELS.get(k, k)}: WARN and FAIL contradict each other."
                for k, p in self.values().get("thresholds", {}).items() if db.bad_pair(k, p["warn"], p["fail"])]
