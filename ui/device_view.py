"""Everything about one device in one window: details, latest checks, history, configuration, and quick actions."""
import json
from datetime import datetime

from PySide6.QtCore import QEvent, QTimer, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QAbstractItemView, QAbstractScrollArea, QComboBox, QDialog, QFormLayout, QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea,
                               QSizePolicy, QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget)
from core import backup, db, display, perms, profiles, sessions, snmp, unifikids, vendors
from core.chartkinds import over_time_kind, shown_name, stored_names
from core.firmware import human_size
from core.runner import run_one
from core.threads import Thread
from ui.history import scale_key
from ui.kit import CommandBar, StatusText, heading
from ui.overtime import EMPTY, CheckPanels, config_switch, config_text, config_text_view
from ui.theme import SPACE
from ui.timerange import TimeRange
from ui.vulntab import VulnTab
from ui.widgets import FlowLayout, GroupPicker, StatusDelegate
from ui import chartspec, status as st, theme, viewonly
from ui.webchart import ChartView, fit_text

DISKS = 6                            # a device with more has dials for the fullest: two rows with CPU and memory


class _Job(Thread):
    done = Signal(object)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            self.done.emit(self.fn())
        except Exception as e:
            self.done.emit(e)


class _Facts(QWidget):
    """The facts' form. A wrapped value needs more height than Qt gives it when the pane is short (the checks table under it takes
    the room, and the second line is cut off), so the form keeps the height its width needs; the checks table shrinks and scrolls."""

    def pin(self):
        need = self.layout().heightForWidth(self.width()) if self.layout() else -1
        if need > 0 and need != self.minimumHeight():
            self.setMinimumHeight(need)

    def event(self, e):
        done = super().event(e)
        if e.type() in (QEvent.Type.LayoutRequest, QEvent.Type.Resize):     # measured once Qt has laid the new rows out, not before
            QTimer.singleShot(0, self.pin)
        return done


class DeviceSummary(QWidget):
    """A device's facts (status, version, folder, location, tags...) beside its latest checks. The device window's Overview tab,
    and the details pane on the Inventory."""

    def __init__(self, stacked=False):
        super().__init__()
        self.dev = None
        self.stacked = stacked                              # the pane shows the status as a chip above, so its facts leave the Status row out
        self.info = QFormLayout()
        self.info.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)      # too narrow for a long value: it goes under its name, never cut off
        self.info.setContentsMargins(0, 0, 0, 0)
        self.info.setHorizontalSpacing(SPACE["gap"])
        self.info.setVerticalSpacing(SPACE["control"])
        info_w = self.info_w = _Facts()
        info_w.setLayout(self.info)
        self.checks = QTableWidget(0, 4)
        self.checks.setHorizontalHeaderLabels(["Check", "Status", "Value", "Message"])
        DeviceView._table(self.checks)
        self.checks.setItemDelegateForColumn(1, StatusDelegate(self.checks))
        self.checks_title = heading("Latest checks")
        if stacked:                                                 # the pane: facts above the checks
            # the card ends under its last check (not ~5 rows down), and the checks scroll only when the window is shorter than that;
            # its width stays the pane's, never its columns'
            self.checks.setSizeAdjustPolicy(QAbstractScrollArea.SizeAdjustPolicy.AdjustToContents)
            self.checks.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)
            lay = QVBoxLayout(self)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.setSpacing(SPACE["control"])
            lay.addWidget(info_w)
            lay.addSpacing(SPACE["half"])
            lay.addWidget(self.checks_title)
            lay.addWidget(self.checks, 1)
        else:                                                       # the window: side by side
            lay = QHBoxLayout(self)
            lay.setContentsMargins(0, 0, 0, 0)
            facts = QScrollArea()                                   # a short window scrolls the facts rather than cutting their last lines
            facts.setWidgetResizable(True)
            facts.setFrameShape(QScrollArea.Shape.NoFrame)
            facts.setWidget(info_w)
            for w in (facts.viewport(), info_w):                    # (a scroll area paints the page's colour over the card)
                w.setAutoFillBackground(False)
            card = QFrame()
            card.setProperty("card", True)
            inside = QVBoxLayout(card)
            inside.setContentsMargins(SPACE["card"], SPACE["card"], SPACE["half"], SPACE["card"])
            inside.addWidget(facts)
            left = QVBoxLayout()
            lay.setSpacing(SPACE["gap"])
            lay.addLayout(left, 2)
            left.setSpacing(SPACE["control"])
            left.addWidget(heading("About this device"))
            left.addWidget(card, 1)
            right = QVBoxLayout()
            right.setSpacing(SPACE["control"])
            lay.addLayout(right, 3)
            right.addWidget(self.checks_title)
            right.addWidget(self.checks, 1)

    def set_device(self, dev):
        self.dev = dev
        self._fill_info()
        self._fill_checks()

    def _fill_info(self):
        while self.info.rowCount():
            self.info.removeRow(0)
        d = self.dev
        if d.get("kid"):                                    # a console's device: a view, with no record of its own to describe
            self.info.addRow(QLabel(theme.muted("Status")), QLabel(f"{d['kid']['status']}  ({display.read_on(d['kid']['last_seen'])})"))
            return
        prof = (profiles.get(d.get("profile_id")) or {}).get("name", "")
        try:
            jump = json.loads(d.get("jump") or "{}").get("device", "")
        except ValueError:
            jump = ""
        try:
            fields = json.loads(d.get("fields") or "{}")
        except ValueError:
            fields = {}
        health = db.device_health().get(d["name"])
        up = db.check_rows(db.qualified(d["name"], d.get("org")), "uptime", 1)
        rows = [("Status", (health["status"] + f"  ({display.read_on(health['at'])})") if health else "no results yet"),
                ("Uptime", display.uptime_words(up[-1]["numeric"]) if up and up[-1]["numeric"] is not None else ""),
                ("Version", display.software_line(db.software_of(d), long=True)),     # "17.09.04a (INSTALL mode, ...), read 26 Oct 2026 at 14:02"
                ("Checks and limits", self._own_settings(d)),
                ("Folder", db.folder_paths().get(d.get("folder_id"), "(top level)")),
                ("Location", d.get("location") or ""), ("Tags", d.get("tags") or ""),
                ("Credential profile", prof), ("Jump host", jump),
                ("SNMP", "configured" if profiles.snmp_configured(d) else ""),
                ("Enabled", "yes" if d.get("enabled", 1) else "no (checks skip this device)"), ("Notes", d.get("details") or "")]
        rows += [(k, str(v)) for k, v in fields.items()]
        s = backup.summary().get(d["name"])
        if s:
            rows.append(("Configuration", f"{s['versions']} version(s), last backup {s.get('last', '')}"))
        if self.stacked:
            rows = [r for r in rows if r[0] != "Status"]
        for k, v in rows:
            if v:
                lab = QLabel(v)
                if k == "Status" and health and health["status"] in ("WARN", "FAIL", "ERROR"):
                    lab.setStyleSheet(f"font-weight: 600; color: {st.ink(health['status'])};")
                lab.setWordWrap(True)
                lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                self.info.addRow(QLabel(theme.muted(f"{k}")), lab)

    @staticmethod
    def _own_settings(d):
        """Whether this device follows the global checks and limits or has its own (Edit > Checks)."""
        from core import checks
        own = db.normalize_checkopts(d.get("checkopts"))
        if not own:
            return "Global checks and limits"
        labels = dict(checks.listed(d["vendor"]))
        off = set(labels) - {k for k, _label in checks.listed(d["vendor"], d.get("platform") or "")}      # not run on its platform
        parts = []
        if "checks" in own:
            parts.append("runs only: " + (", ".join(labels.get(c, c) for c in own["checks"] if c not in off) or "nothing"))
        if "thresholds" in own:
            parts.append("own limits: " + ", ".join(f"{db.THRESHOLD_LABELS.get(k, k)} {p['warn']:g}/{p['fail']:g}" for k, p in own["thresholds"].items()))
        return "; ".join(parts)

    def _latest_rows(self):
        """The device's own latest rows: a UniFi console's devices have pages of their own, so their rows are theirs, not the console's."""
        kid = self.dev.get("kid")
        if kid:
            return unifikids.rows_for(kid["parent"], kid["key"])
        name = self.dev["name"]
        theirs = unifikids.labels(self.dev)
        runs = [r for r in db.list_runs(60)]
        for r in runs:
            rows = [x for x in db.run_results(r["id"]) if (x["device"] or "").split(" / ")[0] == name
                    and x["check_name"] != "config backup" and (x["device"] or "").partition(" / ")[2] not in theirs]
            if rows:
                return rows
        return []

    def _fill_checks(self):
        rows = self._latest_rows()
        rows.sort(key=lambda r: (-{"OK": 0, "WARN": 1, "FAIL": 2, "ERROR": 3}.get(r["status"], 0), r["device"], r["check_name"]))
        self.checks.setRowCount(len(rows))
        for i, r in enumerate(rows):
            label = display.check_name(r["check_name"]) if r["device"] == self.dev["name"] else \
                f"{r['device'].split(' / ', 1)[1]}: {display.check_name(r['check_name'])}"
            for j, v in enumerate([label, r["status"], display.value(r["value"]), r["message"] or ""]):
                self.checks.setItem(i, j, QTableWidgetItem(v))
        self.checks.resizeColumnsToContents()


class DeviceView(QDialog):
    ssh_requested = Signal(dict)
    rdp_requested = Signal(dict)
    tool_requested = Signal(str, dict)          # 'ping' | 'snmp' | 'tls' | 'mtr', device
    edit_requested = Signal(dict)
    changed = Signal()                          # a run or backup was done from here

    def __init__(self, dev, parent=None):
        super().__init__(parent)
        self.dev = dev
        self.job = None
        self.setWindowTitle(dev["name"])
        self.setWindowFlag(Qt.WindowType.WindowMaximizeButtonHint, True)
        self.resize(960, 680)
        self.setModal(False)

        self.title = QLabel(dev["name"])
        self.title.setProperty("title", True)
        self.sub = QLabel("")
        self.sub.setProperty("muted", True)
        self.mark = QLabel()                               # the maker's mark beside the name
        self.mark.setFixedSize(40, 40)
        self.mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        names = QVBoxLayout()
        names.setSpacing(0)
        names.addWidget(self.title)
        names.addWidget(self.sub)
        head = QHBoxLayout()
        head.setSpacing(SPACE["row"])
        head.addWidget(self.mark, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addLayout(names, 1)
        actions = CommandBar()
        self.buttons = {}
        for key, text in (("checks", "Run checks"), ("backup", "Back up config"), ("ssh", "SSH session"), ("rdp", "Remote Desktop"), ("services", "Services"), ("ping", "Ping"),
                          ("snmp", "SNMP"), ("web", "Open web page"), ("edit", "Edit...")):
            b = QPushButton(text)
            b.setAutoDefault(False)                     # Enter must not trigger whichever button comes first
            b.clicked.connect(lambda _=False, k=key: self.act(k))
            actions.add(b, main=key == "checks")
            self.buttons[key] = b
        self.status = StatusText()

        self.summary = DeviceSummary()                 # the facts and the latest checks (the Inventory's details pane shows the same)
        self.info, self.checks = self.summary.info, self.summary.checks
        self.gauges = QWidget()                        # CPU, memory, each disk and each WAN link, as dials
        self.gauges_lay = FlowLayout(8, 8)
        self.gauges_lay.setContentsMargins(0, 0, 0, 0)
        self.gauges.setLayout(self.gauges_lay)
        self._gauges, self._every_disk = [], ""          # ... and the device whose disks are all shown
        self.more_disks = QPushButton()
        self.more_disks.setAutoDefault(False)
        self.more_disks.clicked.connect(self._toggle_disks)
        over = QWidget()
        ol = QVBoxLayout(over)
        ol.setContentsMargins(0, SPACE["gap"], 0, 0)
        ol.setSpacing(SPACE["gap"])
        ol.addWidget(self.gauges)
        ol.addWidget(self.more_disks, 0, Qt.AlignmentFlag.AlignLeft)
        ol.addWidget(self.summary, 1)

        self.pick = GroupPicker(all_text="Choose checks", noun="checks", clear_text="Clear selection")
        self.panels = CheckPanels()                            # a panel per ticked check, as on History > Over time
        self.range = TimeRange()                               # History and Trends: one range, shown on whichever of the two is open
        self.range.changed.connect(self.draw)
        hist = QWidget()
        hl = QVBoxLayout(hist)
        hl.setContentsMargins(0, SPACE["gap"], 0, 0)
        self.hist_bar = bar = QHBoxLayout()
        hl.addLayout(bar)                              # before it is filled: PySide keeps a wrapper for every item a layout holds when it is added,
        #                                                and the range moves to the Trends tab, which deletes its item (see ui/widgets.py _let_go)
        bar.addWidget(QLabel("Checks"))
        bar.addWidget(self.pick)
        bar.addWidget(self.range)
        bar.addStretch()
        hl.addWidget(self.panels, 1)
        self.pick.changed.connect(self.draw)
        self.trends = []                               # the same checks as areas over time, a chart per scale, with the limits as dashed lines
        self.trend_col = QVBoxLayout()
        self.trend_col.setContentsMargins(0, 0, 0, 0)
        self.trend_col.addStretch(1)
        trend_body = QWidget()
        trend_body.setLayout(self.trend_col)
        trend_scroll = QScrollArea()
        trend_scroll.setWidgetResizable(True)
        trend_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        trend_scroll.setWidget(trend_body)
        trend_tab = QWidget()
        tl = QVBoxLayout(trend_tab)
        tl.setContentsMargins(0, SPACE["gap"], 0, 0)
        self.trend_bar = QHBoxLayout()
        self.trend_bar.addStretch()
        tl.addLayout(self.trend_bar)
        self.trend_note = QLabel("The checks chosen on the History tab, over time. Hover for the values at a moment.")
        self.trend_note.setProperty("muted", True)
        self.trend_note.setWordWrap(True)
        tl.addWidget(self.trend_note)
        tl.addWidget(trend_scroll, 1)

        self.versions = QComboBox()
        self.cfg_view = config_switch()
        self.cfg = config_text_view()
        cfgw = QWidget()
        cl = QVBoxLayout(cfgw)
        cl.setContentsMargins(0, SPACE["gap"], 0, 0)
        cb = QHBoxLayout()
        for w in (QLabel("Version"), self.versions, QLabel("Show"), self.cfg_view):
            cb.addWidget(w, 1 if isinstance(w, QComboBox) else 0)
        cl.addLayout(cb)
        cl.addWidget(self.cfg, 1)
        self.versions.currentIndexChanged.connect(self.show_config)
        self.cfg_view.currentIndexChanged.connect(self.show_config)

        self.tabs = QTabWidget()
        self.summary.setMinimumHeight(240)             # below many dials the page scrolls, so that the window never grows past the screen
        self.over_scroll = QScrollArea()
        self.over_scroll.setWidgetResizable(True)
        self.over_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self.over_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.over_scroll.setWidget(over)
        self.tabs.addTab(self.over_scroll, "Overview")
        self.tabs.addTab(hist, "History")
        self.tabs.addTab(trend_tab, "Trends")
        self.vuln = VulnTab()
        self.tabs.addTab(self.vuln, "Vulnerabilities")
        self.tabs.addTab(cfgw, "Configuration")
        self.tabs.currentChanged.connect(self._place_range)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(SPACE["page"], SPACE["gap"], SPACE["page"], SPACE["gap"])
        lay.setSpacing(SPACE["row"])
        lay.addLayout(head)
        lay.addWidget(actions)
        lay.addWidget(self.status)
        lay.addWidget(self.tabs, 1)
        self.reload()

    @staticmethod
    def _table(t):
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        t.verticalHeader().setVisible(False)
        t.setShowGrid(False)
        t.horizontalHeader().setStretchLastSection(True)

    # ---------- content
    def reload(self):
        d = db.get_device(self.dev["id"], self.dev.get("org")) if self.dev.get("id") else None
        if d:
            self.dev = d
        d = self.dev
        plat = vendors.mode_label(d["vendor"]) or (display.platform_name(d.get("platform")) if d.get("platform") else "")
        self.title.setText(d["name"])
        self.sub.setText(f"{display.vendor_name(d['vendor'])} {plat}  -  {d['host']}" + (f":{d['port']}" if d.get("port") else ""))
        from ui import brandicons
        self.mark.setPixmap(brandicons.vendor_icon(d["vendor"]).pixmap(36, 36))
        self.mark.setToolTip(display.vendor_name(d["vendor"]))
        self.buttons["ssh"].setEnabled(vendors.ssh_reachable(d["vendor"]))
        self.buttons["ssh"].setVisible(d["vendor"] != "windows" and perms.allowed("tool:sessions"))
        self.buttons["rdp"].setVisible(d["vendor"] == "windows" and perms.allowed("tool:rdp"))
        self.buttons["ping"].setVisible(perms.allowed("tool:ping"))
        self.buttons["snmp"].setVisible(perms.allowed("tool:snmp"))
        self.buttons["services"].setVisible(d["vendor"] == "windows")
        self.buttons["services"].setToolTip("List the computer's services, and start, stop or restart them")
        if not (self.job and self.job.isRunning()):
            self._enable()
        viewonly.gate(self.buttons["edit"], org=d.get("org"))
        self.buttons["snmp"].setEnabled(profiles.snmp_configured(d) or vendors.is_snmp(d["vendor"]))
        self.buttons["web"].setEnabled(True)
        if d.get("kid"):                                     # a console's device: dials, history and trends only
            self.title.setText(unifikids.shown_name(d["kid"]))
            self.setWindowTitle(self.title.text())
            self.sub.setText("  -  ".join(x for x in (d["kid"]["model"], d["kid"]["parent"]["name"]) if x))
            for b in self.buttons.values():
                b.setVisible(False)
            self.tabs.setTabVisible(3, False)
            self.tabs.setTabVisible(4, False)
        self._fill_info()
        self._fill_checks()
        self._fill_history()
        if not d.get("kid"):
            self.vuln.show_device(d)
            self._fill_versions()

    def _place_range(self, i):
        """The time range moves to the History or Trends tab, whichever is opened."""
        if i == 1:
            self.hist_bar.insertWidget(2, self.range)
        elif i == 2:
            self.trend_bar.insertWidget(0, self.range)

    def _fill_info(self):
        self.summary.dev = self.dev
        self.summary._fill_info()

    _own_settings = DeviceSummary._own_settings

    def _latest_rows(self):
        self.summary.dev = self.dev
        return self.summary._latest_rows()

    def _fill_checks(self):
        self.summary.dev = self.dev
        self.summary._fill_checks()
        self._fill_gauges()

    def _toggle_disks(self):
        self._every_disk = "" if self._every_disk == self.dev["name"] else self.dev["name"]
        self._fill_gauges()

    def _fill_gauges(self):
        """The Overview dials: CPU, memory, one per disk (a TrueNAS pool each, from its '<device> / <pool>' rows) and one per WAN
        link, from the latest readings. Nothing with a number means no dials and no empty strip."""
        for g in self._gauges:
            g.setParent(None)
            g.deleteLater()
        self._gauges = []
        th = db.thresholds_for(self.dev)
        vendor = (self.dev.get("vendor") or "").lower()
        dials = {"cpu": [], "memory": [], "disk": [], "wan_usage": []}          # limits key -> [(title, value)], in the strip's order
        for r in self._latest_rows():
            check = r["check_name"] or ""
            base = check.split(" (")[0]
            key = base if base in ("cpu", "memory") else "wan_usage" if check == "wan usage" else \
                "disk" if check != "datasets" and over_time_kind(check, vendor) == "gauges" else None
            if key is None:
                continue
            items = db.latest_items(r["device"], check)[1] if key in ("disk", "wan_usage") else None
            shown = [it for it in items or [] if it["numeric"] is not None]
            for it in shown:
                data = it["data"] or {}
                size = f"\n{human_size(data['used'])} of {human_size(data['total'])}" if data.get("used") is not None and data.get("total") else ""
                dials[key].append((display.said(display.check_name(check), it["name"]) + size, float(it["numeric"])))
            if not shown and r.get("numeric") is not None:                       # no items (an older row): the row's own number
                dials[key].append((display.check_name(check), float(r["numeric"])))
        disks, warn = dials["disk"], (th.get("disk") or {}).get("warn")
        fullest = sorted(disks, key=lambda d: -d[1])
        few = fullest[:max(DISKS, sum(bool(warn) and v >= warn for _t, v in disks))]      # one that is past its limit is never left out
        every = self._every_disk == self.dev["name"]
        self.more_disks.setVisible(len(few) < len(disks))
        self.more_disks.setText(f"Show the {len(few)} fullest disks" if every else f"Show all {len(disks)} disks")
        if len(few) < len(disks) and not every:
            dials["disk"] = few
        for key, found in dials.items():
            limits = th.get(key) or {}
            for title, value in found:
                g = ChartView(min_height=170)
                g.setMaximumHeight(190)
                g.setFixedWidth(210)
                g.setAccessibleName(f"{title.splitlines()[0]} dial")
                g.draw(lambda p, v=value, w=limits.get("warn"), f=limits.get("fail"), t=title:
                       chartspec.gauge(p, v, warn=w or None, fail=f or None, title=fit_text(t, 198), unit="%", maximum=100, tip=t))
                self.gauges_lay.addWidget(g)
                self._gauges.append(g)
        self.gauges.setVisible(bool(self._gauges))

    def restyle(self):
        for g in self._gauges + self.trends:
            g.restyle()
        self.panels.restyle()
        self.vuln.restyle()

    def _fill_history(self):
        keep = self.pick.selected()
        self.stored = db.device_all_checks().get(self.dev["name"], [])
        vendor = self.dev.get("vendor", "")              # each check once under its shown name, less those Over time never draws
        shown = dict.fromkeys(shown_name(c) for c in self.stored if over_time_kind(c, vendor) != "hidden")
        self.keys = {display.check_name(c): c for c in shown}
        self.pick.set_labels(list(self.keys))
        keep = [k for k in keep if k in self.keys] or list(self.keys)        # every check to start with
        self.pick.set_selected(keep)
        self.draw()

    def draw(self, *_):
        picked = [c for k in self.pick.selected() if k in self.keys for c in stored_names(self.keys[k], self.stored)]
        th = db.thresholds_for(self.dev)
        # keyed with its organization: panels draw later
        self.panels.show_checks(db.qualified(self.dev["name"], self.dev.get("org")), self.dev.get("vendor", ""), picked, *self.range.span(), th)
        self._draw_trends(self.panels.line_series(), th)

    def _draw_trends(self, series, th):
        """The Trends tab: the picked measurements as areas over time, a chart per scale (percentages together, and so on, as on Over
        time), each with its own axis; a chart of one check has that check's limits as dashed lines."""
        for v in self.trends:
            v.hide()
            v.setParent(None)
            v.deleteLater()
        self.trends = []
        groups = {}
        for c, pts in series:
            if pts:
                groups.setdefault(scale_key(c, pts), []).append((c, pts))
        if not groups:
            note = EMPTY if series else "Choose checks on the History tab; a check with numbers is drawn here"
            self._trend_view().draw(lambda p: chartspec.empty(note))
            return
        for group in groups.values():
            limits = th.get(group[0][0].split(" (")[0].replace(" ", "_")) if len(group) == 1 else None   # "wan usage" -> "wan_usage"
            self._draw_trend(self._trend_view(), [(display.check_name(c), pts) for c, pts in group], limits)

    def _trend_view(self):
        view = ChartView(min_height=260)
        view.setAccessibleName("Trend of the chosen checks")
        self.trend_col.insertWidget(self.trend_col.count() - 1, view)
        self.trends.append(view)
        return view

    def _draw_trend(self, view, series, limits):
        """One Trends chart: its checks as areas over time; its limits as dashed lines."""
        times = sorted({t for _n, pts in series for t, _v in pts})
        index = {t: i for i, t in enumerate(times)}
        cols = []
        for name, pts in series:
            vals = [None] * len(times)
            for t, v in pts:
                vals[index[t]] = v
            cols.append((name, vals))
        stamps = []
        for t in times:
            try:
                stamps.append(datetime.strptime(str(t)[:19], "%Y-%m-%d %H:%M:%S") if not isinstance(t, datetime) else t)
            except ValueError:
                stamps.append(datetime.strptime(str(t)[:16], "%Y-%m-%d %H:%M"))
        warn = fail = None
        if limits:
            warn, fail = limits.get("warn") or None, limits.get("fail") or None
            if limits.get("warn", 0) and limits.get("fail", 0) and limits["warn"] > limits["fail"]:        # lower is worse (uptime): no bands
                warn = fail = None
        title = fit_text(", ".join(n for n, _pts in series), max(self.width() - 80, 200), 13)      # the chart's width is not laid out yet
        view.draw(lambda p: chartspec.area(p, stamps, cols, title=title, warn=warn, fail=fail, stacked=False))

    def _fill_versions(self):
        self.versions.blockSignals(True)
        self.versions.clear()
        self.vers = backup.list_backups(self.dev["name"])
        for v in self.vers:
            self.versions.addItem(f"{v['taken_at']}   +{v['added']} / -{v['removed']}" if v is not self.vers[-1] else f"{v['taken_at']}   (first copy)", v["id"])
        self.versions.blockSignals(False)
        self.show_config()

    def show_config(self, *_):
        if not self.vers:
            self.cfg.setPlainText("No configuration backed up yet." if backup.supported(self.dev)
                                  else "Not available: " + backup.why_unsupported(self.dev))
            return
        self.cfg.setPlainText(config_text(self.vers, max(0, self.versions.currentIndex()), self.cfg_view.currentData()))

    # ---------- actions
    def act(self, key):
        d = self.dev
        if key in ("checks", "backup") and viewonly.refused(self, d.get("org")):
            return
        if key == "checks":
            self._run(lambda: run_one(profiles.resolve(d), db.thresholds_for(d), db.runtime_options()), self._checks_done, "Running checks...")
        elif key == "backup":
            self._run(lambda: backup.backup_device(d), self._backup_done, "Backing up...")
        elif key == "ssh":
            self.ssh_requested.emit(d)
        elif key == "rdp":
            self.rdp_requested.emit(d)
        elif key == "services":
            self.open_services()
        elif key == "ping":
            self.tool_requested.emit("ping", d)
        elif key == "snmp":
            self.tool_requested.emit("snmp", d)
        elif key == "web":
            QDesktopServices.openUrl(QUrl(f"https://{d['host']}" + (f":{d['port']}" if d.get("port") else "")))
        elif key == "edit":
            self.edit_requested.emit(d)

    def open_services(self):
        """The computer's services in a window of their own (one per device; asking again brings it back)."""
        from ui.serviceswindow import ServicesDialog
        win = getattr(self, "services_window", None)
        if win is None or not win.isVisible():
            self.services_window = win = ServicesDialog(self.dev, self)
        win.show()
        win.raise_()
        win.activateWindow()
        return win

    def _run(self, fn, done, text):
        if self.job and self.job.isRunning():
            return
        for k in ("checks", "backup"):
            self.buttons[k].setEnabled(False)
        self.status.setText(text)
        org = self.dev.get("org")
        def in_org():
            with db.within(org):                         # its passwords, baselines and history are in its own file
                return fn()
        self.job = _Job(in_org)
        self.job.done.connect(done)
        self.job.start()

    def _enable(self):
        viewonly.gate(self.buttons["checks"], org=self.dev.get("org"))
        viewonly.gate(self.buttons["backup"], backup.supported(self.dev), self.dev.get("org"))

    def _checks_done(self, res):
        self._enable()
        if isinstance(res, Exception):
            self.status.setText(f"Failed: {res}")
            return
        db.save_run(res)
        bad = sum(1 for r in res if r.status not in ("OK", "N/A"))
        self.status.setText(f"{len(res)} check(s) done, {bad} not OK.")
        self.reload()
        self.changed.emit()

    def _backup_done(self, res):
        self._enable()
        if isinstance(res, Exception):
            self.status.setText(f"Failed: {res}")
            return
        self.status.setText(f"Backup: {res.status} {res.value} {res.message}".strip())
        db.save_run([res])
        self.reload()
        self.changed.emit()

    def closeEvent(self, e):
        if self.job and self.job.isRunning():
            self.job.wait(5000)
        super().closeEvent(e)


def _in_own_org(fn):
    """Run a DeviceView method inside the device's own organization's file, where its name is its key (Global lists every
    organization, so the same name can belong to two devices there)."""
    def wrapped(self, *a, **k):
        with db.within(self.dev.get("org")):
            return fn(self, *a, **k)
    wrapped.__name__, wrapped.__doc__ = fn.__name__, fn.__doc__
    return wrapped


for _name in ("reload", "_fill_info", "_latest_rows", "_fill_checks", "_fill_history", "draw", "_fill_versions", "show_config",
              "_checks_done", "_backup_done"):
    setattr(DeviceView, _name, _in_own_org(getattr(DeviceView, _name)))
