"""The Scanning section, in two tabs: known vulnerabilities of each device's software version (core/advisories), and the hardening
rules (core/hardening). A scan fills both. Each tab lists what was found once with the devices it is on (core/scanfindings), or like
Results: one row per device and its checks underneath. A Scan button for the devices shown, and Export (CSV, HTML, PDF) of the tab."""
import os
from datetime import datetime

from PySide6.QtCore import QSignalBlocker, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QFont
from PySide6.QtWidgets import QComboBox, QFileDialog, QHBoxLayout, QMenu, QPushButton, QTreeWidgetItem, QWidget

from core import accepted, advisories, brand, db, reports, scanfindings, scope
from core.alerts import base as device_of
from core.scanfindings import FIXED_BUILD, HARD, VULN
from core.threads import Thread
from ui import acceptfinding, chartspec, cvecheck
from ui.theme import SPACE
from ui.finder import shown_devices
from drivers.base import SEVERITY, is_problem
from ui.kit import ViewSwitch, ViewTab
from ui.results import ROLE, ROW_ROLE, URL_ROLE, ResultsTab
from ui.toast import toast
from ui.vulntab import band_slices
from ui.webchart import ChartView

DEVICE_ROLE = Qt.ItemDataRole.UserRole + 3         # on a row under a finding: the device it is about
BOTH = "both"
TABS = {VULN: ("Vulnerabilities", "vulnerability"), HARD: ("Hardening", "rule")}      # each tab: its name, and what one line of it is
# what Export... can write: its name in the menu, the report's title, the file name's word, and what there is none of when it is empty
EXPORTS = {VULN: ("Vulnerabilities", "Toner Vulnerability Report", "vulnerability", "vulnerability results"),
           HARD: ("Hardening", "Toner Hardening Report", "hardening", "hardening results"),
           BOTH: ("Both", "Toner Scan Report", "scan", "scan results")}


class ScanWorker(Thread):
    batch = Signal(list)

    def __init__(self, devices):
        super().__init__()
        self.devices = devices

    def run(self):
        advisories.scan_all(self.devices, on_rows=self.batch.emit)


class ScanningTab(ResultsTab):
    open_org = Signal(int)                     # Check CVEs in Global: go to this organization
    TITLE, RUN, RUN_TIP, COLUMNS_KEY = "Scanning", "Scan", "Looks up known vulnerabilities for the devices shown", "scanning_columns"
    HINT = ("No scans yet", "Choose devices and press Scan")
    CHIP_NOUN = ""
    LATEST, FRESH = "Latest scan of", "Scan again for fresh ones."

    tab = VULN
    group_by = None                                 # (there is one once the page is made: until then the list isn't filled)

    def __init__(self):
        super().__init__()
        self.schedule_note.hide()
        self.tab_btns = {key: ViewTab(names[0]) for key, names in TABS.items()}
        for key, b in self.tab_btns.items():
            b.clicked.connect(lambda _=False, key=key: self.show_tab(key))
        self.tabs_w = ViewSwitch(*self.tab_btns.values())
        self.layout().insertWidget(self.layout().indexOf(self.bar), self.tabs_w)
        self.group_by = QComboBox()
        self.group_by.setAccessibleName("Group by")
        self.group_by.setToolTip("List what was found once with the devices it is on, or list each device with what was found on it")
        self.group_by.currentIndexChanged.connect(self._grouped)
        self.export_btn = QPushButton("Export...")
        self.export_btn.setToolTip("Writes the vulnerabilities, the hardening or both, for what the search box and the filter leave")
        menu = QMenu(self.export_btn)
        kinds = {what: menu.addMenu(names[0]) for what, names in EXPORTS.items()}
        for text, pattern, fn, open_after in (("CSV", "CSV (*.csv)", reports.to_csv, False), ("HTML report", "HTML (*.html)", reports.save_html, True),
                                              ("PDF report", "PDF (*.pdf)", reports.save_pdf, True)):
            for what, sub in kinds.items():
                sub.addAction(text, lambda _=False, t=text, p=pattern, f=fn, o=open_after, w=what: self.export(t, p, f, o, w))
        self.export_btn.setMenu(menu)
        self.cve_btn = QPushButton(cvecheck.TITLE)
        self._cve_tip()
        self.cve_btn.clicked.connect(self.check_cves)
        self.bar.insert_after(self.run_btn, self.cve_btn)
        self.bar.insert_after(self.cve_btn, self.group_by)
        self.cve_dialog = None
        self.bar.add(self.export_btn)
        self.table.itemDoubleClicked.connect(self._double_clicked)
        # Two charts over the list, from the rows shown: advisories by vendor (how bad), and the CVSS scores (how many at each level).
        self.charts_btn = QPushButton("Charts")
        self.charts_btn.setCheckable(True)
        self.charts_btn.setChecked(bool(db.get_setting("scanning_charts")))
        self.charts_btn.setToolTip("Show or hide the charts over the list")
        self.charts_btn.toggled.connect(self._toggle_charts)
        self.bar.add(self.charts_btn)
        self.vendor_chart = ChartView(min_height=230)
        self.vendor_chart.setAccessibleName("Advisories by vendor")
        self.vendor_chart.clicked.connect(self._vendor_clicked)
        self.cvss_chart = ChartView(min_height=230)
        self.cvss_chart.setAccessibleName("CVSS scores")
        self.charts = QWidget()
        cl = QHBoxLayout(self.charts)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(SPACE["gap"])
        cl.addWidget(self.vendor_chart, 1)
        cl.addWidget(self.cvss_chart, 1)
        lay = self.layout()
        lay.insertWidget(lay.indexOf(self.table), self.charts)
        self.table.itemExpanded.connect(self._open_group)
        self.show_tab(db.get_setting("scanning_tab") if db.get_setting("scanning_tab") in TABS else VULN)

    cve_btn = None

    # ---------- the two tabs, and what a line of them is
    def show_tab(self, tab):
        """Show the vulnerabilities or the hardening rules, grouped as that tab was last."""
        self.tab = tab
        if db.get_setting("scanning_tab") != tab:
            db.set_setting("scanning_tab", tab)
        self.tab_btns[tab].setChecked(True)
        with QSignalBlocker(self.group_by):
            self.group_by.clear()
            self.group_by.addItems([f"Group by {TABS[tab][1]}", "Group by device"])
            self.group_by.setCurrentIndex(int(tab in db.get_setting("scanning_by_device")))
        self.cve_btn.setVisible(tab == VULN)
        self.charts_btn.setVisible(tab == VULN)
        self.charts.setVisible(tab == VULN and self.charts_btn.isChecked())
        self.repopulate()

    def _grouped(self, by_device):
        others = [t for t in db.get_setting("scanning_by_device") if t != self.tab]
        db.set_setting("scanning_by_device", others + [self.tab] * bool(by_device))
        self.repopulate()

    def by_finding(self):
        return self.group_by.currentIndex() == 0

    def scan_devices(self, keys):
        """Inventory > Scan for vulnerabilities: these devices, on the tab that shows them."""
        self.show_tab(VULN)
        self.run_devices(keys)

    def _name_tabs(self):
        """How many devices each tab has a problem on, beside its name."""
        bad = {VULN: set(), HARD: set()}
        for name, rows in self._everything().items():
            for r in rows:
                if is_problem(r.status):
                    bad[HARD if reports.is_rule(r.check) else VULN].add(name)
        for key, b in self.tab_btns.items():
            n = len(bad[key])
            b.setText(f"{TABS[key][0]} ({n})" if n else TABS[key][0])
            b.setToolTip(f"{scanfindings.count(n, 'device')} with something to look at" if n else "")

    def check_text(self, check):
        return check.removeprefix(accepted.PREFIX)                       # (the tab says it)

    def _nothing(self):
        if self._active:
            return "Scanning...", "What is found shows here as each device is done"
        if self.results and self.tab == HARD:
            return "No hardening results", "The rules for these devices are switched off in Settings > Scanning"
        return super()._nothing()

    # ---------- the list by what was found
    def findings(self):
        """What the search box and the funnel leave of the tab, each finding once (before the chip)."""
        groups = self._searched(self._group())
        rows, every = [], []
        for of_device in groups.values():
            include, listed = self._rows_for_mode(of_device)
            every += of_device
            rows += listed if include else []
        return scanfindings.vulnerabilities(rows, self._vendors) if self.tab == VULN else scanfindings.rules(rows, every)

    def _listed(self):
        return [f for f in self._found if self.chip in ("ALL", f.status)]

    _found = ()                                     # the findings listed, before the chip

    def _fill(self):
        by_finding = self.by_finding()
        self.table.setHeaderLabels([TABS[self.tab][1].capitalize(), "Devices", "Result", "Value", "What it means" if self.tab == HARD else "What it is"]
                                   if by_finding else self.COLS)
        self.table.setAccessibleName(f"{TABS[self.tab][0]} by {TABS[self.tab][1] if by_finding else 'device'}")
        self.table.setExpandsOnDoubleClick(not by_finding)                # (there a double-click on an advisory's name opens its page)
        if not by_finding:
            self._found = ()
            return super()._fill()
        self._found = self.findings()
        self._versions = {r.device: r.value for r in self.results if r.check == advisories.SOFTWARE}
        bold = QFont()
        bold.setBold(True)
        for f in self._listed():
            n = len(f.devices)
            top = QTreeWidgetItem([f.title, "" if f.kept else f"{n} of {f.of}" if f.of else str(n), f.status, f.value, f.message])
            done = sum(accepted.is_accepted(r) for r in f.rows)
            if done:
                top.setText(4, f"{f.message} ({done} accepted)".strip())
            key = f"\x00{self.tab}\x00{f.key}"
            top.setData(0, ROLE, key)
            top.setData(1, ROLE, "device")                               # not a check: the right-click menu looks for no raw output
            top.setFont(0, bold)
            if f.key.startswith("=") and self.tab == VULN:
                self._link(top, f.worst, col=0)
                top.setData(1, ROW_ROLE, None)                            # its page, but no row of one device
            top.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
            self._lazy[key] = f
            self.table.addTopLevelItem(top)
            top.setExpanded(key in self.expanded)

    def _under(self, f, key):
        """The rows under a finding, made when it is opened: its devices, or the rules that every device keeps."""
        if f.kept:
            return [QTreeWidgetItem([rule, str(n), "OK", "", ""]) for rule, n in f.kept]
        order = lambda r: (-SEVERITY.get(r.status, 0), not accepted.is_accepted(r), db.label_org(r.device).lower())
        if f.build:
            by_device = {}
            for r in f.rows:
                by_device.setdefault(r.device, []).append(r)
            out = []
            for cves in sorted(by_device.values(), key=lambda cves: order(max(cves, key=lambda r: SEVERITY.get(r.status, 0)))):
                device = cves[0].device
                item = QTreeWidgetItem([db.label(device), scanfindings.count(len(cves), "CVE"), max(cves, key=lambda r: SEVERITY.get(r.status, 0)).status,
                                        "", self._runs(device)])
                item.setData(0, ROLE, f"{key}\x00{device}")
                item.setData(0, DEVICE_ROLE, device_of(device))
                item.setData(1, ROLE, "device")
                item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
                self._lazy[f"{key}\x00{device}"] = cves
                out.append(item)
            return out
        out = []
        for r in sorted(f.rows, key=order):
            said = r.message
            if self.tab == VULN and f.key.startswith("="):                # the advisory is said above; here, what the device runs
                said = self._runs(r.device) + ("" if r.message == f.message else f". {r.message}")
            out.append(self._device_row(r, db.label(r.device), said))
        return out

    def _runs(self, device):
        version = self._versions.get(device)
        return f"Runs {version}" if version else ""

    def _device_row(self, r, name, message):
        """A row under a finding that is one device's: `name` in the first column."""
        item = QTreeWidgetItem([name, "", r.status, r.value, message])
        item.setData(0, ROLE, f"\x00{r.device}\x00{r.check}")
        item.setData(0, DEVICE_ROLE, device_of(r.device))
        item.setData(1, ROW_ROLE, r)
        return item

    def device_key(self, item):
        if not self.by_finding():
            return super().device_key(item)
        while item is not None:
            if item.data(0, DEVICE_ROLE):
                return item.data(0, DEVICE_ROLE)
            item = item.parent()
        return ""

    def _double_clicked(self, item, col):
        if self.by_finding() and (item.childCount() or item.data(0, ROLE) in self._lazy) and not (col == 0 and item.data(1, URL_ROLE)):
            item.setExpanded(not item.isExpanded())
            return
        self.open_link(item)

    def visible_counts(self):
        if not self.by_finding():
            return super().visible_counts()
        counts = {}
        for f in self._found:
            counts[f.status] = counts.get(f.status, 0) + (len(f.kept) or 1)
        return counts

    def shown_names(self):
        if not self.by_finding():
            return super().shown_names()
        names = {device_of(r.device) for f in self._listed() for r in f.rows}
        if self.status_mode() == 0:
            names |= {d["key"] for d in shown_devices(db.list_devices(), self.find, self.funnel)}
        return names

    def screen_context(self):
        """What the Assistant is told: by finding, the findings selected (every one shown when none is) with their devices."""
        said = super().screen_context() if not self.by_finding() else None
        if said is None:
            picked = {it.data(0, ROLE) for it in map(self.device_row, self.table.selectedItems())}
            rows = [{"device": db.label(r.device), "check": r.check, "status": r.status, "value": r.value, "message": r.message}
                    for f in self._listed() if not picked or f"\x00{self.tab}\x00{f.key}" in picked for r in f.rows]
            mode = self.status_mode()
            said = {"page": self.TITLE, "selected_devices": sorted({db.label(k) for k in map(self.device_key, self.table.selectedItems()) if k}),
                    "summary": self.summary.text(), "filter": self.FILTERS[mode] if 0 <= mode < len(self.FILTERS) else "", "rows": rows[:400]}
        return {**said, "tab": TABS[self.tab][0]}

    def _cve_tip(self):
        if self.cve_btn is not None:
            self.cve_btn.setToolTip("Checks how many devices of each organization are affected by the CVEs you enter" if db.above_orgs()
                                    else "Checks whether the devices shown are affected by the CVEs you enter")

    def check_cves(self):
        """The Check CVEs dialog, for the devices shown; kept, so a check still running carries on while it is closed."""
        if self.cve_dialog is None:
            self.cve_dialog = cvecheck.CveCheckDialog(
                lambda: scope.keep(shown_devices(db.list_devices(enabled_only=True), self.find, self.funnel)), self)
            self.cve_dialog.open_org.connect(self.open_org_cves)
        self.cve_dialog.show()
        self.cve_dialog.raise_()
        self.cve_dialog.activateWindow()

    def reset_view(self):
        """Another organization was picked: what Check CVEs found in the one before goes too."""
        super().reset_view()
        if self.cve_dialog is not None:
            self.cve_dialog.reset()

    def open_org_cves(self, org):
        """A row of Check CVEs in Global was double-clicked: that organization's devices, one by one."""
        dlg = self.cve_dialog
        if org:
            self.open_org.emit(org)
        if db.home() == org and not dlg.running():             # (not when unsaved settings kept Toner where it was)
            dlg.check(own=True)

    def shutdown(self):
        super().shutdown()
        if self.cve_dialog is not None and self.cve_dialog.running():
            self.cve_dialog.stop()
            self.cve_dialog.worker.wait(5000)

    _vendors = {}                                   # device key -> vendor, read once per repopulate (a lookup per row loads every device)

    def link_for(self, r):
        return advisories.advisory_url(r.check, self._vendors.get(r.device) or self._vendors.get(r.device.split("@@")[0], ""))

    def repopulate(self):
        if self.group_by is None:
            return
        self._cve_tip()
        devs = db.list_devices()
        self._vendors = {d["key"]: d.get("vendor") or "" for d in devs}
        self._vendors.update({d["name"]: d.get("vendor") or "" for d in devs if d["name"] not in self._vendors})
        self._lazy = {}
        self._held = None
        self._held = self._everything()                 # read once for the list, the counts and the tabs' names
        try:
            super().repopulate()
            self._name_tabs()
        finally:
            self._held = None
        self.draw_charts()

    # ---------- a Windows device's CVEs, one line per fixed build (thousands of rows would make the list unusable); a line's CVEs are built when it is opened
    _lazy = {}                                      # group key -> its rows
    _expanding_all = False

    def _add_checks(self, parent, rows, key):
        unsure = reports.unconfirmed(rows)
        if unsure:                                          # "could not confirm" and "could not read" stay in view, not folded under "do not apply"
            parent.addChild(self._check_row(unsure))
            rows = [r for r in rows if r is not unsure]
        for r in [r for r in rows if r.check == advisories.UNSETTLED or accepted.is_accepted(r)]:      # nor "may be affected": it does apply; nor what was accepted
            parent.addChild(self._check_row(r))
            rows = [x for x in rows if x is not r]
        if self._vendors.get(key) != "windows":
            return super()._add_checks(parent, rows, key)
        groups, rest = {}, []
        for r in rows:
            if scanfindings.is_advisory(r):
                m = FIXED_BUILD.search(r.message)
                groups.setdefault(m.group(1) if m else None, []).append(r)
            else:
                rest.append(r)
        super()._add_checks(parent, rest, key)
        for build in sorted(groups, key=lambda b: b is None):               # the CVEs with no fix go last
            cves = groups[build]
            if len(cves) == 1:
                parent.addChild(self._check_row(cves[0]))
                continue
            text = f"{len(cves)} CVEs, " + (f"fixed in build {build}" if build else "no fix stated")
            node = QTreeWidgetItem(["", text, max(cves, key=lambda r: SEVERITY.get(r.status, 0)).status, "", "", ""])
            gkey = f"{key}\x00{text}"
            node.setData(0, ROLE, gkey)
            node.setData(1, ROLE, "device")                                  # not a check: the right-click menu looks for no raw output
            node.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
            self._lazy[gkey] = cves
            parent.addChild(node)
            node.setExpanded(gkey in self.expanded)

    def _open_group(self, item):
        key = item.data(0, ROLE)
        cves = self._lazy.get(key)
        if cves is None or item.childCount() or self._expanding_all:
            return
        if isinstance(cves, scanfindings.Finding):
            kids = self._under(cves, key)
        elif self.by_finding():
            kids = [self._device_row(r, r.check, r.message) for r in cves]
            for kid, r in zip(kids, cves):
                self._link(kid, r, col=0)
        else:
            kids = [self._check_row(r) for r in cves]
        item.addChildren(kids)
        for kid in kids:
            if kid.data(0, ROLE) in self._lazy and kid.data(0, ROLE) in self.expanded:
                kid.setExpanded(True)
        self._fit()

    def expand_all(self):
        """Opens every device or finding, but not the CVE lines under a device: they would build every row."""
        if self.by_finding():
            self._building = True                                         # (the list is measured once, at the end)
            self.table.setUpdatesEnabled(False)
            for i in range(self.table.topLevelItemCount()):
                self.table.topLevelItem(i).setExpanded(True)
                self.expanded.add(self.table.topLevelItem(i).data(0, ROLE))
            self.table.setUpdatesEnabled(True)
            self._building = False
            self._fit()
            return
        self._expanding_all = True
        try:
            self.table.expandAll()
        finally:
            self._expanding_all = False
        for i in range(self.table.topLevelItemCount()):
            top = self.table.topLevelItem(i)
            for j in range(top.childCount()):
                kid = top.child(j)
                if kid.data(0, ROLE) in self._lazy and not kid.childCount():
                    kid.setExpanded(False)

    # ---------- the charts
    def _toggle_charts(self, on):
        self.charts.setVisible(on)
        db.set_setting("scanning_charts", bool(on))
        if on:
            self.draw_charts()

    def restyle(self):
        self.vendor_chart.restyle()
        self.cvss_chart.restyle()

    def _advisory_rows(self):
        """The advisory rows among what is shown: a check that is neither a fixed row nor a hardening rule, with a CVSS score (or "CVSS not given") in its value."""
        return [(r, advisories.cvss_of(r.value)) for r in self._shown() if scanfindings.is_advisory(r)]

    def draw_charts(self):
        if not getattr(self, "charts", None) or not self.charts.isVisible():
            return
        from core import display
        rows = self._advisory_rows()
        if not rows:
            note = "No advisories in the rows shown" if self.results else "Scan the devices to see advisories by vendor and their scores"
            self.vendor_chart.draw(lambda p: chartspec.empty(note))
            self.cvss_chart.draw(lambda p: chartspec.empty(""))
            return
        by_vendor, names = {}, {}
        for r, _score in rows:
            vendor = names.get(r.device)
            if vendor is None:
                vendor = display.vendor_name(self._vendors.get(r.device) or self._vendors.get(r.device.split("@@")[0]) or "") or "(no vendor)"
                names[r.device] = vendor
            by_vendor.setdefault(vendor, {"FAIL": 0, "WARN": 0, "OK": 0})
            by_vendor[vendor][r.status if r.status in ("FAIL", "WARN") else "OK"] += 1
        vendors_ = sorted(by_vendor, key=lambda v: (-sum(by_vendor[v].values()), v.lower()))
        series = [(st, [by_vendor[v][st] for v in vendors_]) for st in ("FAIL", "WARN", "OK")]
        self.vendor_chart.draw(lambda p: chartspec.grouped_bars(p, vendors_, series, title="Advisories by vendor", stacked=True))
        scores = [sc for _r, sc in rows]
        self.cvss_chart.draw(lambda p: chartspec.pie(p, band_slices(p, scores), title="CVSS scores", counts=True))

    def _vendor_clicked(self, hit):
        """A vendor's bar: the search box narrows the list to that vendor (its name is in every device's search text)."""
        name = hit.get("name")
        if name and name != "(no vendor)":
            self.find.setText(name)

    def _enter(self):
        item = self.table.currentItem()
        if item is None or self.open_link(item):
            return
        if self.device_key(item):
            super()._enter()
        else:
            item.setExpanded(not item.isExpanded())

    # ---------- accepted hardening findings (core/accepted.py): the page keeps the rows as the scan found them, and marks them when it lists them
    def _everything(self):
        """Both tabs' rows, by device."""
        return self._marked(super()._group()) if self._held is None else self._held

    _held = None

    def _group(self, what=None):
        """The rows of a tab (None: the open one, BOTH: all), by device. A device the scan has only the other tab's rows of is not listed."""
        if what == BOTH:
            return self._everything()
        hard = (what or self.tab) == HARD
        kept = {name: (rows, [r for r in rows if reports.is_rule(r.check) == hard]) for name, rows in self._everything().items()}
        return {name: mine for name, (rows, mine) in kept.items() if mine or not rows}

    @staticmethod
    def _marked(groups):
        marked = iter(accepted.shown([r for rows in groups.values() for r in rows]))      # (all at once: each file is asked one time)
        return {name: [next(marked) for _ in rows] for name, rows in groups.items()}

    def _rows_for_mode(self, rows):
        if self.status_mode() == 4 and rows and all(reports.is_rule(r.check) for r in rows) and reports.hard_state(rows) == "N/A":
            return False, rows                          # no rule of it could be told: not known to be healthy
        return super()._rows_for_mode(rows)

    def _all_ok(self, rows):
        if self.tab == HARD and reports.hard_state(rows) == "N/A":
            return "No rule could be checked"
        n = sum(accepted.is_accepted(r) for r in rows)
        return f"all OK, {n} accepted" if n else super()._all_ok(rows)

    def _findings(self, item):
        """The hardening findings among the selected rows (just `item`'s when it is not one of them): (those to accept, those accepted).
        A rule's own line stands for all its devices."""
        items = self.table.selectedItems()
        rows = []
        for it in items if item in items else [item]:
            f, r = self._lazy.get(it.data(0, ROLE)), it.data(1, ROW_ROLE)
            rows += f.rows if isinstance(f, scanfindings.Finding) else [r] if r is not None else []
        rows = list({(r.device, r.check): r for r in rows}.values())       # (a finding and a device under it can both be selected)
        return [r for r in rows if accepted.can(r)], [r for r in rows if accepted.is_accepted(r)]

    def _more_menu(self, menu, item):
        to_accept, done = self._findings(item)
        if not (to_accept or done):
            return
        menu.addSeparator()
        may = accepted.allowed() and not any(accepted.archived(accepted.file_of(r)[1]) for r in to_accept + done)
        if to_accept:
            n = len(to_accept)
            menu.addAction("Accept this finding..." if n == 1 else f"Accept {n} findings...", lambda: self.accept(to_accept)).setEnabled(may)
        if done:
            n = len(done)
            menu.addAction("Stop accepting this finding" if n == 1 else f"Stop accepting {n} findings", lambda: self.stop_accepting(done)).setEnabled(may)

    def accept(self, rows):
        if acceptfinding.AcceptDialog(rows, self).exec():
            self.repopulate()

    def stop_accepting(self, rows):
        accepted.stop(rows)
        self.repopulate()

    def _stored(self):
        return db.latest_scan_results(as_found=True)

    def _worker(self, devices):
        return ScanWorker(devices)

    def _save(self):
        db.save_scan(self.ran)

    def _shown(self, what=None):
        """A tab's rows (None: the open one, BOTH: all) that the search box and the filter leave, device by device, worst first."""
        for rows in self._searched(self._group(what)).values():
            include, listed = self._rows_for(rows)
            yield from listed if include else ()

    def shown_rows(self, what=None):
        """Those rows as an export holds them, however the list is grouped: copies, with the device's label and the advisory's page."""
        out = []
        for r in self._shown(what):
            copy = type(r)(**{**r.__dict__, "device": db.label_org(r.device)})
            copy.url = self.link_for(r)                            # the report links an advisory id to its page
            out.append(copy)
        return out

    def export(self, title, pattern, fn, open_after, what=None):
        """Write what Export... was asked for (None: the open tab)."""
        _name, heading, word, none = EXPORTS[what or self.tab]
        rows = self.shown_rows(what)
        if not rows:
            toast(self, f"No {none} are shown. Clear the search and the filter." if self.results else "No scan results to export. Scan some devices first.")
            return
        ext = pattern.split("*")[-1].rstrip(")")
        folder = db.get_setting("report_folder")
        start = os.path.join(folder, f"{brand.file_word()}-{word}-{datetime.now():%Y-%m-%d_%H%M}{ext}") if folder and os.path.isdir(folder) else ""
        path, _ = QFileDialog.getSaveFileName(self, title, start, pattern)
        if path:
            fn(rows, path, scope=db.org_name(db.home()), title=heading, kind=reports.SCAN)
            if open_after:
                QDesktopServices.openUrl(QUrl.fromLocalFile(path))
