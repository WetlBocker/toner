"""The Scanning section: known vulnerabilities of each device's software version (core/advisories), laid out like Results, with
one row per device and the checks underneath, a Scan button for the devices shown, and Export (CSV, HTML, PDF) of what is shown."""
import os
import re
from datetime import datetime

from PySide6.QtCore import QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QMenu, QPushButton, QTreeWidgetItem, QWidget

from core import accepted, advisories, brand, db, reports, scope
from core.threads import Thread
from ui import acceptfinding, chartspec, cvecheck
from ui.theme import SPACE
from ui.finder import shown_devices
from drivers.base import SEVERITY
from ui.results import ROLE, ResultsTab
from ui.toast import toast
from ui.vulntab import band_slices
from ui.webchart import ChartView

REPORT_TITLE = "Toner Vulnerability Report"
FIXED_BUILD = re.compile(r"(?:^| )Fixed in build (\S+?)[.,](?:\s|$)")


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

    def __init__(self):
        super().__init__()
        self.schedule_note.hide()
        self.export_btn = QPushButton("Export...")
        menu = QMenu(self.export_btn)
        for text, pattern, fn, open_after in (("CSV", "CSV (*.csv)", reports.to_csv, False), ("HTML report", "HTML (*.html)", reports.save_html, True),
                                              ("PDF report", "PDF (*.pdf)", reports.save_pdf, True)):
            menu.addAction(text, lambda _=False, t=text, p=pattern, f=fn, o=open_after: self.export(t, p, f, o))
        self.export_btn.setMenu(menu)
        self.cve_btn = QPushButton(cvecheck.TITLE)
        self._cve_tip()
        self.cve_btn.clicked.connect(self.check_cves)
        self.bar.insert_after(self.run_btn, self.cve_btn)
        self.cve_dialog = None
        self.bar.add(self.export_btn)
        self.table.itemDoubleClicked.connect(lambda item, _col: self.open_link(item))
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
        self.charts.setVisible(self.charts_btn.isChecked())
        self.draw_charts()
        self.table.itemExpanded.connect(self._open_group)

    cve_btn = None                                  # (the list is filled once before there is one)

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
        self._cve_tip()
        devs = db.list_devices()
        self._vendors = {d["key"]: d.get("vendor") or "" for d in devs}
        self._vendors.update({d["name"]: d.get("vendor") or "" for d in devs if d["name"] not in self._vendors})
        self._lazy = {}
        super().repopulate()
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
            if r.check not in advisories.FIXED_ROWS and (advisories.cvss_of(r.value) is not None or advisories.is_unscored(r.value)):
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
        cves = self._lazy.get(item.data(0, ROLE))
        if cves is not None and not item.childCount() and not self._expanding_all:
            item.addChildren([self._check_row(r) for r in cves])
            self._fit()

    def expand_all(self):
        """Opens every device, but not the CVE lines: they would build every row."""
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
        out = []
        for r in self.shown_rows():
            if r.check in advisories.FIXED_ROWS:
                continue
            score = advisories.cvss_of(r.value)
            if score is not None or advisories.is_unscored(r.value):
                out.append((r, score))
        return out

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
        by_vendor = {}
        for r, _score in rows:
            key = r.device.split("@@")[0]
            vendor = display.vendor_name(self._vendors.get(r.device) or self._vendors.get(key) or "") or "(no vendor)"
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
        if not self.open_link(self.table.currentItem()):
            super()._enter()

    # ---------- accepted hardening findings (core/accepted.py): the page keeps the rows as the scan found them, and marks them when it lists them
    def _group(self):
        return self._marked(super()._group())

    @staticmethod
    def _marked(groups):
        marked = iter(accepted.shown([r for rows in groups.values() for r in rows]))      # (all at once: each file is asked one time)
        return {name: [next(marked) for _ in rows] for name, rows in groups.items()}

    def _all_ok(self, rows):
        n = sum(accepted.is_accepted(r) for r in rows)
        return f"all OK, {n} accepted" if n else super()._all_ok(rows)

    def _findings(self, item):
        """The hardening findings among the selected rows (just `item`'s when it is not one of them): (those to accept, those accepted)."""
        items = self.table.selectedItems()
        items = items if item in items else [item]
        picked = {(self.device_row(it).data(0, ROLE), it.text(1)) for it in items}
        rows = [r for name, rows in self._group().items() for r in rows if (name, r.check) in picked]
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

    def shown_rows(self):
        """The rows on screen, device by device, worst first: what an export holds."""
        out = []
        for rows in self._searched(self._group()).values():
            for r in self._rows_for(rows)[1]:
                copy = type(r)(**{**r.__dict__, "device": db.label_org(r.device)})
                copy.url = self.link_for(r)                        # the report links an advisory id to its page
                out.append(copy)
        return out

    def export(self, title, pattern, fn, open_after):
        rows = self.shown_rows()
        if not rows:
            toast(self, "No scan results to export. Scan some devices first.")
            return
        ext = pattern.split("*")[-1].rstrip(")")
        folder = db.get_setting("report_folder")
        start = os.path.join(folder, f"{brand.file_word()}-scan-{datetime.now():%Y-%m-%d_%H%M}{ext}") if folder and os.path.isdir(folder) else ""
        path, _ = QFileDialog.getSaveFileName(self, title, start, pattern)
        if path:
            fn(rows, path, scope=db.org_name(db.home()), title=REPORT_TITLE, kind=reports.SCAN)
            if open_after:
                QDesktopServices.openUrl(QUrl.fromLocalFile(path))
