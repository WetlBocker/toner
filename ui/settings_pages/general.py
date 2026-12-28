"""Settings pages: General, Connections, Thresholds, and Checks (which holds the list of checks, their schedule and the custom ones)."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QLineEdit, QPushButton, QTableWidget, QTabWidget, QToolButton, QTreeWidget,
                               QTreeWidgetItem)
from core import checks, custom, db, display, jobs
from ui import groupnames
from ui.widgets import GroupPicker
from ui.kit import CommandBar, Switch, heading, when_empty
from ui.theme import SPACE
from ui.settings_base import Page, TrimSpin, note, row_of, spin


# ------------------------------------------------------------------ General
class GeneralPage(Page):
    title = "General"

    def __init__(self):
        super().__init__()
        self.retention, self.ssh_logs = spin(1, 3650, " days", choices=(7, 30, 60, 90)), spin(1, 3650, " days", choices=(30, 90, 180, 365))
        self.workers = spin(1, 100, choices=(5, 10, 25, 50))
        self.ssh_port = spin(1, 65535)
        self.verify = Switch("Verify SSL certificates on new devices by default")
        self.background = Switch("Keep running in the system tray when the window is closed")
        from core.platforms import LINUX
        self.linux = LINUX                                  # (Windows' installer offers this; an AppImage has no installer)
        self.at_login = Switch("Start Toner when I sign in")
        self.scan_over = spin(0, 10_000_000, " addresses", choices=(0, 256, 1024, 4096, 65536))
        self.scan_over.setSpecialValueText("never ask")
        for w in (self.ssh_logs, self.background, self.at_login):   # about this computer: an organization cannot change them
            w.setProperty("globalOnly", True)
        form = self.form
        form.section("Stored data")
        form.add("Keep run history", self.retention, "Older runs are deleted when Toner starts, and after each run.")
        form.add("Keep SSH session logs", self.ssh_logs, "Older logs are deleted when Toner starts.")
        form.section("Running")
        form.add("Devices checked in parallel", self.workers, "More is faster, and asks more of this computer and the network.")
        form.add("", self.background, "Scheduled checks, backups and alerts keep working. Use the tray icon to open or quit.")
        form.add("", self.at_login, "It waits in the tray if background running is turned on.")
        form.setRowVisible(self.at_login, self.linux)
        form.section("Devices and scans")
        form.add("Default SSH port (console)", self.ssh_port)
        form.add("", self.verify, "Each device can still have its own choice.")
        form.add("Confirm scans larger than", self.scan_over, "Toner asks first when a scan would cover more addresses than this.")

    def load(self):
        self.retention.setValue(int(db.get_setting("retention_days")))
        self.ssh_logs.setValue(int(db.get_setting("ssh_log_days")))
        self.workers.setValue(int(db.get_setting("workers")))
        self.ssh_port.setValue(int(db.get_setting("default_ssh_port")))
        self.verify.setChecked(bool(db.get_setting("default_verify_ssl")))
        self.background.setChecked(bool(db.get_setting("run_in_background")))
        self.scan_over.setValue(int(db.get_setting("scan_confirm_over")))
        if self.linux:
            from core import autostart
            self.at_login.setChecked(autostart.enabled())

    def save(self):
        for key, w in (("retention_days", self.retention), ("ssh_log_days", self.ssh_logs),
                       ("workers", self.workers), ("default_ssh_port", self.ssh_port),
                       ("scan_confirm_over", self.scan_over)):
            db.set_setting(key, w.value())
        db.set_setting("default_verify_ssl", self.verify.isChecked())
        db.set_setting("run_in_background", self.background.isChecked())
        if self.linux:
            from core import autostart
            if self.at_login.isChecked() != autostart.enabled():
                try:
                    autostart.set_enabled(self.at_login.isChecked())
                except OSError:
                    pass


# ------------------------------------------------------------------ Connections
IPLOOKUP_HINT = "Use {ip} where the address goes, and {key} for the key"


class ConnectionsPage(Page):
    title = "Connections"

    def __init__(self):
        super().__init__()
        self.ssh, self.http = spin(5, 300, " s", choices=(10, 15, 30, 60)), spin(5, 300, " s", choices=(10, 15, 30, 60))
        self.retries, self.delay = spin(0, 5, choices=(0, 1, 2, 3)), spin(0, 60, " s", choices=(0, 2, 5, 10))
        from PySide6.QtWidgets import QLineEdit, QPushButton
        self.ipstack = QLineEdit()                                     # kept in the vault, never shown back
        self.ipstack.setEchoMode(QLineEdit.EchoMode.Password)
        self.ipstack.setMinimumWidth(180)
        self.forget_ipstack = QPushButton("Forget key")
        self.forget_ipstack.clicked.connect(self._forget_ipstack)
        self.test_ipstack = QPushButton("Test key")
        self.test_ipstack.setToolTip("Look up 8.8.8.8 with the URL and key typed here (or the saved ones) and show what the provider answered")
        self.test_ipstack.clicked.connect(self._test_ipstack)
        self.ipstack_result = note("")
        from ui.geodata import LocationData
        self.location = LocationData()                                 # DB-IP's, for looking up without a key
        self.api_url = QLineEdit()
        self.http_note = note("This URL uses http, so the address and key travel unencrypted.")
        form = self.form
        form.section("Timeouts", "Raise these for slow or remote links.")
        form.add("SSH timeout (switches, routers)", self.ssh)
        form.add("Web API timeout (firewalls, controllers)", self.http)
        form.add("Retries after a timeout", self.retries, "Only timeouts and dropped connections are retried. A rejected login is never retried, because repeating a "
                 "wrong password can lock the account.")
        form.add("Wait between retries", self.delay)
        form.section("IP address look-up", "For Subnet Calculator and WHOIS Lookup.")
        form.add("Location data", self.location, wide=True)
        form.section("Your own look-up provider", "Ask a provider of your own instead, with its API key.")
        form.add("API URL", self.api_url, IPLOOKUP_HINT + ".")
        form.addRow("", self.http_note)
        form.add("API key", row_of(self.ipstack, self.test_ipstack, self.forget_ipstack), self.ipstack_result)
        self.api_url.textChanged.connect(lambda t: self.form.setRowVisible(self.http_note, t.strip().lower().startswith("http://")))
        self.form.setRowVisible(self.http_note, False)

    KEY_SAVED = "a key is saved: type here to replace it"

    def _forget_ipstack(self):
        from core import iplookup
        try:
            iplookup.set_key("")
        except Exception as e:
            self.ipstack_result.setText(str(e))
            return
        self.ipstack.clear()
        self.ipstack.setPlaceholderText("")
        self.ipstack_result.setText("")

    def _test_ipstack(self):
        """One look-up with the key typed here, or the saved one, off the window thread; the answer goes under the box."""
        from core import iplookup
        from ui.tools import Call
        url = self.api_url.text().strip() or iplookup.DEFAULT_URL
        key = self.ipstack.text().strip() or (iplookup.get_key() if iplookup.same_url(url, iplookup.get_url()) else "")   # the saved key goes only where it was saved for
        if not key:
            self.ipstack_result.setText("Type the key first.")
            return
        self.test_ipstack.setEnabled(False)
        self.ipstack_result.setText(f"Asking {iplookup.host(url)}...")
        self._tester = Call(lambda: iplookup.test_key(key, template=url))
        self._tester.done.connect(self._tested_ipstack)
        self._tester.start()

    def _tested_ipstack(self, res):
        self.test_ipstack.setEnabled(True)
        self.ipstack_result.setText(str(res) if isinstance(res, Exception) else res[1])

    def confirm_url_change(self):
        """The one question before a new API URL removes the saved key (the tests answer it)."""
        from PySide6.QtWidgets import QMessageBox
        box = QMessageBox(QMessageBox.Icon.Warning, "Change the API URL?", "Changing the API URL removes the saved API key, so it is never sent "
                          "to a different provider. Enter the new provider's key after saving.", parent=self)
        go = box.addButton("Continue", QMessageBox.ButtonRole.AcceptRole)
        box.setDefaultButton(box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole))
        box.exec()
        return box.clickedButton() is go

    def load(self):
        from core import iplookup
        self.ssh.setValue(int(db.get_setting("ssh_timeout")))
        self.http.setValue(int(db.get_setting("http_timeout")))
        self.retries.setValue(int(db.get_setting("retries")))
        self.delay.setValue(int(db.get_setting("retry_delay")))
        self.api_url.setText(iplookup.get_url())
        self.ipstack.clear()
        self.ipstack.setPlaceholderText(self.KEY_SAVED if iplookup.has_key() else "")
        self.location.refresh()

    def validate(self):
        try:
            from core import iplookup
            iplookup.check_url(self.api_url.text())
        except ValueError as e:
            return [str(e) if str(e).startswith("API URL") else f"API URL: {e}"]
        return []

    def save(self):
        from core import iplookup
        for key, w in (("ssh_timeout", self.ssh), ("http_timeout", self.http),
                       ("retries", self.retries), ("retry_delay", self.delay)):
            db.set_setting(key, w.value())
        typed = self.ipstack.text().strip()
        moved = not iplookup.same_url(iplookup.check_url(self.api_url.text()), iplookup.get_url()) and iplookup.has_key()
        if moved and not self.confirm_url_change():               # Cancel: nothing is saved for IP lookup, and the edits stay unsaved
            return False
        if typed:                                                  # the typed key replaces the saved one before the URL moves
            iplookup.set_key(typed)
        elif moved:                                                # a key is never sent to a provider it was not saved for
            try:
                iplookup.set_key("")
            except Exception as e:                                 # the vault kept the key: the URL is not saved beside it
                self.ipstack_result.setText(str(e))
                return False
        iplookup.set_url(self.api_url.text())
        self.ipstack.clear()
        self.ipstack.setPlaceholderText(self.KEY_SAVED if iplookup.has_key() else "")


# ------------------------------------------------------------------ Thresholds
_bad_pair = db.bad_pair



NOTES = {"uptime": "A device that restarted less than this many hours ago is flagged.", "wifi_signal": "A signal weaker than this is flagged."}


class ThresholdsPage(Page):
    title = "Thresholds"

    def __init__(self):
        super().__init__()
        form = self.form
        self.spins, self.resets = {}, {}
        groupnames.names().ready.connect(self.refresh)                 # (an override can be for a group of any organization)
        grouped = {k for _t, keys in db.THRESHOLD_GROUPS for k in keys}
        for group, keys in db.THRESHOLD_GROUPS + [("Other", [k for k in db.DEFAULT_THRESHOLDS if k not in grouped])]:
            keys = [k for k in keys if k in db.DEFAULT_THRESHOLDS]
            if not keys:
                continue
            form.section(group)
            for key in keys:
                w, f = TrimSpin(), TrimSpin()
                w.setPrefix("WARN at ")                          # the label is inside the box, so it can never drift from it
                f.setPrefix("FAIL at ")
                for s_ in (w, f):
                    s_.setRange(0, 1_000_000)
                    s_.setDecimals(0 if key == "port_errors" else 2)
                    s_.setMinimumWidth(150)                    # the same in every row, so they stand in two columns
                self.spins[key] = (w, f)
                reset = QToolButton()
                reset.setText("Reset")
                d = db.DEFAULT_THRESHOLDS[key]
                reset.setToolTip(f"Back to the default: WARN at {d['warn']:g}, FAIL at {d['fail']:g}")
                reset.clicked.connect(lambda _=False, k=key: self.reset_one(k))
                self.resets[key] = reset
                for s_ in (w, f):
                    s_.valueChanged.connect(lambda _=0, k=key: self._mark_reset(k))
                form.add(db.THRESHOLD_LABELS.get(key, key), row_of(w, f, reset), NOTES.get(key, ""))
        self.mode = QComboBox()
        self.mode.addItem("Total since the device last reset", "total")
        self.mode.addItem("Increase since the last run", "delta")
        self.fw = QComboBox()
        self.fw.addItems(["WARN", "FAIL", "Ignore"])
        form.section("How they are counted")
        form.add("Error counters measure", self.mode, "Cumulative counters (interface errors on switches and routers, UniFi port errors) only ever grow, so "
                 "'total' warns forever after one bad packet. 'Increase' reports only new errors; the port-error thresholds then apply to the increase.")
        form.add("UniFi firmware update available", self.fw)
        reset = QPushButton("Reset thresholds to defaults")
        reset.clicked.connect(self.reset)
        form.add("Default thresholds", reset, "Puts back every limit above. A limit of 0 switches a level off.")

        ov = note("A vendor, location, folder or device can use different limits; device beats folder beats location beats vendor. A monitoring profile "
                  "(Settings > Monitoring profiles) can set limits for its devices; they beat these overrides. "
                  "A device can also carry its own limits (Inventory > Edit device > Checks); they beat everything.")
        self.table = QTableWidget(0, 4)
        self.table.setProperty("cellWidgets", True)
        self.table.setHorizontalHeaderLabels(["Applies to", "Check", "WARN", "FAIL"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setMinimumHeight(150)
        add, rem = QPushButton("Add override"), QPushButton("Remove selected")
        add.clicked.connect(lambda: self.add_row())
        rem.clicked.connect(self.remove_row)
        when_empty(self.table, "No overrides. Every device uses the limits above.")
        at = self.lay.count() - 1
        for i, w in enumerate((heading("Overrides"), ov, CommandBar().add(add, rem), self.table)):
            self.lay.insertWidget(at + i, w)

    def reset_one(self, key):
        w, f = self.spins[key]
        w.setValue(db.DEFAULT_THRESHOLDS[key]["warn"])
        f.setValue(db.DEFAULT_THRESHOLDS[key]["fail"])

    def _mark_reset(self, key):
        """The Reset button is only there to press when the row differs from the default."""
        w, f = self.spins[key]
        d = db.DEFAULT_THRESHOLDS[key]
        self.resets[key].setEnabled(abs(w.value() - d["warn"]) > 1e-9 or abs(f.value() - d["fail"]) > 1e-9)

    def reset(self):
        for key, (w, f) in self.spins.items():
            w.setValue(db.DEFAULT_THRESHOLDS[key]["warn"])
            f.setValue(db.DEFAULT_THRESHOLDS[key]["fail"])

    def add_row(self, scope=None, check="cpu", warn=None, fail=None):
        r = self.table.rowCount()
        self.table.insertRow(r)
        sc = QComboBox()
        scopes = groupnames.scopes()
        sc.addItems(scopes + ([scope] if scope and scope not in scopes else []))
        if scope:
            sc.setCurrentText(scope)
        ck = QComboBox()
        for key in db.DEFAULT_THRESHOLDS:
            ck.addItem(db.THRESHOLD_LABELS.get(key, key), key)
        ck.setCurrentIndex(max(0, ck.findData(check)))
        w, f = TrimSpin(), TrimSpin()
        for s in (w, f):
            s.setRange(0, 1_000_000)
        base = db.DEFAULT_THRESHOLDS[ck.currentData()]
        w.setValue(base["warn"] if warn is None else warn)
        f.setValue(base["fail"] if fail is None else fail)
        for col, widget in enumerate((sc, ck, w, f)):
            self.table.setCellWidget(r, col, widget)
        self.table.resizeColumnsToContents()

    def remove_row(self):
        rows = {i.row() for i in self.table.selectedIndexes()}
        for r in sorted(rows, reverse=True):
            self.table.removeRow(r)

    def _rules(self):
        return [{"scope": self.table.cellWidget(r, 0).currentText(), "check": self.table.cellWidget(r, 1).currentData(),
                 "warn": self.table.cellWidget(r, 2).value(), "fail": self.table.cellWidget(r, 3).value()}
                for r in range(self.table.rowCount())]

    def load(self):
        th = db.get_thresholds()
        for key, (w, f) in self.spins.items():
            w.setValue(th[key]["warn"])
            f.setValue(th[key]["fail"])
            self._mark_reset(key)
        self.mode.setCurrentIndex(max(0, self.mode.findData(db.get_setting("counter_mode"))))
        self.fw.setCurrentText(db.get_setting("firmware_severity"))
        groupnames.names().ask()
        self.table.setRowCount(0)
        for rule in db.get_setting("threshold_overrides"):
            if isinstance(rule, dict) and all(k in rule for k in ("scope", "check", "warn", "fail")):
                self.add_row(rule["scope"], rule["check"], rule["warn"], rule["fail"])

    def refresh(self):
        scopes = groupnames.scopes()
        for r in range(self.table.rowCount()):
            combo = self.table.cellWidget(r, 0)
            cur = combo.currentText()
            combo.clear()
            combo.addItems(scopes + ([cur] if cur not in scopes else []))
            combo.setCurrentText(cur)

    def describe_extra(self):
        """The override table, for the list of changes shown before saving."""
        return [(f"Override: {r['scope']} / {db.THRESHOLD_LABELS.get(r['check'], r['check'])}", f"WARN {r['warn']:g} / FAIL {r['fail']:g}") for r in self._rules()]

    def validate(self):
        bad = [db.THRESHOLD_LABELS[k] for k, (w, f) in self.spins.items() if _bad_pair(k, w.value(), f.value())]
        probs = [f"Thresholds: WARN and FAIL contradict each other for {', '.join(bad)}."] if bad else []
        for rule in self._rules():
            if _bad_pair(rule["check"], rule["warn"], rule["fail"]):
                probs.append(f"Override for {rule['scope']} ({db.THRESHOLD_LABELS[rule['check']]}): "
                             "WARN and FAIL contradict each other.")
        return probs

    def save(self):
        db.set_thresholds({k: {"warn": w.value(), "fail": f.value()} for k, (w, f) in self.spins.items()})
        db.set_setting("counter_mode", self.mode.currentData())
        db.set_setting("firmware_severity", self.fw.currentText())
        db.set_setting("threshold_overrides", self._rules())


# ------------------------------------------------------------------ Checks
class ChecksListPage(Page):
    """Which checks run (the list, by kind of device). It is the first tab of the Checks page."""
    title = "Checks"

    def __init__(self):
        super().__init__()
        self.lay.setContentsMargins(0, SPACE["row"], 0, 0)
        self.lay.insertWidget(0, note("Untick a check to stop running it. This saves time on devices that "
                                      "do not have the feature (for example BGP on a switch). A single device can have its own list: "
                                      "Inventory > Edit device > Checks. A monitoring profile gives a group of devices its own list: "
                                      "Settings > Monitoring profiles. Devices with neither use this list."))
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.collapse_all, self.expand_all = QPushButton("Collapse all"), QPushButton("Expand all")
        self.collapse_all.setToolTip("Fold every group, to see the list of device types")
        self.expand_all.setToolTip("Open every group, to see all of its checks")
        self.collapse_all.clicked.connect(self.tree.collapseAll)
        self.expand_all.clicked.connect(self.tree.expandAll)
        self.lay.insertWidget(1, CommandBar().add(self.expand_all, self.collapse_all))
        self.lay.insertWidget(2, self.tree, 1)

    def load(self):
        off = set(db.get_setting("disabled_checks"))
        self.tree.clear()
        for vendor, items in checks.CATALOG.items():
            top = QTreeWidgetItem([display.type_name(vendor)])
            self.tree.addTopLevelItem(top)
            for key, label in items:
                it = QTreeWidgetItem([label])
                it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                it.setCheckState(0, Qt.CheckState.Unchecked if checks.key(vendor, key) in off
                                 else Qt.CheckState.Checked)
                it.setData(0, Qt.ItemDataRole.UserRole, checks.key(vendor, key))
                top.addChild(it)
            top.setExpanded(True)

    def describe_extra(self):
        """Every check, on or off, for the list of changes shown before saving."""
        rows = []
        for i in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(i)
            for j in range(top.childCount()):
                it = top.child(j)
                rows.append((f"{top.text(0)}: {it.text(0)}", "on" if it.checkState(0) == Qt.CheckState.Checked else "off"))
        return rows

    def save(self):
        off = []
        for i in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(i)
            for j in range(top.childCount()):
                it = top.child(j)
                if it.checkState(0) != Qt.CheckState.Checked:
                    off.append(it.data(0, Qt.ItemDataRole.UserRole))
        db.set_setting("disabled_checks", off)


# ------------------------------------------------------------------ Automation
class AutomationPage(Page):
    title = "Automation"

    def __init__(self):
        super().__init__()
        self.enabled = Switch("Run health checks automatically")
        self.minutes = spin(1, 1440, " minutes", choices=(5, 10, 15, 30, 60))
        self.groups = GroupPicker()
        self.on_start = Switch("Also run once when Toner starts")
        self.at_once = spin(1, jobs.MOST, "", choices=(5, 10, 15, 20, 25))
        self.sweep = Switch("Also check the HTTPS certificate of every device, and warn before it expires")
        self.sweep_ports = QLineEdit()
        self.sweep_ports.setPlaceholderText("443, 8443")
        self.sweep_ports.setToolTip("Ports to look for a certificate on. A device with nothing listening there is simply skipped.")
        form = self.form
        form.section("Health checks", "Scheduled runs happen while Toner or its background service is running. Each run is saved to History like a manual one.")
        form.add("", self.enabled)
        form.add("Every", self.minutes, "If a run is still going when the next is due, that one is skipped.")
        form.add("Devices", self.groups)
        form.add("", self.on_start)
        form.add("Organizations at once", self.at_once, "Scheduled checks and backups of different organizations run side by side, up to this many. The others wait their turn.")
        form.section("Certificates")
        form.add("", self.sweep)
        form.add("Certificate ports", self.sweep_ports, "Ports to look for a certificate on. A device with nothing listening there is skipped.")
        self.sweep.toggled.connect(self.sweep_ports.setEnabled)
        self.lay.setContentsMargins(0, SPACE["gap"], SPACE["row"], 0)

    def load(self):
        self.enabled.setChecked(bool(db.get_setting("schedule_enabled")))
        self.minutes.setValue(int(db.get_setting("schedule_minutes")))
        groupnames.offer(self.groups, db.get_setting("schedule_groups"))
        self.on_start.setChecked(bool(db.get_setting("schedule_on_start")))
        self.at_once.setValue(int(db.get_setting("checks_at_once")))
        self.form.setRowVisible(self.at_once, db.home() == db.GLOBAL and bool(db.org_rows()))
        self.sweep.setChecked(bool(db.get_setting("tls_sweep")))
        self.sweep_ports.setText(db.get_setting("tls_sweep_ports"))
        self.sweep_ports.setEnabled(self.sweep.isChecked())

    def refresh(self):
        groupnames.offer(self.groups)

    def save(self):
        db.set_setting("schedule_enabled", self.enabled.isChecked())
        db.set_setting("schedule_minutes", self.minutes.value())
        db.set_setting("schedule_groups", self.groups.selected())
        db.set_setting("schedule_on_start", self.on_start.isChecked())
        if db.home() == db.GLOBAL:
            db.set_setting("checks_at_once", self.at_once.value())
        db.set_setting("tls_sweep", self.sweep.isChecked())
        db.set_setting("tls_sweep_ports", ", ".join(str(p) for p in custom.sweep_ports(self.sweep_ports.text())))


# ------------------------------------------------------------------ Checks: the list, when they run, and the ones you write
class ChecksPage(Page):
    """One page, three tabs: Checks (which run), Schedule (when they run, and the certificate check) and Custom (checks you write)."""
    title = "Checks"
    TABS = ("Checks", "Schedule", "Custom")
    acts = "Custom checks change right away; the rest waits for Save changes."

    def __init__(self):
        super().__init__()
        from ui.settings_pages.checks import CustomChecksPage
        self.list, self.schedule, self.custom = ChecksListPage(), AutomationPage(), CustomChecksPage()
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        for name, page in zip(self.TABS, (self.list, self.schedule, self.custom)):
            self.tabs.addTab(page, name)
        self.lay.insertWidget(0, self.tabs, 1)
        self.tree, self.collapse_all, self.expand_all = self.list.tree, self.list.collapse_all, self.list.expand_all       # the list's own parts, as before

    def pages(self):
        return (self.list, self.schedule, self.custom)

    def select_tab(self, name):
        """Open the Checks, Schedule or Custom tab (any case; 'Custom checks' and 'Automation' work too)."""
        want = {"automation": "Schedule", "custom checks": "Custom"}.get(name.lower(), name).lower()
        for i in range(self.tabs.count()):
            if self.tabs.tabText(i).lower() == want:
                self.tabs.setCurrentIndex(i)
                return True
        return False

    def context_of(self, widget):
        """Which tab a setting is on, so the list of changes can say 'Schedule: Every' and not just 'Every'."""
        for name, page in zip(self.TABS, self.pages()):
            if page is widget or page.isAncestorOf(widget):
                return "" if page is self.list else name
        return ""

    def load(self):
        for p in self.pages():
            p.load()

    def validate(self):
        return [x for p in self.pages() for x in p.validate()]

    def save(self):
        for p in self.pages():
            p.save()

    def refresh(self):
        for p in self.pages():
            p.refresh()

    def describe_extra(self):
        return self.list.describe_extra()
