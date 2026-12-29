"""Settings pages: custom checks, configuration backups and the audit log."""

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog,
                               QFormLayout, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QTableWidget,
                               QTableWidgetItem, QVBoxLayout)
from core import audit, auditsend, custom, db, perms
from core.threads import Thread
from ui import groupnames
from ui.widgets import EmptyHint, GroupPicker
from ui.kit import CommandBar, InlineMessage, Switch, when_empty
from ui.settings_base import Page, actions, note, spin
from ui.theme import SPACE


# ------------------------------------------------------------------ Custom checks
class CheckDialog(QDialog):
    HINTS = {"ssh": ("Command", "show processes memory | include Total"),
             "snmp": ("OID or name", "1.3.6.1.2.1.1.3.0  or  sysUpTime.0"),
             "http": ("URL", "https://{host}/health   ({host} = the device's address)"),
             "tcp": ("", ""), "tls": ("Server name (optional)", "leave blank to use the device's address"),
             "ping": ("", ""), "iperf": ("Server address (optional)", "blank = the device itself   ({host} = its address)")}

    def __init__(self, chk=None, parent=None):
        super().__init__(parent)
        self.chk = chk or {}
        self.setWindowTitle("Edit custom check" if chk else "New custom check")
        self.setMinimumWidth(520)
        self.name, self.target, self.parse, self.expect, self.unit = (QLineEdit() for _ in range(5))
        self.kind, self.mode, self.direction = QComboBox(), QComboBox(), QComboBox()
        for k, label in custom.KINDS:
            self.kind.addItem(label, k)
        for k, label in custom.MODES:
            self.mode.addItem(label, k)
        self.direction.addItem("A higher value is worse (CPU, latency)", 1)
        self.direction.addItem("A lower value is worse (days left, free space)", 0)
        self.port = spin(0, 65535)
        self.port.setSpecialValueText("default")
        self.seconds, self.streams = spin(1, 3600, " s", choices=(10, 30, 60, 300)), spin(1, 128, choices=(1, 2, 4, 8))
        self.seconds.setValue(10)
        self.reverse, self.udp = QCheckBox("Download (the server sends)"), QCheckBox("UDP instead of TCP")
        self.via_proxy = QCheckBox("Through the proxy (TCP)")
        self.bandwidth = QLineEdit()
        self.bandwidth.setPlaceholderText("UDP rate, e.g. 100M")
        self.warn, self.fail = QLineEdit(), QLineEdit()
        self.warn.setPlaceholderText("off")
        self.fail.setPlaceholderText("off")
        self.scope = GroupPicker(all_text="All devices", noun="groups")
        groupnames.offer(self.scope)
        self.enabled = QCheckBox("Enabled")
        self.enabled.setChecked(True)
        from ui.orgfield import OrgField, show_row
        self.org = OrgField(self.chk)
        self.form = QFormLayout()
        self.form.addRow("Organization", self.org)
        show_row(self.form, self.org)
        self.target_label = QLabel("Command")
        for label, w in (("Name", self.name), ("Kind", self.kind), (self.target_label, self.target), ("Port", self.port),
                         ("Test length", self.seconds), ("Streams", self.streams), ("", self.reverse), ("", self.udp),
                         ("UDP rate", self.bandwidth), ("", self.via_proxy), ("Answer is", self.mode), ("Pattern", self.parse), ("Expected status", self.expect),
                         ("Direction", self.direction), ("WARN at", self.warn), ("FAIL at", self.fail),
                         ("Unit", self.unit), ("Applies to", self.scope), ("", self.enabled)):
            self.form.addRow(label, w)
        self.help = note("")
        self.test_dev = QComboBox()
        for d in db.list_devices():
            self.test_dev.addItem(d["name"], d)
        self.test_btn = QPushButton("Test on this device")
        self.test_btn.clicked.connect(self.test)
        self.result = QLabel("")
        self.result.setWordWrap(True)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addLayout(self.form)
        lay.addWidget(self.help)
        lay.addLayout(row_of_layout(QLabel("Try it on"), self.test_dev, self.test_btn))
        lay.addWidget(self.result)
        lay.addWidget(buttons)
        if chk:
            self.name.setText(chk["name"])
            self.kind.setCurrentIndex(max(0, self.kind.findData(chk["kind"])))
            self.target.setText(chk.get("target") or "")
            self.port.setValue(int(chk.get("port") or 0))
            self.mode.setCurrentIndex(max(0, self.mode.findData(chk.get("mode") or "number")))
            self.parse.setText(chk.get("parse") or "")
            self.expect.setText(chk.get("expect") or "")
            self.direction.setCurrentIndex(0 if chk.get("higher_worse", 1) else 1)
            self.warn.setText("" if chk.get("warn") is None else f"{chk['warn']:g}")
            self.fail.setText("" if chk.get("fail") is None else f"{chk['fail']:g}")
            self.unit.setText(chk.get("unit") or "")
            groupnames.offer(self.scope, chk.get("scope") or [])
            self.enabled.setChecked(bool(chk.get("enabled", 1)))
            o = chk.get("options") or {}
            self.seconds.setValue(int(o.get("seconds", 10)))
            self.streams.setValue(int(o.get("streams", 1)))
            self.reverse.setChecked(bool(o.get("reverse")))
            self.udp.setChecked(bool(o.get("udp")))
            self.bandwidth.setText(o.get("bandwidth", ""))
            self.via_proxy.setChecked(bool(o.get("tcp")))
        self.kind.currentIndexChanged.connect(self.adapt)
        self.mode.currentIndexChanged.connect(self.adapt)
        self.adapt()

    def adapt(self, *_):
        kind, mode = self.kind.currentData(), self.mode.currentData()
        label, placeholder = self.HINTS[kind]
        self.target_label.setText(label or "Target")
        self.target.setPlaceholderText(placeholder)
        show = self.form.setRowVisible
        show(self.target, kind in ("ssh", "snmp", "http", "tls", "iperf"))
        show(self.port, kind in ("tcp", "tls", "iperf"))
        for w in (self.seconds, self.streams, self.reverse, self.udp, self.bandwidth):
            show(w, kind == "iperf")
        show(self.via_proxy, kind == "ping")
        text_kind = kind in ("ssh", "snmp", "http")
        show(self.mode, kind in ("ssh", "snmp") or kind == "http")
        show(self.parse, text_kind and (mode in ("match", "nomatch") or kind in ("ssh", "snmp")))
        show(self.expect, kind == "http")
        numeric = mode == "number" if kind in ("ssh", "snmp") else kind in ("http", "tcp", "tls", "ping", "iperf")
        for w in (self.direction, self.warn, self.fail, self.unit):
            show(w, numeric or kind in ("http",))
        self.direction.setEnabled(kind in ("ssh", "snmp"))
        if kind in ("tls", "iperf"):
            self.direction.setCurrentIndex(1)
        if kind == "iperf":
            self.port.setSpecialValueText("5201")
            if not self.unit.text():
                self.unit.setPlaceholderText(" Mbit/s")
        else:
            self.port.setSpecialValueText("default")
        self.mode.setEnabled(kind in ("ssh", "snmp", "http"))
        if kind in ("http",):
            self.help.setText("Passes when the status code is as expected (and the pattern matches, if you choose "
                              "'must match'). WARN and FAIL limits apply to the response time in milliseconds.")
        elif kind == "tcp":
            self.help.setText("Passes when the port accepts a connection. WARN and FAIL limits apply to the connect "
                              "time in milliseconds.")
        elif kind == "tls":
            self.help.setText("Counts the days left on the certificate the port serves. Defaults: WARN at 30 days, "
                              "FAIL at 7.")
        elif kind == "iperf":
            self.help.setText("Runs an iperf3 test from this computer to an iperf3 server (start one on the device with "
                              "'iperf3 -s'). The result is the speed in Mbit/s, so a LOWER value is worse: set WARN and "
                              "FAIL to the speeds below which you want to hear about it. The speed is kept for the "
                              "History charts. It needs iperf3.exe (see Tools > Throughput).")
        elif kind == "ping":
            self.help.setText("Sends four pings from this computer. FAIL if none are answered, WARN on packet loss. "
                              "Limits apply to the average time in milliseconds. Tick Through the proxy (TCP) to test "
                              "devices behind a proxy with a TCP connection through it instead.")
        elif mode == "number":
            self.help.setText("The first number in the answer is compared with the limits. Use a pattern with one "
                              "( ) group to pick a different number, for example  free=(\\d+).")
        else:
            self.help.setText("The pattern is a regular expression searched for in the answer.")

    @staticmethod
    def _num(text):
        text = text.strip()
        return float(text) if text else None

    def values(self):
        kind = self.kind.currentData()
        return {"id": self.chk.get("id"), "org": self.org.file(), "shared": self.org.shared(), "name": self.name.text().strip(), "kind": kind,
                "target": self.target.text().strip(), "port": self.port.value(),
                "mode": self.mode.currentData() if kind in ("ssh", "snmp", "http") else "number",
                "parse": self.parse.text().strip(), "expect": self.expect.text().strip(),
                "higher_worse": self.direction.currentData(), "warn": self._num(self.warn.text()),
                "fail": self._num(self.fail.text()), "unit": self.unit.text(),
                "scope": self.scope.selected(), "enabled": int(self.enabled.isChecked()),
                "options": {"seconds": self.seconds.value(), "streams": self.streams.value(),
                            "reverse": self.reverse.isChecked(), "udp": self.udp.isChecked(),
                            "bandwidth": self.bandwidth.text().strip()} if kind == "iperf"
                else {"tcp": True} if kind == "ping" and self.via_proxy.isChecked() else {}}

    def _check(self):
        try:
            v = self.values()
            custom.validate(v)
            return v
        except (ValueError, PermissionError) as e:
            QMessageBox.warning(self, "Custom check", str(e))
            return None

    def accept(self):
        if not self.org.chosen():
            QMessageBox.warning(self, "Organization", "Choose the organization this check belongs to.")
            return
        if self._check():
            super().accept()

    def test(self):
        v = self._check()
        d = self.test_dev.currentData()
        if not v or not d:
            return
        QApplication.setOverrideCursor(self.cursor())
        try:
            r = custom.test_check(v, d)
            text = f"{r.status}: {r.value}  {r.message}".strip()
        except Exception as e:
            text = f"ERROR: {type(e).__name__}: {e}"
        finally:
            QApplication.restoreOverrideCursor()
        self.result.setText(text)



def row_of_layout(*widgets):
    h = QHBoxLayout()
    for w in widgets:
        h.addWidget(w, 1 if isinstance(w, QComboBox) else 0)
    return h



class CustomChecksPage(Page):
    title = "Custom checks"

    def __init__(self):
        super().__init__()
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Name", "Kind", "What it checks", "Applies to", "On", "Organization"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setMinimumHeight(240)
        self.table.doubleClicked.connect(lambda *_: self.edit())
        self.hint = EmptyHint(self.table, "No custom checks yet", "Press New... to add one")
        self.put(note("Add your own checks without writing code: run a command over SSH, read an SNMP object, fetch a web "
                      "page, test a TCP port, count the days left on a certificate, or ping. Each one gets a result row "
                      "named after it, with history and alerts like the built-in checks. Changes here happen right away."),
                 actions(("New...", self.add), ("Edit...", self.edit), ("Delete", self.delete)), self.table, stretch=1)
        self.lay.setContentsMargins(0, SPACE["row"], 0, 0)
        self.rows = []

    def refresh(self):
        self.rows = custom.listing()
        self.hint.setVisible(not self.rows)
        kinds = dict(custom.KINDS)
        self.table.setRowCount(len(self.rows))
        self.table.setColumnHidden(5, not db.above_orgs())
        for i, c in enumerate(self.rows):
            what = c["target"] if c["kind"] in ("ssh", "snmp", "http") else (f"port {c['port'] or 443}" if c["kind"] in ("tcp", "tls") else (f"iperf3 port {c['port'] or 5201}" if c["kind"] == "iperf" else ""))
            shared = "" if c["org"] == db.target() or db.in_global() else "  (Shared)"
            for j, v in enumerate([c["name"] + shared, kinds.get(c["kind"], c["kind"]), what,
                                   ", ".join(c["scope"]) or "all devices", "yes" if c["enabled"] else "no",
                                   db.org_name(c["org"]) + ("  (Shared)" if c.get("shared") else "")]):
                self.table.setItem(i, j, QTableWidgetItem(v))
        self.table.resizeColumnsToContents()

    def load(self):
        self.refresh()

    def current(self):
        r = self.table.currentRow()
        return self.rows[r] if 0 <= r < len(self.rows) else None

    def _save(self, dlg):
        try:
            custom.save_check(dlg.values())
        except (ValueError, PermissionError) as e:
            QMessageBox.warning(self, "Custom check", str(e))
            return
        with db.within(dlg.values()["org"]):
            audit.log("custom check saved", dlg.values()["name"])
        self.refresh()

    def add(self):
        dlg = CheckDialog(parent=self)
        if dlg.exec():
            self._save(dlg)

    def _mine(self, c):
        if c and not db.in_global() and c.get("org") != db.target():
            QMessageBox.information(self, "Custom check", "Shared items are changed from Global.")
            return False
        return bool(c)

    def edit(self):
        c = self.current()
        if self._mine(c):
            dlg = CheckDialog(c, self)
            if dlg.exec():
                self._save(dlg)

    def delete(self):
        c = self.current()
        if self._mine(c) and QMessageBox.question(self, "Delete check", f"Delete '{c['name']}'?") == QMessageBox.StandardButton.Yes:
            custom.delete_check(c["id"], c["org"])
            with db.within(c["org"]):
                audit.log("custom check deleted", c["name"])
            self.refresh()

    def refresh_dynamic(self):
        pass


# ------------------------------------------------------------------ Backups
class BackupsPage(Page):
    title = "Config backups"

    def __init__(self):
        super().__init__()
        self.enabled = Switch("Back up configurations automatically")
        self.hours = spin(1, 720, " hours", choices=(6, 12, 24, 168))
        self.on_start = Switch("Also back up shortly after Toner starts")
        self.groups = GroupPicker()
        self.keep = spin(0, 1000, " versions", choices=(0, 5, 10, 30, 90))
        self.keep.setSpecialValueText("keep everything")
        self.mask = Switch("Mask passwords, keys and SNMP communities in stored copies")
        form = self.form
        form.section("Schedule")
        form.add("", self.enabled, "While Toner is open, or with the background service.")
        form.add("Every", self.hours)
        form.add("", self.on_start)
        form.add("Devices", self.groups)
        form.section("Stored copies")
        form.add("Keep per device", self.keep, "A new version is stored only when the configuration really changed: timestamps and counters that change on every read are "
                 "ignored. A change shows up as a WARN on the device's 'config backup' check, so your notification channels can announce it.")
        form.add("", self.mask, "Stored copies live in Toner's database on this computer; keep masking on unless you need exact copies. Masking is "
                 "a best effort for common password and key lines, so review a stored copy before sharing it.")

    def load(self):
        self.enabled.setChecked(bool(db.get_setting("backup_enabled")))
        self.hours.setValue(int(db.get_setting("backup_hours")))
        self.on_start.setChecked(bool(db.get_setting("backup_on_start")))
        self.keep.setValue(int(db.get_setting("backup_keep")))
        self.mask.setChecked(bool(db.get_setting("backup_mask")))
        groupnames.offer(self.groups, db.get_setting("backup_groups"))

    def refresh(self):
        groupnames.offer(self.groups)

    def save(self):
        db.set_setting("backup_enabled", self.enabled.isChecked())
        db.set_setting("backup_hours", self.hours.value())
        db.set_setting("backup_on_start", self.on_start.isChecked())
        db.set_setting("backup_keep", self.keep.value())
        db.set_setting("backup_mask", self.mask.isChecked())
        db.set_setting("backup_groups", self.groups.selected())


# ------------------------------------------------------------------ Audit log
class SealCheck(Thread):
    done = Signal(str, str)                        # "ok", "warn" or "fail", and what to say

    def run(self):
        try:
            self.done.emit(*audit.said(audit.verify_all()))
        except Exception as e:                     # noqa: BLE001  (said on the page: a check that ends in silence looks like a good one)
            self.done.emit("fail", f"The audit log could not be checked: {type(e).__name__}: {e}")


class AuditPage(Page):
    title = "Audit log"
    every_org = True
    acts = "A record of what was changed, by whom and when."
    track = False                                  # its filter box is not a setting

    def __init__(self):
        super().__init__()
        from ui.finder import SearchBox
        self.search = SearchBox("Search the audit log", "Type part of an action, a detail or a user name.")    # Ctrl+F: Settings sends it here on this page
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["When", "Who", "What", "Organization", "Detail"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setMinimumHeight(340)
        self.info = note("")
        refresh, export = QPushButton("Refresh"), QPushButton("Export CSV...")
        refresh.clicked.connect(self.refresh)
        export.clicked.connect(self.export)
        self.search.setMaximumWidth(320)
        self.check_btn, self.forward_btn = QPushButton("Check for changes"), QPushButton("Send to syslog...")
        self.check_btn.setToolTip("Checks that no entry was changed or removed since it was written")
        self.check_btn.clicked.connect(self.check)
        self.forward_btn.clicked.connect(self.forward)
        self.checker = None
        self.said = InlineMessage()
        self.put(note("Changes made in Toner: devices, credentials, custom checks, backups, commands run, discovery scans and settings. Entries are kept for a year, "
                      "each sealed to the one before it."),
                 CommandBar().add(refresh, export, self.check_btn, self.forward_btn).add_right(self.search), self.said, self.table)
        self.lay.setStretchFactor(self.table, 1)
        self.put(self.info)
        when_empty(self.table, "Nothing to show", "No entry matches, or nothing was recorded yet")
        self.search.textChanged.connect(self._typed)
        self.rows = []
        self.pause = QTimer(self)
        self.pause.setSingleShot(True)
        self.pause.setInterval(300)
        self.pause.timeout.connect(self.refresh)

    def _typed(self, _text):
        """With Global picked every organization's file is read: once, when the typing pauses."""
        self.pause.start() if db.above_orgs() else self.refresh()

    def _read(self):
        with db.whole():
            return audit.recent(1000, self.search.text().strip())

    def refresh(self, *_):
        self.rows = self._read()
        self.table.setRowCount(len(self.rows))
        self.table.setColumnHidden(3, not db.above_orgs())          # Global lists every organization's entries
        for i, r in enumerate(self.rows):
            for j, v in enumerate([r["at"], r["actor"], r["action"], db.org_name(r["org"]), r["detail"]]):
                self.table.setItem(i, j, QTableWidgetItem(v or ""))
        self.table.resizeColumnsToContents()
        self.info.setText(f"{len(self.rows)} entr{'y' if len(self.rows) == 1 else 'ies'} shown (newest first).")

    def load(self):
        self.said.clear()
        self.show_forwarding()
        self.refresh()

    def check(self):
        """Every seal of what is listed, on a thread: Global reads each organization's file from start to end."""
        if self.checker is not None and self.checker.isRunning():
            return
        self.check_btn.setEnabled(False)
        self.said.say("info", "Checking...", closable=False)
        self.checker = SealCheck()
        self.checker.done.connect(self._checked)
        self.checker.start()

    def _checked(self, kind, text):
        self.check_btn.setEnabled(True)
        self.said.say(kind, text)

    def show_forwarding(self):
        """The button belongs to Global (one server for every organization) and to an admin: it is what keeps the list honest."""
        self.forward_btn.setVisible(db.home() == db.GLOBAL)
        self.forward_btn.setEnabled(perms.is_admin())
        cfg = auditsend.settings()
        self.forward_btn.setToolTip(perms.REASON if not perms.is_admin() else f"Every entry is also sent to {cfg['host']}" if cfg["on"] else
                                    "Sends every entry to your syslog server too, where nobody at this computer can change it")
        if cfg["on"] and auditsend.problem:
            self.said.say("warn", f"Entries are waiting: they could not be sent to {cfg['host']}. {auditsend.problem}")

    def forward(self):
        from ui.auditforward import ForwardDialog
        if ForwardDialog(self).exec():
            self.said.clear()
            self.show_forwarding()
            self.refresh()

    def export(self):
        import csv
        path, _ = QFileDialog.getSaveFileName(self, "Export audit log", "toner-audit.csv", "CSV (*.csv)")
        if path:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                several = db.above_orgs()                     # the organization column only where there are organizations
                w.writerow(["when", "who", "action"] + (["organization"] if several else []) + ["detail"])
                for r in self.rows:
                    w.writerow([r["at"], r["actor"], r["action"]] + ([db.org_name(r["org"])] if several else []) + [r["detail"]])
