"""Settings > Scanning: whether the Scanning section looks up known vulnerabilities, the CVE database it looks in and how often a newer one
is fetched, the optional Cisco PSIRT account and NVD key (both kept in the vault), and a Test that asks Cisco about one well-known version
with them."""
import threading

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QCheckBox, QComboBox, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPushButton

from core import advisories, db, hardening, periods
from ui.cvedata import EVERY, CveDatabase
from ui.settings_base import Page, compact_row, note
from ui.widgets import GroupPicker

DATABASE_NOTE = ("Versions are looked up in this copy, on this computer, for every vendor and without an account. It is built every two hours from NIST's "
                 "NVD, the CVE List and CISA's exploited list, and is about 7 MB to download and 120 MB here.")
CISCO_NOTE = ("Optional. With an account, Cisco devices are looked up at Cisco PSIRT first. From apiconsole.cisco.com: register an application of type Service with the Client Credentials grant and the Cisco PSIRT "
              "openVuln API ticked; no redirect URL is needed.")
NVD_NOTE = "Optional. Only used when there is no CVE database here and NIST is asked online. Raises NIST's rate limit from 5 to 50 requests every 30 seconds. Free at nvd.nist.gov/developers/request-an-api-key."
RULES_NOTE = "Each scan also reads a device's newest configuration backup against these rules. Untick a rule to leave it out of every scan."
SCHEDULE_NOTE = ("Scans the chosen devices for vulnerabilities and hardening while Toner or its background service is running. "
                 "The results are on the Scanning page.")
SAVED = "saved; leave blank to keep"
TESTING = "Testing…"


class ScanningPage(Page):
    title = "Scanning"
    tested = Signal(str)

    def __init__(self):
        super().__init__()
        self.enabled = QCheckBox("Look up known vulnerabilities for each device's software version")
        self.cisco_id = QLineEdit()
        self.cisco_id.setMinimumWidth(360)
        self.cisco_secret = QLineEdit()
        self.cisco_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.nvd_key = QLineEdit()
        self.nvd_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.test_btn = QPushButton("Test")
        self.test_btn.setProperty("notSetting", True)
        self.test_btn.setAutoDefault(False)
        self.result = QLabel("")
        self.result.setWordWrap(True)
        self.result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.form.addRow("", self.enabled)
        self.database = CveDatabase()
        self.cve_update = QComboBox()
        for kind, label in EVERY:
            self.cve_update.addItem(label, kind)
        self.form.addRow("CVE database", self.database)
        self.form.addRow("Look for a newer one", self.cve_update)
        self.form.addRow("", note(DATABASE_NOTE))
        self.schedule = QComboBox()
        for kind in ("", "daily", "weekly", "biweekly", "monthly"):
            self.schedule.addItem(periods.LABELS[kind], kind)
        self.groups = GroupPicker()
        self.form.addRow("Scan automatically", self.schedule)
        self.form.addRow("Devices", self.groups)
        self.form.addRow("", note(SCHEDULE_NOTE))
        self.form.addRow("Cisco PSIRT client ID", self.cisco_id)
        self.form.addRow("Cisco PSIRT client secret", self.cisco_secret)
        self.form.addRow("", note(CISCO_NOTE))
        self.form.addRow("NVD API key", self.nvd_key)
        self.form.addRow("", note(NVD_NOTE))
        self.form.addRow("", compact_row(self.test_btn))
        self.form.addRow("", self.result)
        self.rules = QListWidget()
        for _vendor, heading, _fmt, _parse, rules in hardening.GROUPS:
            head = QListWidgetItem(heading)
            head.setFlags(Qt.ItemFlag.NoItemFlags)                  # a heading: not tickable, not selectable
            self.rules.addItem(head)
            for key, label, sev, _test in rules:
                it = QListWidgetItem(f"{label}  ({sev})")
                it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                it.setData(Qt.ItemDataRole.UserRole, key)
                self.rules.addItem(it)
        self.rules.setMinimumHeight(self.rules.sizeHintForRow(0) * 12 + 8)
        self.form.addRow("Configuration hardening", self.rules)
        self.form.addRow("", note(RULES_NOTE))
        self.test_btn.clicked.connect(self.test)
        self.tested.connect(self._tested)
        self._testing = False

    def load(self):
        self.enabled.setChecked(bool(db.get_setting("scan_enabled")))
        self.cve_update.setCurrentIndex(max(0, self.cve_update.findData(db.get_setting("cve_update"))))
        self.database.refresh()
        self.schedule.setCurrentIndex(max(0, self.schedule.findData(db.get_setting("scan_schedule"))))
        self.groups.set_labels(db.group_labels()[1:])
        self.groups.set_selected(db.get_setting("scan_groups"))
        off = hardening.rules_off()
        for it in self._rule_items():
            it.setCheckState(Qt.CheckState.Unchecked if it.data(Qt.ItemDataRole.UserRole) in off else Qt.CheckState.Checked)
        for box, kind in ((self.cisco_id, "psirt_id"), (self.cisco_secret, "psirt_secret"), (self.nvd_key, "nvd_key")):
            box.clear()
            box.setPlaceholderText(SAVED if advisories.get_secret(kind) else "")
        self.result.setText("")

    def save(self):
        db.set_setting("scan_enabled", self.enabled.isChecked())
        db.set_setting("cve_update", self.cve_update.currentData())
        self.database.refresh()
        db.set_setting("scan_schedule", self.schedule.currentData())
        db.set_setting("scan_groups", self.groups.selected())
        db.set_setting("hardening_off", [it.data(Qt.ItemDataRole.UserRole) for it in self._rule_items() if it.checkState() != Qt.CheckState.Checked])
        for box, kind in ((self.cisco_id, "psirt_id"), (self.cisco_secret, "psirt_secret"), (self.nvd_key, "nvd_key")):
            typed = box.text().strip()
            if typed:
                advisories.set_secret(kind, typed)
                box.clear()
                box.setPlaceholderText(SAVED)

    def refresh(self):
        self.database.refresh()
        keep = self.groups.selected()
        self.groups.set_labels(db.group_labels()[1:])
        self.groups.set_selected(keep)

    def _rule_items(self):
        return [it for it in (self.rules.item(i) for i in range(self.rules.count())) if it.data(Qt.ItemDataRole.UserRole)]

    def test(self):
        if self._testing:
            return
        cid = self.cisco_id.text().strip() or advisories.get_secret("psirt_id")
        secret = self.cisco_secret.text().strip() or advisories.get_secret("psirt_secret")
        nvd_key = self.nvd_key.text().strip() or advisories.get_secret("nvd_key")
        if not cid or not secret:
            self.result.setText("Enter the Cisco PSIRT client ID and secret first.")
            return
        self._testing = True
        self.test_btn.setEnabled(False)
        self.result.setText(TESTING)
        threading.Thread(target=lambda: self.tested.emit(advisories.test(cid, secret, nvd_key)), daemon=True).start()

    def _tested(self, text):
        self._testing = False
        self.test_btn.setEnabled(True)
        self.result.setText(text)
