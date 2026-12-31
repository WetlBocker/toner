"""Settings > Scanning: whether the Scanning section looks up known vulnerabilities, the CVE database it looks in and how often a newer one
is fetched, the optional Cisco PSIRT account and NVD key (both kept in the vault), and a Test that asks Cisco about one well-known version
with them."""
import threading

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QComboBox, QLineEdit, QPushButton

from core import advisories, db, periods, rulepack
from ui import groupnames
from ui.cvedata import EVERY, CveDatabase
from ui.kit import Switch
from ui.ruledata import EVERY as RULES_EVERY, RuleData
from ui.rulelist import RuleList
from ui.settings_base import Page, result_line
from ui.widgets import GroupPicker

DATABASE_NOTE = ("Versions are looked up in this copy, on this computer, for every vendor and without an account. It is built every two hours from NIST's "
                 "NVD, the CVE List and CISA's exploited list, and is about 7 MB to download and 120 MB here.")
CISCO_NOTE = ("Optional. With an account, Cisco devices are looked up at Cisco PSIRT first. From apiconsole.cisco.com: register an application of type Service with the Client Credentials grant and the Cisco PSIRT "
              "openVuln API ticked; no redirect URL is needed.")
NVD_NOTE = "Optional. Only used when there is no CVE database here and NIST is asked online. Raises NIST's rate limit from 5 to 50 requests every 30 seconds. Free at nvd.nist.gov/developers/request-an-api-key."
RULES_NOTE = ("Each scan also checks devices against these rules: by the newest configuration backup, or for UniFi, vCenter and ESXi by the settings it reads from the console or vCenter. Untick a rule, or a whole vendor, to leave it out of every scan. "
              "Choose a rule to see why it is there, how to fix what it finds, and the vendor's own page about it.")
RULES_UPDATE_NOTE = "New rules are switched on when they arrive, so a scan can find more than the one before it. They are marked as new for 60 days."
SCHEDULE_NOTE = ("Scans the chosen devices for vulnerabilities and hardening while Toner or its background service is running. "
                 "The results are on the Scanning page.")
SAVED = "saved; leave blank to keep"
TESTING = "Testing…"


class ScanningPage(Page):
    title = "Scanning"
    tested = Signal(str)

    def __init__(self):
        super().__init__()
        self.enabled = Switch("Look up known vulnerabilities for each device's software version")
        self.cisco_id = QLineEdit()
        self.cisco_secret = QLineEdit()
        self.cisco_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.nvd_key = QLineEdit()
        self.nvd_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.test_btn = QPushButton("Test")
        self.test_btn.setProperty("notSetting", True)
        self.test_btn.setAutoDefault(False)
        self.result = result_line()
        form = self.form
        form.section("Vulnerabilities")
        form.add("", self.enabled)
        self.database = CveDatabase()
        self.cve_update = QComboBox()
        for kind, label in EVERY:
            self.cve_update.addItem(label, kind)
        form.add("CVE database", self.database, DATABASE_NOTE, wide=True)
        form.add("Look for a newer one", self.cve_update)
        self.schedule = QComboBox()
        for kind in ("", "daily", "weekly", "biweekly", "monthly"):
            self.schedule.addItem(periods.LABELS[kind], kind)
        self.groups = GroupPicker()
        form.section("Schedule")
        form.add("Scan automatically", self.schedule, SCHEDULE_NOTE)
        form.add("Devices", self.groups)
        form.section("Vendor accounts", CISCO_NOTE)
        form.add("Cisco PSIRT client ID", self.cisco_id)
        form.add("Cisco PSIRT client secret", self.cisco_secret)
        form.add("NVD API key", self.nvd_key, NVD_NOTE)
        form.add("Test these accounts", self.test_btn, self.result)
        self.rules = RuleList()
        form.section("Configuration hardening")
        self.rule_data = RuleData()
        self.rule_data.changed.connect(self.rules.reread)
        self.rules_update = QComboBox()
        for kind, label in RULES_EVERY:
            self.rules_update.addItem(label, kind)
        form.add("Rules in use", self.rule_data)
        if rulepack.KEYS:                        # without one no rules are downloaded
            form.add("Look for newer ones", self.rules_update, RULES_UPDATE_NOTE)
        form.add("Rules", self.rules, RULES_NOTE, wide=True)
        self.test_btn.clicked.connect(self.test)
        self.tested.connect(self._tested)
        self._testing = False

    def load(self):
        self.enabled.setChecked(bool(db.get_setting("scan_enabled")))
        self.cve_update.setCurrentIndex(max(0, self.cve_update.findData(db.get_setting("cve_update"))))
        self.database.refresh()
        self.schedule.setCurrentIndex(max(0, self.schedule.findData(db.get_setting("scan_schedule"))))
        groupnames.offer(self.groups, db.get_setting("scan_groups"))
        self.rules_update.setCurrentIndex(max(0, self.rules_update.findData(db.get_setting("rules_update"))))
        self.rule_data.refresh()
        self.rules.reread()
        self.rules.load(db.get_setting("hardening_off") or [])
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
        db.set_setting("hardening_off", self.rules.off())
        db.set_setting("rules_update", self.rules_update.currentData())
        self.rule_data.refresh()
        for box, kind in ((self.cisco_id, "psirt_id"), (self.cisco_secret, "psirt_secret"), (self.nvd_key, "nvd_key")):
            typed = box.text().strip()
            if typed:
                advisories.set_secret(kind, typed)
                box.clear()
                box.setPlaceholderText(SAVED)

    def refresh(self):
        self.database.refresh()
        self.rule_data.refresh()
        groupnames.offer(self.groups)
        self.rules.order()

    def describe_extra(self):
        return self.rules.describe()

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
