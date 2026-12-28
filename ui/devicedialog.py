"""Add or edit one device, and change several at once."""
import json

import keyring
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QLineEdit,
                               QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit, QPushButton, QSizePolicy, QSpinBox, QTabWidget, QVBoxLayout,
                               QWidget)
from core import audit, db, display, nettools, orgs, orgsummary, perms, profiles, proxy, vendors, winmon
from core.runner import run_one
from ui import status as st
from ui.devicechecks import DeviceChecks
from ui.kit import dialog_body, label_form
from ui.orgfield import choice_file, org_choices, SHARED_CHOICE
from ui.servicepicker import ServicePicker
from ui.snmpfields import SnmpFields
from ui.theme import SPACE
from ui.toast import toast
from ui.widgets import gate_push

ROLE = Qt.ItemDataRole.UserRole
_JOBS = set()                                   # worker threads still running for a closed window


RED_LABEL = "Can turn its organization red"
RED_TIP = ("Whether the organization turns red in Global's list when this device is down or has a failing check. Automatic: servers and network "
           "equipment do, Windows PCs and Macs don't (Toner tells them apart by the system version it has read).")


def red_choices(box, automatic="Automatic"):
    """Fill a list with a device's turns_red choices."""
    for text, value in ((automatic, ""), ("Always", "on"), ("Never", "off")):
        box.addItem(text, value)
    box.setToolTip(RED_TIP)
    return box


class DeviceDialog(QDialog):
    def __init__(self, dev=None, parent=None, folder_id=None, org=None):
        """org: for a new device, the organization picked in Global's tree (its folders, profiles and jump hosts are offered)."""
        start = (dev or {}).get("org") if dev else choice_file(org)
        with db.within(start):                       # the lists and stored passwords come from the device's own organization
            self._build(dev, parent, folder_id, org)

    def _build(self, dev, parent, folder_id, org):
        super().__init__(parent)
        self.dev = dev or {}
        self.setWindowTitle("Edit device" if dev else "Add device")
        self._keep = "leave blank to keep the stored value" if dev else ""     # a new device has nothing stored yet
        self.name, self.host, self.username = QLineEdit(), QLineEdit(), QLineEdit()
        self.ssh_pw = QLineEdit()                                  # a firewall's SSH password, for the Command Runner, and for the checks to fill CPU, memory and uptime the API and SNMP did not give (Fortinet, Palo Alto)
        self.ssh_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.ssh_pw.setPlaceholderText(self._keep)
        self.enable_pw = QLineEdit()                               # Cisco: enable mode's own password, when it differs from the login
        self.enable_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.enable_pw.setToolTip("Cisco devices: the password for enable mode, when it differs from the login password.")
        self.host.setPlaceholderText("10.0.0.2  or  core-sw1.corp.example.com")
        self.host.editingFinished.connect(self._mark_host)
        self.host.textEdited.connect(lambda _t: self.host.setStyleSheet("") or self.host.setToolTip(""))
        self.secret = QLineEdit()
        self.secret.setEchoMode(QLineEdit.EchoMode.Password)
        from ui.linkitem import LinkRow
        self.link_row = LinkRow()                                    # Link... to a password manager item (when one is chosen)
        self.secret.setPlaceholderText(self._keep)
        self.get_key = QPushButton("Get API key from the firewall...")
        self.get_key.setToolTip("Sign in once with an administrator's user name and password: Toner asks the device for the key and fills it in.")
        self.get_key.setAutoDefault(False)
        self.get_key.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)          # as wide as its words, not the whole row
        self.get_key.clicked.connect(self._get_key)
        self.vendor = QComboBox()
        for v in vendors.listed():
            self.vendor.addItem(display.vendor_name(v), v)       # shown text, stored value
        self.platform = QComboBox()
        self.sub_platform = QComboBox()                          # Cisco by SSH: IOS, IOS XE, NX-OS or ASA, under the How to monitor box
        self.port = QSpinBox()
        self.port.setRange(0, 65535)
        self.port.setSpecialValueText("default")
        self.port.setMaximumWidth(140)
        self.site = QLineEdit("default")
        self.sites = QListWidget()                               # Site Manager, when the account is added: tick the sites to add (_fetch_sites)
        self.sites.setMaximumHeight(140)
        self._sites_job, self._sites_for = None, None
        self._sites_note("Enter the API key to list the account's sites")
        self.secret.editingFinished.connect(self._fetch_sites)
        self.location = QComboBox()
        self.location.setEditable(True)
        self.location.addItems(sorted({d["location"] for d in db.list_devices() if d.get("location")}))
        self.location.setCurrentText("")
        self.location.lineEdit().setPlaceholderText("e.g. Chicago (used for grouping)")
        self.folder = QComboBox()
        self.folder.addItem("(top level)", None)
        for fid, path in sorted(db.folder_paths().items(), key=lambda kv: kv[1].lower()):
            self.folder.addItem(path, fid)
        self.folder.setCurrentIndex(max(0, self.folder.findData((dev or {}).get("folder_id", folder_id))))
        self.details = QLineEdit()
        self.details.setPlaceholderText("optional notes, e.g. rack 3, core switch")
        self.preset = QComboBox()
        self.preset.addItem("(choose to fill in the address)", "")
        from drivers.cloud import PRESETS
        for label, host in PRESETS:
            self.preset.addItem(f"{label}  -  {host}", (label, host))
        self.preset.currentIndexChanged.connect(self._preset)
        self.verify = QCheckBox("Verify SSL certificate")
        self.verify.setChecked(bool(db.get_setting("default_verify_ssl")) and not dev)   # default for new devices
        self.ha = QCheckBox("HA pair expected")
        self.enabled = QCheckBox("Enabled")
        self.enabled.setChecked(True)
        self.turns_red = red_choices(QComboBox())
        self.profile = QComboBox()
        self.profile.addItem("(none - use the values below)", None)
        for p in profiles.list_profiles():
            self.profile.addItem(p["name"], p["id"])
        self.profile.setToolTip("A credential profile supplies the username, secret and SNMP settings; "
                                "anything you fill in here overrides it.")
        self.jump = QComboBox()
        self.jump.addItem("(connect directly)", "")
        for d in db.list_devices():
            if d["name"] != self.dev.get("name"):
                self.jump.addItem(d["name"], d["name"])
        self.jump.setToolTip("Reach this device over SSH through another inventory device (SSH checks, "
                             "backups and the console).")
        self.proxy_mode = QComboBox()
        self.proxy_mode.addItem("Use the global setting (Settings > Proxy)", "default")
        self.proxy_mode.addItem("Connect directly (no proxy)", "none")
        self.proxy_mode.addItem("Use a proxy for this device", "custom")
        self.proxy_kind = QComboBox()
        for k, label in proxy.KINDS:
            self.proxy_kind.addItem(label, k)
        self.proxy_host, self.proxy_user, self.proxy_pw = QLineEdit(), QLineEdit(), QLineEdit()
        self.proxy_host.setPlaceholderText("proxy.example.com")
        self.proxy_user.setPlaceholderText("optional")
        self.proxy_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.proxy_otp, self.proxy_otp_key = QComboBox(), QLineEdit()
        for k, label in proxy.OTP_MODES:
            self.proxy_otp.addItem(label, k)
        self.proxy_otp.setToolTip("For a proxy with two-step sign-in: the current code from an authenticator app is added to the end of the password.")
        self.proxy_otp_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.proxy_otp_key.setPlaceholderText("secret key from the authenticator setup")
        self.proxy_otp.currentIndexChanged.connect(lambda *_: self._proxy_rows())
        self.proxy_port = QSpinBox()
        self.proxy_port.setRange(1, 65535)
        self.proxy_port.setValue(8080)
        self.proxy_mode.currentIndexChanged.connect(lambda *_: self._proxy_rows())
        self._proxy_kind_was = self.proxy_kind.currentData()

        def kind_changed(*_):
            new = self.proxy_kind.currentData()
            if self.proxy_port.value() == proxy.DEFAULT_PORTS.get(self._proxy_kind_was):
                self.proxy_port.setValue(proxy.DEFAULT_PORTS.get(new, self.proxy_port.value()))
            self._proxy_kind_was = new
            if hasattr(self, "access"):
                self._proxy_rows()
        self.proxy_kind.currentIndexChanged.connect(kind_changed)
        self.win_auth = QComboBox()
        for k, label in winmon.AUTHS:
            self.win_auth.addItem(label, k)
        self.win_auth.setToolTip("How Toner signs in over WinRM. Leave the user name empty to use the Windows account Toner runs as.")
        self.win_https = QCheckBox("Use HTTPS (port 5986) instead of HTTP (port 5985)")
        self.win_watch = QLineEdit()
        self.win_watch.setPlaceholderText("services that must be running, e.g. DNS, NTDS, MSSQLSERVER")
        self.win_ignore = QLineEdit()
        self.win_ignore.setPlaceholderText("automatic services to leave out of the stopped-services check (* works at the end)")
        self.win_pick_watch = QPushButton("Choose...")
        self.win_pick_watch.setToolTip("List the services on this computer and tick the ones that must be running")
        self.win_pick_ignore = QPushButton("Choose...")
        self.win_pick_ignore.setToolTip("List the services on this computer and tick the ones to leave out of the stopped-services check")
        for b, field, title, hint in (
                (self.win_pick_watch, self.win_watch, "Services that must be running",
                 "Tick the services that must be running. A tick here makes the Services check FAIL when that service is not running."),
                (self.win_pick_ignore, self.win_ignore, "Services to ignore",
                 "Tick the automatic services that are allowed to be stopped. They are left out of the stopped-services warning.")):
            b.setAutoDefault(False)
            b.clicked.connect(lambda _=False, f=field, t=title, h=hint: self._pick_services(f, t, h))
        self.win_script = QPushButton("Get agent script...")
        self.win_script.setAutoDefault(False)
        self.win_script.clicked.connect(self._agent_script)
        self.win_note = QLabel("")
        self.win_note.setWordWrap(True)
        self.win_note.setProperty("muted", True)
        self.use_snmp = QCheckBox("This device also answers SNMP")
        self.snmp = SnmpFields()
        self.tags = QLineEdit()
        self.tags.setPlaceholderText("comma separated, e.g. core, wan, PCI")
        self.fields = QPlainTextEdit()
        self.fields.setPlaceholderText("one per line:  serial=FDO1234  owner=Network team  support=2027-06")
        self.fields.setFixedHeight(90)

        def page(rows):
            w = QWidget()
            f = label_form(w)
            for label, widget in rows:
                f.addRow(label, widget)
            return w, f
        self.org_pick = QComboBox()
        org_choices(self.org_pick, self.dev if dev else None, org)
        self.org_pick.setToolTip("Which organization the device belongs to. Shared devices are seen by every organization.")
        if dev and not db.everything():
            self.org_pick.setEnabled(False)                     # moved between organizations from Global
        self._org_was = choice_file(self.org_pick.currentData())
        self.org_pick.currentIndexChanged.connect(self._org_changed)
        self.page_general, self.form = page((("Organization", self.org_pick), ("Name", self.name), ("Vendor", self.vendor), ("Folder", self.folder),
                                             ("Location", self.location), ("Popular pages", self.preset), ("Host / DNS name", self.host),
                                             ("Port", self.port), ("Platform", self.platform), ("Platform ", self.sub_platform),
                                             ("Details", self.details), (RED_LABEL, self.turns_red), ("", self.enabled)))
        for w in (self.org_pick, self.turns_red):               # nothing to choose before there are organizations
            self.form.setRowVisible(w, bool(orgs.list_orgs()))
        self.page_access, self.access = page((("Credential profile", self.profile), ("Username", self.username), ("SSH password", self.ssh_pw),
                                              ("Password", self.secret), ("Enable password", self.enable_pw), ("", self.link_row), ("", self.get_key), ("Site", self.site), ("Sites", self.sites),
                                              ("Jump host", self.jump), ("Proxy", self.proxy_mode), ("Proxy Type", self.proxy_kind),
                                              ("Proxy Address", self.proxy_host), ("Proxy Port", self.proxy_port),
                                              ("Proxy User", self.proxy_user), ("Proxy Password", self.proxy_pw),
                                              ("One-Time Code", self.proxy_otp), ("Secret Key", self.proxy_otp_key),
                                              ("", self.verify), ("", self.ha)))
        self.page_snmp = QWidget()
        sl = QVBoxLayout(self.page_snmp)
        sl.setContentsMargins(0, SPACE["gap"], 0, 0)
        sl.setSpacing(SPACE["gap"])
        sl.addWidget(self.use_snmp)
        sl.addWidget(self.snmp)
        sl.addStretch()
        self.page_more, self.more = page((("Tags", self.tags), ("Custom fields", self.fields)))
        self.page_windows, self.win = page((("", self.win_note), ("WinRM sign-in", self.win_auth), ("", self.win_https),
                                            ("Services to require", self._with_button(self.win_watch, self.win_pick_watch)),
                                            ("Services to ignore", self._with_button(self.win_ignore, self.win_pick_ignore)),
                                            ("Agent", self.win_script)))
        self.secret_label = "Password"
        self.secret_field = self.secret
        self.checks_tab = DeviceChecks()
        self.checks_tab.fetch_interfaces = self._fetch_interfaces
        self.tabs = QTabWidget()
        self.tabs.addTab(self.page_general, "General")
        self.tabs.addTab(self.page_access, "Access")
        self.tabs.addTab(self.page_snmp, "SNMP")
        self.tabs.addTab(self.page_more, "Tags and fields")
        self.tabs.addTab(self.page_windows, "Windows")
        self.tabs.addTab(self.checks_tab, "Checks")
        self.tabs.setUsesScrollButtons(False)                    # every tab stays in view; the window is made wide enough for all six
        self.tabs.setElideMode(Qt.TextElideMode.ElideNone)
        self.setMinimumWidth(max(560, self.tabs.tabBar().sizeHint().width() + 2 * SPACE["page"] + 8))

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save |
                                   QDialogButtonBox.StandardButton.Cancel)
        test = buttons.addButton("Test connection", QDialogButtonBox.ButtonRole.ActionRole)
        test.clicked.connect(self.test)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        dialog_body(self, buttons).addWidget(self.tabs)

        snmp_have = {}
        if dev:
            with db.within(dev.get("org")):
                self.link_row.load(db.secret_name(dev["name"]))
            self.name.setText(dev["name"])
            if not dev.get("vendor"):                         # imported without one: it stays so until a vendor is chosen
                self.vendor.insertItem(0, "(no vendor)", "")
            self.vendor.setCurrentIndex(max(0, self.vendor.findData(vendors.family(dev["vendor"]))))
            self.host.setText(dev["host"])
            self.location.setCurrentText(dev.get("location") or "")
            self.details.setText(dev.get("details") or "")
            self.port.setValue(dev.get("port") or 0)
            self.username.setText(dev.get("username") or "")
            self.site.setText(dev.get("site") or "default")
            self.verify.setChecked(bool(dev.get("verify_ssl")))
            self.ha.setChecked(bool(dev.get("ha_expected")))
            self.enabled.setChecked(bool(dev.get("enabled", 1)))
            self.turns_red.setCurrentIndex(max(0, self.turns_red.findData(dev.get("turns_red") or "")))
            self.profile.setCurrentIndex(max(0, self.profile.findData(dev.get("profile_id"))))
            self.tags.setText(dev.get("tags") or "")
            self.fields.setPlainText(fields_to_text(dev.get("fields")))
            try:
                jump = json.loads(dev.get("jump") or "{}")
            except ValueError:
                jump = {}
            self.jump.setCurrentIndex(max(0, self.jump.findData(jump.get("device", ""))))
            own_proxy = proxy.device_settings(dev)
            if own_proxy.get("kind") == "tunnel":            # saved by 1.5.2-1.5.5: it is the SSH tunnel's SOCKS5 port now
                from core import tunnel
                own_proxy = {**own_proxy, "kind": "socks5", "host": "127.0.0.1", "port": tunnel.settings()["local_port"],
                             "username": "", "otp": ""}
            self.proxy_mode.setCurrentIndex(max(0, self.proxy_mode.findData(own_proxy.get("mode", "default"))))
            self.proxy_kind.setCurrentIndex(max(0, self.proxy_kind.findData(own_proxy.get("kind", "http"))))
            self.proxy_host.setText(own_proxy.get("host", ""))
            self.proxy_port.setValue(int(own_proxy.get("port") or 8080))
            self.proxy_user.setText(own_proxy.get("username", ""))
            self.proxy_otp.setCurrentIndex(max(0, self.proxy_otp.findData(own_proxy.get("otp", ""))))
            if keyring.get_password(db.SERVICE, db.secret_name(dev["name"], "proxy_otp")):
                self.proxy_otp_key.setPlaceholderText("saved; leave blank to keep")
            self.checks_tab.load(dev.get("checkopts"))
            self.checks_tab.set_profile(db.profile_for(dev))
            wo = winmon.options(dev)
            self.win_auth.setCurrentIndex(max(0, self.win_auth.findData(wo["auth"])))
            self.win_https.setChecked(wo["https"])
            self.win_watch.setText(winmon.names_text(wo["watch"]))
            self.win_ignore.setText(winmon.names_text(wo["ignore"]))
            if keyring.get_password(db.SERVICE, db.secret_name(dev["name"], "proxy")):
                self.proxy_pw.setPlaceholderText("saved; leave blank to keep")
            if keyring.get_password(db.SERVICE, db.secret_name(dev["name"], "ssh")):
                self.ssh_pw.setPlaceholderText("saved; leave blank to keep")
            if keyring.get_password(db.SERVICE, db.secret_name(dev["name"], "enable")):
                self.enable_pw.setPlaceholderText("saved; leave blank to keep")
            try:
                own = json.loads(dev.get("snmp") or "{}")
            except ValueError:
                own = {}
            self.use_snmp.setChecked(bool(own))
            self.snmp.load(own)
            snmp_have = {k: bool(keyring.get_password(db.SERVICE, db.secret_name(dev["name"], k)))
                         for k in ("snmp", "snmp_auth", "snmp_priv")}
        self.snmp.set_stored(snmp_have)
        self.use_snmp.toggled.connect(lambda on: self.snmp.setEnabled(on))
        self.vendor.currentIndexChanged.connect(lambda _: self.adapt(self.vendor.currentData()))
        self.platform.currentIndexChanged.connect(lambda _: self._apply_type() if vendors.modes(self.vendor.currentData()) else self._platform_changed())
        self.sub_platform.currentIndexChanged.connect(lambda _: self._platform_changed())
        self.adapt(self.vendor.currentData())
        self._start = self._snapshot()                           # how it was when it opened, to notice unsaved edits

    def _org_changed(self, *_):
        """Another organization: its folders, credential profiles, jump hosts and locations."""
        new = choice_file(self.org_pick.currentData())
        if new is None or new == self._org_was:
            return
        self._org_was = new
        with db.within(new):
            self.folder.clear()
            self.folder.addItem("(top level)", None)
            for fid, path in sorted(db.folder_paths().items(), key=lambda kv: kv[1].lower()):
                self.folder.addItem(path, fid)
            keep = self.profile.currentText()
            self.profile.clear()
            self.profile.addItem("(none - use the values below)", None)
            for p in profiles.list_profiles():
                self.profile.addItem(p["name"], p["id"])
            self.profile.setCurrentIndex(max(0, self.profile.findText(keep)))
            self.jump.clear()
            self.jump.addItem("(connect directly)", "")
            for d in db.list_devices():
                if d["name"] != self.dev.get("name"):
                    self.jump.addItem(d["name"], d["name"])
            text = self.location.currentText()
            self.location.clear()
            self.location.addItems(sorted({d["location"] for d in db.list_devices() if d.get("location")}))
            self.location.setCurrentText(text)

    def _vendor(self):
        """The type of device the dialog is describing: the vendor, or for a vendor with several ways to monitor it (UniFi) the way chosen."""
        v = self.vendor.currentData()
        return (self.platform.currentData() or v) if vendors.modes(v) else v

    def _platform(self):
        """The platform chosen for it ('' for a vendor without platforms)."""
        v = self._vendor()
        if vendors.modes(v):
            return (self.sub_platform.currentData() or "") if vendors.sub_platforms(v) else ""
        return self.platform.currentData() or ""

    def _platform_changed(self):
        self.checks_tab.set_vendor(self._vendor(), self._platform())
        self._windows_rows()

    def _other_secret(self):
        """(what the stored secret is, what the chosen type signs in with) when they differ: a device saved with an API key whose type is
        now a login gives ('API key', 'password'). None when the stored value still fits or a credential profile supplies it. Left
        blank, the box would send the old secret as the new one."""
        if not self.dev or self.profile.currentData() or not self.access.isRowVisible(self.secret):
            return None
        words = lambda v: (lambda s: s if s.startswith(("API", "SNMP")) else s[:1].lower() + s[1:])(vendors.get(v)["secret"].split(" (")[0])
        was, now = words(self.dev.get("vendor")), words(self._vendor())
        return (was, now) if was and now and was != now else None

    def _stored(self, kind="main"):
        """The device's own stored secret of this kind (not its profile's), or ''."""
        if not self.dev.get("name"):
            return ""
        try:
            with db.within(self.dev.get("org")):
                return keyring.get_password(db.SERVICE, db.secret_name(self.dev["name"], kind)) or ""
        except Exception:
            return ""

    def _carried_password(self):
        """A device whose stored password was its SSH login (a switch, or one imported with no vendor) now made a FortiGate or Palo Alto,
        with no API key typed and no SSH password of its own: that password, which becomes its SSH password. '' otherwise."""
        was = self.dev.get("vendor") or ""
        if not vendors.api_or_ssh(self._vendor()) or self.secret.text() or self.ssh_pw.text() or self._stored("ssh"):
            return ""
        if was and not vendors.uses_ssh_login(was) or vendors.api_or_ssh(was):
            return ""
        return self._stored()

    def _ssh_instead(self):
        """A FortiGate or Palo Alto needs no API key when it has an SSH login: a user name, and an SSH password typed, stored or carried."""
        return (vendors.api_or_ssh(self._vendor()) and bool(self.username.text().strip())
                and bool(self.ssh_pw.text() or self._stored("ssh") or self._carried_password()))

    def drops_secret(self):
        """True when saving should remove the stored secret: it is of another kind (a password, another vendor's key) and a FortiGate or
        Palo Alto is being saved with its SSH login instead of an API key, so the old value is never sent as the key."""
        return bool(self._other_secret()) and not self.secret.text() and self._ssh_instead()

    def _needs_secret(self):
        """True, after saying so, when the secret must be typed because the stored one is of another kind. A FortiGate or Palo Alto
        with an SSH login needs none: the checks use that login, and the old value is dropped (drops_secret)."""
        other = self._other_secret()
        if not other or self.secret.text() or self._ssh_instead():
            return False
        self.tabs.setCurrentIndex(1)
        self.secret.setFocus()
        either = ", or an SSH user name and SSH password" if vendors.api_or_ssh(self._vendor()) else ""
        QMessageBox.warning(self, "Missing data", f"Enter the {other[1]}{either}: the stored value is this device's {other[0]}.")
        return True

    def adapt(self, vendor):
        modes = vendors.modes(vendor)
        info = vendors.get(vendor)
        keep = self.platform.currentData() or (self.dev.get("vendor") if modes else self.dev.get("platform"))
        self.platform.blockSignals(True)
        self.platform.clear()                                    # the platforms belong to the vendor
        for key, label in (modes or info["platforms"]):
            self.platform.addItem(label, key)
        self.platform.setCurrentIndex(max(0, self.platform.findData(keep)))
        self.platform.blockSignals(False)
        self.form.setRowVisible(self.platform, len(modes or info["platforms"]) > 1)
        self.form.labelForField(self.platform).setText("How to monitor" if vendor == "windows" or modes else "Platform")
        self._apply_type()
        red = orgsummary.turns_red({"vendor": vendor, "sw_version": self.dev.get("sw_version")})
        self.turns_red.setItemText(0, "Automatic (yes)" if red else "Automatic (no, it is a PC)")

    def _sub_platforms(self, vendor):
        """A way of monitoring that has platforms of its own (Cisco by SSH): the second Platform box lists them."""
        subs = vendors.sub_platforms(vendor)
        keep = self.sub_platform.currentData() or self.dev.get("platform")
        self.sub_platform.blockSignals(True)
        self.sub_platform.clear()
        for key, label in subs:
            self.sub_platform.addItem(label, key)
        self.sub_platform.setCurrentIndex(max(0, self.sub_platform.findData(keep)))
        self.sub_platform.blockSignals(False)
        self.form.setRowVisible(self.sub_platform, len(subs) > 1)

    def _apply_type(self):
        """Show what the chosen kind of device needs: its labels, which boxes apply, its checks."""
        vendor = self._vendor()
        info = vendors.get(vendor)
        self._sub_platforms(vendor)
        self.checks_tab.set_vendor(vendor, self._platform())
        snmp_only = vendors.is_snmp(vendor)
        cli = vendor in vendors.CLI_TYPES
        shared = vendors.shared_login(vendor)                                # ISE, FMC, SD-WAN Manager: one account for the API and SSH
        self.access.setRowVisible(self.username, info["username"] or cli)
        self.access.setRowVisible(self.ssh_pw, cli)
        self.access.labelForField(self.username).setText("SSH user name" if cli and not shared else "Username")
        self.username.setPlaceholderText("the SSH login: enough on its own, or beside the API key" if cli and not shared else "")
        tip = ("An SSH login is enough without an API key: the checks then read CPU, memory, uptime and version over SSH. With an API key "
               "the checks use the API, and this login for what the API can't answer. SSH sessions, the Command Runner and config backups "
               "use this login too.") if cli and not shared else \
              ("The checks sign in to the API with this user name and password; SSH sessions and the Command Runner use the same account, "
               "or the SSH password below when the SSH login differs.") if shared else ""
        self.username.setToolTip(tip)
        self.ssh_pw.setToolTip(tip)
        if not self.ssh_pw.placeholderText().startswith("saved"):
            self.ssh_pw.setPlaceholderText("blank = the password above" if shared else self._keep)
        self.access.setRowVisible(self.site, bool(info["site"]))
        self.access.setRowVisible(self.sites, vendor == "unifi_cloud" and not self.dev)
        from ui.keydialog import KEYS
        self.access.setRowVisible(self.get_key, vendor in KEYS)
        if vendor in KEYS:
            self.get_key.setText(KEYS[vendor]["button"])
        gate_push(self.get_key, True, KEYS.get(vendor, {}).get("changes", False))   # Proxmox, FortiGate: the token is made on the device
        self.access.setRowVisible(self.ha, info["ha"])
        self.access.setRowVisible(self.verify, info["kind"] == "api")
        self.access.setRowVisible(self.jump, info["kind"] == "ssh")
        self.access.setRowVisible(self.enable_pw, info["kind"] == "ssh")
        login = vendors.has_login(vendor)
        self.form.setRowVisible(self.preset, vendor == "cloud")
        self.host.setPlaceholderText({"cloud": "the status page's address, e.g. www.githubstatus.com",
                                      "wifi": "localhost (this computer)",
                                      "unifi_network": "the console's address, e.g. 192.168.1.1 or unifi.corp.example.com",
                                      "unifi_protect": "the console's address, e.g. 192.168.1.1 or unifi.corp.example.com",
                                      "unifi_cloud": "api.ui.com",
                                      "ciscoise": "the Primary PAN's address", "ciscofmc": "the FMC's address", "ciscosdwan": "the SD-WAN Manager's address",
                                      "vmware": "the vCenter's address", "esxi": "the ESXi host's address",
                                      "mist": "api.mist.com, api.eu.mist.com, api.gc1.mist.com or api.ac2.mist.com"}.get(vendor, ""))
        if vendor == "mist" and not self.host.text().strip():
            self.host.setText("api.mist.com")
        if vendor == "wifi" and not self.host.text().strip():
            self.host.setText("localhost")
        if vendor == "unifi_cloud" and not self.host.text().strip():
            self.host.setText("api.ui.com")                       # Site Manager is always this address
        elif vendor != "unifi_cloud" and self.host.text().strip() == "api.ui.com":
            self.host.clear()                                     # that was filled in for Site Manager; another kind needs its own address
        self.access.setRowVisible(self.profile, login)
        self.access.setRowVisible(self.secret, not snmp_only and login)
        self.tabs.setTabVisible(2, login)
        if info["site"]:
            self.access.labelForField(self.site).setText(info["site"])
        self.access.labelForField(self.secret).setText(info["secret"])
        self.use_snmp.setVisible(not snmp_only and login)
        self._proxy_rows()
        self._windows_rows()
        self._link_rows()
        other = self._other_secret()
        optional = vendors.api_or_ssh(vendor) and not shared
        self.secret.setPlaceholderText(self._keep if not other and (self.dev or not optional) else
                                       "optional with an SSH login below" if not other else
                                       f"enter the {other[1]}, or the SSH login below" if optional else
                                       "enter the password for this login" if other[1] == "password" else f"enter the {other[1]}")
        if snmp_only:
            self.use_snmp.setChecked(True)
        self.snmp.setEnabled(self.use_snmp.isChecked())

    def _link_rows(self):
        """Link... sits under the password, while there is a password box and a password manager is chosen."""
        from ui import linkitem
        self.access.setRowVisible(self.link_row, linkitem.wanted() and self.access.isRowVisible(self.secret))

    def _windows_rows(self):
        """Windows devices: which settings apply depends on how the computer is monitored."""
        win = self.vendor.currentData() == "windows"
        how = self.platform.currentData() or "agent"
        self.tabs.setTabVisible(4, win)
        if not win:
            return
        winrm = how == "winrm"
        self.access.setRowVisible(self.username, winrm)
        self.access.setRowVisible(self.secret, winrm)
        self.access.setRowVisible(self.profile, winrm)
        self.access.setRowVisible(self.verify, winrm)
        self.win.setRowVisible(self.win_auth, winrm)
        self.win.setRowVisible(self.win_https, winrm)
        self.win.setRowVisible(self.win_script, how == "agent")
        self._link_rows()
        if how == "local" and not self.host.text().strip():
            self.host.setText("localhost")
        self.win_script.setEnabled(bool(self.dev.get("id")))
        self.win_script.setToolTip("" if self.dev.get("id") else "Save the device first; the script is made for a saved device.")
        self.win_note.setText({
            "agent": "A small script on the Windows computer reports to Toner on a schedule. Nothing connects to the computer, so it works for "
                     "laptops, computers that are not in the domain and computers behind a firewall. Turn on Settings > Agents so "
                     "Toner can receive the reports, then create this computer's script below.",
            "winrm": "Toner connects to the computer over WinRM (PowerShell remoting) and reads its state. Nothing is installed on it. "
                     "Leave the user name empty on a domain to sign in as the Windows account Toner runs as; otherwise use DOMAIN\\user, "
                     "user@domain or .\\user and a password. The account needs to be in Remote Management Users and Event Log Readers.",
            "local": "Reads this computer directly. Nothing to set up."}[how])

    def _agent_script(self):
        from ui.winagent import AgentScriptDialog
        AgentScriptDialog(self.dev["name"], self, org=self.dev.get("org")).exec()

    def _proxy_rows(self):
        able = vendors.get(self._vendor()).get("kind") in ("ssh", "api", "status")     # not SNMP / UDP / local
        self.access.setRowVisible(self.proxy_mode, able)
        custom = able and self.proxy_mode.currentData() == "custom"
        for w in (self.proxy_kind, self.proxy_host, self.proxy_port, self.proxy_user, self.proxy_pw, self.proxy_otp):
            self.access.setRowVisible(w, custom)
        self.access.setRowVisible(self.proxy_otp_key, custom and self.proxy_otp.currentData() == "totp")

    def _proxy_values(self):
        if vendors.get(self._vendor()).get("kind") not in ("ssh", "api", "status"):
            return ""
        mode = self.proxy_mode.currentData()
        if mode == "none":
            return {"mode": "none"}
        if mode == "custom":
            vals = {"mode": "custom", "kind": self.proxy_kind.currentData(), "host": self.proxy_host.text().strip(),
                    "port": self.proxy_port.value(), "username": self.proxy_user.text().strip()}
            if self.proxy_otp.currentData():
                vals["otp"] = self.proxy_otp.currentData()
            return vals
        return ""

    def ssh_secrets(self):
        """A firewall's SSH password (typed, or its old login password carried over: _carried_password) and a Cisco device's enable
        password, when they were typed."""
        ssh = (self.ssh_pw.text() or self._carried_password()) if self._vendor() in vendors.CLI_TYPES else ""
        out = {"ssh": ssh} if ssh else {}
        if self.enable_pw.text():
            out["enable"] = self.enable_pw.text()
        return out

    def proxy_secrets(self):
        v = self._proxy_values()
        out = {"proxy": self.proxy_pw.text()} if v and v["mode"] == "custom" and self.proxy_pw.text() else {}
        if v and v["mode"] == "custom" and v.get("otp") == "totp" and self.proxy_otp_key.text().strip():
            out["proxy_otp"] = proxy.clean_key(self.proxy_otp_key.text())
        return out

    def _preset(self, *_):
        picked = self.preset.currentData()
        if picked:
            label, host = picked
            self.host.setText(host)
            if not self.name.text().strip():
                self.name.setText(label)

    def values(self):
        v = self._vendor()
        snmp_on = (self.use_snmp.isChecked() and vendors.has_login(v)) or vendors.is_snmp(v)
        return {"id": self.dev.get("id"), "name": self.name.text().strip(), "vendor": v,
                "location": self.location.currentText().strip(),
                "folder_id": self.folder.currentData(),
                "details": self.details.text().strip(),
                "host": self.host.text().strip(), "port": self.port.value(),
                "platform": self._platform(),
                "username": self.username.text().strip(), "site": self.site.text().strip() or "default",
                "verify_ssl": int(self.verify.isChecked()), "ha_expected": int(self.ha.isChecked()),
                "enabled": int(self.enabled.isChecked()), "turns_red": self.turns_red.currentData(),
                "profile_id": self.profile.currentData(), "tags": self.tags.text().strip(),
                "fields": text_to_fields(self.fields.toPlainText()),
                "snmp": self.snmp.settings() if snmp_on else "",
                "jump": {"device": self.jump.currentData()} if self.jump.currentData() else "",
                "proxy": self._proxy_values(), "winopts": self._win_values(),
                "checkopts": self.checks_tab.values(),
                "org": choice_file(self.org_pick.currentData()), "shared": int(self.org_pick.currentData() == SHARED_CHOICE)}

    def _snapshot(self):
        try:
            return json.dumps([self.values(), self.secret.text(), self.proxy_pw.text(), self.proxy_otp_key.text(), self.snmp_secrets(), self.ssh_pw.text(),
                               self.enable_pw.text()], sort_keys=True, default=str)
        except Exception:
            return ""

    def reject(self):
        """Cancel, Esc or the close button: ask first if anything was changed."""
        if self._snapshot() != self._start and QMessageBox.question(
                self, "Discard changes", "Close without saving your changes to this device?") != QMessageBox.StandardButton.Yes:
            return
        super().reject()

    @staticmethod
    def _with_button(field, button):
        w = QWidget()
        h = QHBoxLayout(w)
        h.setContentsMargins(0, 0, 0, 0)
        h.addWidget(field, 1)
        h.addWidget(button)
        return w

    def _pick_services(self, field, title, hint):
        """Ask the computer (or its agent's last report) for its services, and put the ticked names in `field`."""
        dev = self.values()
        dev["name"] = dev["name"] or self.dev.get("name", "")
        dev["winopts"] = json.dumps(dev["winopts"]) if dev["winopts"] else ""
        if self.secret.text():
            dev["password"] = self.secret.text()
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            dev = profiles.resolve(dev)
            services, source = winmon.list_services(dev, dev.get("password") or profiles.secret(dev, "main"))
        except Exception as e:
            QApplication.restoreOverrideCursor()
            QMessageBox.warning(self, title, f"Could not get the list of services:\n\n{e}")
            return
        QApplication.restoreOverrideCursor()
        dlg = ServicePicker(services, winmon._names(field.text()), title, hint, source, self)
        if dlg.exec():
            field.setText(winmon.names_text(dlg.selected()))

    def _get_key(self):
        """Palo Alto, Proxmox and FortiGate: ask the device for an API key with an administrator's sign-in, and put it in the key box."""
        from ui.keydialog import KeyDialog, KEYS
        kind = self._vendor()
        if kind not in KEYS:
            return
        if KEYS[kind].get("changes") and not perms.allowed("push"):
            QMessageBox.warning(self, "API key", perms.REASON)
            return
        dev = self.values()
        dev["name"] = dev["name"] or self.dev.get("name", "")
        if not dev["host"]:
            QMessageBox.warning(self, "API key", "Enter the device's address on the General tab first.")
            return
        try:
            nettools.check_host(dev["host"])
        except ValueError as e:
            QMessageBox.warning(self, "Invalid host", str(e))
            return
        if dev.get("proxy") and not isinstance(dev["proxy"], str):
            dev["proxy"] = json.dumps(dev["proxy"])
        if self.proxy_pw.text():
            dev["_proxy_secret"] = self.proxy_pw.text()
        if self.proxy_otp_key.text().strip():
            dev["_proxy_otp_secret"] = proxy.clean_key(self.proxy_otp_key.text())
        dlg = KeyDialog(dev, kind, self)
        if dlg.exec() and dlg.key:
            self.secret.setText(dlg.key)
            audit.log("api key requested", f"{dev['name']}: from {dev['host']}" + (f" ({' '.join(dlg.note.split())})" if dlg.note else ""))
            if dlg.note:
                QMessageBox.information(self, "API key", dlg.note)
            toast(self, "Key filled in. Press Test connection, then Save to keep it.")

    def _fetch_interfaces(self):
        """The device's own list of interfaces, from the details typed in this dialog (nothing has to be saved first)."""
        from core import ifaces
        dev = self.values()
        dev["name"] = dev["name"] or self.dev.get("name", "")
        if not dev["host"]:
            raise ValueError("enter the device's address first")
        for key in ("winopts", "snmp", "jump", "proxy", "checkopts"):
            if dev.get(key) and not isinstance(dev[key], str):
                dev[key] = json.dumps(dev[key])
        if self.secret.text():
            dev["password"] = self.secret.text()
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            return ifaces.listing(dev)
        finally:
            QApplication.restoreOverrideCursor()

    def _fetch_sites(self):
        """Site Manager, when the account is added: its sites, read on a worker thread with the key typed, to tick the ones to add."""
        key = self.secret.text().strip()
        if self._vendor() != "unifi_cloud" or self.dev or not key or key == self._sites_for or (self._sites_job and self._sites_job.isRunning()):
            return
        from drivers.unifi_cloud import UnifiCloudDriver
        from ui.device_view import _Job
        self._sites_for = key
        self._sites_note("Reading the sites...")
        dev = {**self.values(), "password": key}
        dev["proxy"] = json.dumps(dev["proxy"]) if dev["proxy"] else ""
        if self.proxy_pw.text():
            dev["_proxy_secret"] = self.proxy_pw.text()
        drv = UnifiCloudDriver(dev, {}, db.runtime_options())
        job = self._sites_job = _Job(lambda: [((x.get("meta") or {}).get("name") or x.get("siteId"), x.get("siteId")) for x in drv.token_pages("/sites")])
        _JOBS.add(job)                                           # kept until it ends, even if the window is closed first
        job.finished.connect(lambda: _JOBS.discard(job))
        job.done.connect(self._sites_done)
        job.start()

    def _sites_note(self, text):
        """The Sites list holding one line of words instead of sites: what it waits for, or what went wrong."""
        self.sites.clear()
        note = QListWidgetItem(text)
        note.setFlags(Qt.ItemFlag.NoItemFlags)
        self.sites.addItem(note)

    def _sites_done(self, res):
        if isinstance(res, Exception):
            self._sites_for = None                               # the same key can be tried again
            from drivers.base import Driver
            return self._sites_note(Driver.explain(res))
        if not res:
            return self._sites_note("This account has no sites")
        self.sites.clear()
        for name, sid in res:
            it = QListWidgetItem(str(name))
            it.setData(ROLE, sid)
            it.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
            it.setCheckState(Qt.CheckState.Unchecked)
            self.sites.addItem(it)

    def ticked_sites(self):
        """[(name, site id)] ticked in the Sites list (Site Manager, when the account is added)."""
        if not self.access.isRowVisible(self.sites):
            return []
        return [(self.sites.item(i).text(), self.sites.item(i).data(ROLE)) for i in range(self.sites.count())
                if self.sites.item(i).checkState() == Qt.CheckState.Checked]

    def _win_values(self):
        if self.vendor.currentData() != "windows":
            return ""
        return {"auth": self.win_auth.currentData(), "https": self.win_https.isChecked(),
                "watch": winmon._names(self.win_watch.text()), "ignore": winmon._names(self.win_ignore.text())}

    def snmp_secrets(self):
        return self.snmp.secrets() if self.use_snmp.isChecked() or vendors.is_snmp(self._vendor()) else {}

    def accept(self):
        v = self.values()
        if self.org_pick.currentData() is None:
            QMessageBox.warning(self, "Organization", "Choose the organization this device belongs to.")
            return
        if not v["name"] or not v["host"]:
            QMessageBox.warning(self, "Missing data", "Name and host are required.")
            return
        if self._needs_secret():
            return
        bad = self.checks_tab.problems()
        if bad:
            self.tabs.setCurrentWidget(self.checks_tab)
            QMessageBox.warning(self, "Checks", "\n".join(bad))
            return
        if v["proxy"] and v["proxy"]["mode"] == "custom" and not v["proxy"]["host"]:
            QMessageBox.warning(self, "Missing data", "Enter the proxy's address, or choose another proxy option.")
            return
        try:
            self.host.setText(nettools.check_host(v["host"]))
        except ValueError as e:
            QMessageBox.warning(self, "Invalid host", str(e))
            return
        super().accept()

    def _mark_host(self, *_):
        """Say so as soon as the address is left with something that is neither an IP address nor a name, before any lookup is tried."""
        text = self.host.text().strip()
        try:
            if text:
                nettools.check_host(text)
            problem = ""
        except ValueError as e:
            problem = str(e)
        self.host.setStyleSheet(f"border: 1px solid {st.ink('FAIL')};" if problem else "")
        self.host.setToolTip(problem)
        return problem

    def test(self):
        try:
            nettools.check_host(self.host.text())
        except ValueError as e:                       # a mistyped address is said so, not sent off to DNS
            self.tabs.setCurrentIndex(0)
            self.host.setFocus()
            QMessageBox.warning(self, "Invalid host", str(e))
            return
        if self._needs_secret():
            return
        dev = self.values()
        if self.secret.text():
            dev["password"] = self.secret.text()
        dev["snmp"] = json.dumps(dev["snmp"]) if dev["snmp"] else ""
        dev["jump"] = json.dumps(dev["jump"]) if dev["jump"] else ""
        dev["proxy"] = json.dumps(dev["proxy"]) if dev["proxy"] else ""
        dev["winopts"] = json.dumps(dev["winopts"]) if dev["winopts"] else ""
        dev["checkopts"] = json.dumps(dev["checkopts"]) if dev["checkopts"] else ""
        if self.proxy_pw.text():
            dev["_proxy_secret"] = self.proxy_pw.text()
        if self.proxy_otp_key.text().strip():
            dev["_proxy_otp_secret"] = proxy.clean_key(self.proxy_otp_key.text())
        dev["_secrets"] = {k: s for k, s in {**self.snmp_secrets(), **self.ssh_secrets()}.items() if s}        # typed but not saved yet
        if self.drops_secret():
            dev["_no_api_secret"] = True                     # the stored value is another kind's: not sent as the API key
        QApplication.setOverrideCursor(self.cursor())
        try:
            # a test must not move the error-counter baselines that real runs compare against
            res = run_one(dev, db.thresholds_for(dev), {**db.runtime_options(), "counter_mode": "total", "dry_run": True})
        finally:
            QApplication.restoreOverrideCursor()
        errs = [r for r in res if r.status == "ERROR"]
        if not res:
            QMessageBox.warning(self, "Test", "Connected, but no check results were returned.")
        elif errs:
            QMessageBox.warning(self, "Test", "\n".join(f"{r.check}: {r.message}" for r in errs[:5]))
        else:
            ip = nettools.resolve_host(dev["host"])
            shown = dev["host"] if ip == dev["host"] else f"{dev['host']} ({ip})"
            toast(self, f"Connected to {shown}. {len(res)} check results returned.")


def fields_to_text(raw):
    try:
        data = json.loads(raw) if isinstance(raw, str) and raw else (raw or {})
    except ValueError:
        data = {}
    return "\n".join(f"{k}={v}" for k, v in data.items())


def text_to_fields(text):
    out = {}
    for line in (text or "").splitlines():
        k, sep, v = line.partition("=")
        if sep and k.strip():
            out[k.strip()] = v.strip()
    return out


class BulkEditDialog(QDialog):
    """Change one or more fields on several devices at once. Only ticked rows are applied."""

    def __init__(self, count, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Edit {count} device(s)")
        self.setMinimumWidth(480)
        self.rows = {}
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Save")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        fields = QWidget()
        dialog_body(self, buttons, "Tick what to change; everything else stays as it is.").addWidget(fields)
        form = label_form(fields, top=0)

        def row(key, label, widget):
            box = QCheckBox(label)
            box.setMinimumHeight(32)                         # as high as the box beside it, so their words line up
            widget.setEnabled(False)
            box.toggled.connect(widget.setEnabled)
            self.rows[key] = (box, widget)
            form.addRow(box, widget)
        self.folder = QComboBox()
        self.folder.addItem("(top level)", None)
        for fid, path in sorted(db.folder_paths().items(), key=lambda kv: kv[1].lower()):
            self.folder.addItem(path, fid)
        self.location = QLineEdit()
        self.add_tags, self.remove_tags = QLineEdit(), QLineEdit()
        self.add_tags.setPlaceholderText("tags to add, comma separated")
        self.remove_tags.setPlaceholderText("tags to remove")
        self.profile = QComboBox()
        self.profile.addItem("(none)", None)
        for p in profiles.list_profiles():
            self.profile.addItem(p["name"], p["id"])
        self.jump = QComboBox()
        self.jump.addItem("(connect directly)", "")
        for d in db.list_devices():
            self.jump.addItem(d["name"], d["name"])
        self.enabled = QComboBox()
        self.enabled.addItem("Enabled", True)
        self.enabled.addItem("Disabled", False)
        self.turns_red = red_choices(QComboBox())
        self.vendor_box = QComboBox()
        self.vendor_box.addItem("(leave as is)", None)
        for v in vendors.listed():
            self.vendor_box.addItem(display.vendor_name(v), v)
        row("vendor", "Vendor", self.vendor_box)
        row("folder_id", "Move to folder", self.folder)
        row("location", "Set location", self.location)
        row("add_tags", "Add tags", self.add_tags)
        row("remove_tags", "Remove tags", self.remove_tags)
        row("profile_id", "Credential profile", self.profile)
        row("jump", "Jump host", self.jump)
        row("enabled", "Checks", self.enabled)
        if orgs.list_orgs():
            row("turns_red", RED_LABEL, self.turns_red)

    def operations(self):
        ops = {}
        for key, (box, w) in self.rows.items():
            if not box.isChecked():
                continue
            ops[key] = (w.currentData() if isinstance(w, QComboBox) else w.text().strip())
        return ops
