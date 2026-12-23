"""Settings page: Accounts. Account actions apply at once, and so does sign-in without approval (through its own confirmation);
the idle-lock minutes and the session length follow Save."""
import sys
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QMenu, QMessageBox, QPushButton, QTableWidget,
                               QTableWidgetItem)

from core import audit, datakey, db, helperclient, osstore, passvault, passwords, perms, quiet, roles, session
from ui.directorydlg import service_key
from ui.widgets import CentredCheck, waiting
from ui.identitywizard import IdentityWizard
from ui.kit import CommandBar, Switch, when_empty
from ui.settings_base import Page, note, offer, spin
from ui.setupdlg import RecoveryDialog, _CardDialog
from ui.signinwindow import MISMATCH, error_label, field, primary, say
from ui.testlogindlg import TestLoginDialog
from ui.twofadlg import TwoFactorDialog

OWN_ACCOUNT = "You can't remove the account you're signed in with."
ROLES_NOTE = "Admins can do everything. Tick what Engineers and Techs can do."
TAMPERED = ("The roles were changed outside Toner, so everyone has a Tech's permissions for now. "
            "Sign in with the recovery key, then save the roles to put them right.")
NEW_KEY_ASK = "The old recovery key will stop working. Make a new one?"
REMOVE_DIRECTORY = "Removing this directory signs out its accounts on this copy. Remove {name}?"
KIND_NAMES = {"ad": "Active Directory", "ldap": "LDAP", "oidc": "SSO"}
UNLOCKS = {"chip": "PIN (security chip)", "store": "PIN (protected store)", "pin": "PIN"}
SWITCH = "Let group members sign in without approval"
SWITCH_TIP = "Anyone in a mapped group can sign in on this computer for the first time without an admin."
WARN_TITLE = "Let group members sign in without approval?"
WARN_TEXT = ("Toner's helper service will keep a spare copy of Toner's key on this computer, so anyone in a mapped group can sign "
             "in here for the first time without an admin. Programs running as you can't reach that copy, but an administrator of "
             "this computer can. Installing the helper service needs administrator rights. Turning this off deletes the spare copy.")
WARN_LINUX = "On Linux, the spare copy is protected only by this computer's disk encryption, so use full-disk encryption."
OFF_PORTABLE = "A portable copy can't use this: it has no helper service."
OFF_OTHER_USER = "Toner's helper service on this computer serves another user."
OFF_NOT_RUNNING = "Toner's helper service is installed but not running."
OFF_OUTDATED = "Toner's helper service is out of date. Turn this on again to update it."
OFF_RULES = "Sign-in without approval was turned off because Toner's rules key was replaced. Turn it on again to use it."
INSTALL_FAILED = "Toner's helper service couldn't be installed: {reason}"
OFF_FAILED = ("Toner's helper service couldn't be reached, so its spare copy of Toner's key is still there. Try again when it's "
              "running.")
RESET_NOTE = "Resetting the password also removes this account's security keys."
REMOVE_KEYS = "Remove {name}'s security keys? They will set a new PIN, with an admin's approval, the next time they sign in."
REQUIRE = "Require a security key for every local, AD and LDAP account"
HELPER_NEEDS_REQUIRE_OFF = ('Turn off "Require a security key for every local, AD and LDAP account" first. It can\'t be on while group '
                            'members sign in without approval.')
HELPER_NEEDS_KEYS_GONE = "Remove the security keys from AD and LDAP accounts first. This can't be on while they have keys."
HELPER_NOTES = {"portable": OFF_PORTABLE, "other_user": OFF_OTHER_USER, "not_running": OFF_NOT_RUNNING, "outdated": OFF_OUTDATED,
                "rules_changed": OFF_RULES}


def type_of(a):
    """The Type column: a local account's kind as Part 2 showed it, a directory account's directory."""
    if a["kind"] != "directory":
        return a["kind"].capitalize()
    return KIND_NAMES.get(a.get("directory_kind"), "")


def created(a):
    """The Created column: the stored UTC stamp as the local date and time, to the minute."""
    try:
        return datetime.fromisoformat(str(a["created"])).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return str(a["created"])


def unlocks_with(a):
    return UNLOCKS.get(a.get("slot_kind"), "") if a["kind"] == "directory" else "Password"


def ran(dlg):
    """exec(), then delete the dialog, so nothing typed in it outlives it."""
    result = dlg.exec()
    dlg.deleteLater()
    return result


def confirm(parent, title, text):
    box = QMessageBox(QMessageBox.Icon.Question, title, text, parent=parent)
    go = box.addButton("Remove", QMessageBox.ButtonRole.AcceptRole)
    box.setDefaultButton(box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole))
    box.exec()
    return box.clickedButton() is go


class AccountDialog(_CardDialog):
    """Add an account, or (with `name`) set a new password for that one. Accepting does it."""

    def __init__(self, name=None, parent=None):
        me = session.user()
        mine = bool(name and me and name.casefold() == me.casefold())     # your own reset keeps your keys (datakey.set_password)
        super().__init__("Reset password" if name else "Add account", RESET_NOTE if name and not mine else "", parent)
        self.fixed = name
        self.name = field(self.lay, "Username")
        self.pw = field(self.lay, "Password", secret=True)
        self.confirm = field(self.lay, "Confirm password", secret=True)
        self.role = None
        if not name:
            self.role = field(self.lay, "Role", widget=QComboBox())    # labelled and spaced as the boxes above it
            self.role.addItems(roles.ROLES)
            self.role.setCurrentText("Tech")
        self.error = error_label()
        self.ok = primary("Reset password" if name else "Add account")
        self.lay.addWidget(self.error)
        self.lay.addSpacing(10)
        self.lay.addWidget(self.ok)
        self.ok.clicked.connect(self.accept)
        self.name.returnPressed.connect(self.pw.setFocus)
        self.pw.returnPressed.connect(self.confirm.setFocus)
        self.confirm.returnPressed.connect(self.accept)
        if name:
            self.name.setText(name)
            self.name.setReadOnly(True)
            self.pw.setFocus()
        else:
            self.name.setFocus()

    def accept(self):
        name, pw = self.name.text().strip(), self.pw.text()
        why = ("Enter a username." if not name else passwords.problem(pw, name)) or (MISMATCH if pw != self.confirm.text() else None)
        if not why:
            try:
                if self.fixed:
                    datakey.set_password(name, pw)
                else:
                    datakey.add_local(name, pw, self.role.currentText())
            except (ValueError, datakey.Locked, perms.Denied) as e:    # NameTaken, the rules, "Sign in first.", the role: in their own words
                why = str(e)
        if why:
            say(self.error, why)
            return
        super().accept()

    def done(self, r):
        for box in (self.pw, self.confirm):            # setText, not clear: no password left in a box's undo history
            box.setText("")
        super().done(r)


class RoleDialog(_CardDialog):
    """Pick a role for one account."""

    def __init__(self, current, parent=None):
        super().__init__("Change role", "", parent)
        self.role = field(self.lay, "Role", widget=QComboBox())
        self.role.addItems(roles.ROLES)
        self.role.setCurrentText(current)
        self.lay.addSpacing(10)
        ok = primary("Change role")
        ok.setDefault(True)                              # Enter on the role box presses it
        ok.clicked.connect(self.accept)
        self.lay.addWidget(ok)


class AccountsPage(Page):
    title = "Accounts"
    acts = "Accounts, identities and roles change right away; Signing in waits for Save changes."

    def __init__(self):
        super().__init__()
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Username", "Type", "Created", "Role", "Unlocks with", "Keys"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setMinimumHeight(120)
        self.table.setAccessibleName("Accounts")
        self.add, self.change, self.reset, self.remove, self.recovery, self.remove_keys = (QPushButton(t) for t in
            ("Add account...", "Change role...", "Reset password...", "Remove", "Make a new recovery key...", "Remove keys..."))
        self.add.clicked.connect(self._add)
        self.change.clicked.connect(self._change)
        self.reset.clicked.connect(self._reset)
        self.remove.clicked.connect(self._remove)
        self.recovery.clicked.connect(self._recovery)
        self.remove_keys.clicked.connect(self._remove_keys)
        self.table.itemSelectionChanged.connect(self._selection)
        self._directory_rows = set()
        self._keyed = set()                             # AD and LDAP accounts that have keys: the ones Remove keys... is for
        self.idents = QTableWidget(0, 3)
        self.idents.setHorizontalHeaderLabels(["Name", "Type", "2FA"])
        self.idents.horizontalHeader().setStretchLastSection(True)
        self.idents.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.idents.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.idents.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.idents.setMaximumHeight(130)
        self.idents.setAccessibleName("External Identities")
        self.idents.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.idents.customContextMenuRequested.connect(lambda pos: self._ident_menu(pos).exec(self.idents.viewport().mapToGlobal(pos)))
        self._dirs = None                               # the verified list; None: rules that don't check out, so no changes
        self.add_ident, self.edit_ident, self.remove_ident = (QPushButton(t) for t in ("Add", "Edit...", "Remove"))
        self.add_ident.clicked.connect(self._add_ident)
        self.edit_ident.clicked.connect(self._edit_ident)
        self.remove_ident.clicked.connect(self._remove_ident)
        self.idents.itemSelectionChanged.connect(self._ident_buttons)
        self.banner = note(TAMPERED)
        self.perm_table = QTableWidget(len(perms.PERMISSIONS), 3)           # the permission, then a tick box per role
        self.perm_table.setHorizontalHeaderLabels(["", "Engineer", "Tech"])
        self.perm_table.verticalHeader().setVisible(False)  # the names are a column: their lines and padding are the cells' (a row header's were not)
        for i, (_, label) in enumerate(perms.PERMISSIONS):
            it = QTableWidgetItem(label)
            it.setFlags(Qt.ItemFlag.ItemIsEnabled)
            self.perm_table.setItem(i, 0, it)
        self.perm_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        centred = CentredCheck(self.perm_table)                                   # the boxes centred under Engineer and Tech
        for j in (1, 2):
            self.perm_table.setItemDelegateForColumn(j, centred)
            self.perm_table.horizontalHeaderItem(j).setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.perm_table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)     # its room is kept, so the width is fixed
        self.perm_table.setAccessibleName("Roles")
        self.save_roles = QPushButton("Save roles")
        self.save_roles.clicked.connect(self._save_roles)
        self._shown = {}
        self.idle = offer(spin(1, 240, " minute without use"), (5, 10, 15, 30, 60), lambda n: f"{n} minutes without use")     # (it starts at 1)
        self.idle.valueChanged.connect(lambda n: self.idle.setSuffix(" minute without use" if n == 1 else " minutes without use"))
        self.session = spin(1, 72, "", choices=(8, 12, 24, 72))
        self.helper = Switch(SWITCH)
        self.helper.setProperty("notSetting", True)                     # it acts at once, through its own confirmation
        self.helper.toggled.connect(self._helper_toggled)
        self.helper_note = note("")
        self.require = Switch(REQUIRE)                                  # the signed rules' state, acted on at once like the switch below
        self.require.setProperty("notSetting", True)
        self.require.toggled.connect(self._require_toggled)
        self._helper_state = None
        when_empty(self.idents, "No external identities", "Press Add to let people sign in with AD, LDAP or SSO")
        form = self.form
        form.section("Signing in")
        form.add("Lock after", self.idle)
        form.add("Session length (hours)", self.session)
        form.add("", self.helper, SWITCH_TIP)
        form.addRow(self.helper_note)
        form.add("", self.require)
        form.add("Recovery key", self.recovery, "Signs in when nobody can. The one you have stops working when you make a new one.")
        self.lay.insertWidget(0, self.banner)
        self.lay.removeWidget(form)                                      # (last on the page, under the accounts it is about)
        self.put(CommandBar().add(self.add, self.change, self.reset, self.remove, self.remove_keys, main=True), self.table, title="Accounts")
        self.put(CommandBar().add(self.add_ident, self.edit_ident, self.remove_ident), self.idents, title="External Identities")
        self.put(note(ROLES_NOTE), self.perm_table, CommandBar().add(self.save_roles), title="Roles")
        self.put(form)

    def load(self):
        self.idle.setValue(int(db.get_setting("signin_idle_minutes") or 15))
        self.session.setValue(int(db.get_setting("signin_session_hours") or 12))
        self._load_helper()
        self.refresh()

    def save(self):
        if not perms.is_admin():                        # tampered rules show this page to everyone; only an Admin changes these
            self.load()                                 # ...and the boxes show what is stored, not what was typed
            return
        db.set_setting("signin_session_hours", self.session.value())
        db.set_setting("signin_idle_minutes", self.idle.value())

    def refresh(self):
        self.table.setRowCount(0)
        self._directory_rows, self._keyed = set(), set()
        me = (session.user() or "").casefold()
        for a in (datakey.accounts() if datakey.exists() else []):      # (no keys file: sign-in is not set up yet)
            self.table.insertRow(self.table.rowCount())
            if a.get("directory_kind") in ("ad", "ldap") and a["keys"] and a["name"].casefold() != me:    # your own: "Security keys..."
                self._keyed.add(a["name"])
            keys = "" if a.get("directory_kind") == "oidc" else str(a["keys"])     # an SSO account never has keys: its cell is blank
            for j, v in enumerate((a["name"], type_of(a), created(a), a["role"], unlocks_with(a), keys)):
                self.table.setItem(self.table.rowCount() - 1, j, QTableWidgetItem(v))
            if a["kind"] == "directory":
                self._directory_rows.add(a["name"])
        self._selection()
        doc = roles.verified()                          # only a list whose signature checked out is shown or changed here
        self._dirs = list(doc.get("directories") or []) if doc is not None else None
        self.idents.setRowCount(0)
        for d in self._dirs or []:
            self.idents.insertRow(self.idents.rowCount())
            kind = KIND_NAMES.get(d.get("kind"), "")
            twofa = "N/A" if d.get("kind") == "oidc" else "On" if (d.get("duo") or {}).get("on") else "Off"
            for j, v in enumerate((d.get("name", ""), kind, twofa)):
                self.idents.setItem(self.idents.rowCount() - 1, j, QTableWidgetItem(v))
        self.add_ident.setEnabled(self._dirs is not None)
        self._ident_buttons()
        self.banner.setVisible(roles.state() == "tampered")
        self._shown = {r: roles.stored_permissions(r) for r in ("Engineer", "Tech")}     # as stored, not the Tech fallback
        for i, (key, _) in enumerate(perms.PERMISSIONS):
            for j, r in enumerate(("Engineer", "Tech")):
                it = QTableWidgetItem()
                it.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
                it.setCheckState(Qt.CheckState.Checked if self._shown[r][key] else Qt.CheckState.Unchecked)
                self.perm_table.setItem(i, j + 1, it)
        t = self.perm_table                                             # whole rows only (none cut off at the foot), and no wider than its columns
        t.setWordWrap(False)                                            # a name on one line: every row the same height
        t.resizeColumnsToContents()                                     # the widths every table fits to (ui/tablefit.py), so none is left over
        t.resizeRowsToContents()
        frame, rows = 2 * t.frameWidth(), min(t.rowCount(), 12)
        t.setFixedHeight(sum(t.rowHeight(i) for i in range(rows)) + t.horizontalHeader().sizeHint().height() + frame)
        t.setFixedWidth(t.horizontalHeader().length() + t.verticalScrollBar().sizeHint().width() + frame)

    def _selected(self):
        r = self.table.currentRow()
        return self.table.item(r, 0).text() if r >= 0 and self.table.selectedIndexes() else None

    def _selection(self):
        """A directory account's role comes from its groups and its password from its directory."""
        chosen = self._selected()
        local = chosen is not None and chosen not in self._directory_rows
        self.change.setEnabled(local)
        self.reset.setEnabled(local)
        self.remove.setEnabled(chosen is not None)
        self.remove_keys.setEnabled(chosen in self._keyed)

    def _add(self):
        dlg = AccountDialog(parent=self)
        if ran(dlg):
            audit.log("account added", dlg.name.text().strip())
            self.refresh()

    def _change(self):
        name = self._selected()
        if not name or name in self._directory_rows:
            return
        dlg = RoleDialog(self.table.item(self.table.currentRow(), 3).text(), self)
        if not dlg.exec():
            return
        try:
            roles.set_role(name, dlg.role.currentText())     # roles writes the audit row
        except (ValueError, datakey.Locked, perms.Denied) as e:    # "Toner needs at least one Admin.", "Sign in first.", the role
            QMessageBox.warning(self, self.title, str(e))
        self.refresh()

    def _save_roles(self):
        try:
            for j, r in enumerate(("Engineer", "Tech")):
                now = {k: self.perm_table.item(i, j + 1).checkState() == Qt.CheckState.Checked for i, (k, _) in enumerate(perms.PERMISSIONS)}
                roles.set_permissions(r, {k: v for k, v in now.items() if v != self._shown[r][k]})
        except (ValueError, datakey.Locked, perms.Denied) as e:
            QMessageBox.warning(self, self.title, str(e))
        self.refresh()

    def _reset(self):
        name = self._selected()
        if name and name not in self._directory_rows and ran(AccountDialog(name, self)):
            audit.log("password reset", name)

    def _remove(self):
        name = self._selected()
        if not name:
            return
        me = session.user()
        if me and name.casefold() == me.casefold():
            QMessageBox.warning(self, self.title, OWN_ACCOUNT)
            return
        if not confirm(self, self.title, f"Remove {name}? They won't be able to sign in to this copy of Toner."):
            return
        try:
            datakey.remove(name)                        # a directory account's PIN slot on this computer goes with it
        except (ValueError, datakey.Locked, perms.Denied) as e:        # LastAccount, "Sign in first.", an account the file no longer has
            QMessageBox.warning(self, self.title, str(e))
            self.refresh()
            return
        audit.log("account removed", name)
        self.refresh()

    def _remove_keys(self):
        name = self._selected()
        me = session.user()
        if name not in self._keyed or (me and name.casefold() == me.casefold()):     # your own slot would go, and your unlock with it
            return
        try:
            if not perms.is_admin():                    # datakey.clear_keys checks no permission itself
                raise perms.Denied()
            if not confirm(self, self.title, REMOVE_KEYS.format(name=name)):
                return
            datakey.clear_keys(name)                    # it writes the audit row
        except (ValueError, datakey.Locked, perms.Denied) as e:        # "Sign in first.", an account the file no longer has, the role
            QMessageBox.warning(self, self.title, str(e))
        self.refresh()

    def _recovery(self):
        buttons = QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        if QMessageBox.question(self, self.title, NEW_KEY_ASK, buttons, QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:   # Enter keeps the old key
            return
        try:
            key = datakey.new_recovery()
        except (datakey.Locked, perms.Denied) as e:
            QMessageBox.warning(self, self.title, str(e))
            return
        audit.log("recovery key replaced")
        RecoveryDialog(key, self).exec()

    # ---------------------------------------------------------------- sign-in without approval
    def _load_helper(self):
        """The switch as the helper service has it, for Admins only (enrolling needs the rules key an Admin holds)."""
        admin = perms.is_admin() and roles.holds("rules")
        self.require.setVisible(admin)
        self.require.blockSignals(True)
        self.require.setChecked(roles.require_keys())
        self.require.blockSignals(False)
        self.helper.setVisible(admin)
        self.helper_note.setVisible(False)
        if not admin:
            return
        # shortcut: asks the helper on the window's thread (a local pipe, or `sc query` when absent); a Job if it ever shows
        st = self._helper_state = helperclient.state(datakey.path())
        text = HELPER_NOTES.get(st)
        if db.get_setting("helper_off_notice"):         # turned off by a new rules key since: said once
            db.set_setting("helper_off_notice", False)
            text = OFF_RULES
        self.helper.blockSignals(True)
        self.helper.setChecked(st == "on")
        self.helper.blockSignals(False)
        self.helper.setEnabled(st not in ("portable", "other_user", "not_running"))
        self.helper_note.setText(text or "")
        self.helper_note.setVisible(bool(text))

    def _helper_toggled(self, on):
        """Ticked: the warning, then the helper installed when it isn't there or is out of date, then enrolled. Unticked: the
        spare copy forgotten. Both at once, not at Save."""
        try:
            if on and (why := self._helper_refused()):  # before the warning, and before anything is installed or enrolled
                QMessageBox.warning(self, self.title, why)
            elif on and self._helper_warned():
                with waiting():
                    if self._helper_state in ("absent", "outdated"):
                        # shortcut: the window waits while the administrator prompt is up (up to 2 minutes); a Job if it matters
                        helperclient.install_elevated()
                    helperclient.enroll()
                audit.log("sign-in without approval turned on", f"by {audit.actor()}")
            elif not on:
                try:
                    with waiting():
                        helperclient.forget()
                except helperclient.NotRunning:
                    QMessageBox.warning(self, self.title, OFF_FAILED)
                    return
                audit.log("sign-in without approval turned off", f"by {audit.actor()}")
        except helperclient.InstallFailed as e:
            QMessageBox.warning(self, self.title, INSTALL_FAILED.format(reason=e.reason))
        except (helperclient.NotRunning, helperclient.HelperError):
            quiet.ignored()                             # the switch shows what the helper has now, and its note why
        finally:
            self._load_helper()                         # (whatever happened: the switch shows the helper's state)

    def _helper_refused(self):
        if roles.require_keys():
            return HELPER_NEEDS_REQUIRE_OFF
        return HELPER_NEEDS_KEYS_GONE if any(a.get("directory_kind") in ("ad", "ldap") and a["keys"] for a in datakey.accounts()) else None

    def _require_toggled(self, on):
        """At once, as the switch below: the rules say, and the switch is put back to what they say after a refusal."""
        try:
            with waiting():
                roles.set_require_keys(on)              # shortcut: up to 20 s on the window's thread (it asks the service manager), as the helper calls here; a Job if it matters
        except (ValueError, datakey.Locked, perms.Denied) as e:        # the helper switch is on, "Sign in first.", the role
            QMessageBox.warning(self, self.title, str(e))
        finally:
            self._load_helper()

    def _helper_warned(self):
        text = WARN_TEXT + (" " + WARN_LINUX if sys.platform.startswith("linux") else "")     # (Windows: sealed by the chip)
        box = QMessageBox(QMessageBox.Icon.Warning, WARN_TITLE, text, parent=self)
        go = box.addButton("Turn on", QMessageBox.ButtonRole.AcceptRole)
        box.setDefaultButton(box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole))
        box.exec()
        return box.clickedButton() is go

    # ---------------------------------------------------------------- directories
    def _dir(self):
        r = self.idents.currentRow()
        return self._dirs[r] if self._dirs and 0 <= r < len(self._dirs) and self.idents.selectedIndexes() else None

    def _ident_buttons(self):
        on = self._dir() is not None
        self.edit_ident.setEnabled(on)
        self.remove_ident.setEnabled(on)

    def _ident_menu(self, pos):
        """The right-click menu, not shown."""
        row = self.idents.rowAt(pos.y()) if pos is not None else -1
        if row >= 0:
            self.idents.selectRow(row)
        elif pos is not None:                           # empty space: the items act on nothing
            self.idents.clearSelection()
        m = QMenu(self.idents)
        self.test_login, self.set_up_2fa = (m.addAction(t) for t in ("Test login...", "Set up 2FA..."))
        self.test_login.setEnabled(self._dir() is not None)
        self.test_login.triggered.connect(self._test_login)
        self.set_up_2fa.setEnabled(self._dir() is not None)
        self.set_up_2fa.setVisible((self._dir() or {}).get("kind") != "oidc")      # the provider does its own 2FA
        self.set_up_2fa.triggered.connect(self._set_up_2fa)
        m.addAction("Edit...", self._edit_ident).setEnabled(self.edit_ident.isEnabled())
        m.addAction("Remove", self._remove_ident).setEnabled(self.remove_ident.isEnabled())
        return m

    def _add_ident(self):
        if self._dirs is not None and ran(IdentityWizard(self._dirs, None, self)):
            self.refresh()

    def _edit_ident(self):
        d = self._dir()
        if d is not None and ran(IdentityWizard(self._dirs, d, self)):
            self.refresh()

    def _test_login(self):
        d = self._dir()
        if d is not None:
            ran(TestLoginDialog(d, self))

    def _set_up_2fa(self):
        d = self._dir()
        if d is not None and ran(TwoFactorDialog(self._dirs, d, self)):
            self.refresh()

    def _remove_ident(self):
        d = self._dir()
        if d is None or not confirm(self, self.title, REMOVE_DIRECTORY.format(name=d.get("name", ""))):
            return
        try:
            roles.set_directories([x for x in self._dirs if x is not d])     # (none re-hashed) its accounts and PIN slots go too
        except (ValueError, datakey.Locked, perms.Denied) as e:            # "Toner needs at least one Admin.", "Sign in first."
            QMessageBox.warning(self, self.title, str(e))
            self.refresh()
            return
        for forget in (lambda: passvault.remove(service_key(d["id"])), lambda: osstore.delete("duo:" + d["id"]),
                       lambda: osstore.delete("oidc:" + d["id"])):
            try:
                forget()
            except Exception:                           # a locked vault or no protected store: nothing of it can be used now
                quiet.ignored()
        self.refresh()
