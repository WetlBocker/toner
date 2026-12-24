"""Get an API key or token from the device itself with an administrator's sign-in, instead of making it in a browser (Palo Alto, Proxmox, FortiGate)."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QApplication, QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit, QMessageBox, QVBoxLayout)

from core import fortikey, panos, perms, pvekey
from ui import status as st


def _palo(dev, user, password):
    return panos.keygen(dev, user, password), ""


# changes: making the key adds something to the device, so the role needs "push"
KEYS = {
    "paloalto": dict(button="Get API key from the firewall...", title="Get an API key from the firewall", what="the firewall", secret="API key", user_hint="admin",
                     intro="The user name and password are sent once, over HTTPS, and are not kept: only the key is, in the API key box, and it is saved "
                           "with the device. The administrator needs permission to use the XML API (Device > Admin Roles).",
                     fetch=_palo),
    "proxmox": dict(button="Get API token from Proxmox...", title="Get an API token from Proxmox", what="Proxmox", secret="API token", user_hint="root@pam",
                    intro="The user name (with its realm) and password are sent once, over HTTPS, and are not kept. Toner makes a token called 'toner' and "
                          "gives it the read-only PVEAuditor role, so it can read what Toner checks and change nothing. The token goes in the API token "
                          "box and is saved with the device. An account with two-factor sign-in cannot be used.",
                    changes=True, fetch=pvekey.create_token),
    "fortinet": dict(button="Create API token on the firewall...", title="Create an API token on the firewall", what="the firewall", secret="API token", user_hint="admin",
                     intro="The user name and password are sent only to the firewall, over SSH, and are not kept. The administrator needs the super_admin profile."
                           "<br><br>Toner adds a REST API administrator called 'toner' to the firewall, with Fortinet's read-only profile "
                           "(super_admin_readonly), so its token can read what Toner checks and change nothing. If the firewall doesn't take that profile, "
                           "Toner adds a read-only one of its own, 'toner_readonly'. If there already is a 'toner', Toner asks whether to replace it. The token goes "
                           "in the API token box and is saved with the device.<br><br>The token works from any address that reaches the firewall's "
                           "management interface. To limit it, set Trusted Hosts for 'toner' in System > Administrators.", ok="Create token",
                     changes=True, fetch=fortikey.create_token),
}


class KeyDialog(QDialog):
    def __init__(self, dev, kind="paloalto", parent=None):
        super().__init__(parent)
        self.dev, self.spec = dev, KEYS[kind]
        self.key = self.note = ""
        self.setWindowTitle(self.spec["title"])
        self.setMinimumWidth(480)
        self.user, self.password = QLineEdit(), QLineEdit()
        self.user.setPlaceholderText(self.spec["user_hint"])
        if kind == "fortinet":
            self.user.setText(dev.get("username") or "")         # its SSH login, when one is entered
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setStyleSheet(f"color: {st.ink('FAIL')};")
        intro = QLabel(f"Toner asks {self.spec['what']} at <b>{dev.get('host', '')}</b> for a key with an administrator's sign-in. " + self.spec["intro"])
        intro.setWordWrap(True)
        form = QFormLayout()
        form.addRow("User name", self.user)
        form.addRow("Password", self.password)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        self.buttons.button(QDialogButtonBox.StandardButton.Ok).setText(self.spec.get("ok", "Get key"))
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(intro)
        lay.addLayout(form)
        lay.addWidget(self.status)
        lay.addWidget(self.buttons)

    def _fit(self):
        """At least as tall as its words need at this width: Qt keeps a dialog's height when a message comes in, and took the room from the text above."""
        self.setMinimumHeight(max(0, self.layout().totalHeightForWidth(self.width())))

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._fit()

    def _say(self, text):
        self.status.setText(text)
        self.layout().activate()
        self._fit()

    def _replace(self, found):
        """An account of Toner's is already on the firewall: True to replace it, False to keep it and add another, None to do nothing."""
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle(self.windowTitle())
        if found.unfinished:
            box.setText("The firewall still holds an unfinished 'toner' account, from an earlier try or from someone who is adding it right now.")
            box.setInformativeText("Replace throws it away and makes a new one. Keep and add another gives the new account a longer name, with the date and time.")
        else:
            names = ", ".join(f"'{x}'" for x in found.names)
            if len(found.names) == 1:
                box.setText(f"The firewall already has an account for Toner: {names}.")
                ends = "removes it from the firewall and makes a new 'toner'. Its token then stops working wherever it is used, such as in Toner on another computer."
            else:
                box.setText(f"The firewall already has accounts for Toner: {names}.")
                ends = "removes them all from the firewall and makes a new 'toner'. Their tokens then stop working wherever they are used, such as in Toner on another computer."
            box.setInformativeText(f"Replace {ends} Keep and add another leaves what is there.")
        swap = box.addButton("Replace", QMessageBox.ButtonRole.DestructiveRole)
        keep = box.addButton("Keep and add another", QMessageBox.ButtonRole.ActionRole)
        cancel = box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(cancel)
        box.setEscapeButton(cancel)
        box.exec()
        return {swap: True, keep: False}.get(box.clickedButton())

    def accept(self, replace=None):
        """`replace` is the person's answer about an account that is already there; they are asked when there is one."""
        self._say("")
        found = None
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            self.key, self.note = self.spec["fetch"](self.dev, self.user.text(), self.password.text(), **({} if replace is None else {"replace": replace}))
        except fortikey.Existing as e:
            found = e
        except (ValueError, perms.Denied) as e:
            self._say(str(e))
            return                                   # stay open: a wrong password can be typed again
        except Exception as e:
            self._say(f"Could not get a key: {e}")
            return
        finally:
            QApplication.restoreOverrideCursor()
        if found:
            replace = self._replace(found)
            if replace is None:
                self._say("Nothing was changed on the firewall.")
            else:
                self.accept(replace)
            return
        self.password.clear()
        super().accept()
