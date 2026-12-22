# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# FortiGate: making a REST API token with an administrator's SSH sign-in, against a simulated FortiGate over real SSH.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import logging, os, re, socket, sys, threading, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "fortikey%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingfk%d" % int(time.time()))
from core import db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
import paramiko
logging.getLogger("paramiko").setLevel(logging.CRITICAL)
from core import fortikey
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

HOSTKEY = paramiko.RSAKey.generate(2048)
# netmiko signs in to a FortiGate with diffie-hellman-group-exchange only, which a server offers once it has primes: RFC 3526's 2048-bit one
from paramiko.kex_group14 import KexGroup14SHA256
from paramiko.primes import ModulusPack
paramiko.Transport._modulus_pack = ModulusPack(); paramiko.Transport._modulus_pack.pack = {2048: [(KexGroup14SHA256.G, KexGroup14SHA256.P)]}
KEY = "0f1HxGHh9r9p74k7qgfHNH40p51bjs"

class Auth(paramiko.ServerInterface):
    def get_allowed_auths(self, u): return "password"
    def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL if (u, p) == ("admin", "right-pw") else paramiko.AUTH_FAILED
    def check_channel_request(self, kind, chanid): return paramiko.OPEN_SUCCEEDED
    def check_channel_pty_request(self, *a): return True
    def check_channel_shell_request(self, channel): return True

class FortiGate:
    """The parts of the FortiOS command line this needs: config / edit / set / end / abort / delete on api-user, `config global` when it
    has VDOMs, and `execute api-user generate-key`. An entry is kept only at `end`, as on the real one."""
    def __init__(self, vdoms=False, users=(), super_admin=True, readonly_profile=True, vdom_ok=True, makes_key=True, deletes=True, hangs=""):
        self.vdoms, self.super_admin, self.readonly_profile, self.vdom_ok = vdoms, super_admin, readonly_profile, vdom_ok
        self.makes_key, self.deletes, self.hangs = makes_key, deletes, hangs
        self.users = {u: {"accprofile": "old"} for u in users}
        self.keyed, self.lines = [], []
        self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0)); self.sock.listen(8); self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()
    def _loop(self):
        while True:
            try: c, _ = self.sock.accept()
            except OSError: return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()
    def _serve(self, c):
        try:
            t = paramiko.Transport(c); t.add_server_key(HOSTKEY); t.start_server(server=Auth())
            ch = t.accept(10)
            if ch is None: return
            self.where, self.entry, self.draft = [], None, None
            ch.send(self.prompt()); buf = b""
            while True:
                d = ch.recv(1024)
                if not d: return
                for b in d:
                    if b not in (13, 10): buf += bytes([b]); ch.send(bytes([b])); continue
                    line = buf.decode().strip(); buf = b""; ch.send("\r\n")
                    if line == "exit" and not self.where: ch.close(); return
                    if line:
                        self.lines.append(line)
                        if self.hangs and line.startswith(self.hangs): continue
                        ch.send(self.answer(line))
                    ch.send(self.prompt())
        except (OSError, EOFError, paramiko.SSHException):
            pass
    def prompt(self):
        at = self.entry or (self.where[-1] if self.where else "")
        return f"FGT-60F ({at}) # " if at else "FGT-60F # "
    def answer(self, line):
        fail = "\r\nCommand fail. Return code {}\r\n"
        if line.startswith("get system status"):
            return ("Virtual domain configuration: multiple\r\n" if self.vdoms else "Virtual domain configuration: disable\r\n") if "Virtual" in line else "Version: FortiGate-60F v7.4.3,build2573,240201 (GA.F)\r\n"
        if self.vdoms and line == "config global" and not self.where: self.where.append("global"); return "\r\n"
        reach = not self.vdoms or "global" in self.where
        if line.startswith("show system api-user") and reach: return "".join(f'    edit "{u}"\r\n' for u in self.users)
        if line == "config system api-user" and reach:
            if not self.super_admin: return "\r\ncommand parse error before 'api-user'" + fail.format(-61)
            self.where.append("api-user"); return "\r\n"
        if self.where[-1:] == ["api-user"]:
            m = re.fullmatch(r'(edit|delete) "([\w-]+)"', line)
            if m and m[1] == "edit": self.entry = m[2]; self.draft = dict(self.users.get(m[2], {})); return "" if m[2] in self.users else f"new entry '{m[2]}' added\r\n"
            if m:
                if self.deletes: self.users.pop(m[2], None); return ""
                return fail.format(-23)
            m = re.fullmatch(r'set (accprofile|vdom) "([\w-]+)"', line)
            if m and self.entry:
                if m[1] == "accprofile" and not self.readonly_profile: return "\r\nentry not found in datasource\r\n\r\nvalue parse error before 'super_admin_readonly'" + fail.format(-3)
                if m[1] == "vdom" and not self.vdom_ok: return "\r\ncommand parse error before 'vdom'" + fail.format(-61)
                self.draft[m[1]] = m[2]; return ""
            if line in ("end", "abort"):
                if line == "end" and self.entry: self.users[self.entry] = self.draft
                self.entry = None; self.where.pop(); return "\r\n"
        m = re.fullmatch(r"execute api-user generate-key ([\w-]+)", line)
        if m and reach and m[1] in self.users and self.makes_key:
            self.keyed.append(m[1])
            return f"\r\nNew API key: {KEY}\r\n\r\nNOTE: The bearer of this API key will be granted all access privileges assigned to the api-user {m[1]}.\r\n\r\n"
        return "\r\nUnknown action 0\r\n" + fail.format(-1)
    def dev(self, **more):
        db.set_setting("default_ssh_port", str(self.port))
        return {"name": "fw-1", "host": "127.0.0.1", "port": 8443, "vendor": "fortinet", "verify_ssl": 1, **more}

def make(fw, user="admin", pw="right-pw"):
    try: return (*fortikey.create_token(fw.dev(), user, pw), "")
    except ValueError as e: return "", "", str(e)
READONLY = {"accprofile": "super_admin_readonly", "vdom": "root"}

print("== making the token")
fw = FortiGate(); token, note, err = make(fw)
check("a good sign-in over SSH returns the new API key", (token, note, err) == (KEY, "", ""), (token, note, err, fw.lines))
check("it belongs to an API administrator called toner with Fortinet's read-only profile", fw.users == {"toner": READONLY}, fw.users)
check("nothing else on the firewall is configured", [l for l in fw.lines if l.startswith("config")] == ["config system api-user"], fw.lines)
check("the password is never typed on the command line", not any("right-pw" in l for l in fw.lines))
fw = FortiGate(users=("toner", "backup")); token, note, err = make(fw)
new = [u for u in fw.users if u not in ("toner", "backup")]
check("an API administrator called toner is left alone, with its key: another name is used", token == KEY and len(new) == 1 and new[0].startswith("toner-") and fw.users["toner"] == {"accprofile": "old"} and fw.keyed == new, (fw.users, fw.keyed, err))
check("... and the note names both", new and new[0] in note and "'toner'" in note, note)
fw = FortiGate(vdoms=True); token, note, err = make(fw)
check("a firewall with VDOMs: made in config global", token == KEY and fw.users == {"toner": READONLY} and "config global" in fw.lines, (err, fw.lines))
fw = FortiGate(vdom_ok=False); token, note, err = make(fw)
check("a FortiOS that does not take 'set vdom' still makes the token", token == KEY and fw.users == {"toner": {"accprofile": "super_admin_readonly"}}, (err, fw.lines))

print("== when it does not work")
fw = FortiGate(); _t, _n, err = make(fw, pw="wrong-pw")
check("a wrong password is said so, and two-factor sign-in is explained", "refused that user name or password" in err and "two-factor" in err and "wrong-pw" not in err, err)
fw = FortiGate(); _t, _n, err = make(fw, user=" ", pw="")
check("nothing entered is caught before anything is sent", "Enter the administrator" in err and not fw.lines, err)
fw = FortiGate(super_admin=False); _t, _n, err = make(fw)
check("an administrator without the super_admin profile is told which one is needed", "super_admin" in err and not fw.users, (err, fw.lines))
fw = FortiGate(readonly_profile=False); _t, _n, err = make(fw)
check("no read-only profile: nothing is made, never a token that can change things", "super_admin_readonly" in err and not fw.users and not fw.keyed and "abort" in fw.lines, (err, fw.users))
fw = FortiGate(makes_key=False); _t, _n, err = make(fw)
check("no key given: the API administrator just made is taken away again", "did not give a key" in err and not fw.users and "still there" not in err, (err, fw.users))
fw = FortiGate(makes_key=False, deletes=False); _t, _n, err = make(fw)
check("... and when it can't be, the message says it is still there", "still there" in err and "toner" in err, err)
fortikey.READ_TIMEOUT, was = 2, fortikey.READ_TIMEOUT
fw = FortiGate(hangs="config system api-user"); _t, _n, err = make(fw)
check("a firewall that stops answering is explained", "stopped answering" in err, err)
fortikey.READ_TIMEOUT = was
fw = FortiGate(); s = socket.socket(); s.bind(("127.0.0.1", 0)); fw.port = s.getsockname()[1]; s.close(); _t, _n, err = make(fw)      # a port nothing listens on
check("a closed port is explained, with the SSH port it tried", "Could not reach the firewall" in err and str(fw.port) in err and "SSH" in err, err)
primes, paramiko.Transport._modulus_pack = paramiko.Transport._modulus_pack, None
fw = FortiGate(); _t, _n, err = make(fw); paramiko.Transport._modulus_pack = primes
check("an SSH connection the two can't agree on isn't called unreachable", "answered" in err and "could not be set up" in err and "Could not reach" not in err, err)
fw = FortiGate(); HOSTKEY = paramiko.RSAKey.generate(2048)
db.set_setting("hostkey_mode", "Reject unknown hosts"); _t, _n, err = make(fw)
check("a host key Toner doesn't know, when Settings rejects those, is explained and nothing is sent", "host key" in err and not fw.lines, err)
db.set_setting("hostkey_mode", "Trust on first use")

print("== the windows")
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox
app = QApplication([])
import app as A
A.apply_look(app)
import ui.inventory as I
from ui import keydialog
dlg = keydialog.KeyDialog(FortiGate().dev(username="netadmin"), "fortinet")
said = dlg.findChildren(QLabel)[0].text()
check("the window says what it will make, over SSH, and with which profile", "SSH" in said and "'toner'" in said and "super_admin_readonly" in said, said)
check("... and that the token works from any address until Trusted Hosts are set", "Trusted Hosts" in said, said)
check("its button says it creates something", dlg.buttons.button(dlg.buttons.StandardButton.Ok).text() == "Create token")
check("the device's SSH user name is filled in", dlg.user.text() == "netadmin")
dlg.user.setText("admin"); dlg.password.setText("right-pw"); dlg.accept()
check("a good sign-in gives the key, and the password is cleared", dlg.key == KEY and dlg.result() == 1 and dlg.password.text() == "", dlg.status.text())
d = I.DeviceDialog(); d.show(); app.processEvents()
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
d.vendor.setCurrentIndex(d.vendor.findData("fortinet")); app.processEvents(); d.tabs.setCurrentWidget(d.page_access)
check("a FortiGate has the button on its Access tab", d.get_key.isVisibleTo(d.page_access) and d.get_key.text() == "Create API token on the firewall...", d.get_key.text())
d.name.setText("fw-1"); d.host.setText("10.0.0.1"); d.username.setText("netadmin")
keydialog.KeyDialog.exec = lambda self: setattr(self, "key", KEY) or 1
d.get_key.click()
check("the key lands in the API token box", d.secret.text() == KEY)
d.reject()

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
