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
    """The parts of the FortiOS command line this needs: config / edit / set / end / abort / delete on api-user and accprofile, `config global`
    when it has VDOMs, and `execute api-user generate-key`. An entry is kept only at `end`, as on the real one."""
    def __init__(self, vdoms=False, users=(), super_admin=True, readonly_profile=True, vdom_ok=True, makes_key=True, deletes=True, hangs="",
                 profiles=None, lacks=(), edits=True, keeps=None, asks=None, wraps=0, temps=(), again=(), knows="right-pw", slow=0):
        # again: the (table, line) it asks the administrator's password for, not shown as it is typed; knows: the one it takes; slow: how long it thinks
        self.again, self.knows, self.slow, self.typed = again, knows, slow, []
        # asks: {(table, line): a question it puts before doing that}; wraps: the screen's width, 0 for none; temps: entries another session left unfinished
        self.asks, self.wraps, self.temps = asks or {}, wraps, set(temps)
        self.profiles, self.lacks, self.edits, self.keeps = {"prof_admin": {"sysgrp": "read-write"}, **(profiles or {})}, lacks, edits, keeps or {}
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
            self.where, self.entry, self.draft, waits, secret = [], None, None, "", ""
            ch.send(self.prompt()); buf = b""
            while True:
                d = ch.recv(1024)
                if not d: return
                for b in d:
                    if waits:                                       # one key answers a question, with no Enter
                        if b in b"yn": ch.send(bytes([b]) + b"\r\n" + (self.answer(waits) if b == 121 else self.answer("abort")).encode() + self.prompt().encode()); waits = ""
                        continue
                    if secret and b == 3: secret = ""
                    if secret:
                        if b not in (13, 10): buf += bytes([b]); continue
                        self.typed.append(buf.decode()); buf = b""; ch.send("\r\n"); time.sleep(self.slow)
                        ch.send(self.answer(secret) if self.typed[-1] == self.knows else "Incorrect password.\r\nPlease enter current administrator password:")
                        if self.typed[-1] == self.knows: secret = ""; ch.send(self.prompt())
                        continue
                    if b == 3: buf = b""; ch.send("\r\n" + self.prompt()); continue
                    if b not in (13, 10):
                        buf += bytes([b]); ch.send(bytes([b]))
                        if self.wraps and (len(self.prompt()) + len(buf)) % self.wraps == 0: ch.send(" \r")
                        continue
                    line = buf.decode().strip(); buf = b""; ch.send("\r\n")
                    if line == "exit" and not self.where: ch.close(); return
                    if line:
                        self.lines.append(line)
                        if self.hangs and line.startswith(self.hangs): ch.send("Working on it"); continue
                        if (self.where[-1:] + [line])[-2:] in [list(k) for k in self.again]: secret = line; ch.send("Please enter current administrator password:"); continue
                        waits = line if (self.where[-1:] + [line])[-2:] in [list(k) for k in self.asks] else ""
                        if waits: ch.send("\r\n" + self.asks[(self.where[-1], line)]); continue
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
        if line == "show system accprofile | grep edit" and reach: return "".join(f'    edit "{u}"\r\n' for u in self.profiles)
        m = re.fullmatch(r'show system accprofile "([\w-]+)" \| grep set', line)
        if m and reach: return "".join(f"        set {k} {v}\r\n" for k, v in self.profiles[m[1]].items())
        if line == "config system accprofile" and reach: self.where.append("accprofile"); return "\r\n"
        if self.where[-1:] == ["accprofile"]:
            m = re.fullmatch(r'(edit|delete) "([\w-]+)"', line)
            if m and m[1] == "delete": self.profiles.pop(m[2], None); return ""
            if m and ("accprofile", m[2]) in self.temps: return self.unfinished("system.accprofile", m[2])
            if m: self.temps.add(("accprofile", m[2]))
            if m: self.entry = m[2]; self.draft = dict(self.profiles.get(m[2], {})); return f"new entry '{m[2]}' added\r\n"
            m = re.fullmatch(r'set ([\w-]+) (read|global|"[^"]+")', line)
            if m and self.entry:
                if m[1] in self.lacks: return f"\r\ncommand parse error before '{m[1]}'" + fail.format(-61)
                self.draft[m[1]] = self.keeps.get(m[1], m[2]); return ""
            if line in ("end", "abort"):
                if line == "end" and self.entry: self.profiles[self.entry] = self.draft
                self.temps.discard(("accprofile", self.entry))
                self.entry = None; self.where.pop(); return "\r\n"
        if line == "config system api-user" and reach:
            if not self.super_admin: return "\r\ncommand parse error before 'api-user'" + fail.format(-61)
            self.where.append("api-user"); return "\r\n"
        if self.where[-1:] == ["api-user"]:
            m = re.fullmatch(r'(edit|delete) "([\w-]+)"', line)
            if m and m[1] == "edit" and not self.edits: return "\r\nMaximum number of entries has been reached." + fail.format(-4)
            if m and m[1] == "edit" and ("api-user", m[2]) in self.temps: return self.unfinished("system.api-user", m[2])
            if m and m[1] == "edit": self.temps.add(("api-user", m[2])); self.entry = m[2]; self.draft = dict(self.users.get(m[2], {})); return "" if m[2] in self.users else f"new entry '{m[2]}' added\r\n"
            if m:
                if self.deletes: self.users.pop(m[2], None); return ""
                return fail.format(-23)
            m = re.fullmatch(r'set (accprofile|vdom) "([\w-]+)"', line)
            if m and self.entry:
                if m[1] == "accprofile" and m[2] not in self.profiles and not (m[2] == "super_admin_readonly" and self.readonly_profile): return f"\r\nentry not found in datasource\r\n\r\nvalue parse error before '{m[2]}'" + fail.format(-3)
                if m[1] == "vdom" and not self.vdom_ok: return "\r\ncommand parse error before 'vdom'" + fail.format(-61)
                self.draft[m[1]] = m[2]; return ""
            if line in ("end", "abort"):
                if line == "end" and self.entry: self.users[self.entry] = self.draft
                self.temps.discard(("api-user", self.entry))
                self.entry = None; self.where.pop(); return "\r\n"
        m = re.fullmatch(r"diagnose sys cmdb force-delete-temp system.api-user ([\w-]+)", line)
        if m and reach and self.where in ([], ["global"]): self.temps.discard(("api-user", m[1])); return "\r\n"
        m = re.fullmatch(r"execute api-user generate-key ([\w-]+)", line)
        if m and reach and m[1] in self.users and self.makes_key:
            self.keyed.append(m[1])
            return f"\r\nNew API key: {KEY}\r\n\r\nNOTE: The bearer of this API key will be granted all access privileges assigned to the api-user {m[1]}.\r\n\r\n"
        return "\r\nUnknown action 0\r\n" + fail.format(-1)
    def unfinished(self, table, name):                              # as a FortiGate said it on 24 December 2026
        return (f"\r\nA temporary entry with the same name already exists.\r\nIf no user is currently editing it, delete it using 'diagnose sys cmdb force-delete-temp {table} {name}' "
                "and then recreate it.\r\nInvalid table entry\r\n\r\nCommand fail. Return code -5\r\n")
    def dev(self, **more):
        db.set_setting("default_ssh_port", str(self.port))
        return {"name": "fw-1", "host": "127.0.0.1", "port": 8443, "vendor": "fortinet", "verify_ssl": 1, **more}

def make(fw, user="admin", pw="right-pw", replace=False):
    try: return (*fortikey.create_token(fw.dev(), user, pw, replace), "")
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
def existing(fw, **kw):
    try: fortikey.create_token(fw.dev(), "admin", "right-pw", **kw)
    except fortikey.Existing as e: return e.names, e.unfinished
OLD = "toner-20261224-163348"
fw = FortiGate(users=("toner", "backup", "toner-lab", OLD)); got = existing(fw)
check("without an answer about an existing one, nothing is changed: it says which there are, and only those Toner makes", got == (["toner", OLD], False) and not any(l.startswith(("config", "exec")) for l in fw.lines), (got, fw.lines))
fw = FortiGate(users=("toner", "backup", "toner-lab", OLD), again=[("api-user", "end")]); token, note, err = make(fw, replace=True)
check("replaced: the old ones are removed, the new one is called toner, and no other is touched", token == KEY and fw.users == {"toner": READONLY, "backup": {"accprofile": "old"}, "toner-lab": {"accprofile": "old"}} and fw.keyed == ["toner"], (err, fw.users, fw.lines))
check("... the one with the longer name only once the new token is there", fw.lines.index(f'delete "{OLD}"') > fw.lines.index("execute api-user generate-key toner") > fw.lines.index('delete "toner"'), fw.lines)
check("... and the note says so", "Removed" in note and "'toner'" in note and OLD in note, note)
fw = FortiGate(users=("toner",), asks={("api-user", 'delete "toner"'): "This will delete the entry.\r\nDo you want to continue? (y/n)"}); token, note, err = make(fw, replace=True)
check("the firewall asking whether to delete it gets yes, as the person has said so", token == KEY and fw.users == {"toner": READONLY}, (err, fw.users))
fw = FortiGate(users=("toner",), deletes=False); token, note, err = make(fw, replace=True)
check("one that can't be removed: nothing is changed", not token and fw.users == {"toner": {"accprofile": "old"}} and "no new one was made" in err, (err, fw.users))
fw = FortiGate(users=("toner",), makes_key=False); token, note, err = make(fw, replace=True)
check("no new token after the old one is gone: the message says the old one no longer works", not token and not fw.users and "no longer works" in err, (err, fw.users))
fw = FortiGate(temps=[("api-user", "toner")]); got = existing(fw)
check("an unfinished one is asked about too, and nothing is left behind", got == ([], True) and not fw.users and fw.temps == {("api-user", "toner")}, (got, fw.users, fw.temps))
fw = FortiGate(temps=[("api-user", "toner")], vdoms=True); token, note, err = make(fw, replace=True)
check("... replaced: it is discarded and the new one is called toner", token == KEY and fw.users == {"toner": READONLY} and not fw.temps, (err, fw.users, fw.temps, fw.lines))
fw = FortiGate(vdoms=True); token, note, err = make(fw)
check("a firewall with VDOMs: made in config global", token == KEY and fw.users == {"toner": READONLY} and "config global" in fw.lines, (err, fw.lines))
fw = FortiGate(vdom_ok=False); token, note, err = make(fw)
check("a FortiOS that does not take 'set vdom' still makes the token", token == KEY and fw.users == {"toner": {"accprofile": "super_admin_readonly"}}, (err, fw.lines))

print("== a firewall that refuses Fortinet's read-only profile")
GROUPS = {"secfabgrp", "ftviewgrp", "authgrp", "sysgrp", "netgrp", "loggrp", "fwgrp", "vpngrp", "utmgrp", "wanoptgrp", "wifi"}
OWN = {"accprofile": "toner_readonly", "vdom": "root"}
fw = FortiGate(readonly_profile=False); token, note, err = make(fw)
mine = fw.profiles.get("toner_readonly", {})
check("Toner makes a profile of its own and the token has it", token == KEY and fw.users == {"toner": OWN}, (err, fw.users, fw.lines))
check("... which reads every part and changes none", {k: v for k, v in mine.items() if k != "comments"} == dict.fromkeys(GROUPS, "read"), mine)
check("... and the note says so", "super_admin_readonly" in note and "'toner_readonly'" in note and "change nothing" in note, note)
check("no other profile is touched", set(fw.profiles) == {"prof_admin", "toner_readonly"} and fw.profiles["prof_admin"] == {"sysgrp": "read-write"}, fw.profiles)
fw = FortiGate(readonly_profile=False, vdoms=True); token, note, err = make(fw)
check("with VDOMs it covers all of them", token == KEY and fw.profiles["toner_readonly"].get("scope") == "global", (err, fw.profiles))
fw = FortiGate(readonly_profile=False, lacks=("wanoptgrp",)); token, note, err = make(fw)
check("a model without one of the parts still gets it", token == KEY and "wanoptgrp" not in fw.profiles["toner_readonly"], (err, fw.profiles))
READS = dict.fromkeys(GROUPS, "read")
fw = FortiGate(readonly_profile=False, profiles={"toner_readonly": READS}); token, note, err = make(fw)
check("the one made last time is used again", token == KEY and fw.users["toner"] == OWN and "config system accprofile" not in fw.lines, (err, fw.lines))
fw = FortiGate(readonly_profile=False, profiles={"toner_readonly": {**READS, "fwgrp": "read-write"}}); token, note, err = make(fw)
used = fw.users.get("toner", {}).get("accprofile", "")
check("... but not when someone has since let it change things: that one is left as it is, and a new one made", token == KEY and used.startswith("toner_readonly-") and "read-write" not in fw.profiles[used].values()
      and fw.profiles["toner_readonly"]["fwgrp"] == "read-write" and used in note, (err, fw.users, fw.profiles))
fw = FortiGate(readonly_profile=False, keeps={"fwgrp": "read-write"}); token, note, err = make(fw)
check("a profile that doesn't read back as read-only is taken away, and no token is made", not token and not fw.users and "toner_readonly" not in fw.profiles, (err, fw.profiles))
fw = FortiGate(readonly_profile=False, lacks=("sysgrp",)); token, note, err = make(fw)
check("one that couldn't be made: nothing is left behind, and the firewall's own words are shown", not token and not fw.users and set(fw.profiles) == {"prof_admin"} and "entry not found in datasource" in err
      and "command parse error before 'sysgrp'" in err and "web interface" in err, (err, fw.profiles))
fw = FortiGate(readonly_profile=False, makes_key=False); token, note, err = make(fw)
check("no key given: the administrator and the profile are both taken away again", not fw.users and set(fw.profiles) == {"prof_admin"}, (err, fw.users, fw.profiles))

print("== a firewall that asks, wraps, or still has an unfinished entry")
ASK = "This administrator has no trusted hosts.\r\nDo you want to continue? (y/n)"
fw = FortiGate(readonly_profile=False, asks={("api-user", "end"): ASK}); token, note, err = make(fw)
check("a question about the entry Toner adds is answered with yes", token == KEY and fw.users == {"toner": OWN}, (err, fw.lines))
check("... and the note says what was asked", "no trusted hosts" in note and "yes" in note, note)
fw = FortiGate(asks={("api-user", "end"): "The system will reboot.\r\nDo you want to continue? (y/n)"}); token, note, err = make(fw)
check("one about anything drastic is answered with no, and nothing is made", not token and not fw.users and not fw.temps and "will reboot" in err and fw.lines[-1] != "execute api-user generate-key toner", (err, fw.users, fw.temps))
END = [("api-user", "end"), ("accprofile", "end")]
fw = FortiGate(readonly_profile=False, again=END, slow=0.4); token, note, err = make(fw)
check("it asks for the administrator's password again before it saves: it gets the one typed in the window, once each time", token == KEY and fw.users == {"toner": OWN} and fw.typed == ["right-pw"] * 2, (err, fw.typed, fw.lines))
check("... which is not in the note", "right-pw" not in note, note)
fw = FortiGate(readonly_profile=False, again=END, knows="other"); token, note, err = make(fw)
check("... and when it doesn't take it, it isn't sent over and over, the message says so without it, and nothing is left behind", not token and fw.typed == ["right-pw"] and "password" in err and "Incorrect password" in err
      and "right-pw" not in err and not fw.users and set(fw.profiles) == {"prof_admin"} and not fw.temps, (err, fw.typed, fw.temps))
fw = FortiGate(readonly_profile=False, wraps=50); token, note, err = make(fw)
check("a command longer than the firewall's screen is wide goes through", token == KEY and fw.users == {"toner": OWN}, (err, fw.lines))
fw = FortiGate(readonly_profile=False, temps=[("api-user", "toner"), ("accprofile", "toner_readonly")]); token, note, err = make(fw)
new = next(iter(fw.users), "")
check("an entry an earlier try left unfinished: another name is used, and that one isn't touched", token == KEY and new.startswith("toner-") and fw.users[new]["accprofile"].startswith("toner_readonly-")
      and fw.temps == {("api-user", "toner"), ("accprofile", "toner_readonly")}, (err, fw.users, fw.temps))
check("... and the note says why, and doesn't tell anyone to delete an administrator that isn't there", "unfinished" in note and new in note and "delete it in System" not in note, note)
fortikey.READ_TIMEOUT, was = 2, fortikey.READ_TIMEOUT
fw = FortiGate(readonly_profile=False, hangs='set vdom'); _t, _n, err = make(fw); time.sleep(0.5)
check("one that stops partway: the message has the command and the last thing it said", "stopped answering" in err and "set vdom" in err and "Working on it" in err, err)
check("... and nothing is left on it, not even an unfinished entry", not fw.users and set(fw.profiles) == {"prof_admin"} and not fw.temps, (fw.users, fw.profiles, fw.temps, fw.lines))
fortikey.READ_TIMEOUT = was

print("== when it does not work")
fw = FortiGate(edits=False); _t, _n, err = make(fw)
check("a refused new entry is said in the firewall's own words, and isn't blamed on the profile", "Maximum number of entries" in err and "super_admin_readonly" not in err and "config system accprofile" not in fw.lines, (err, fw.lines))
fw = FortiGate(); _t, _n, err = make(fw, pw="wrong-pw")
check("a wrong password is said so, and two-factor sign-in is explained", "refused that user name or password" in err and "two-factor" in err and "wrong-pw" not in err, err)
fw = FortiGate(); _t, _n, err = make(fw, user=" ", pw="")
check("nothing entered is caught before anything is sent", "Enter the administrator" in err and not fw.lines, err)
fw = FortiGate(super_admin=False); _t, _n, err = make(fw)
check("an administrator without the super_admin profile is told which one is needed", "super_admin" in err and not fw.users, (err, fw.lines))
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
check("... and what it does when the firewall doesn't take that profile", "toner_readonly" in said, said)
from PySide6.QtTest import QTest
dlg.show(); QTest.qWait(60); words = [x for x in dlg.findChildren(QLabel) if x.wordWrap()]
whole = lambda: all(x.height() >= x.heightForWidth(x.width()) for x in words)
keydialog.KEYS["fortinet"]["fetch"], real = (lambda *a: (_ for _ in ()).throw(ValueError("The firewall said something long. " * 20))), keydialog.KEYS["fortinet"]["fetch"]
opened = whole(); dlg.password.setText("x"); dlg.accept(); QTest.qWait(60)
check("nothing it says is cut off, as it opens and when a long message comes under it", opened and whole(), [(x.height(), x.heightForWidth(x.width())) for x in words])
keydialog.KEYS["fortinet"]["fetch"] = real
seen = []
def answers(label):
    """Press this button in the question that comes up."""
    def press(box):
        seen.append((box.text() + " " + box.informativeText(), box.defaultButton().text())); b = next(b for b in box.buttons() if b.text() == label); box.clickedButton = lambda: b; return 0
    QMessageBox.exec = press
real_exec = QMessageBox.exec
def dialog(fw):
    d = keydialog.KeyDialog(fw.dev(), "fortinet"); d.user.setText("admin"); d.password.setText("right-pw"); return d
fw = FortiGate(users=("toner",)); d = dialog(fw); answers("Cancel"); d.accept()
check("an existing toner is asked about, naming it and what stops working, with Cancel as the default", len(seen) == 1 and "'toner'" in seen[0][0] and "stops working" in seen[0][0] and seen[0][1] == "Cancel", seen)
check("... Cancel changes nothing and leaves the window open", not d.key and d.result() == 0 and fw.users == {"toner": {"accprofile": "old"}} and "Nothing was changed" in d.status.text(), (d.status.text(), fw.users))
answers("Replace"); d.accept(); check("... Replace makes the new toner", d.key == KEY and fw.users == {"toner": READONLY}, (d.status.text(), fw.users))
fw = FortiGate(users=("toner",)); d = dialog(fw); answers("Keep and add another"); d.accept()
check("... Keep leaves it and adds one with a longer name", d.key == KEY and len(fw.users) == 2 and fw.users["toner"] == {"accprofile": "old"}, (d.status.text(), fw.users))
fw = FortiGate(temps=[("api-user", "toner")]); d = dialog(fw); seen.clear(); answers("Replace"); d.accept()
check("... and an unfinished one is called that", "unfinished" in seen[0][0] and d.key == KEY and list(fw.users) == ["toner"], (seen, d.status.text()))
QMessageBox.exec = real_exec
FortiGate().dev()                 # the port is a setting, so the last one made is the one dlg reaches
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
