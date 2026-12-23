# Run directly (python tests/test_ssh_only_firewalls.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched; no device is contacted.
# A FortiGate or Palo Alto with an SSH login and no API key: it saves, its checks run over SSH (no refused-key error), an SSH session
# opens to it on the SSH port (not the API's), and a device moved to one of these types keeps its old password as the SSH login.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "sshonly%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingsshonly%d" % int(time.time()))
from core import checks, cmdrun, db, importer, profiles, reach, runner, vendors
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from drivers.base import Result as R
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def dev(name, vendor, **kw):
    d = dict(name=name, vendor=vendor, host="10.0.0.9", port=kw.pop("port", 0), platform=kw.pop("platform", ""), username=kw.pop("username", ""),
             site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None)
    d.update(kw); d["id"] = db.save_device(d); return db.get_device(d["id"])
def show(rows): return [(r.check, r.status, r.value, r.message) for r in rows]
def named(rows, c): return [r for r in rows if r.check == c]

print("== which types an SSH login is enough for")
check("FortiGate and Palo Alto: an API key or an SSH login", vendors.api_or_ssh("fortinet") and vendors.api_or_ssh("paloalto"))
check("not the Cisco managers (one account for both), a switch, or an API-only type",
      not any(vendors.api_or_ssh(v) for v in ("ciscoise", "ciscofmc", "ciscosdwan", "cisco", "meraki", "proxmox", "unifi_network", "")))
check("an SSH session can be opened to a FortiGate and a Palo Alto", vendors.ssh_reachable("fortinet") and vendors.ssh_reachable("paloalto")
      and not vendors.ssh_reachable("meraki") and not vendors.ssh_reachable("truenas"))
check("an SSH session uses the device's Port only where SSH is how it is checked",
      vendors.ssh_port({"vendor": "cisco", "port": 2222}, 22) == 2222 and vendors.ssh_port({"vendor": "cisco", "port": 0}, 22) == 22
      and vendors.ssh_port({"vendor": "", "port": 2200}, 22) == 2200)
check("... and the SSH port where Port is the API's (FortiGate, Palo Alto, UniFi, the Cisco managers)",
      all(vendors.ssh_port({"vendor": v, "port": 8443}, 22) == 22 for v in ("fortinet", "paloalto", "unifi", "ciscoise", "ciscofmc", "ciscosdwan")))
check("... the Settings SSH port, when it is not 22", vendors.ssh_port({"vendor": "fortinet", "port": 4443}, 2022) == 2022)

print("== the stored secrets")
fg = dev("fg-ssh", "fortinet", username="admin", port=8443)
STORE[(db.SERVICE, db.secret_name("fg-ssh", "ssh"))] = "ssh-pw"
check("no API key, an SSH login", profiles.api_secret(fg) == "" and profiles.has_ssh_login(fg))
check("a user name alone is no SSH login", not profiles.has_ssh_login({**fg, "name": "other"}))
check("a key typed into Test counts", profiles.api_secret({**fg, "password": "typed"}) == "typed")
STORE[(db.SERVICE, db.secret_name("fg-ssh"))] = "old-password"
check("a stored value Test was told is of another kind does not", profiles.api_secret({**fg, "_no_api_secret": True}) == ""
      and profiles.api_secret(fg) == "old-password")
del STORE[(db.SERVICE, db.secret_name("fg-ssh"))]

print("== reachability")
check("checked over SSH: the SSH port is tried, not the API's", reach.management_port(fg) == int(db.get_setting("default_ssh_port") or 22))
STORE[(db.SERVICE, db.secret_name("fg-ssh"))] = "tok"
check("with an API key: its API port, as before", reach.management_port(fg) == 8443)
del STORE[(db.SERVICE, db.secret_name("fg-ssh"))]
check("no login at all: its API port, as before", reach.management_port(dev("fg-none", "fortinet")) == 443)

print("== the checks of a FortiGate with only an SSH login")
FG = {'get system performance status | grep "CPU states"': "CPU states: 1% user 0% system 0% nice 97% idle 0% iowait 0% irq 2% softirq",
      "get system performance status | grep Memory": "Memory: 2042628k total, 1187340k used (58.1%), 589720k free (28.9%), 265568k freeable (13.0%)",
      "get system performance status | grep Uptime": "Uptime: 31 days,  4 hours,  0 minutes",
      "get system status | grep Version": "Version: FortiGate-60F v7.4.3,build2573,240201 (GA.F)",
      "show system info": "uptime: 31 days, 5:55:14\nmodel: PA-VM\nsw-version: 11.1.4\n",
      "show system resources": "%Cpu(s): 18.2 us, 12.1 sy,  0.0 ni, 63.6 id,  0.0 wa,  6.1 hi,  0.0 si,  0.0 st\nMiB Mem :   5447.1 total,    127.0 free,   2532.7 used,   2787.4 buff/cache\n"}
CLI = {"calls": [], "raise": None}
def fake_cli(d, commands, opts=None, read_timeout=30, device_type=None, before=None):
    CLI["calls"].append((d["name"], list(commands)))
    if CLI["raise"]: raise CLI["raise"]
    return [(c, FG[c]) for c in commands]
cmdrun.run_cli = fake_cli
API_CALLS = []
from drivers import fortinet as _fg, paloalto as _pa
def no_api(self):                                              # the API run must never happen without a key
    API_CALLS.append(self.dev["name"])
    return [R(self.dev["name"], "connection", "ERROR", "", "rejected the API token (HTTP 401)")]
_fg.FortinetDriver.run = no_api; _pa.PaloAltoDriver.run = no_api
runner.reachability = lambda d, o: []
runner.resolve_host = lambda h: None
TH = db.get_thresholds()
OPTS = {**db.runtime_options(), "disabled": set(), "http_timeout": 5, "retries": 0}
SNMP_ON = [False]
profiles.snmp_configured = lambda d: SNMP_ON[0]
import drivers.snmpdev as SD
SD.SnmpDriver.run = lambda self: [R(self.name, k, "OK", "v") for k, _fn in self.check_list()]

out = runner.run_one(dict(fg), TH, dict(OPTS))
check("the API is not tried", API_CALLS == [], API_CALLS)
check("one SSH session reads CPU, memory, uptime and version", len(CLI["calls"]) == 1 and len(CLI["calls"][0][1]) == 4, CLI["calls"])
check("their rows are OK and say via SSH", [(r.check, r.status) for r in out if r.check in ("cpu", "memory", "uptime", "firmware")]
      == [("cpu", "OK"), ("memory", "OK"), ("uptime", "OK"), ("firmware", "OK")] and all("via SSH" in r.message for r in out if r.check in ("cpu", "memory", "uptime", "firmware")), show(out))
check("the version as the API gives it, with the model", [(r.value, r.message) for r in named(out, "firmware")] == [("v7.4.3", "FortiGate-60F, via SSH")], show(out))
check("no connection ERROR, no ERROR at all", not named(out, "connection") and not [r for r in out if r.status == "ERROR"], show(out))
api = named(out, "api")
check("one N/A row says what an API token would add", len(api) == 1 and api[0].status == "N/A" and "No API token stored" in api[0].message
      and "Edit device > Access" in api[0].message and "HA" in api[0].message, show(api))
check("the version is kept on the device (the Version column)", db.software_of(db.get_device(fg["id"]))["version"] == "v7.4.3", db.software_of(db.get_device(fg["id"])))

CLI["calls"].clear()
out = runner.run_one(dict(fg), TH, {**OPTS, "disabled": {"fortinet:resources", "fortinet:firmware"}})
check("switched-off checks are not read", CLI["calls"] == [("fg-ssh", ["get system performance status | grep Uptime"])] and not named(out, "cpu"), CLI["calls"])

CLI["calls"].clear(); SNMP_ON[0] = True
out = runner.run_one(dict(fg), TH, dict(OPTS))
check("with SNMP set up, storage and interfaces come by SNMP, CPU and memory still by SSH",
      [r.message for r in named(out, "storage")] == ["via SNMP"] and [r.message for r in named(out, "interfaces")] == ["via SNMP"]
      and [r.message for r in named(out, "cpu")] == ["via SSH"], show(out))
SNMP_ON[0] = False

CLI["calls"].clear(); CLI["raise"] = RuntimeError("Authentication to device failed.")
out = runner.run_one(dict(fg), TH, dict(OPTS))
check("a refused SSH login is the connection ERROR, as any device's failed login", [(r.check, r.status) for r in out][:1] == [("connection", "ERROR")]
      and "Authentication" in out[0].message, show(out))
check("... and SSH is tried once, not again to fill gaps (a locked-out account helps no one)", len(CLI["calls"]) == 1, CLI["calls"])
CLI["raise"] = None

CLI["calls"].clear()
none = dev("fg-nothing", "fortinet")
out = runner.run_one(dict(none), TH, dict(OPTS))
check("neither an API key nor an SSH login: one connection ERROR that says to add either, and no API call", API_CALLS == [] and CLI["calls"] == []
      and [r.check for r in out] == ["connection"] and "No API token and no SSH login" in out[0].message, show(out))

STORE[(db.SERVICE, db.secret_name("fg-ssh"))] = "tok"
out = runner.run_one(dict(fg), TH, dict(OPTS))
check("with an API key the API is used, as before", API_CALLS == ["fg-ssh"] and not named(out, "api"), (API_CALLS, show(out)))
del STORE[(db.SERVICE, db.secret_name("fg-ssh"))]; API_CALLS.clear()

print("== a Palo Alto with only an SSH login")
pa = dev("pa-ssh", "paloalto", username="admin")
STORE[(db.SERVICE, db.secret_name("pa-ssh", "ssh"))] = "ssh-pw"
CLI["calls"].clear()
out = runner.run_one(dict(pa), TH, dict(OPTS))
check("CPU, memory, uptime and version over SSH, no API call", API_CALLS == [] and [r.check for r in out if "via SSH" in r.message] == ["cpu", "memory", "uptime", "firmware"], show(out))
check("version 11.1.4 kept", db.software_of(db.get_device(pa["id"]))["version"] == "11.1.4", db.software_of(db.get_device(pa["id"])))
check("its N/A row names the API key", "No API key stored" in named(out, "api")[0].message, show(out))

print("== the device dialog")
from PySide6.QtWidgets import QApplication, QMessageBox
app = QApplication.instance() or QApplication([])
WARNED = []
QMessageBox.warning = staticmethod(lambda *a, **k: WARNED.append(a[2]))
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
import ui.inventory as I, ui.devicedialog as DD
for v in ("fortinet", "paloalto"):
    g = I.DeviceDialog(); g.show(); app.processEvents()
    g.vendor.setCurrentIndex(g.vendor.findData(v)); app.processEvents()
    g.name.setText(f"new-{v}"); g.host.setText("10.3.3.3"); g.username.setText("admin"); g.ssh_pw.setText("typed-ssh")
    done = []; g.done = lambda r, done=done: done.append(r)
    WARNED.clear(); g.accept()
    check(f"a new {v} with only an SSH login saves", done == [1] and WARNED == [], WARNED)
    check(f"... its API key box says it is optional", g.secret.placeholderText() == "optional with an SSH login below", g.secret.placeholderText())
    tab = I.InventoryTab()
    tab._save(g.values(), g.secret.text(), extra_secrets={**g.snmp_secrets(), **g.proxy_secrets(), **g.ssh_secrets()}, drop=g.drops_secret())
    saved = next(d for d in db.list_devices() if d["name"] == f"new-{v}")
    check(f"... with its SSH password and no API key", STORE.get((db.SERVICE, db.secret_name(f"new-{v}", "ssh"))) == "typed-ssh"
          and (db.SERVICE, db.secret_name(f"new-{v}")) not in STORE)
    g.reject()

g = I.DeviceDialog(); g.show(); app.processEvents()
g.vendor.setCurrentIndex(g.vendor.findData("fortinet")); app.processEvents()
g.name.setText("fg-test"); g.host.setText("10.3.3.4"); g.username.setText("admin"); g.ssh_pw.setText("typed-only")
seen = []
real_run_one = DD.run_one
DD.run_one = lambda d, *a, **k: seen.append(d) or [R(d["name"], "cpu", "OK", "1")]
import ui.inventory  # noqa
DD.toast = lambda *a, **k: None
DD.nettools.resolve_host = lambda h: h
g.test()
DD.run_one = real_run_one
check("Test sends the SSH password typed but not saved yet", seen and profiles.ssh_secret(seen[0]) == "typed-only" and profiles.api_secret(seen[0]) == "", seen)
g.reject()

print("== a device moved to FortiGate keeps its login as the SSH login")
moba = dev("moba-fw", "", username="admin")                    # imported from MobaXterm with no vendor, with its SSH password
STORE[(db.SERVICE, db.secret_name("moba-fw"))] = "moba-pw"
g = I.DeviceDialog(moba); g.show(); app.processEvents()
g.vendor.setCurrentIndex(g.vendor.findData("fortinet")); app.processEvents()
done = []; g.done = lambda r: done.append(r)
WARNED.clear(); g.accept()
check("saving it needs no API key now", done == [1] and WARNED == [], WARNED)
check("its old password becomes the SSH password, and the old value is not kept as the API key", g.ssh_secrets() == {"ssh": "moba-pw"} and g.drops_secret())
tab = I.InventoryTab()
tab._save(g.values(), g.secret.text(), old_name="moba-fw", extra_secrets={**g.snmp_secrets(), **g.proxy_secrets(), **g.ssh_secrets()}, drop=g.drops_secret())
check("... as saved", STORE.get((db.SERVICE, db.secret_name("moba-fw", "ssh"))) == "moba-pw" and (db.SERVICE, db.secret_name("moba-fw")) not in STORE)
g.reject()

sw = dev("sw-to-fw", "cisco", platform="cisco_ios")             # a switch with no user name of its own
STORE[(db.SERVICE, db.secret_name("sw-to-fw"))] = "sw-pw"
g = I.DeviceDialog(sw); g.show(); app.processEvents()
g.vendor.setCurrentIndex(g.vendor.findData("fortinet")); app.processEvents()
g.username.setText("")
done = []; g.done = lambda r: done.append(r)
WARNED.clear(); g.accept()
check("with no SSH user name it still asks, and says an SSH login would do", done == [] and WARNED and "or an SSH user name and SSH password" in WARNED[0], WARNED)
g.reject()

pve = dev("pve-to-pa", "proxmox")                               # another kind's API token, now a Palo Alto with an SSH login
STORE[(db.SERVICE, db.secret_name("pve-to-pa"))] = "root@pam!t=secret"
g = I.DeviceDialog(pve); g.show(); app.processEvents()
g.vendor.setCurrentIndex(g.vendor.findData("paloalto")); app.processEvents()
g.username.setText("admin"); g.ssh_pw.setText("pa-ssh")
done = []; g.done = lambda r: done.append(r)
WARNED.clear(); g.accept()
check("another kind's token: saves with the SSH login, drops the key, and is not made the SSH password",
      done == [1] and g.drops_secret() and g.ssh_secrets() == {"ssh": "pa-ssh"}, (WARNED, g.ssh_secrets()))
g.reject()

fg2 = dev("fg-same", "fortinet", username="admin")
STORE[(db.SERVICE, db.secret_name("fg-same"))] = "fg-token"
g = I.DeviceDialog(fg2); g.show(); app.processEvents()
check("an unchanged FortiGate keeps its stored API key", not g.drops_secret() and g.ssh_secrets() == {})
g.reject()

print("== import")
d, secret = importer.normalize({"name": "fw-imp", "vendor": "fortinet", "host": "10.4.4.4", "username": "admin", "ssh_password": "imp-ssh"})
check("a FortiGate's ssh_password column is its SSH password, and no API key is assumed", d.get("ssh_password") == "imp-ssh" and secret is None)
d, secret = importer.normalize({"name": "pa-imp", "vendor": "paloalto", "host": "10.4.4.5", "SSH Password": "x", "api_key": "k"})
check("Palo Alto: 'SSH Password' and 'api_key' are understood", d.get("ssh_password") == "x" and secret == "k")
d, _ = importer.normalize({"name": "sw-imp", "vendor": "cisco", "host": "10.4.4.6", "ssh_password": "x"})
check("a switch has no SSH password apart from its login", "ssh_password" not in d)

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
