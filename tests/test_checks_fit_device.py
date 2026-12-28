# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Edit device > Checks lists only what fits the device:
# the checks its vendor and platform run, and the limits those checks are graded by.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import inspect, os, re, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "fit%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingfit%d" % int(time.time()))
from core import checks, db, vendors
from drivers import DRIVERS
from drivers.base import Driver
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def dev(name, vendor, **kw):
    d = dict(name=name, vendor=vendor, host=name, port=0, platform=kw.pop("platform", ""), username="", site="default", verify_ssl=0, ha_expected=0, enabled=1,
             location="", details="", folder_id=None)
    d.update(kw); d["id"] = db.save_device(d); return db.get_device(d["id"])
keys = lambda items: [k for k, _label in items]

print("== the checks a platform runs")
class Silent:
    """A device that prints nothing, and remembers what it was asked."""
    def __init__(self): self.asked = []
    def send_command(self, command, *a, **k): self.asked.append(command); return ""
def runs(vendor, platform, key, method):
    """Whether this driver asks a device of this platform anything for this check."""
    drv = DRIVERS[vendor]({"name": "x", "vendor": vendor, "platform": platform, "host": "x"}, db.get_thresholds(), db.runtime_options())
    drv.plat, drv._cache, c = platform, {}, Silent()
    try: getattr(drv, method)(c)
    except Exception: pass                              # nothing readable came back: it asked, which is the point
    return bool(c.asked)
METHODS = {"cisco": {"cpu": "cpu", "memory": "memory", "uptime": "uptime", "interfaces": "interfaces", "bgp": "bgp", "ospf": "ospf", "eigrp": "eigrp", "environment": "environment",
                     "ntp": "ntp", "unsaved config": "unsaved", "flash": "flash", "stack": "stack", "hsrp": "hsrp", "port-channels": "port_channels", "failover": "failover"}}
for vendor in ("arista", "dell", "extreme", "hpe", "juniper", "mikrotik"):
    d = DRIVERS[vendor]({"name": "x", "vendor": vendor, "host": "x"}, db.get_thresholds(), db.runtime_options()); d.plat = d.DEFAULT_PLATFORM
    METHODS[vendor] = {k: fn.__name__ for k, fn in d.checks() if k != "wan usage"}
for vendor, methods in METHODS.items():
    for platform in vendors.platform_keys(vendor):
        shown = set(keys(checks.listed(vendor, platform)))
        want = {k for k, m in methods.items() if runs(vendor, platform, k, m)}
        check(f"{platform}: the list is what its driver asks the device for", shown & set(methods) == want, (sorted(shown & set(methods) - want), sorted(want - shown)))
check("a Catalyst has no ASA failover, an ASA no switch stack", "failover" not in keys(checks.listed("cisco", "cisco_ios")) and "stack" in keys(checks.listed("cisco", "cisco_ios"))
      and "failover" in keys(checks.listed("cisco", "cisco_asa")) and "stack" not in keys(checks.listed("cisco", "cisco_asa")))
check("with no platform given (a monitoring profile) every check of the vendor is listed", all(checks.listed(v) == list(items) for v, items in checks.CATALOG.items() if v != "sonicwall"))
check("a check is listed once, by its own name before the SNMP one", len(keys(checks.listed("sonicwall"))) == len(set(keys(checks.CATALOG["sonicwall"]))) and dict(checks.listed("sonicwall"))["uptime"] == "Uptime and recent reboots")

print("== the limits those checks are graded by")
def graded_by(vendor):
    """The limits named in the code that checks this vendor: its driver's own classes, and the methods of the shared ones it runs."""
    cls, out = DRIVERS[vendor], set()
    only = None
    if any(c.__name__ == "SnmpDriver" for c in cls.__mro__):              # ESXi and Sophos run part of the SNMP driver's checks
        drv = cls({"name": "x", "vendor": vendor, "host": "x"}, db.get_thresholds(), db.runtime_options())
        only = [fn for _k, fn in drv.check_list()]
    text = "\n".join(inspect.getsource(sys.modules[c.__module__]) for c in cls.__mro__ if c not in (object, Driver)) if only is None else \
           "\n".join(inspect.getsource(fn) for fn in only) + (inspect.getsource(cls._synology) + inspect.getsource(cls._qnap) if vendor == "snmp" else "")
    if vendor in ("arista", "cisco", "hpe", "mikrotik", "juniper", "dell", "extreme") and "flash_row(" not in inspect.getsource(cls):
        text = text.replace(inspect.getsource(sys.modules["drivers.clirows"]), "")      # the shared flash row, which this driver never makes
    out |= set(re.findall(r'th\["(\w+)"\]', text)) | set(re.findall(r'th_key="(\w+)"', text))
    out |= {k for k in re.findall(r'level_check\("(\w+)", [^\n]*\)', re.sub(r'level_check\([^\n]*th_key=[^\n]*', "", text))}
    return out & set(db.DEFAULT_THRESHOLDS)
# read some other way than by name: Driver.uptime_row and wan_usage, a limit looked up by the row's own key, the SNMP fill
INDIRECT = {"uptime", "wan_usage", "cpu", "memory", "disk"}
for v in vendors.VENDORS:
    shown, code = checks.limits(v), graded_by(v)
    check(f"{v}: every limit its driver reads is listed", code <= shown, sorted(code - shown))
    known = {"unifi": {"temperature", "channel_util"}}.get(v, set())           # (passed by name to a row maker)
    check(f"{v}: and no other vendor's", shown - INDIRECT - {"support_days"} <= code | known, sorted(shown - INDIRECT - {"support_days"} - code - known))
fg = checks.limits("fortinet")
check("a FortiGate: its own limits, no Palo Alto, Windows, UniFi, UPS or printer ones", fg == {"cpu", "memory", "uptime", "disk", "cert_days", "support_days", "wan_usage"}, sorted(fg))
pa = checks.limits("paloalto")
check("a Palo Alto: its session table and content age", pa == {"cpu", "memory", "uptime", "disk", "sessions", "content_age", "support_days", "wan_usage"}, sorted(pa))
check("the agent's silence is a limit of a computer with the agent only", "agent_silent" in checks.limits("windows", "agent") and "agent_silent" in checks.limits("windows")
      and not {"agent_silent"} & (checks.limits("windows", "winrm") | checks.limits("windows", "local")))
check("every limit belongs to some kind of device", set().union(*(checks.limits(v) for v in vendors.VENDORS)) == set(db.DEFAULT_THRESHOLDS))
check("no vendor, no limits", checks.limits("") == set() and checks.limits("nonsense") == set())
OTHERS = {"fortinet": ("Palo Alto", "Windows", "UniFi", "UPS"), "meraki": ("UniFi", "Windows"), "unifi_cloud": ("Windows",)}
for v, words in OTHERS.items():
    named = [db.THRESHOLD_LABELS[k] for k in checks.limits(v)]
    check(f"{v}: no limit is named after another vendor", not [n for n in named if any(w in n for w in words)], named)

print("== Edit device")
from PySide6.QtWidgets import QApplication, QMessageBox
from PySide6.QtCore import Qt
app = QApplication([])
import app as A
A.apply_look(app)
import ui.inventory as I
from ui.device_view import DeviceSummary
from ui.devicechecks import DeviceChecks
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
KEY = Qt.ItemDataRole.UserRole
listed = lambda w: [w.listing.item(i).data(KEY) for i in range(w.listing.count())]
limits = lambda w: {w.limits.item(r, 0).data(KEY) for r in range(w.limits.rowCount()) if not w.limits.isRowHidden(r)}
def tick(w, key, on=True):
    it = next(w.listing.item(i) for i in range(w.listing.count()) if w.listing.item(i).data(KEY) == key)
    it.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)
def limit(w, key, warn, fail):
    r = list(db.DEFAULT_THRESHOLDS).index(key); w.limits.item(r, 0).setCheckState(Qt.CheckState.Checked)
    w.spins[key][0].setValue(warn); w.spins[key][1].setValue(fail)

d = I.DeviceDialog(dev("fw", "fortinet"))
check("a FortiGate's Checks tab lists its checks and its limits only", listed(d.checks_tab) == keys(checks.CATALOG["fortinet"]) and limits(d.checks_tab) == fg, sorted(limits(d.checks_tab) - fg))
d.vendor.setCurrentIndex(d.vendor.findData("paloalto"))
check("made a Palo Alto, it lists those instead", limits(d.checks_tab) == pa and listed(d.checks_tab) == keys(checks.CATALOG["paloalto"]))
sw = I.DeviceDialog(dev("sw", "cisco", platform="cisco_ios"))
check("an IOS switch does not list ASA failover", listed(sw.checks_tab) == keys(checks.listed("cisco", "cisco_ios")) and "failover" not in listed(sw.checks_tab))
sw.checks_tab.own.setChecked(True); tick(sw.checks_tab, "cpu", False)
sw.sub_platform.setCurrentIndex(sw.sub_platform.findData("cisco_asa"))
check("another platform chosen in the window changes the list, and keeps what was unticked", "failover" in listed(sw.checks_tab) and "stack" not in listed(sw.checks_tab)
      and "cpu" not in sw.values()["checkopts"]["checks"])
check("the check the first platform did not list is on, as in the global list it started from", "failover" in sw.values()["checkopts"]["checks"])
sw.sub_platform.setCurrentIndex(sw.sub_platform.findData("cisco_ios"))
check("and back again", listed(sw.checks_tab) == keys(checks.listed("cisco", "cisco_ios")) and "cpu" not in sw.values()["checkopts"]["checks"])
hp = I.DeviceDialog(dev("hp", "hpe", platform="aruba_aoscx")); had = "ntp" in listed(hp.checks_tab)
hp.platform.setCurrentIndex(hp.platform.findData("aruba_osswitch"))
check("the same for a vendor with one platform box", had and "ntp" not in listed(hp.checks_tab))
pc = I.DeviceDialog(dev("pc", "windows", platform="agent")); had = "agent_silent" in limits(pc.checks_tab)
pc.platform.setCurrentIndex(pc.platform.findData("winrm"))
check("and for how a Windows computer is monitored", had and "agent_silent" not in limits(pc.checks_tab))

print("== what was stored")
own = {"checks": ["cpu", "failover"], "thresholds": {"cpu": {"warn": 60, "fail": 80}}}
kept = I.DeviceDialog(dev("sw2", "cisco", platform="cisco_ios", checkopts=own))
check("opening a device changes nothing it has stored, listed or not", kept.values()["checkopts"] == db.normalize_checkopts(own), kept.values()["checkopts"])
stray = I.DeviceDialog(dev("fw2", "fortinet", checkopts={"thresholds": {"content_age": {"warn": 3, "fail": 4}, "cpu": {"warn": 60, "fail": 80}}}))
check("a limit of another vendor's, which did nothing, is not saved again", stray.values()["checkopts"] == {"thresholds": {"cpu": {"warn": 60.0, "fail": 80.0}}}, stray.values()["checkopts"])
none = I.DeviceDialog(dev("what", "", checkopts=own))
check("a device with no vendor yet lists no limits and keeps what it came with", limits(none.checks_tab) == set() and none.values()["checkopts"] == db.normalize_checkopts(own), none.values()["checkopts"])
check("the device page names only the checks its platform has", "ASA" not in DeviceSummary._own_settings(db.get_device(kept.dev["id"])) and "CPU" in DeviceSummary._own_settings(db.get_device(kept.dev["id"])),
      DeviceSummary._own_settings(db.get_device(kept.dev["id"])))

print("== the certificate check of every device (Settings > Checks > Schedule)")
certs = {"thresholds": {"cert_days": {"warn": 20.0, "fail": 5.0}}}
sw3 = dev("sw3", "cisco", platform="cisco_ios", checkopts=certs)
check("off: a switch has no certificate limit, but one it had is kept", "cert_days" not in limits(I.DeviceDialog(sw3).checks_tab) and I.DeviceDialog(sw3).values()["checkopts"] == certs)
db.set_setting("tls_sweep", True)
check("on: it has one", "cert_days" in limits(I.DeviceDialog(sw3).checks_tab))
check("but not what the certificate check skips", "cert_days" not in limits(I.DeviceDialog(dev("cl", "cloud")).checks_tab))
db.set_setting("tls_sweep", False)

print("== a monitoring profile")
p = DeviceChecks(for_profile=True); p.set_vendor("cisco"); p.load(None)
check("a profile covers every platform of its vendor, so it lists all its checks and only its limits", listed(p) == keys(checks.CATALOG["cisco"]) and limits(p) == checks.limits("cisco"))
limit(p, "cpu", 50, 60); p.set_vendor("juniper"); p.set_vendor("cisco")
check("trying another vendor loses no limit that was set", p.values()["thresholds"] == {"cpu": {"warn": 50.0, "fail": 60.0}})

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
