# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The address checks on the topology page, and a copy of the map that is safe to share (ui/topology.py, core/addresses.py, core/shareable.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, time, zipfile
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "toposhare%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtoposhare%d" % int(time.time()))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from core import db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from core import guests, macs, routing, topology, vlans
def dev(name, host, vendor="cisco"):
    db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="", notes="", tags=""))
M = lambda n: f"aa:00:00:00:00:{n:02x}"
dev("core.corp.example.com", "192.0.2.1"); dev("sw1.corp.example.com", "192.0.2.2"); dev("edge", "8.8.8.8", "fortinet"); dev("pve", "192.0.2.20", "proxmox")
CORE, SW = "core.corp.example.com", "sw1.corp.example.com"
def nb(d, p, name, rp, **k): return {"device": d, "from": d, "protocol": "LLDP", "local_port": p, "remote_name": name, "remote_port": rp, "remote_desc": "", "remote_addr": "", **k}
L2 = [nb(CORE, "Gi1/0/1", SW, "Gi1/0/1"), nb(CORE, "Gi1/0/2", "edge", "port1"), nb(CORE, "Gi1/0/3", "pve", "eno1")]
net = lambda d, subnet, addr, face, vlan="", **k: {**routing.net(subnet, addr, face, vlan=vlan, **k), "device": d, "from": d}
seen = lambda n, addr="", name="": {"mac": M(n), "name": name, "addr": addr, "is": "", "maker": ""}
L3 = [net(CORE, "192.0.2.0/24", "192.0.2.1", "Vlan10", "10"), net(CORE, "198.51.100.0/24", "198.51.100.1", "Vlan20", "20"), net("edge", "8.8.8.0/29", "8.8.8.2", "wan1", role="wan"),
      {**vlans.row([vlans.access("Gi1/0/5", "20")], {"20": "Printers"}), "device": SW, "from": SW}, {**guests.row("pve", "vm", [guests.guest("mail.example.com", [M(40)], "192.0.2.50", "10"), guests.guest("dns", [M(41)], "192.0.2.41", "10")]), "from": "pve"},
      {"device": SW, "from": SW, "kind": "macs", "port": "Gi1/0/5", "seen": [seen(5, "192.0.2.50", "printer")], "count": 1}, {"device": SW, "from": SW, "kind": "macs", "port": "Gi1/0/6", "seen": [seen(6, "192.0.2.60", "nas.example.com")], "count": 1}]
from PySide6.QtWidgets import QApplication, QLabel, QFileDialog
app = QApplication([])
from ui import topology as U
told = []
U.toast = lambda w, text, *a, **k: told.append(text)
tab = U.TopologyTab(); tab.resize(1500, 1000); tab.show()
def pump():
    for _ in range(10): app.processEvents()
pump()
check("nothing is said of addresses before a discovery", not tab.addr_line.isVisible() and not tab.addr_list.isVisible(), tab.addr_line.text())
tab.show_macs.setChecked(True)
topology.remember(L2, L3); tab._load(); tab.redraw(); pump()
card = lambda: "\n".join(x.text() for x in tab.l2.card.findChildren(QLabel) if x.isVisibleTo(tab.l2.card))
items = lambda: [tab.addr_list.item(i).text() for i in range(tab.addr_list.count())]

print("== the address checks")
check("the rail says how many and lists them", tab.addr_line.text() == "Addresses: 1 used twice, 1 outside its network." and len(items()) == 2, (tab.addr_line.text(), items()))
check("...what is used twice first", "192.0.2.50" in items()[0] and "mail" in items()[0] and "printer" in items()[0] and "VLAN 20" in items()[1], items())
tab.addr_list.itemClicked.emit(tab.addr_list.item(1)); pump()
check("a click shows the device, whose card says it too", "printer" in card() and "Address check" in card() and "198.51.100.0/24" in card(), card())
tab.addr_list.itemClicked.emit(tab.addr_list.item(0)); pump()
check("also for the ones that are in a tile of several, or are not on the map", tab.l2.card.isVisible())
tab.show_macs.setChecked(False); tab.redraw(); pump()
tab.addr_list.itemClicked.emit(tab.addr_list.item(1)); pump()
check("...then the switch it is on is shown, which says it too", SW in card() and "printer has 192.0.2.50" in card(), card())
tab.show_macs.setChecked(True); tab.redraw(); pump()

print("== a copy that is safe to share")
path = lambda n: os.path.join(SP, n)
asked = []
def save(name): QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (asked.append(a[2]), (path(name), ""))[1])
HIDDEN = ("8.8.8", "example", "corp")
tab.drop_domain.setChecked(False); tab.redraw(); pump()
before = [(b.caption, b.sub) for b in tab.l2.boxes.values()]
menu = next(a.menu() for a in tab.save_btn.menu().actions() if a.menu())
check("Save as... has a menu of its own for it", [a.text() for a in menu.actions()] == ["PNG image", "SVG drawing", "Draw.io diagram (.drawio)", "Visio drawing (.vsdx)", "Links table (.csv)"])
for i, kind in enumerate(("png", "svg", "drawio", "vsdx", "csv")):
    save(f"safe.{kind}"); menu.actions()[i].trigger()
    if kind == "png":
        check("a picture is written", os.path.getsize(path("safe.png")) > 5000); continue
    raw = open(path(f"safe.{kind}"), "rb").read()
    text = "\n".join(zipfile.ZipFile(path("safe.vsdx")).read(n).decode("utf-8", "replace") for n in zipfile.ZipFile(path("safe.vsdx")).namelist()) if kind == "vsdx" else raw.decode("utf-8")
    left = [s for s in HIDDEN if s in text.replace("purl.org", "").replace("schemas.microsoft.com", "")]
    check(f"{kind}: no public address and no domain, the rest is there", not left and "192.0.2.2" in text and "public 1" in text and "sw1" in text, (left, text[:300]))
check("the file is called so", all("to-share" in n for n in asked), asked)
check("it says what was taken out, and what is still in it", "1 public address" in told[-1] and "domain name" in told[-1] and "Device names" in told[-1], told[-1])
check("the map on the screen is as it was", [(b.caption, b.sub) for b in tab.l2.boxes.values()] == before and before[0][0] and not any("domain 1" in c or "public 1" in c for c, _s in before), before)
save("plain.drawio"); tab.save_btn.menu().actions()[2].trigger()
check("the ordinary copy still has everything", "8.8.8.8" in open(path("plain.drawio"), encoding="utf-8").read())
tab.tab_l3.setChecked(True); pump()
save("l3.drawio"); menu.actions()[2].trigger()
text = open(path("l3.drawio"), encoding="utf-8").read()
check("the Layer 3 map too: a public network", not [s for s in HIDDEN if s in text] and "192.0.2.0/24" in text and "public" in text, text[:400])
seen_ = {}
tab.save_picture = lambda kind, share=None: ""
n = len(told); menu.actions()[0].trigger()
check("nothing is said when no file was chosen", len(told) == n)
tab.shutdown()
print(f"{ok} passed, {bad} failed")
from _leave import leave
leave(1 if bad else 0)                                         # os._exit runs PySide's clean-up on Windows, which can crash after the last check
