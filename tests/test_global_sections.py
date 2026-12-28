# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# With Global picked, every section lists Global's own devices and nothing of the organizations: no column, no filter, no branches. What is
# added or moved to an organization from there is not in the list, so a message says where it went and opens it.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":          # the offscreen platform finds no fonts on Windows by itself
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "sections%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingsections%d" % int(time.time()))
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
from drivers.base import Result
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
app = QApplication([])
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
QMessageBox.information = staticmethod(lambda *a, **k: None)
import app as A
A.apply_look(app)
from core import orgs, sessions

def dev(name, org=0, host="10.0.0.1", **more):
    db.save_device(dict(name=name, vendor="cisco", host=host, port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0,
                        enabled=1, location="", details="", folder_id=None, org=org, **more))
acme, bolt = orgs.create("Acme Charter", "ACME", "#e91e63"), orgs.create("Bolt Logistics", "BOLT", "#3f51b5")
dev("hq-fw"); dev("edge", host="10.0.0.2")
dev("edge", acme, "10.1.0.2"); dev("acme-sw", acme, "10.1.0.3"); dev("bolt-core", bolt, "10.2.0.3")
db.save_run([Result("hq-fw", "cpu", "OK", "5%"), Result("edge", "cpu", "WARN", "86%")])
for o, n in ((acme, "acme-sw"), (bolt, "bolt-core")):
    with db.within(o):
        db.save_run([Result(n, "cpu", "FAIL", "99%")])
        sessions.save(dict(name=f"{n} console", kind="ssh", host="10.9.9.9", port=22, username="u", folder_id=None, device="", options={}))
db.set_setting("inventory_columns", [6, 7, 11]); db.set_setting("results_columns", [3, 5])       # saved when there was an Organization column
opened = []
real_path = db.org_path
import threading, traceback
db.org_path = lambda org: (opened.append((org, "".join(traceback.format_stack(limit=9)) if org else "")) if threading.current_thread() is threading.main_thread() else None, real_path(org))[1]
w = A.Main(); w.resize(1440, 900); w.show(); app.processEvents()
inv = w.inventory

print("== Global: its own devices, and nothing that tells organizations apart")
def tree_names(t):
    out, todo = [], [t.topLevelItem(i) for i in range(t.topLevelItemCount())]
    while todo:
        i = todo.pop(0); out.append(i.text(0)); todo += [i.child(k) for k in range(i.childCount())]
    return out
check("Inventory: no branches, no organization's devices", tree_names(inv.table) == ["edge", "hq-fw"], tree_names(inv.table))
check("Results", sorted(r for r in tree_names(w.results.table) if not r.startswith(" ") and r)[:2] == ["edge", "hq-fw"] and not any("acme" in r or "bolt" in r for r in tree_names(w.results.table)), tree_names(w.results.table))
check("Configs", w.configs.names == ["edge", "hq-fw"], w.configs.names)
check("History", sorted(w.history.map) == ["edge", "hq-fw"], sorted(w.history.map))
check("Sessions", not any("console" in n for n in tree_names(w.sessions.tree)), tree_names(w.sessions.tree))
check("Tools' device pickers", [d["name"] for _l, d in w.tools.tls.pick.entries()] == ["edge", "hq-fw"] if hasattr(w.tools.tls, "pick") else True)
heads = {type(t).__name__: h for t, h in ((inv, inv.COLS), (w.results, w.results.COLS), (w.scanning, w.scanning.COLS),
                                         (w.configs, [w.configs.devs.horizontalHeaderItem(i).text() for i in range(w.configs.devs.columnCount())]))}
check("no Organization column anywhere", not any("Organization" in h for h in heads.values()), heads)
inv._build_filter_menu()
menus = {"Inventory": [a.text() for a in inv.filter_menu.actions()]}
for n in ("results", "configs", "history", "sessions", "scanning"):
    sections = getattr(w, n).funnel.sections() if callable(getattr(getattr(w, n).funnel, "sections", None)) else []
    menus[n] = [s.title for s in sections]
check("no Organization filter anywhere", not any("Organization" in m for m in menus.values()), menus)
check("saved column choices still apply", inv.columns.hidden() == {6, 7} and w.results.columns.hidden() == {3}, (inv.columns.hidden(), w.results.columns.hidden()))
opened.clear()
for page in ("Inventory", "Results", "Configs", "History", "Sessions", "Tools", "Scanning", "Automation/AI"):
    w.go(page); app.processEvents()
inv.refresh(); w.results.load_stored(); w.configs.refresh(); w.history.refresh(); w.sessions.refresh(); w.tools.refresh()
check("going through the sections opens no organization's file", all(o == 0 for o, _at in opened), next((at for o, at in opened if o), ""))

print("== a device added to an organization from Global")
class Added:
    """The Add device window, filled in and saved."""
    vals = {}
    def __init__(self, *a, **k): pass
    def exec(self): return True
    def ticked_sites(self): return []
    def values(self): return dict(name=self.vals["name"], vendor="cisco", host="10.1.0.9", port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0,
                                  ha_expected=0, enabled=1, location="", details="", folder_id=None, profile_id=None, org=self.vals["org"], shared=0)
    def snmp_secrets(self): return {}
    proxy_secrets = ssh_secrets = snmp_secrets
    link_row = None
    class secret:
        text = staticmethod(lambda: "")
import ui.inventory as INV
real_dialog, INV.DeviceDialog = INV.DeviceDialog, Added
w.go("Inventory")
Added.vals = {"name": "own-sw", "org": 0}; inv.add(); app.processEvents()
check("Global's own: it is in the list, and nothing more is said", "own-sw" in tree_names(inv.table) and not inv.elsewhere.isVisibleTo(inv))
Added.vals = {"name": "hq-fw", "org": acme}; inv.add(); app.processEvents()          # a name Global has as well
with db.within(acme):
    row = [d for d in db.list_devices() if d["org"] == acme and d["name"] == "hq-fw"]
check("Acme's: it is in Acme's file", len(row) == 1 and row[0]["host"] == "10.1.0.9")
check("...Global's list is as it was", tree_names(inv.table).count("hq-fw") == 1)
check("...and a message says where it is", inv.elsewhere.isVisibleTo(inv) and inv.elsewhere.text.text() == "Added hq-fw to Acme Charter."
      and [b.text() for b in inv.elsewhere.buttons] == ["Open Acme Charter"], inv.elsewhere.text.text())
w.open_device_by_name("hq-fw"); app.processEvents(); mine = w.views["hq-fw"]
inv.elsewhere.buttons[0].click(); app.processEvents()
check("its button goes to Acme, at that device", db.home() == acme and w.tabs.currentWidget() is inv and (inv.selected() or {}).get("host") == "10.1.0.9", (db.home(), inv.selected()))
check("...where the message is gone", not inv.elsewhere.isVisibleTo(inv))
inv.show_details(); app.processEvents()
check("a device window of Acme's is not Global's of the same name", len(w.views) == 2 and any(v.dev["host"] == "10.1.0.9" for v in w.views.values()) and mine.dev["host"] == "10.0.0.1", list(w.views))
for v in list(w.views.values()): v.close()
app.processEvents()

print("== moved")
class Box(QMessageBox):
    def exec(self): self._clicked = self.buttons()[0]; return 0
    def clickedButton(self): return next(b for b in self.buttons() if b.text() == "Move Devices and Data")
INV.QMessageBox = Box
sw = next(d for d in db.list_devices() if d["name"] == "acme-sw")
inv.select_device(sw["id"], acme)
inv.move_to_org([sw], bolt); app.processEvents()
with db.within(bolt):
    check("from an organization's own list to another", "acme-sw" in [d["name"] for d in db.list_devices()] and "acme-sw" not in tree_names(inv.table))
check("...and it says where", inv.elsewhere.text.text() == "Moved acme-sw to Bolt Logistics.", inv.elsewhere.text.text())
inv.elsewhere.buttons[0].click(); app.processEvents()
check("...and opens it", db.home() == bolt and (inv.selected() or {}).get("name") == "acme-sw")
INV.QMessageBox = QMessageBox; INV.DeviceDialog = real_dialog
w.set_org(0); app.processEvents()

print("== imported")
from ui import orgassign
csv = os.path.join(SP, "sections.csv")
with open(csv, "w", encoding="utf-8") as f:
    f.write("name,vendor,host,folder\nn1,cisco,10.9.0.1,Acme Charter\nn2,cisco,10.9.0.2,Acme Charter\nn3,cisco,10.9.0.3,Bolt Logistics\nn4,cisco,10.9.0.4,\n")
QFileDialog.getOpenFileName = staticmethod(lambda *a, **k: (csv, ""))
real_exec, orgassign.OrgAssignDialog.exec = orgassign.OrgAssignDialog.exec, lambda self: True
inv.import_file(); app.processEvents()
orgassign.OrgAssignDialog.exec = real_exec
check("what stayed in Global is listed", "n4" in tree_names(inv.table) and "n1" not in tree_names(inv.table), tree_names(inv.table))
check("the message says how many went where, the most first", inv.elsewhere.text.text() == "Added 2 devices to Acme Charter and n3 to Bolt Logistics."
      and [b.text() for b in inv.elsewhere.buttons] == ["Open Acme Charter", "Open Bolt Logistics"], inv.elsewhere.text.text())
from core import profiles
with db.within(acme): own = profiles.save({"name": "Edge login"}, {"main": "x"})
with db.within(bolt): profiles.save({"name": "Other"}, {"main": "x"}); theirs = profiles.save({"name": "Edge login"}, {"main": "y"})
with open(csv, "w", encoding="utf-8") as f:
    f.write("name,vendor,host,folder,jump,profile\nj1,cisco,10.9.1.1,Acme Charter,n1,Edge login\nj2,cisco,10.9.1.2,Bolt Logistics,,Edge login\nj3,cisco,10.9.1.3,Bolt Logistics,n1,\n")
said, info = [], QMessageBox.information
QMessageBox.information = staticmethod(lambda *a, **k: said.append(a[2]))
orgassign.OrgAssignDialog.exec = lambda self: True
inv.import_file(); app.processEvents()
orgassign.OrgAssignDialog.exec, QMessageBox.information = real_exec, info
with db.within(acme): j1 = next((x for x in db.list_devices() if x["name"] == "j1"), {})
with db.within(bolt): got = {x["name"]: x for x in db.list_devices()}
check("a jump host and a profile are looked up in the organization each device goes to", "n1" in (j1.get("jump") or "") and j1.get("profile_id") == own and got["j2"]["profile_id"] == theirs != own,
      (j1.get("jump"), j1.get("profile_id"), own, theirs))
check("...and another organization's jump host is refused", "j3" not in got and "jump host 'n1' is not in the inventory" in said[-1], said)
from ui.kit import InlineMessage
from ui.orgfield import went_to
more = [orgs.create(f"Org {i}", f"O{i}") for i in range(3)]
m = InlineMessage(); went_to(m, {acme: 1200, bolt: 5, more[0]: 4, more[1]: 2, more[2]: 1, 0: 7}, lambda *a: None)
check("with many, the three largest are named", m.text.text() == "Added 1,200 devices to Acme Charter, 5 devices to Bolt Logistics, 4 devices to Org 0 and the rest to 2 more organizations.", m.text.text())
went_to(m, {0: 7}, lambda *a: None)
check("nothing is said when all of it is here", not m.text.text())

print("== a session")
from types import SimpleNamespace as NS
v = dict(id=None, name="acme jump", kind="ssh", host="10.1.1.1", port=22, username="u", folder_id=None, device="", options={"remember": False}, org=acme, shared=0)
w.go("Sessions")
w.sessions._after_dialog(NS(session={}, values=lambda: dict(v), typed_password=lambda: "", wants_save=lambda: True, password=NS(text=lambda: ""), action="save", link_row=NS(apply=lambda n: None, linked=lambda: False), save_box=NS(isChecked=lambda: True)))
app.processEvents()
check("saved in Acme from Global: Sessions says so too", w.sessions.elsewhere.text.text() == "Added acme jump to Acme Charter.", w.sessions.elsewhere.text.text())
w.sessions.elsewhere.buttons[0].click(); app.processEvents()
check("...and goes there", db.home() == acme and "acme jump" in tree_names(w.sessions.tree) and w.tabs.currentWidget() is w.sessions, (db.home(), tree_names(w.sessions.tree)))
check("...where the message is gone", not w.sessions.elsewhere.isVisibleTo(w.sessions))

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
