# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Settings with Global picked: the pickers offer every organization's groups, gathered on a thread, and no organization's devices;
# Settings > Agents has a row per organization.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time, threading
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "groups%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roaminggroups%d" % int(time.time()))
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
from datetime import datetime, timedelta, timezone
from PySide6.QtWidgets import QApplication
app = QApplication([])
import app as A
A.apply_look(app)
from core import agents, orgs, service
from ui import groupnames
from ui.settings_pages.monitoring import MonitoringProfileDialog
from ui.widgets import GroupPicker

def dev(name, org=None, vendor="cisco", location="", tags="", folder=None):
    with db.within(org):
        fid = db.create_folder(folder) if folder else None
        db.save_device(dict(name=name, vendor=vendor, host="10.0.0.%d" % (len(name) + 1), port=0, platform="", username="u", site="default", tags=tags,
                            verify_ssl=0, ha_expected=0, enabled=1, location=location, details="", folder_id=fid))
def until(fn, seconds=10):
    end = time.monotonic() + seconds
    while not fn() and time.monotonic() < end:
        app.processEvents(); time.sleep(0.005)
    app.processEvents()
    return fn()
gathered = lambda: groupnames.names().worker is None and groupnames.names().at > 0

print("== without organizations")
dev("own-sw", location="HQ", tags="core")
p = GroupPicker(); groupnames.offer(p, ["Location: HQ", "Tag: gone"])
check("the picker has the groups there are, and nothing is gathered", list(p.boxes) == ["Vendor: Cisco", "Location: HQ", "Tag: core"] and p.selected() == ["Location: HQ"]
      and groupnames.names().worker is None, (list(p.boxes), p.selected()))

print("== with Global picked")
acme, bolt, old = orgs.create("Acme", "ACME"), orgs.create("Bolt", "BOLT"), orgs.create("Old", "OLD")
dev("acme-fw", acme, "fortinet", "Springfield", "edge, core", "Firewalls")
dev("bolt-pc", bolt, "windows", "Shelbyville"); dev("old-sw", old, "aruba", "Ogdenville")
orgs.set_archived(old, True)
with db.within(acme):
    check("an organization's own labels, read without its devices", db.own_labels() == db.group_labels()[1:] and "Folder: Firewalls" in db.own_labels(), db.own_labels())
go, real = threading.Event(), db.own_labels
threads = []
db.own_labels = lambda: (threads.append(threading.current_thread() is threading.main_thread()), go.wait(10), real())[2]
p = GroupPicker(); groupnames.offer(p, ["Tag: core", "Location: Springfield"])
check("Global's own at once, and what was ticked stays although it is not known yet", list(p.boxes) == ["Vendor: Cisco", "Location: HQ", "Tag: core", "Location: Springfield"]
      and p.selected() == ["Tag: core", "Location: Springfield"], (list(p.boxes), p.selected()))
p.boxes["Location: HQ"].setChecked(True)
changed = []; p.changed.connect(lambda: changed.append(1))
go.set(); until(gathered)
EVERY = ["Vendor: Cisco", "Vendor: FortiGate", "Vendor: Windows", "Location: HQ", "Location: Shelbyville", "Location: Springfield", "Folder: Firewalls", "Tag: core", "Tag: edge"]
from core import display
EVERY = [f"Vendor: {v}" for v in sorted((display.vendor_name(x) for x in ("cisco", "fortinet", "windows")), key=str.lower)] + EVERY[3:]
check("every organization's when they arrive, in order, without an archived one's", list(p.boxes) == EVERY, list(p.boxes))
check("...ticks are kept, those not saved too, and it is not a change", set(p.selected()) == {"Location: HQ", "Location: Springfield", "Tag: core"} and not changed, p.selected())
check("gathered on a thread, one organization after another", threads == [False, False], threads)
check("no device of an organization is offered", not [l for l in groupnames.scopes() if l.startswith("Device: ") and l != "Device: own-sw"], groupnames.scopes())
groupnames.offer(p)
check("asked again a moment later, it uses what it has", groupnames.names().worker is None and list(p.boxes) == EVERY)
groupnames.offer(p, ["Location: Nowhere"])
check("a saved group nobody has now stays ticked: saving must not turn it into every device", p.selected() == ["Location: Nowhere"] and list(p.boxes) == EVERY + ["Location: Nowhere"])
db.own_labels = real

print("== the pages")
w = A.Main(); w.resize(1300, 900); w.show(); app.processEvents(); w.go("Settings"); app.processEvents()
st = w.settings
page = lambda t: next(p for p in st.pages if p.title == t)
for t in ("Checks", "Config backups", "Scanning"):
    pickers = [x for x in page(t).findChildren(GroupPicker)]
    check(f"{t}: its picker offers them", pickers and all("Location: Springfield" in x.boxes for x in pickers), [list(x.boxes) for x in pickers])
sched = next(x for x in page("Checks").pages() if x.title == "Automation")
sched.groups.boxes["Location: Springfield"].setChecked(True); sched.save()
check("a group only one organization has can be saved for Global's schedule", db.get_setting("schedule_groups") == ["Location: Springfield"])
picked = {}
for org in (0, acme, bolt):
    with db.within(org):
        alive = service._groups_alive(db.get_setting("schedule_groups"))
        picked[org] = None if alive is None else [d["name"] for d in service.own_devices(alive)]
check("...and covers that organization's devices only", picked == {0: None, acme: ["acme-fw"], bolt: None}, picked)
sched.load()
check("...and is still ticked when the page is opened again", sched.groups.selected() == ["Location: Springfield"])
th = page("Thresholds"); th.add_row("Tag: edge")
combo = th.table.cellWidget(th.table.rowCount() - 1, 0)
items = [combo.itemText(i) for i in range(combo.count())]
check("Thresholds: an override can be for one too, and for Global's own devices", combo.currentText() == "Tag: edge" and {"Location: Springfield", "Device: own-sw"} <= set(items) and "Device: acme-fw" not in items, items)
th.remove_row()
dlg = MonitoringProfileDialog({"name": "x", "vendor": "cisco", "checks": [], "thresholds": {}, "scopes": ["Tag: edge", "Device: own-sw"]})
check("a monitoring profile: no vendor groups, its vendor's own devices, its picks ticked", dlg.scope.selected() == ["Tag: edge", "Device: own-sw"]
      and not [l for l in dlg.scope.boxes if l.startswith("Vendor: ")] and [l for l in dlg.scope.boxes if l.startswith("Device: ")] == ["Device: own-sw"], list(dlg.scope.boxes))
db.set_setting("schedule_groups", ["Tag: edge"])
groupnames.names().known, groupnames.names().at = {}, 0.0
st.reload(); groupnames.names().ask(); before = bool(st.dirty_pages() or st.unsaved_count()); snap = st.dirty_pages()
until(gathered)
check("names that arrive while the page is open are not unsaved changes", not before and not bool(st.dirty_pages() or st.unsaved_count()) and "Location: Springfield" in sched.groups.boxes, (snap, st.dirty_pages(), st.unsaved_count()))
db.set_setting("schedule_groups", []); st.reload()

print("== what reads every organization's file is read when its page is opened")
from core import audit
with db.within(acme): audit.log("device added", "acme-fw")
reads, real_recent = [], audit.recent
audit.recent = lambda *a, **k: reads.append(1) or real_recent(*a, **k)
st.select_page("General"); st.reload(); w.go("Overview"); w.go("Settings"); app.processEvents()
check("filling Settings does not read the audit log of every organization", not reads, reads)
st.select_page("Audit log"); app.processEvents()
ap = page("Audit log")
check("opening the page does, once", len(reads) == 1 and "acme-fw" in [ap.table.item(i, 4).text() for i in range(ap.table.rowCount())] and not st.unsaved_count(), reads)
st.select_page("Organizations"); app.processEvents()
check("Organizations too", page("Organizations").table.rowCount() == 3 and page("Organizations").table.item(0, 3).text() == "1")
audit.recent = real_recent
st.select_page("General")

print("== inside an organization")
w.set_org(acme); app.processEvents()
check("only its own groups are offered", list(sched.groups.boxes) == groupnames.labels() == db.group_labels()[1:] and "Location: Shelbyville" not in sched.groups.boxes, list(sched.groups.boxes))
w.set_org(0); app.processEvents()

print("== Settings > Agents")
def report(org, name, ago=1, version="2.0"):
    with db.within(org), db.connect() as c:
        c.execute("INSERT INTO agent_reports(device, token_hash, received_at, source, version, report, token_org) VALUES(?,?,?,?,?,?,?)",
                  (name, "h" + name, (datetime.now(timezone.utc) - timedelta(minutes=ago)).isoformat(), "10.0.0.1", version, "{}", org))
report(0, "own-pc"); report(acme, "a1"); report(acme, "a2", ago=100000); report(bolt, "b1", version="")
with db.within(bolt), db.connect() as c: c.execute("UPDATE agent_reports SET token_org=NULL")
for org in (0, acme, bolt):
    with db.within(org):
        rows, n = agents.overview(), agents.tally()
        silent = float(db.get_thresholds()["agent_silent"]["fail"])
        check(f"the count of {db.org_name(org)} is what its list says", n == {"agents": len(rows), "silent": sum(r["age"] > silent for r in rows), "old_scripts": sum(r["old_script"] for r in rows)}, (n, rows))
ag = page("Agents")
check("nothing is counted before the page is opened", ag.counts.sums is None and ag.counts.worker is None)
st.select_page("Agents"); app.processEvents()
until(lambda: ag.counts.worker is None)
ag.refresh()
check("until they are counted it says so, or what it counted last", "Counting" in ag.computers.text() or ag.counts.sums is not None)
until(lambda: ag.counts.worker is None)
t = ag.counts.table
got = [[t.item(r, c).text() for c in range(4)] for r in range(t.rowCount())]
check("a row per organization: computers, silent ones, older scripts", got == [["Global", "1", "", ""], ["Acme", "2", "1", ""], ["Bolt", "1", "", "1"]], got)
check("...and the total in words", ag.computers.text().startswith("4 computer(s) report through an agent, 1 silent. They are listed under Inventory > Agents in their organization")
      and "1 computer uses an older agent script" in ag.computers.text(), ag.computers.text())
w.set_org(acme); app.processEvents()
check("inside an organization: its own, without the table", not ag.counts.isVisibleTo(ag) and ag.computers.text().startswith("2 computer(s) report through an agent, 1 silent. They are listed under Inventory > Agents, where"), ag.computers.text())
w.set_org(0); app.processEvents()
until(lambda: ag.counts.worker is None)
w.strip.refresh() if hasattr(w, "strip") else None

print("== a monitoring profile for one device of an organization, opened in Global")
from ui.settings_pages.monitoring import MonitoringProfileDialog
p = {"name": "Edge", "vendor": "cisco", "checks": ["cpu"], "thresholds": {}, "scopes": ["Device: only-in-acme", "Location: Gone"]}
dlg = MonitoringProfileDialog(p, [])
until(lambda: groupnames.names().worker is None)
check("OK without a change keeps the device and the group nobody has", sorted(dlg.values()["scopes"]) == sorted(p["scopes"]), dlg.values()["scopes"])
check("...and All devices can be picked", list(dlg.scope.boxes)[0] == "All devices", list(dlg.scope.boxes))
new = MonitoringProfileDialog(None, [])
own = [l for l in new.scope.boxes if l.startswith("Device: ")]
if own: new.scope.set_selected(own[:1])
new.vendor.setCurrentIndex(new.vendor.findData("fortinet"))
check("another vendor for a new one drops the devices of the vendor before", not [l for l in new.scope.selected() if l.startswith("Device: ")], new.scope.selected())
w.dashboard.org_board.shutdown(); st.shutdown()
w.close()
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
