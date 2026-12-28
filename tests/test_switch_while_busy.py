# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Another organization is picked while a run, a scan, a discovery, a backup, a playbook or a CVE check of the one before is still going:
# what it finds is kept in its own organization, and never listed in the other. Both have a device called edge.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":          # the offscreen platform finds no fonts on Windows by itself
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, sys, threading, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "busy%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingbusy%d" % int(time.time()))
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
from PySide6.QtWidgets import QApplication
app = QApplication([])
import app as A
A.apply_look(app)
from core import advisories, agents, audit, orgs, topology
import ui.results as R

def dev(name, org, host):
    db.save_device(dict(name=name, vendor="cisco", host=host, port=0, platform="cisco_ios", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1,
                        location="", details="", folder_id=None, org=org))
def until(cond, ms=15000):
    end = time.monotonic() + ms / 1000
    while not cond() and time.monotonic() < end:
        app.processEvents(); time.sleep(0.005)
    app.processEvents()
    return cond()
def settle(s=0.3):
    end = time.monotonic() + s
    while time.monotonic() < end: app.processEvents(); time.sleep(0.005)

acme, bolt = orgs.create("Acme", "ACME"), orgs.create("Bolt", "BOLT")
dev("edge", acme, "10.1.0.1"); dev("acme-sw", acme, "10.1.0.2"); dev("edge", bolt, "10.2.0.1")
with db.within(bolt): db.save_run([Result("edge", "cpu", "FAIL", "99%")])
gate, half = threading.Event(), threading.Event()          # gate: the work may end; half: its first device is done
def fresh(): gate.clear(); half.clear()
w = A.Main(); w.show(); app.processEvents()
alerts = []
w.notifier.handle_run = lambda results, ran, scheduled: alerts.append(([(r.device, r.org) for r in results], ran))

print("== a run")
def run_all(devices, th, on_results=None, **k):
    on_results([Result(devices[0]["name"], "cpu", "OK", "1%", org=devices[0]["org"])]); half.set(); gate.wait(20)
    on_results([Result(d["name"], "cpu", "OK", "1%", org=d["org"]) for d in devices[1:]])
R.run_all = run_all
listed = lambda tab=w.results: sorted({r.device for r in tab.results})
w.set_org(acme); w.go("Results"); w.results.start(); until(half.is_set); settle()
check("a run in Acme lists its first device", len(listed()) == 1 and w.results.running())
w.set_org(bolt); settle()
check("in Bolt, its own stored results are listed while Acme's run goes on", [(r.device, r.value) for r in w.results.results] == [("edge", "99%")] and w.results.running(), w.results.results)
check("...the button says why it waits", not w.results.run_btn.isEnabled() and "Acme" in w.results.run_btn.toolTip(), w.results.run_btn.toolTip())
check("...and nothing in Bolt looks as if it is being checked", not w.dashboard.checking and not w.inventory.pane.running.isVisible())
w.set_org(acme); settle()
check("back in Acme the rows so far are there again", len(listed()) == 1 and w.results.ran is w.results.results)
w.set_org(bolt); gate.set(); until(lambda: not w.results._active); settle()
check("when it ends Bolt's list is still Bolt's", [(r.device, r.value) for r in w.results.results] == [("edge", "99%")], w.results.results)
check("...and the button works again", w.results.run_btn.isEnabled() and w.results.run_btn.toolTip() == w.results.RUN_TIP)
with db.within(acme): got = sorted((r["device"], r["value"]) for r in db.latest_results()[0])
with db.within(bolt): mine = [(r["device"], r["value"]) for r in db.latest_results()[0]]
check("the run is in Acme's file, and not in Bolt's", got == [("acme-sw", "1%"), ("edge", "1%")] and mine == [("edge", "99%")], (got, mine))
check("...and its alerts are Acme's", len(alerts) == 1 and {o for _d, o in alerts[0][0]} == {acme} and len(alerts[0][0]) == 2, alerts)
w.set_org(acme); settle()
check("Acme lists the whole run", listed() == ["acme-sw", "edge"])

print("== a scan")
def scan_all(devices, on_rows=None, **k):
    half.set(); gate.wait(20); on_rows([Result(d["name"], advisories.SOFTWARE, "OK", "17.9", org=d["org"]) for d in devices])
real_scan, advisories.scan_all = advisories.scan_all, scan_all
fresh(); db.set_setting("scan_enabled", True) ; w.go("Scanning"); w.scanning.start(); until(half.is_set)
w.set_org(bolt); gate.set(); until(lambda: not w.scanning._active); settle()
with db.within(acme): got = {r["device"] for r in db.latest_scan_results()[0]}
with db.within(bolt): mine = db.latest_scan_results()[0]
check("it is kept in Acme, and Bolt lists nothing of it", got == {"edge", "acme-sw"} and not mine and not listed(w.scanning), (got, mine, listed(w.scanning)))

print("== a discovery")
def collect(devs, *a, **k):
    half.set(); gate.wait(20)
    return [{"device": d["key"], "from": d["key"], "local_port": "Gi1", "remote_name": "acme-secret", "remote_port": "Gi2", "protocol": "CDP"} for d in devs], [], {}
real_collect, topology.collect = topology.collect, collect
t = w.tools.topology
fresh(); w.set_org(acme); w.go("Tools"); t.start(); until(half.is_set)
w.set_org(bolt); settle(.1)
check("the page says whose discovery is going on", "Acme" in t.status.text() and not t.go.isEnabled(), t.status.text())
gate.set(); until(lambda: not t.running()); settle()
with db.within(acme): got = {r["device"] for r in topology.last()["rows"]}
with db.within(bolt): mine = topology.last()
check("the map is kept in Acme, and Bolt's file has none", got == {"edge", "acme-sw"} and not mine["rows"] and not mine["at"], (got, mine))
check("...nor its page", not t.rows and not t.nodes and t.go.isEnabled() and not t.status.text())
w.set_org(acme); settle(.1)
check("in Acme it is on the page", {r["device"] for r in t.rows} == {"edge", "acme-sw"})
fresh(); t.start(); gate.set(); until(lambda: not t.running()); settle()
check("one that ends where it began is drawn as before", {r["device"] for r in t.rows} == {"edge", "acme-sw"} and t.go.isEnabled())
topology.collect = real_collect

print("== a backup")
from core import backup
def backup_many(devices, workers=5, on_result=None, opts=None):
    half.set(); gate.wait(20); return [Result(d["name"], backup.CHECK_NAME, "OK", "unchanged", org=d["org"]) for d in devices]
real_backup, backup.backup_many = backup.backup_many, backup_many
fresh(); w.go("Configs"); w.configs.start(); until(half.is_set); w.set_org(bolt); gate.set(); until(lambda: not w.configs.running()); settle()
with db.within(bolt): mine = [e["action"] for e in audit.recent(50)]
with db.within(acme): got = [e["action"] for e in audit.recent(50)]
check("the audit log of Acme has it, Bolt's has not", "config backup" in got and "config backup" not in mine, (got, mine))
backup.backup_many = real_backup

print("== a playbook")
import ui.automation as AU
from core import ansible
real_run, seen = ansible.run, []
ansible.run = lambda *a, **k: (half.set(), gate.wait(20), seen.append(db.target()))
fresh(); w.set_org(acme); worker = AU._RunWorker(None); worker.start(); until(half.is_set); w.set_org(bolt); gate.set(); until(lambda: not worker.isRunning())
check("its run is written where it was started", seen == [acme], seen)
ansible.run = real_run

print("== Check CVEs")
def check_all(devices, cves, on_rows=None, asked=None, stop=None):
    row = lambda d: {"device": d["name"], "cve": cves[0], "status": "OK", "details": "", "link": ""}
    on_rows([row(devices[0])]); half.set(); gate.wait(20); on_rows([row(d) for d in devices[1:]])
real_check, advisories.check_all = advisories.check_all, check_all
fresh(); w.set_org(acme); w.go("Scanning"); w.scanning.check_cves(); dlg = w.scanning.cve_dialog
dlg.box.setPlainText("CVE-2024-55591"); dlg.check(); until(half.is_set); until(lambda: dlg.rows)
old = dlg.worker
w.set_org(bolt); settle(.1)
check("in Bolt the window is empty, with the CVEs still typed", not dlg.rows and not dlg.info.text() and dlg.go.isEnabled() and "55591" in dlg.box.toPlainText(), dlg.rows)
gate.set(); until(lambda: not old.isRunning()); settle()
check("...and what Acme's check still finds is not added", not dlg.rows and not dlg.info.text(), dlg.rows)
dlg.check(); until(lambda: not dlg.running() and dlg.go.isEnabled())
check("it can be used at once", [r["device"] for r in dlg.rows] == ["edge"], dlg.rows)
advisories.check_all = real_check; dlg.hide()

print("== agents being counted")
with db.within(acme), db.connect() as c:
    c.execute("INSERT INTO agent_reports(device, token_hash, received_at, source, version, report, token_org) VALUES('edge','h','2026-12-28T00:00:00+00:00','x','2.0','{}',?)", (acme,))
tally = agents.tally
def slow():
    if threading.current_thread() is not threading.main_thread(): half.set(); gate.wait(20)
    return tally()
agents.tally = slow
fresh(); w.set_org(0); w.go("Settings"); w.settings.select_page("Agents"); until(half.is_set)
ag = next(p for p in w.settings.pages if p.title == "Agents")
w.set_org(bolt); gate.set(); until(lambda: ag.counts.worker is None); settle(.1)
check("the other organizations' counts do not appear in Bolt", not ag.counts.isVisibleTo(ag), ag.counts.table.rowCount())
agents.tally = tally

print("== the line at the bottom, in Global")
w.set_org(0); w.go("Overview"); until(lambda: not w.dashboard.org_board.busy()); w.strip.refresh()
check("a run of an organization counts as the last one", w.strip.run.text().startswith("Last run "), w.strip.run.text())
w.set_org(bolt); app.processEvents(); w.strip.refresh()
check("...an organization has its own", "1 check" in w.strip.run.text(), w.strip.run.text())
w.dashboard.org_board.shutdown(); w.settings.shutdown()
w.close()
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
