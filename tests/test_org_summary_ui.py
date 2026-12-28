# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# "Can turn its organization red" on a device, on several at once and in an exported file; and closing Toner while summaries are worked out.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":          # the offscreen platform finds no fonts on Windows by itself
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "orgsumui%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingorgsumui%d" % int(time.time()))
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
from PySide6.QtWidgets import QApplication
from PySide6.QtTest import QTest
app = QApplication([])
from core import bulk, importer, orgs, orgsummary
from ui.devicedialog import BulkEditDialog, DeviceDialog
from ui.orgboard import OrgBoard

def dev(name, vendor="cisco", system="", org=None):
    did = db.save_device(dict(name=name, vendor=vendor, host="10.0.0.1", port=0, platform="agent" if vendor == "windows" else "cisco_ios", username="u", site="default",
                              verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None, org=org))
    with db.within(org):
        if system: db.set_software(db.get_device(did), {"version": system})
        return {**db.get_device(did), "org": org or 0}

print("== on a device")
sw, pc = dev("sw"), dev("pc", "windows", "Microsoft Windows 11 Pro (build 26100)")
dlg = DeviceDialog(sw)
check("without organizations it is not shown", not dlg.form.isRowVisible(dlg.turns_red))
check("...nor when editing several", "turns_red" not in BulkEditDialog(2).rows)
acme = orgs.create("Acme Charter", "ACME")
dlg = DeviceDialog(sw)
box = dlg.turns_red
check("with organizations it is, with its name beside it", dlg.form.isRowVisible(box) and dlg.form.labelForField(box).text() == "Can turn its organization red")
check("it starts on Automatic, which says what that means for this device", box.currentData() == "" and box.currentText() == "Automatic (yes)"
      and [box.itemText(i) for i in (1, 2)] == ["Always", "Never"], box.currentText())
pcd = DeviceDialog(pc)
check("...for a PC too", pcd.turns_red.currentText() == "Automatic (no, it is a PC)", pcd.turns_red.currentText())
pcd.vendor.setCurrentIndex(pcd.vendor.findData("cisco"))
check("...and it follows the vendor", pcd.turns_red.currentText() == "Automatic (yes)")
check("nothing changed counts as nothing to save", dlg._snapshot() == dlg._start)
box.setCurrentIndex(box.findData("off"))
check("a choice counts as a change", dlg._snapshot() != dlg._start)
db.save_device({**sw, **dlg.values()})
check("saved, and shown the next time", db.get_device(sw["id"])["turns_red"] == "off" and DeviceDialog(db.get_device(sw["id"])).turns_red.currentText() == "Never")

print("== on several at once")
many = BulkEditDialog(2); row, choice = many.rows["turns_red"]
check("it is left alone unless ticked", "turns_red" not in many.operations())
row.setChecked(True); choice.setCurrentIndex(choice.findData("on"))
bulk.apply([sw, pc], many.operations())
check("ticked: both are changed", [db.get_device(x["id"])["turns_red"] for x in (sw, pc)] == ["on", "on"])
choice.setCurrentIndex(choice.findData("")); bulk.apply([pc], many.operations())
check("...and back to Automatic", db.get_device(pc["id"])["turns_red"] == "")

print("== in a file")
for kind in ("csv", "json", "yaml"):
    path = os.path.join(SP, "out." + kind)
    db.save_device({**db.get_device(pc["id"]), "turns_red": "off"})
    importer.write_rows(importer.export_rows([db.get_device(sw["id"]), db.get_device(pc["id"])]), path)
    back = [importer.normalize(r)[0]["turns_red"] for r in importer.load_rows(path)]
    check(f"{kind}: exported and read back", back == ["on", "off"], back)
row = {"name": "x", "vendor": "cisco", "host": "10.1.1.1"}
check("a file without the column, or with other words in it", [importer.normalize({**row, **more})[0]["turns_red"] for more in ({}, {"turns_red": ""}, {"turns_red": "never"}, {"turns_red": True}, {"turns_red": False}, {"turns_red": "?"})]
      == ["", "", "off", "on", "off", ""])

print("== a device moved to another organization keeps it")
orgs.move_devices([{**db.get_device(sw["id"]), "org": 0}], acme)
with db.within(acme): check("moved", [d["turns_red"] for d in db.list_devices() if d["name"] == "sw"] == ["on"])

print("== closing while summaries are worked out")
for n in range(6): orgs.create(f"Site {n}", f"S{n}")
done, real = [], orgsummary.update
def slowly(now=None): time.sleep(0.4); done.append(db.target()); return real(now)
orgsummary.update = slowly
b = OrgBoard(); b.fill(); QTest.qWait(200)
check("not one has a number yet, and it says so", b.summary == "counting, 7 to go" or "to go" in b.summary, b.summary)
check("...in the rows too", b.tree.topLevelItemCount() and b.tree.topLevelItem(0).text(1) == "Counting...")
began = time.monotonic(); b.shutdown()
check("closing waits for the one it is on, not for the rest", time.monotonic() - began < 1.5 and len(done) <= 2, (time.monotonic() - began, done))
b.fill(); QTest.qWait(100)
check("...and nothing is started after that", len(done) <= 2 and not b.reader)
b.resume(); orgsummary.update = real; b.fill()
end = time.monotonic() + 20
while b.busy() and time.monotonic() < end: QTest.qWait(10)
check("a reset that could not go ahead: the list works again", "to go" not in b.summary and len(b.known) == 8, b.summary)

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
