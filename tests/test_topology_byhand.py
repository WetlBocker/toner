# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Links and notes added by hand, and folded folders and locations, on the topology page (ui/topology.py, ui/byhand.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topobyhand%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopobyhand%d" % int(time.time()))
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
from core import byhand, fold, topoexport, topology
def dev(name, host, folder="", location="", vendor="cisco"):
    db.save_device(dict(name=name, vendor=vendor, host=host, port=0, platform="", username="", site="default", verify_ssl=0, ha_expected=0, enabled=1, location=location, notes="", tags="", folder_id=db.ensure_folder_path(folder)))
for args in (("core", "192.0.2.1", "HQ"), ("hq-sw1", "192.0.2.2", "HQ"), ("br-fw", "192.0.2.9", "Branch", "Lyon", "fortinet"), ("br-sw", "192.0.2.10", "Branch", "Lyon"), ("lab", "192.0.2.20")): dev(*args)
def nb(d, p, name, rp, **k): return {"device": d, "from": d, "protocol": "LLDP", "local_port": p, "remote_name": name, "remote_port": rp, "remote_desc": "", "remote_addr": "", **k}
def both(a, p, b, q): return [nb(a, p, b, q), nb(b, q, a, p)]
L2 = both("core", "Gi1/0/1", "hq-sw1", "Gi1/0/48") + both("core", "Gi1/0/3", "br-fw", "port1") + both("core", "Gi1/0/4", "br-fw", "port2") + both("br-fw", "port3", "br-sw", "Gi1/0/1") \
    + [nb("br-sw", f"Gi1/0/{i}", f"SEP00112233AA0{i}", "Port 1", remote_caps="Phone") for i in (5, 6)]
from PySide6.QtCore import QPointF, Qt
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox, QPushButton
app = QApplication([])
from ui import byhand as B, topology as U
tab = U.TopologyTab(); tab.resize(1500, 1000); tab.show()
def pump():
    for _ in range(10): app.processEvents()
pump()
view = tab.l2
card = lambda v=view: "\n".join(x.text() for x in v.card.findChildren(QLabel) if x.isVisibleTo(v.card))
buttons = lambda v=view: {b.text(): b for b in v.card.findChildren(QPushButton) if b.isVisibleTo(v.card)}
legend = lambda: [view.legend_lay.itemAt(i).widget().text() for i in range(view.legend_lay.count())]
line = lambda a, b: next((e for e in view.lines if {e.a.name, e.b.name} == {a, b}), None)
acts = lambda n, layer="l2": dict(tab.node_actions(n, layer))
drawing = lambda: dict(zip(("tiles", "links"), tab.diagram(view)))

print("== the window for a link")
places = [("core", "core"), ("hq-sw1", "hq-sw1"), ("Acme device aa:00:00:00:00:01", "aa:00:00:00:00:01")]
w = B.HandLinkDialog(places, {"a": "core"})
check("the tile it was asked from is the first end", w.ends["a"].currentText() == "core" and w.ends["b"].currentText() == "")
w.ends["b"].setEditText("acme DEVICE aa:00:00:00:00:01"); check("the text of an entry is that device", w.values()["b"] == "aa:00:00:00:00:01", w.values())
said = []; QMessageBox.warning = staticmethod(lambda *a: said.append(a[2]))
w.ends["b"].setEditText("core"); w._save(); check("both ends one: it says so and stays open", "same device" in said[0] and not w.result() and not byhand.kept()["links"], said)
w.ends["b"].setEditText("Provider"); w.ports["a"].setText("Gi1/0/9"); w.text.setText("Circuit 4711"); w._save()
check("a name of your own", w.result() == 1 and byhand.kept()["links"][0]["b"] == "Provider" and byhand.kept()["links"][0]["a_port"] == "Gi1/0/9", byhand.kept())

print("== before any discovery")
tab.redraw(); pump()
check("the map has what was added", set(view.boxes) == {"core", "Provider"} and line("core", "Provider") is not None, list(view.boxes))
check("...and says so", "1 link added by hand" in tab.changes_line.text() and "Added by hand" in legend() and "0 link(s)" in tab.status.text(), (tab.changes_line.text(), tab.status.text()))

print("== after a discovery")
topology.remember(L2, []); tab._load(); pump()
e = line("core", "Provider")
check("it is there with the links that were found", e is not None and len(view.lines) == 6, len(view.lines))
check("a line of its own kind with its port", e._pen().style() == Qt.PenStyle.DashDotDotLine and e.texts() == ("Gi1/0/9", ""), e.texts())
check("it is counted by itself, not as a link that was found", tab.stat_links[1].text() == "6 + 0" or tab.stat_links[1].text() == "5 + 0", tab.stat_links[1].text())
check("no check takes it for a one-way link", "added by hand" in U.link_tip(e.link, "l2") and "one end" not in U.link_tip(e.link, "l2") and "Circuit 4711" in U.link_tip(e.link, "l2") and tab.oneway_list.count() == 0, U.link_tip(e.link, "l2"))
tab.select_link(e.link, "l2"); check("its card: what it is, Edit and Remove", "Added by hand" in card() and "Circuit 4711" in card() and "Gi1/0/9" in card() and set(buttons()) >= {"Edit...", "Remove"}, (card(), list(buttons())))
r = next(r for r in tab._table_rows() if r[1] == "by hand"); check("the Links table has it, with the note", r[2] == "core" and r[4] == "Provider" and r[-1] == "Circuit 4711" and {len(x) for x in tab._table_rows()} == {len(U.LINK_COLS)}, r)
tab.show_path("hq-sw1", "Provider", "l2"); check("a path runs over it", "2 links" in card() and "Provider" in card(), card()); tab.select(None, "l2")
tab.seen.set("both"); pump(); check("links seen from both ends: not this one", line("core", "Provider") is None); tab.seen.set("all"); pump()
tab.protocol.set("CDP"); pump(); check("another protocol: it stays", line("core", "Provider") is not None); tab.protocol.set("both"); pump()
check("what a person added has no Add to inventory, an own menu entry for links and notes", "Add to inventory..." not in acts("Provider") and {"Add a link...", "Note..."} <= set(acts("Provider")) and {"Add a link...", "Note..."} <= set(acts("core")), list(acts("Provider")))
i = byhand.save_link({"a": "core", "b": "hq-sw1", "a_port": "Gi1/0/1", "text": "Patched through rack 3"}); tab.redraw(); pump()
e = line("core", "hq-sw1"); check("one that a discovery has found is that link", len(view.lines) == 6 and not e.link.get("own") and e._pen().style() == Qt.PenStyle.SolidLine)
tab.select_link(e.link, "l2"); check("...whose card has the text", "Patched through rack 3" in card() and "Remove what was added by hand" in buttons(), card())
buttons()["Remove what was added by hand"].click(); pump(); check("...until it is removed", [l["b"] for l in byhand.kept()["links"]] == ["Provider"] and line("core", "hq-sw1") is not None)
i = byhand.save_link({"a": "SEP00112233AA05", "b": "lab", "text": "Test lead"}); tab.redraw(); pump()
check("a phone with a link of its own is a tile of its own", "SEP00112233AA05" in view.boxes and line("SEP00112233AA05", "lab").texts() == ("Test lead", ""), list(view.boxes)); byhand.remove(i)

print("== notes")
answers = []; U.ask_note = lambda parent, about, text="": answers.append((about, text)) or NOTE
NOTE = "Replace in 2027, order the new one before the summer"; acts("core")["Note..."](); pump()
check("a note about a tile is under its name, short", view.boxes["core"].sub.startswith("192.0.2.1 · Replace in 2027") and view.boxes["core"].sub.endswith("…") and answers[-1] == ("core", ""), view.boxes["core"].sub)
tab.select("core", "l2"); check("whole on its card and its tip", NOTE in card() and NOTE in view.boxes["core"].toolTip(), card())
tab.find.setText("summer"); pump(); check("the search finds it by its note", view.boxes["core"].opacity() == 1 and view.boxes["br-sw"].opacity() < 1, {n: b.opacity() for n, b in view.boxes.items()}); tab.find.setText(""); pump()
NOTE = None; acts("core")["Note..."](); check("Cancel changes nothing, and the window has the text", answers[-1][1].startswith("Replace") and len(byhand.kept()["notes"]) == 1)
NOTE = "Building B\nsecond floor, <b>key</b> at the desk of 8.8.8.8"; tab.edit_note(layer="l2", at=QPointF(400, -80)); pump()
check("a note that stands on the map", len(view.notes) == 1 and view.notes[0].text == NOTE and (view.notes[0].pos().x(), view.notes[0].pos().y()) == (400, -80))
check("it is part of the picture", view.scene().sceneRect().contains(QPointF(400, -80)))
view.notes[0].setPos(500, -90); view.on_moved(); tab.redraw(); pump()
check("dragged: it stays there", (view.notes[0].pos().x(), view.notes[0].pos().y()) == (500, -90) and byhand.kept()["notes"][-1]["x"] == 500)
tab.relayout(); pump(); check("Re-run layout leaves it", view.notes[0].pos().x() == 500 and not tab.l3.notes)
d = drawing(); box = next(t for t in d["tiles"] if str(t["id"]).startswith("note")); xml = topoexport.drawio_xml("Layer 2", d["tiles"], d["links"])
check("the diagram for draw.io has it, and Visio", box["label"] == NOTE and "Building B" in xml and "<b>key" not in xml and topoexport.vsdx_bytes("Layer 2", d["tiles"], d["links"])[:2] == b"PK")
import xml.dom.minidom as _m; check("...as a file that can be read", bool(_m.parseString(xml)))
from PySide6.QtWidgets import QFileDialog
out = os.path.join(SP, "share.drawio"); QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (out, "")); tab.save_shared("drawio"); text = open(out, encoding="utf-8").read()
check("the copy to share hides an address in a note, and the map keeps it", "8.8.8.8" not in text and "Building B" in text and view.notes[0].text == NOTE)
NOTE = ""; tab.edit_note(view.notes[0].note); pump(); check("emptied: it is gone", not view.notes and len(byhand.kept()["notes"]) == 1)

print("== a folder as one tile")
db.set_setting("topology_folded", None)
tab._list_folds(); menu = {a.text(): a for a in tab.fold_menu.actions() if a.text()}
check("the menu has the folders and locations of what is on the map", {"Unfold all", "Branch  (2)", "HQ  (2)", "Lyon  (2)"} <= set(menu) and not menu["Unfold all"].isEnabled(), list(menu))
total = len(tab._table_rows()); counts = tab.stat_devices[1].text(), tab.stat_links[1].text()
menu["Branch  (2)"].trigger(); pump()
T = "Folder » Branch"
check("ticked: one tile for its devices and phones", T in view.boxes and not {"br-fw", "br-sw"} & set(view.boxes) and view.boxes[T].caption == "Branch" and view.boxes[T].group == 2 and view.boxes[T].sub == "2 devices" and tab.fold_btn.text() == "1 folded", list(view.boxes))
e = line("core", T); check("its links to the core are one line that says how many", e.texts() == ("2 links", "") and e.link["count"] == 2)
check("the Links table and the counts are as before", len(tab._table_rows()) == total and (tab.stat_devices[1].text(), tab.stat_links[1].text()) == counts and "br-fw" in {c for r in tab._table_rows() for c in r}, (total, len(tab._table_rows())))
tab.select_link(e.link, "l2"); check("the line's card has each cable", "core Gi1/0/3" in card().replace("core  ", "core ") or "Gi1/0/3  ⇄  br-fw port1" in card(), card())
tab.select(T, "l2"); check("the tile's card: its devices, what they are, its links", "br-fw" in card() and "br-sw" in card() and "Firewall: 1" in card() and "2 links" in card() and "Folder, folded into one tile" in card() and "Unfold" in buttons(), card())
check("the legend has it", "Folded folder or location" in legend(), legend())
tab.find.setText("br-sw"); pump(); check("the search finds a device in it", view.boxes[T].opacity() == 1 and view.boxes["hq-sw1"].opacity() < 1); tab.find.setText(""); pump()
check("the picture's file has it", any(t["label"] == "Branch" for t in drawing()["tiles"]))
db.device_health = lambda *a, **k: {"br-sw": {"status": "FAIL"}, "br-fw": {"status": "OK"}}; tab.redraw(); pump()
check("it is as ill as the worst in it", view.boxes[T].status == "FAIL", view.boxes[T].status)
tab.select(T, "l2"); check("...and its card says how many", "1 FAIL" in card(), card())
class Reads:
    def link(self, l): return None
    def down(self, n): return n == "br-fw"
view.show_live(Reads(), {}); check("Live: one that does not answer shows on it", view.boxes[T].status == "FAIL" and "does not answer" in view.boxes[T].toolTip())
view.show_live(None, None)
view.boxes[T].setPos(900, 300); view.on_moved(); tab.redraw(); pump(); check("dragged: it stays there", (view.boxes[T].pos().x(), view.boxes[T].pos().y()) == (900, 300))
view.on_open(T); pump(); check("a double-click unfolds it", {"br-fw", "br-sw"} <= set(view.boxes) and T not in view.boxes and not fold.folded() and tab.fold_btn.text() == "None")
a = acts("br-sw"); check("a device's menu folds what it is in", {"Fold folder Branch", "Fold location Lyon"} <= set(a), list(a))
a["Fold location Lyon"](); pump(); check("...a location", "Location » Lyon" in view.boxes and "Unfold" in acts("Location » Lyon"))
tab2 = U.TopologyTab(); check("it is folded the next time too", "Location » Lyon" in tab2.l2.boxes); tab2.deleteLater()
fold.set_folded([]); tab.redraw(); pump()

print("== who may")
U.viewonly.looking = lambda org=None: True; U.viewonly.refused = lambda w, org=None: True
check("an archived organization: nothing to add, only to fold", "Note..." not in acts("core") and "Add a link..." not in acts("core") and "Fold folder HQ" in acts("core"))
n = byhand.kept(); tab.edit_link(); tab.edit_note(); tab.remove_by_hand(n["links"][0]["id"]); check("...by no other way", byhand.kept() == n)

print(f"\n{ok} passed, {bad} failed")
raise SystemExit(1 if bad else 0)
