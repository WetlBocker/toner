# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Every theme and contrast makes a stylesheet Qt accepts, and every section draws in each theme. Set TONER_RENDER_DIR to a folder to
# keep a picture of every theme on the Overview, Results, Inventory and Settings (the offscreen render step before a commit).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_os.environ.setdefault("QT_QPA_FONTDIR", r"C:\Windows\Fonts")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "render%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingrender%d" % int(time.time()))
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
from PySide6.QtCore import QtMsgType, qInstallMessageHandler
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication, QMessageBox
app = QApplication([])
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
import app as A
from ui import theme, themes

print("== every stylesheet parses")
complaints = []
qInstallMessageHandler(lambda kind, ctx, msg: complaints.append(msg) if "stylesheet" in msg.lower() or "Could not parse" in msg else None)
for name in themes.NAMES:
    for level in themes.CONTRASTS:
        app.setStyleSheet(theme.stylesheet(theme.tokens(dict(theme=name, contrast=level))))
app.processEvents()
check(f"{len(themes.NAMES) * len(themes.CONTRASTS)} stylesheets, none Qt complained about", not complaints, complaints[:3])

for i, (n, v) in enumerate((("core-sw1", "cisco"), ("edge-fw", "fortinet"), ("udm-pro", "unifi"), ("dist-sw2", "cisco"))):
    db.save_device(dict(name=n, vendor=v, host=f"10.0.0.{i + 1}", port=0, platform="cisco_ios" if v == "cisco" else "", username="u", site="default", verify_ssl=0, ha_expected=0, enabled=1, location="Chicago", details="", folder_id=None))
db.save_run([Result("core-sw1", "cpu", "OK", "12%", numeric=12.0), Result("core-sw1", "memory", "WARN", "86%", numeric=86.0), Result("edge-fw", "wan links", "OK", "2/2"),
             Result("udm-pro", "uptime", "OK", "41d"), Result("dist-sw2", "connection", "ERROR", "", "timeout")])
A.apply_look(app)
w = A.Main(); w.resize(1240, 760); w.show(); app.processEvents()
out = os.environ.get("TONER_RENDER_DIR")
if out:
    os.makedirs(out, exist_ok=True)

def shot(label, sec):
    w.go(sec); app.processEvents()
    img = w.grab().toImage()
    if out:
        img.save(os.path.join(out, f"{label.replace(' ', '_').replace('/', '-')}-{sec.replace('/', '-')}.png"))
    return img

print("== every theme draws the main sections")
errors = []
for name in themes.NAMES:
    db.set_setting("theme", name); w.settings_applied(); app.processEvents()
    try:
        for sec in ("Overview", "Results", "Inventory", "Settings"):
            img = shot(name, sec)
        bg = QColor(theme.current()["bg"])
        px = QColor(img.pixel(w.width() - 3, w.height() // 2))          # the page's right margin, where only the page is
        if px != bg:
            errors.append((name, "margin colour", px.name(), bg.name()))
    except Exception as e:
        errors.append((name, repr(e)))
    check(f"{name}: draws, in its own colours", not [e for e in errors if e[0] == name], [e for e in errors if e[0] == name])

print("== every section, light and dark, at the strongest contrast")
db.set_setting("contrast", "Most")
for name in ("Light", "Dark"):
    db.set_setting("theme", name); w.settings_applied(); app.processEvents()
    errs = []
    for sec in ("Overview", "Results", "Inventory", "Configs", "Scanning", "History", "Tools", "Sessions", "Automation/AI", "Settings", "About"):
        try:
            shot(f"{name} Most", sec)
        except Exception as e:
            errs.append((sec, repr(e)))
    check(f"{name}: all 11 sections draw", not errs, errs)
db.set_setting("contrast", "Normal"); db.set_setting("theme", "System"); w.settings_applied()

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
