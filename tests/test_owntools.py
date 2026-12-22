# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Tools Toner fetches into its own folder on Windows (core/owntools.py), and Install... there (core/installer.py, ui/installdlg.py).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import hashlib, http.server, io, os, sys, threading, time, zipfile
from pathlib import Path
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "own%d.db" % int(time.time())); os.environ["APPDATA"] = SP
import keyring
keyring.set_password = lambda *a: None
keyring.get_password = lambda *a: None
from core import db, extvault, installer, iperf, nettools, openssl, owntools, platforms, sessions, updates
db.init()
real_windows = platforms.WINDOWS
def windows(on): platforms.WINDOWS = installer.WINDOWS = on

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def refused(fn):
    try: fn()
    except updates.UpdateError as e: return str(e)
    return ""

print("== what Toner fetches")
for tool, d in owntools.DOWNLOADS.items():
    check(f"{tool}: over HTTPS, from a named host, with its version in the address", d.url.startswith("https://") and d.host in d.url and d.version in d.url)
    check(f"{tool}: its SHA-256 and size are fixed in Toner", len(d.sha256) == 64 and set(d.sha256) <= set("0123456789abcdef") and d.size > 100000)
    check(f"{tool}: the program is the first file kept", d.files[0].endswith(".exe"))
check("nmap is never fetched by Toner (its licence)", "nmap" not in owntools.DOWNLOADS)

print("== download, check, unpack")
def zipped(**files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, data in files.items(): z.writestr(n.replace("__", "/").replace("_dot_", "."), data)
    return b.getvalue()
GOOD = zipped(tool_dot_exe=b"MZ one", lib_dot_dll=b"dll", __up_dot_exe=b"outside", readme_dot_txt=b"not kept")
served = {"body": GOOD}
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", str(len(served["body"]))); self.end_headers(); self.wfile.write(served["body"])
    def log_message(self, *a): pass
web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler); threading.Thread(target=web.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{web.server_address[1]}"
def entry(version="1.0", body=GOOD, files=("tool.exe", "lib.dll"), host="127.0.0.1", url=None):
    return owntools.Download(version, url or f"{BASE}/tool-{version}.zip", hashlib.sha256(body).hexdigest(), len(body), files, host)
real_downloads = dict(owntools.DOWNLOADS)
owntools.DOWNLOADS["iperf3"] = entry()
check("plain HTTP is refused", "not HTTPS" in refused(lambda: owntools.install("iperf3")))
updates.ALLOW_HTTP = True
windows(True)
check("nothing there yet", owntools.find("iperf3") == "" and not owntools.outdated("iperf3", ""))
seen = []
path = owntools.install("iperf3", progress=lambda got, total: seen.append((got, total)))
here = Path(owntools.folder())
check("it lands in Toner's own data folder", here == db.base_path().parent / "tools" and path == str(here / "iperf3" / "1.0" / "tool.exe") and Path(path).read_bytes() == b"MZ one", path)
check("only the files named are kept", sorted(p.name for p in Path(path).parent.iterdir()) == ["lib.dll", "tool.exe"])
check("the zip and the working folder are gone", [p.name for p in (here / "iperf3").iterdir()] == ["1.0"], list((here / "iperf3").iterdir()))
check("progress is told, up to the whole size", seen and seen[-1] == (len(GOOD), len(GOOD)), seen)
check("and Toner finds it there", owntools.find("iperf3") == path)
check("the newest copy is not out of date", not owntools.outdated("iperf3", path))

served["body"] = GOOD[:-1] + b"X"
owntools.DOWNLOADS["iperf3"] = entry("1.1")
check("a file that is not the one Toner knows is thrown away", "does not match" in refused(lambda: owntools.install("iperf3")))
served["body"] = GOOD + b"more"
check("...and one of another size", "bytes" in refused(lambda: owntools.install("iperf3")))
check("...leaving the copy that works", owntools.find("iperf3") == path and [p.name for p in (here / "iperf3").iterdir()] == ["1.0"])
check("a copy older than the one this Toner knows is out of date", owntools.outdated("iperf3", path))
check("...but not a program of the person's own", not owntools.outdated("iperf3", r"C:\iperf3\iperf3.exe"))
served["body"] = GOOD
new = owntools.install("iperf3")
check("updating puts the new one in place of the old", owntools.find("iperf3") == new and [p.name for p in (here / "iperf3").iterdir()] == ["1.1"])
owntools.DOWNLOADS["iperf3"] = entry("1.2", host="example.com")
check("another host is refused", "127.0.0.1" in refused(lambda: owntools.install("iperf3")))
owntools.DOWNLOADS["iperf3"] = entry("1.2", files=("tool.exe", "gone.dll"))
check("a zip without the program's files is refused", "gone.dll" in refused(lambda: owntools.install("iperf3")) and os.path.exists(new))
stop = threading.Event(); stop.set()
owntools.DOWNLOADS["iperf3"] = entry("1.3")
check("it can be cancelled", refused(lambda: owntools.install("iperf3", cancel=stop)) == "cancelled" and owntools.find("iperf3") == new)
(Path(new).parent / "lib.dll").unlink()
check("a copy with a file missing isn't used", owntools.find("iperf3") == "")

print("== where each tool is looked for")
owntools.DOWNLOADS["iperf3"] = entry("1.4"); own = owntools.install("iperf3")
real_which, real_saved = platforms.shutil.which, platforms.saved_path
platforms.shutil.which = lambda n, path=None: None
check("iperf3: Toner's own copy, with nothing on PATH", iperf.find_iperf3("") == own)
mine = os.path.join(SP, "mine.exe"); open(mine, "w").close()
check("iperf3: one chosen on the page still wins", iperf.find_iperf3(mine) == mine)
owntools.DOWNLOADS["bw"] = entry("2.0"); bw = owntools.install("bw")
check("bw: Toner's own copy, for Bitwarden and Vaultwarden", extvault.find_cli("bitwarden") == bw == extvault.find_cli("vaultwarden"))
check("bw: one chosen in Settings still wins", extvault.find_cli("bitwarden", mine) == mine)
platforms.shutil.which = lambda n, path=None: rf"C:\New\{n}.exe" if path == "SAVED" else None
platforms.saved_path = lambda: "SAVED"
for what, got in (("nmap", nettools.find_nmap()), ("openssl", openssl.find_openssl()), ("vncviewer", sessions.find_vnc_viewer())):
    check(f"{what}: found when it was added to PATH after Toner started", got == rf"C:\New\{what}.exe", got)
windows(False)
check("not looked for in Toner's folder elsewhere", owntools.find("iperf3") == "")
check("elsewhere PATH is asked once, as it is", platforms.which("nmap") is None)
platforms.shutil.which, platforms.saved_path = real_which, real_saved

print("== Install... on Windows")
windows(True)
have = {"winget"}
installer.shutil.which = lambda n, path=None: rf"C:\W\{n}.exe" if n in have else None
m = installer.methods("iperf3")
check("iperf3 is fetched by Toner", [x.kind for x in m] == ["download"] and m[0].shown == owntools.DOWNLOADS["iperf3"].url and not m[0].root)
n = installer.methods("nmap")
check("nmap comes through winget, with its own installer showing", [x.kind for x in n] == ["winget"] and n[0].text == "winget: winget install Insecure.Nmap"
      and installer.command(n[0])[1:] == ["install", "--id", "Insecure.Nmap", "--exact", "--source", "winget", "--accept-package-agreements", "--accept-source-agreements", "--interactive"],
      installer.command(n[0]) if n else n)
check("TigerVNC and OpenSSL too", [installer.methods(t)[0].shown for t in ("vnc", "openssl")] == ["winget install TigerVNC.TigerVNC", "winget install ShiningLight.OpenSSL.Light"])
have.clear()
real_local = os.environ.get("LOCALAPPDATA"); os.environ["LOCALAPPDATA"] = SP
check("without winget nmap isn't offered, and the tools Toner fetches still are", installer.methods("nmap") == [] and installer.methods("bw")[0].kind == "download")
apps = Path(SP) / "Microsoft" / "WindowsApps"; apps.mkdir(parents=True); (apps / "winget.exe").write_text("")
check("winget is found in its own folder when PATH lacks it", installer.methods("nmap")[0].argv[0] == str(apps / "winget.exe"))
os.environ.pop("LOCALAPPDATA"); os.environ.update({"LOCALAPPDATA": real_local} if real_local else {})
check("Ansible isn't offered on Windows", installer.methods("ansible") == [])

from PySide6.QtCore import QCoreApplication
from PySide6.QtWidgets import QApplication, QLabel, QRadioButton
app = QApplication.instance() or QApplication([])
from core import audit
from ui import installdlg
def pump(cond, n=300):
    for _ in range(n):
        QCoreApplication.processEvents(); time.sleep(0.02)
        if cond(): return
owntools.DOWNLOADS["iperf3"] = entry("1.5")
d = installdlg.InstallDialog("iperf3")
said = " ".join(l.text() for l in d.findChildren(QLabel))
check("the window says where it comes from and that it is checked", "127.0.0.1" in said and "1.5" in said and "own folder" in said and not d.findChildren(QRadioButton), said)
check("there is no command to copy", d.copy.isHidden() and d.go.isEnabled())
served["body"] = GOOD + b"more"
d.start(); pump(lambda: d.go.isEnabled())
check("a bad download is said, and can be tried again", "bytes" in d.result.text() and not d.ok and d.go.isEnabled(), d.result.text())
served["body"] = GOOD
d.start(); pump(lambda: d.ok)
check("installed from the window", d.ok and d.result.text() == "iperf3 is installed." and owntools.find("iperf3").endswith(os.path.join("1.5", "tool.exe")), d.result.text())
check("...and in the audit log", any("tool installed" in str(r) and "1.5" in str(r) for r in audit.recent(5)))
have.add("winget")
d = installdlg.InstallDialog("nmap")
d.output.setPlainText("$ winget install Insecure.Nmap\nSuccessfully installed"); d.proc = object()
real_find, nettools.find_nmap = nettools.find_nmap, lambda: None
d._finished(0, None)
check("finished but not found is said as that, not as a failed install", "could not find nmap" in d.result.text() and not d.ok, d.result.text())
nettools.find_nmap = lambda: "nmap.exe"; d.proc = object(); d._finished(0, None)
check("winget's install is noticed", d.ok and d.result.text() == "nmap is installed.")
nettools.find_nmap = real_find; have.clear()
b = installdlg.button("iperf3")
installdlg.refresh(b, "iperf3", "")
check("missing: Install...", not b.isHidden() and b.text() == "Install...")
installdlg.refresh(b, "iperf3", owntools.find("iperf3"))
check("there and current: no button", b.isHidden())
owntools.DOWNLOADS["iperf3"] = entry("1.6")
installdlg.refresh(b, "iperf3", owntools.find("iperf3"))
check("Toner's own copy out of date: Update...", not b.isHidden() and b.text() == "Update...")

print("== the pages")
import ui.tools3 as T3, ui.opensslui as OU, ui.vaultsettings as VS, ui.rdpprompt as RP
owntools.DOWNLOADS["iperf3"] = entry("1.6")
platforms.shutil.which = lambda n, path=None: r"C:\W\winget.exe" if n == "winget" else None
real_cands, openssl.CANDIDATES = openssl.CANDIDATES, ()
ip = T3.IperfTab()
check("iperf3: the old copy still runs, with Update...", ip.exe == owntools.find("iperf3") and not ip.install_iperf.isHidden() and ip.install_iperf.text() == "Update...")
ip.exe = None; ip._where()
check("iperf3 missing: the page points at Install..., not at PATH", "Install..." in ip.where.text() and "PATH" not in ip.where.text() and ip.install_iperf.text() == "Install...", ip.where.text())
owntools.install("iperf3"); ip._iperf_installed()
check("...and uses it at once", ip.exe.endswith(os.path.join("1.6", "tool.exe")) and ip.install_iperf.isHidden())
import shutil as _sh
_sh.rmtree(Path(owntools.folder()) / "bw")
f = VS._Fields("bitwarden"); f.show_where()
check("Bitwarden CLI missing: Install... and no PATH", not f.install.isHidden() and f.where.text() == "bw.exe was not found. Choose Install... and Toner gets the Bitwarden CLI for you, or choose bw.exe with Browse...", f.where.text())
f.boxes["cli"].setText(r"C:\gone\bw.exe"); owntools.install("bw"); f._installed()
check("...then it is used, with nothing left to do", f.install.isHidden() and f.where.isHidden() and "tool.exe" in f.boxes["cli"].placeholderText())
f = VS._Fields("onepassword"); f.show_where()
check("1Password CLI missing: the same", not f.install.isHidden() and f.where.text() == "op.exe was not found. Choose Install... and Toner gets the 1Password CLI for you, or choose op.exe with Browse...", f.where.text())
c = OU.CommandTab()
check("OpenSSL missing: Install... beside it", c.exe == "" and not c.install.isHidden() and "Install..." in c.where.text(), c.where.text())
offers = []
real_offer, RP._offer_install = RP._offer_install, lambda parent, title, text, tool: offers.append((text, tool)) or False
real_vnc, sessions.find_vnc_viewer = sessions.find_vnc_viewer, lambda: None
check("no VNC viewer: TigerVNC is offered", RP.start_vnc(None, {"host": "10.0.0.1"}) is False and offers and offers[0][1] == "vnc" and "apt" not in offers[0][0], offers)
RP._offer_install, sessions.find_vnc_viewer = real_offer, real_vnc
platforms.shutil.which, openssl.CANDIDATES = real_which, real_cands
owntools.DOWNLOADS.clear(); owntools.DOWNLOADS.update(real_downloads)
installer.shutil.which = real_which
windows(real_windows)
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
