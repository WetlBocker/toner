# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The port scanner Toner has built in (core/nettools.py TcpScan), used when nmap is not installed: only this computer is scanned.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import http.server, os, socket, sys, threading, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "ps%d.db" % int(time.time())); os.environ["APPDATA"] = SP
import keyring
keyring.set_password = lambda *a: None
keyring.get_password = lambda *a: None
from core import db, nettools as N
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def error(fn):
    try: fn()
    except ValueError as e: return str(e)
    return ""

print("== targets")
check("a range in the last number", N.expand_hosts("10.0.0.1-3") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
check("a range in any number, as nmap writes it", N.expand_hosts("10.0.1-2.5-6") == ["10.0.1.5", "10.0.1.6", "10.0.2.5", "10.0.2.6"])
check("two whole addresses", N.expand_hosts("10.0.0.254-10.0.1.1") == ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"])
check("a /22, without its network and broadcast addresses", len(N.expand_hosts("10.0.0.0/22")) == 1022)
check("a /16 is the most", len(N.expand_hosts("10.0.0.0/16")) == 65534 and "65,536" in error(lambda: N.expand_hosts("10.0.0.0/15")))
check("...for ranges and IPv6 too, without listing them first", "65,536" in error(lambda: N.expand_hosts("10-11.0-255.0-255.0-255")) and "65,536" in error(lambda: N.expand_hosts("2001:db8::/64")))
check("a backwards range is said", "10.0.0.9-2" in error(lambda: N.expand_hosts("10.0.0.9-2")) and "10.0.0.9-10.0.0.2" in error(lambda: N.expand_hosts("10.0.0.9-10.0.0.2")))
check("a number over 255 is said", bool(error(lambda: N.expand_hosts("10.0.0.1-300"))))
check("a name with a dash and digits is a name", N.expand_hosts("sw-1-2.lan") == ["sw-1-2.lan"] and N.expand_hosts("10.0.0.7") == ["10.0.0.7"])
check("the warning counts ranges the same way", [N.count_addresses(t) for t in ("10.0.0.1-50", "10.0.1-2.5-6", "10.0.0.254-10.0.1.1", "10.0.0.0/16", "host.lan")] == [50, 4, 4, 65536, 1])

print("== profiles")
P = N.BUILTIN_PROFILES
check("the common kinds of scan, without nmap", list(P) == ["Quick scan (30 common ports)", "Well-known ports (1 to 1024)", "Service and version detection",
      "Ping sweep (find live hosts)", "All TCP ports", "Custom ports"])
check("ports typed are used, whatever the profile", N.builtin_ports("Quick scan (30 common ports)", "22,80") == [22, 80])
check("without any, the profile's own", N.builtin_ports("Quick scan (30 common ports)", "") == N.COMMON_PORTS and len(N.builtin_ports("Well-known ports (1 to 1024)", " ")) == 1024
      and len(N.builtin_ports("All TCP ports", "")) == 65535)
check("a ping sweep has none", N.builtin_ports("Ping sweep (find live hosts)", "80") == [])
check("Custom ports needs some", "Ports look like" in error(lambda: N.builtin_ports("Custom ports", "")))

print("== scanning this computer")
class Web(http.server.BaseHTTPRequestHandler):
    server_version = "TonerTest/1.0"; sys_version = ""
    def do_HEAD(self): asked.append(self.path); self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
asked = []
web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web); threading.Thread(target=web.serve_forever, daemon=True).start()
def talker(first):
    s = socket.create_server(("127.0.0.1", 0)); got = []
    def serve():
        while True:
            try: c, _ = s.accept()
            except OSError: return
            if first: c.sendall(first)
            c.settimeout(3)
            try: got.append(c.recv(100))
            except OSError: got.append(b"")
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    return s, s.getsockname()[1], got
ssh, ssh_port, _ = talker(b"SSH-2.0-Toner_Test\x1b[31m\r\nmore")
mute, mute_port, mute_got = talker(b"")
web_port = web.server_address[1]
def scan(target, ports, **kw):
    out = []; t = N.TcpScan(target, ports, **kw); t.line.connect(out.append); t.run(); return out
out = scan("127.0.0.1", [ssh_port, mute_port])
check("open ports are listed, and counted", sum("open" in l and l.startswith("127.0.0.1:") for l in out) == 2 and out[-1] == "Done. 2 open port(s) found.", out)
N.WEB_PORTS = {web_port}
mute_got.clear()
out = scan("127.0.0.1", [ssh_port, web_port, mute_port], banners=True)
line = lambda p: next((l for l in out if l.startswith(f"127.0.0.1:{p}/")), "")
check("versions: what a service says first, plain text only", line(ssh_port).endswith("  SSH-2.0-Toner_Test"), line(ssh_port))
check("versions: a web server's name", "TonerTest/1.0" in line(web_port) and asked == ["/"], line(web_port))
time.sleep(.2)
check("versions: nothing is sent to a port that isn't a web one (a printer would print it)", "open" in line(mute_port) and not any(mute_got), mute_got)

print("== live hosts")
real_alive = N.alive
N.alive = lambda host: host in ("10.9.0.7", "127.0.0.1")
out = scan("10.9.0.1-20", [])
check("a sweep lists who answers", "10.9.0.7  up" in out and out[-1] == "Done. 1 of 20 host(s) answered.", out)
probed = []
class Quiet(N.TcpScan):
    def _probe(self, host, port): probed.append(host); return None
t = Quiet("10.9.0.0/20", N.COMMON_PORTS); t.run()
check("a big scan looks for live hosts first and scans only those", set(probed) == {"10.9.0.7"} and len(probed) == 30, len(probed))
probed.clear(); t = Quiet("10.9.0.1-20", [80]); t.run()
check("a small one tries every address, answering or not", len(set(probed)) == 20)
N.alive = lambda host: True
out = []; t = Quiet("10.9.0.0/16", list(range(1, 1025))); t.line.connect(out.append); probed.clear(); t.run()
check("one that would never end is refused, with what to do", "Error:" in out[-1] and "Narrow" in out[-1] and not probed, out[-1:])
N.alive = real_alive
real_ping, N.pinger.ping_once = N.pinger.ping_once, lambda h, ms=1000: None
N.LIVE_PORTS = (ssh_port,)
check("a host that ignores ping but has a usual port open is live", N.alive("127.0.0.1"))
closed = socket.create_server(("127.0.0.1", 0)); N.LIVE_PORTS = (closed.getsockname()[1],); closed.close()
if sys.platform != "win32":                   # (Windows retries a refused connection for about two seconds, past the wait)
    check("...or one that refuses a connection", N.alive("127.0.0.1"))
N.pinger.ping_once = lambda h, ms=1000: 1.0
check("...or answers a ping", N.alive("192.0.2.1"))
N.pinger.ping_once = real_ping

print("== stopping, and the page")
t = N.TcpScan("127.0.0.1", range(1, 60000)); out = []; t.line.connect(out.append); t.stop(); began = time.time(); t.run()
check("Stop ends a long scan at once", out[-1] == "Stopped." and time.time() - began < 5, out[-1:])
from PySide6.QtCore import QCoreApplication
from PySide6.QtWidgets import QApplication
app = QApplication.instance() or QApplication([])
import ui.tools as T
real_find = N.find_nmap; N.find_nmap = lambda: None
s = T.ScanTab()
items = lambda: [s.profile.itemText(i) for i in range(s.profile.count())]
check("without nmap the profiles are the built-in ones, and can be chosen", items() == list(P) and s.profile.isEnabled())
check("the page says nmap is optional", "optional" in s.engine.text() and "built-in" in s.engine.text(), s.engine.text())
db.set_setting("scan_confirm_over", 0)
s.target.setText("127.0.0.1"); s.ports.setText(str(ssh_port)); s.profile.setCurrentText("Service and version detection"); s.start()
for _ in range(300):
    QCoreApplication.processEvents(); time.sleep(.02)
    if s.go.isEnabled(): break
check("a scan from the page uses the profile chosen", "SSH-2.0-Toner_Test" in s.out.toPlainText(), s.out.toPlainText())
N.find_nmap = lambda: "/usr/bin/nmap"; s._nmap_installed()
check("once nmap is installed its own profiles take over", items() == list(N.NMAP_PROFILES) and "nmap (" in s.engine.text())
N.find_nmap = real_find; s.shutdown(); ssh.close(); mute.close(); web.shutdown()
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
