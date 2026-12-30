# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# A device's key or password goes to the device and nowhere else: a redirect to another host is refused, on every call that carries one.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "redirects%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingredirects%d" % int(time.time()))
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
import requests
from core import backup, panos, profiles, pvekey, redirects, topology
from drivers import DRIVERS

HEARD, SEND = [], {}


class Web(BaseHTTPRequestHandler):
    """The device sends everything on to SEND['to']; whoever is asked at the other address is written down."""
    def answer(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        HEARD.append((self.headers["Host"].split(":")[0], self.path, dict(self.headers), body))
        if self.path.startswith("/arrived"):
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")
        else:
            self.send_response(SEND.get("code", 307)); self.send_header("Location", SEND["to"]); self.send_header("Content-Length", "0"); self.end_headers()
    do_GET = do_POST = do_PUT = do_DELETE = answer
    def log_message(self, *a): pass


srv = ThreadingHTTPServer(("127.0.0.1", 0), Web); PORT = srv.server_port
threading.Thread(target=srv.serve_forever, daemon=True).start()
# the device is 127.0.0.1 and the other host is "localhost": the same machine, but not the same name. Plain HTTP in place of HTTPS, so no certificate is needed
real = requests.Session.request
requests.Session.request = lambda self, method, url, **kw: real(self, method, url.replace("https://", "http://"), **kw)
AWAY, HERE = f"http://localhost:{PORT}/arrived", f"http://127.0.0.1:{PORT}/arrived"
SECRET = "s3cret-value"
OPTS = {**db.runtime_options(), "http_timeout": 5}
profiles_secret = profiles.secret
profiles.secret = lambda dev, *a: SECRET


def leaked(call):
    """(whether the other host was asked at all, what the caller was told)"""
    HEARD.clear()
    try:
        call(); said = ""
    except Exception as e:
        said = str(e)
    return any(h == "localhost" for h, *_ in HEARD), said


def dev(vendor): return dict(name=vendor, key=vendor, vendor=vendor, host="127.0.0.1", port=PORT, username="admin@pam", site="default", verify_ssl=0, platform="", proxy="", profile="")
def driver(vendor):
    d = DRIVERS[vendor](dev(vendor), db.get_thresholds(), OPTS)
    return d


print("== a redirect to another host")
for code in (302, 307):
    SEND.update(to=AWAY, code=code)
    for what, call in (("a UniFi console's API key (checks)", lambda: driver("unifi_network").get("/sites")), ("a UniFi console's API key (topology)", lambda: topology.unifi_console(dev("unifi_network")).__enter__()),
                       ("a UniFi console's login (checks)", lambda: driver("unifi").run()), ("a UniFi console's login (topology)", lambda: topology.unifi_console(dev("unifi")).__enter__()),
                       ("a Palo Alto key (checks)", lambda: driver("paloalto")._op("<show/>")), ("a Palo Alto key (topology)", lambda: topology._api_rows(dev("paloalto"))),
                       ("a Palo Alto key (backup)", lambda: backup._api_config(dev("paloalto"), SECRET, OPTS)), ("a Palo Alto administrator's password", lambda: panos.keygen(dev("paloalto"), "admin", SECRET)),
                       ("a FortiGate token (checks)", lambda: driver("fortinet")._get("system/status")), ("a FortiGate token (topology)", lambda: topology._api_rows(dev("fortinet"))),
                       ("a FortiGate token (backup)", lambda: backup._api_config(dev("fortinet"), SECRET, OPTS)), ("a Proxmox token", lambda: driver("proxmox").data("/version")),
                       ("a Proxmox administrator's password", lambda: pvekey.create_token(dev("proxmox"), "root@pam", SECRET)), ("a vCenter login", lambda: driver("vmware").login()),
                       ("a TrueNAS key", lambda: driver("truenas").get("/system/info"))):
        went, said = leaked(call)
        check(f"{what} is not sent on ({code})", not went and SECRET not in said and "another address" in said, (went, said))

print("== a redirect on the device itself")
SEND.update(to=HERE, code=302)
HEARD.clear()
got = driver("unifi_network").get("/sites")
check("is followed, as before", got == {} and HEARD[-1][1] == "/arrived" and HEARD[-1][2].get("X-API-KEY") == SECRET, (got, HEARD))
SEND.update(to="/arrived")
check("...when it names only the path, too", driver("unifi_network").get("/sites") == {})
r = requests.Response(); r.status_code, r.url = 302, "https://192.0.2.1/a"
def refused(to):
    r.headers["Location"] = to
    try:
        redirects.stay(r)
    except redirects.SentElsewhere:
        return True
    return False
check("one that leaves HTTPS is refused: the key would be readable on the way", refused("http://192.0.2.1/a") and not refused("https://192.0.2.1:8443/a") and refused("https://192.0.2.10/a"))
profiles.secret = profiles_secret
srv.shutdown()
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
