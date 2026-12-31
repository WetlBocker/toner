"""UniFi's rating of each part of a site (site lan, site vpn...): the row says which device or VPN is behind a bad one."""
# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, sys, time
os.environ["NETCHECK_DB"] = os.path.join(os.environ["SP"], "unifihealth%d.db" % int(time.time()))
import requests
from core import db
db.init()
import drivers.unifi as U
PASS = FAIL = 0
def check(name, cond, extra=""):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("  ok   " if cond else "  FAIL ") + name + (f"   [{extra}]" if extra and not cond else ""))

SECRET = "ipsec-shared-key"
def network(i, name, purpose="site-vpn", **k): return {"_id": i, "name": name, "purpose": purpose, "x_ipsec_pre_shared_key": SECRET, **k}
def device(name, kind, state): return {"name": name, "type": kind, "state": state, "mac": "aa:" + name}
DEVICES = [device("Gateway", "udm", 1), device("Core Switch", "usw", 1), device("USW Lite 8 PoE", "usw", 0), device("AP Yard", "uap", 6)]
NETS = [network("n0", "Default", "corporate"), network("n1", "Chicago office"), network("n2", "Denver office"),
        network("n3", "Old office", enabled=False), network("n4", "Remote users", "remote-user-vpn")]
UP1 = {"network_id": "n1", "type": "ipsec-vpn", "status": "CONNECTED"}
WORLD, asked = {}, []

class Resp:
    status_code, headers = 200, {}
    def __init__(self, body): self.body = body
    def raise_for_status(self):
        if isinstance(self.body, int): raise requests.HTTPError(f"{self.body} error")
    def json(self): return self.body
class Session:
    def __init__(self): self.headers, self.proxies, self.hooks = {}, {}, {"response": []}
    def post(self, url, **k): return Resp({})
    def get(self, url, **k):
        asked.append(url)
        if url.endswith("/self/sites"): return Resp({"data": [{"name": "abc1", "desc": "Default"}]})
        if url.endswith("/v2/api/site/abc1/vpn/connections"): return Resp(WORLD["connections"])
        key = {"device": "devices", "health": "health", "networkconf": "networks"}[url.rsplit("/", 1)[1]]
        return Resp(WORLD[key] if isinstance(WORLD[key], int) else {"data": WORLD[key]})
U.requests.Session = Session
DEV = dict(name="edge", vendor="unifi", host="127.0.0.1", port=0, username="u", site="Default", verify_ssl=0, enabled=1, password="pw")

def run(health, devices=DEVICES, networks=NETS, connections=None):
    """{part: (status, value, message)} of the site rows."""
    asked.clear()
    WORLD.update(health=health, devices=devices, networks=networks, connections={"connections": connections or []} if not isinstance(connections, int) else connections)
    rows = U.UnifiDriver(DEV, db.get_thresholds(), db.runtime_options()).run()
    assert SECRET not in repr([vars(r) for r in rows])
    return {r.check[5:]: (r.status, r.value, r.message) for r in rows if r.check.startswith("site ")}
def vpn(**k): return {"subsystem": "vpn", "status": "error", **k}
def lan(status="error", **k): return {"subsystem": "lan", "status": status, **k}

print("== devices")
r = run([lan(num_disconnected=1), {"subsystem": "wlan", "status": "warning"}, {"subsystem": "wan", "status": "error"}])
check("the LAN names the switch, not the access point", r["lan"] == ("WARN", "error", "USW Lite 8 PoE (disconnected)"), r)
check("the Wi-Fi names the access point, with its state", r["wlan"] == ("WARN", "warning", "AP Yard (heartbeat missed)"), r)
check("the internet names nothing when the gateway is connected", r["wan"] == ("WARN", "error", ""), r)
check("no device of its kind is down: UniFi's own number", run([lan(num_disconnected=2)], devices=DEVICES[:2])["lan"][2] == "2 disconnected")
check("...and nothing when UniFi gives none", run([lan(num_disconnected=0)], devices=DEVICES[:2])["lan"][2] == "")
many = run([lan()], devices=[device(f"sw{i}", "usw", 0) for i in range(9)])["lan"][2]
check("a long list is cut", many.count("(disconnected)") == 6 and many.endswith("(+3 more)"), many)
r = run([lan("ok", num_disconnected=1), {"subsystem": "vpn", "status": "unknown"}])
check("a part that is ok or not set up says nothing more", r == {"lan": ("OK", "ok", ""), "vpn": ("OK", "unknown", "")}, r)
check("...and costs the console no more calls (the fourth is the version, for Scanning)", len(asked) == 4 and sum("stat/sysinfo" in str(a) for a in asked) == 1, asked)

print("== VPNs")
r = run([vpn()], connections=[UP1])
check("the tunnel that is not connected is named; one that is up, one switched off and other networks are not", r["vpn"] == ("WARN", "error", "Denver office (not connected)"), r)
r = run([vpn()], connections=[UP1, {"network_id": "n2", "status": "CONNECTING"}])
check("one that is coming up says so", r["vpn"][2] == "Denver office (connecting)", r)
r = run([vpn()], networks=NETS + [network("n5", "Privacy VPN", "vpn-client")], connections=[UP1])
check("a VPN client counts too", r["vpn"][2] == "Denver office (not connected), Privacy VPN (not connected)", r)
r = run([vpn()], connections=[UP1, {"network_id": "n2", "status": "CONNECTED"}])
check("every tunnel is up: the row is OK, and tells UniFi's own rating", r["vpn"] == ("OK", "connected", 'every VPN is connected, though UniFi\'s own rating is "error"'), r)
HUB = [NETS[0], NETS[4], network("n6", "SD-WAN hub", vpn_type="sdwan-hub-spoke-tunnel"), network("n7", "WireGuard Server 2", "remote-user-vpn", vpn_type="wireguard-server")]
spoke = {"network_id": "n6", "type": "sdwan-hub-spoke-tunnel", "status": "CONNECTED"}
r = run([vpn(site_to_site_num_active=0, site_to_site_num_inactive=1)], networks=HUB, connections=[spoke])
check("an SD-WAN tunnel that is up, which UniFi counts as down: OK, and VPN servers with nobody on them don't matter", r["vpn"][:2] == ("OK", "connected"), r)
r = run([vpn()], networks=HUB)
check("...and a warning when it drops", r["vpn"] == ("WARN", "error", "SD-WAN hub (not connected)"), r)
counts = dict(site_to_site_num_active=1, site_to_site_num_inactive=2)
for what, k in (("the list of connections can't be read", dict(connections=404)), ("the networks can't be read", dict(networks=403)),
                ("the connections don't say whose they are", dict(connections=[{"type": "sdwan-hub-spoke-tunnel", "status": "CONNECTED"}])), ("no VPN is in the networks", dict(networks=NETS[:1]))):
    r = run([vpn(**counts)], **k)
    check(f"{what}: UniFi's own numbers, and no VPN is accused", r["vpn"] == ("WARN", "error", "site-to-site VPNs: 1 up, 2 down"), r)
check("...or nothing without them", run([vpn()], connections=404)["vpn"] == ("WARN", "error", ""))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
