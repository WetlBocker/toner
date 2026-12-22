# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# Where an address is without an API key: DB-IP's City Lite file (core/geodb.py), its download, and the pages that use it.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import gzip, http.server, ipaddress, os, struct, sys, threading, time
from datetime import date
from pathlib import Path
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "geo%d.db" % int(time.time())); os.environ["APPDATA"] = SP
import keyring
vault = {}
keyring.set_password = lambda s, k, v: vault.__setitem__((s, k), v)
keyring.get_password = lambda s, k: vault.get((s, k))
from core import db, geodb, iplookup, rdap, updates
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def refused(fn):
    try: fn()
    except updates.UpdateError as e: return str(e)
    return ""

# ---------------------------------------------------------------- a tiny file in the same format (MaxMind DB), written here
def enc(v):
    def head(kind, size):
        first = kind if kind < 8 else 0
        out = bytes([(first << 5) | min(size, 29)]) + (bytes([kind - 7]) if kind > 7 else b"")
        if size >= 285: raise ValueError("too long for this test")
        return out + (bytes([size - 29]) if size >= 29 else b"")
    if isinstance(v, Ptr): return bytes([0x28 | (v.at - 2048 >> 16) & 7]) + struct.pack(">H", v.at - 2048 & 0xffff) if v.at >= 2048 else bytes([0x20 | v.at >> 8, v.at & 255])
    if isinstance(v, bool): return bytes([int(v), 7])
    if isinstance(v, str): return head(2, len(v.encode())) + v.encode()
    if isinstance(v, float): return head(3, 8) + struct.pack(">d", v)
    if isinstance(v, int): b = v.to_bytes(4, "big").lstrip(b"\0"); return head(6, len(b)) + b
    if isinstance(v, list): return head(11, len(v)) + b"".join(map(enc, v))
    if isinstance(v, dict): return head(7, len(v)) + b"".join(enc(k) + enc(x) for k, x in v.items())
class Ptr:
    def __init__(self, at): self.at = at
def mmdb(nets, bits=28, kind="DBIP-City-Lite", shared=()):
    data, places = b"".join(enc(s) for s in shared), []
    for _net, rec in nets: places.append(len(data)); data += enc(rec)
    nodes = [[None, None]]
    for (net, _rec), at in zip(nets, places):
        n = ipaddress.ip_network(net); six = int(n.network_address); length = n.prefixlen + (96 if n.version == 4 else 0)
        node = 0
        for i in range(length):
            b = six >> (127 - i) & 1
            if i == length - 1: nodes[node][b] = ("data", at)
            else:
                if nodes[node][b] is None: nodes.append([None, None]); nodes[node][b] = len(nodes) - 1
                node = nodes[node][b]
    count = len(nodes)
    num = lambda r: count if r is None else count + 16 + r[1] if isinstance(r, tuple) else r
    tree = b""
    for l, r in nodes:
        l, r = num(l), num(r)
        tree += l.to_bytes(3, "big") + r.to_bytes(3, "big") if bits == 24 else struct.pack(">II", l, r) if bits == 32 else \
            (l & 0xffffff).to_bytes(3, "big") + bytes([(l >> 24) << 4 | r >> 24]) + (r & 0xffffff).to_bytes(3, "big")
    meta = {"node_count": count, "record_size": bits, "ip_version": 6, "database_type": kind, "build_epoch": 1796092966}
    return tree + b"\0" * 16 + data + b"\xab\xcd\xefMaxMind.com" + enc(meta)
LONDON = {"city": {"names": {"en": "London", "fr": "Londres"}}, "continent": {"code": "EU", "names": {"en": "Europe"}},
          "country": {"iso_code": "GB", "is_in_european_union": False, "names": {"en": "United Kingdom"}},
          "location": {"latitude": 51.5143, "longitude": -0.0912244}, "subdivisions": [{"names": {"en": "England"}}]}
US = {"city": {"names": {"en": "Mountain View"}}, "country": {"iso_code": "US", "names": {"en": "United States"}}, "location": {"latitude": 37.422, "longitude": -122.085}}
NETS = [("8.8.8.0/24", US), ("81.2.69.0/24", LONDON), ("2001:4860::/32", {"country": {"iso_code": "CA", "names": {"en": "Canada"}}})]

print("== reading the file")
def on_disk(raw, name="x.mmdb"):
    p = Path(SP) / name; p.write_bytes(raw); return p
for bits in (24, 28, 32):
    with geodb.Reader(on_disk(mmdb(NETS, bits))) as r:
        check(f"{bits}-bit records: IPv4, IPv6 and an address it doesn't have", r.get("81.2.69.142") == LONDON and r.get("2001:4860:4860::8888")["country"]["iso_code"] == "CA" and r.get("9.9.9.9") is None)
long = "x" * 200
with geodb.Reader(on_disk(mmdb([("8.8.8.0/24", {"a": Ptr(0), "b": Ptr(2 + 200)})], shared=(long, "far")))) as r:
    check("shared text (pointers) and long text", r.get("8.8.8.8") == {"a": long, "b": "far"}, r.get("8.8.8.8"))
def unreadable(raw):
    try:
        with geodb.Reader(on_disk(raw)) as r: r.get("8.8.8.8")
    except ValueError: return True
    return False
loop = mmdb([("8.8.8.0/24", {"a": Ptr(0)})], shared=())
check("a file that isn't one, is cut short, or points at itself is unreadable, never a crash or a hang", unreadable(b"<html>") and unreadable(b"") and unreadable(mmdb(NETS)[40:]) and unreadable(loop))

print("== the download")
served, asked = {}, []
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        asked.append(self.path); body = served.get(self.path)
        self.send_response(200 if body is not None else 404); self.send_header("Content-Length", str(len(body or b""))); self.end_headers(); self.wfile.write(body or b"")
    def log_message(self, *a): pass
web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler); threading.Thread(target=web.serve_forever, daemon=True).start()
check("it comes from DB-IP, over HTTPS, one file a month", geodb.URL.format(month="2026-12") == "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz" and geodb.HOST == "db-ip.com")
real_url, real_host = geodb.URL, geodb.HOST
geodb.URL, geodb.HOST = f"http://127.0.0.1:{web.server_address[1]}/{{month}}.gz", "127.0.0.1"
check("plain HTTP is refused", "not HTTPS" in refused(geodb.download))
updates.ALLOW_HTTP = True
geodb.today = lambda: date(2026, 12, 22)
check("nothing there yet", geodb.installed() is None and not geodb.stale())
served["/2026-12.gz"] = gzip.compress(mmdb(NETS))
seen = []
p = geodb.download(progress=lambda got, total: seen.append((got, total)))
check("this month's file, unpacked into Toner's data folder", p == geodb.installed() == db.base_path().parent / "ipdata" / "dbip-city-lite-2026-12.mmdb" and geodb.month_name() == "December 2026", p)
check("progress up to the whole size", seen[-1] == (len(served["/2026-12.gz"]),) * 2)
check("where an address is, in plain rows", geodb.lookup("81.2.69.142") == [("City", "London"), ("Region", "England"), ("Country", "United Kingdom (GB)"), ("Continent", "Europe"), ("Coordinates", "51.5143, -0.0912")], geodb.lookup("81.2.69.142"))
check("only what is known is a row", geodb.lookup("2001:4860::1") == [("Country", "Canada (CA)")])
check("an address it doesn't have", geodb.lookup("9.9.9.9") == [])

geodb.today = lambda: date(2027, 1, 1); asked.clear()
check("early in a month, before the new file is out, last month's is kept and not fetched again", geodb.download() == p and asked == ["/2027-01.gz"], asked)
check("...and it is due for a refresh", geodb.stale())
for what, raw in (("not gzip", b"<html>no</html>"), ("cut short", gzip.compress(mmdb(NETS))[:-30]), ("another kind of database", gzip.compress(mmdb(NETS, kind="GeoLite2-ASN"))), ("not a database", gzip.compress(b"hello"))):
    served["/2027-01.gz"] = raw
    check(f"{what}: refused, and the file that works stays", refused(geodb.download) and geodb.installed() == p and len(list(p.parent.iterdir())) == 1, list(p.parent.iterdir()))
real_max, geodb.MAX_SIZE = geodb.MAX_SIZE, 100
served["/2027-01.gz"] = gzip.compress(mmdb(NETS))
check("one that unpacks to far more than it should is refused", "larger" in refused(geodb.download))
geodb.MAX_SIZE = real_max
stop = threading.Event(); stop.set()
check("it can be cancelled", refused(lambda: geodb.download(cancel=stop)) == "cancelled" and geodb.installed() == p)
geodb.refresh(); geodb._refresher.join(10)
check("used after a new month began, it refreshes itself in the background", geodb.month_name() == "January 2027" and not geodb.stale() and len(list(p.parent.iterdir())) == 1)
asked.clear(); geodb.today = lambda: date(2027, 2, 9); geodb.refresh(); geodb._refresher.join(10)
check("one try each time Toner runs, not one per look-up", asked == [])
geodb.remove(); check("it can be removed", geodb.installed() is None)
served.clear(); check("no file at all is said", "could not" in refused(geodb.download).lower(), refused(geodb.download))

print("== the pages")
from PySide6.QtCore import QCoreApplication
from PySide6.QtWidgets import QApplication, QLabel
app = QApplication.instance() or QApplication([])
import ui.tools as T, ui.whois as W, ui.about as AB
from ui.settings_pages.general import ConnectionsPage
def pump(cond, n=300):
    for _ in range(n):
        QCoreApplication.processEvents(); time.sleep(.02)
        if cond(): return
rdap.lookup = lambda ip: {}; rdap.summary = lambda r: [("Holder", "Example")]
geodb.today = lambda: date(2026, 12, 22); served["/2026-12.gz"] = gzip.compress(mmdb(NETS))
def words(w): return " ".join(l.text() for l in w.findChildren(QLabel) if not l.isHidden())
CREDIT = "<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>"
w = W.WhoisDialog("81.2.69.142"); w.show(); pump(lambda: "Example" in w.registry.text())
check("WHOIS Lookup, with neither key nor file: offers the file, says its size and that places are found here", not w.get.isHidden() and "60 MB" in words(w.get) and "without asking anyone" in words(w.get), words(w.get))
w.get.start(); pump(lambda: "London" in w.where.text())
check("...and shows the place as soon as it is there, with DB-IP's credit linked", "London" in w.where.text() and CREDIT in w.where.text() and w.get.isHidden(), w.where.text())
check("the link can be clicked", w.where.openExternalLinks())
s = T.SubnetTab(); s.inp.setText("8.8.8.8/32"); s.lookup(); pump(lambda: "Mountain" in s.lookup_out.text())
check("Subnet Calculator: the same, from the file at once", "Mountain View" in s.lookup_out.text() and CREDIT in s.lookup_out.text())
s.inp.setText("9.9.9.9/32"); s.lookup(); pump(lambda: "9.9.9.9" in s.lookup_out.text())
check("an address not in the file is said", "9.9.9.9 is not in" in s.lookup_out.text(), s.lookup_out.text())
real_lookup, iplookup.lookup = iplookup.lookup, lambda ip: {"city": "From the provider"}
iplookup.set_key("k"); s.lookup(); pump(lambda: "provider" in s.lookup_out.text())
check("with an API key saved that provider is asked, with no DB-IP credit", "From the provider" in s.lookup_out.text() and "DB-IP" not in s.lookup_out.text(), s.lookup_out.text())
iplookup.lookup = real_lookup; vault.clear()
c = ConnectionsPage(); c.load()
check("Settings > Connections: which month's file is here", "December 2026" in c.location.status.text() and not c.location.remove.isHidden(), c.location.status.text())
c.location.remove.click()
check("...and it can be removed there", geodb.installed() is None and c.location.remove.isHidden() and "December" not in c.location.status.text())
served.clear(); s.lookup()
check("Subnet Calculator without it: offers it", not s.get.isHidden()); s.get.start(); pump(lambda: s.get.button.isEnabled())
check("a download that fails says why and can be tried again", "could not" in s.get.status.text().lower() and s.get.button.isEnabled(), s.get.status.text())
ab = AB.AboutTab()
check("About credits DB-IP as its licence asks", "IP location data: <a href='https://db-ip.com'>DB-IP City Lite</a>, by DB-IP.com, licensed under <a href='https://creativecommons.org/licenses/by/4.0/'>CC BY 4.0</a>" in words(ab))
s.shutdown(); w.close(); web.shutdown()
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
