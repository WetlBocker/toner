# Run directly (python tests/test_cvedb.py) or all together (python tests/run_all.py). Its own throw-away database and a fake release server.
# The CVE database (core.cvedb): fetching a signed release, refusing anything else, keeping it up to date, and what it says about a version.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import http.server, json, os, threading, time
from datetime import datetime, timedelta, timezone
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "cvedb%d" % int(time.time()), "toner.db"); os.environ["APPDATA"] = SP
os.makedirs(os.path.dirname(os.environ["NETCHECK_DB"]), exist_ok=True)
from core import db
db.init()
from core import signedfile, cvedb, updates
import _cvefixture as F

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

served, asked = {}, []
class Web(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        asked.append(self.path)
        body = served.get(self.path)
        self.send_response(200 if body is not None else 404); self.send_header("Content-Length", str(len(body or b""))); self.end_headers(); self.wfile.write(body or b"")
web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web); threading.Thread(target=web.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{web.server_address[1]}"

print("== where it comes from")
check("the manifest is the latest release's, on GitHub", cvedb.MANIFEST_URL == "https://github.com/WetlBocker/toner-cve-data/releases/latest/download/manifest.json")
check("the key shipped is the one the releases are signed with", [signedfile.key_id(k) for k in cvedb.KEYS] == ["b5eb9d56d2e08aca"])
check("how often: once a day unless changed, kept for the whole program", db.get_setting("cve_update") == "daily" and {"cve_update", "cve_checked", "cve_sequence", "cve_error"} <= db.GLOBAL_ONLY)
cvedb.MANIFEST_URL, cvedb.HOSTS, updates.ALLOW_HTTP = base + "/manifest.json", ("127.0.0.1",), True

old, new, other = F.key(), F.key(), F.key()
cvedb.KEYS = (F.public(old), F.public(new))
FORTI = {"cve": "CVE-2024-55591", "product": "fortinet:fortios", "start": "7.0.0", "end": "7.0.17", "fixed": ["7.0.17"], "cvss": 9.6, "kev": "2025-01-14", "title": "Authentication bypass in Node.js websocket module"}
DATA = F.database([FORTI])
def offer(sequence=100, k=old, data=DATA, **over):
    manifest, packed = F.release(data, k, sequence, base, **over)
    served["/manifest.json"], served["/cve.sqlite.xz"] = manifest, packed
def refused(words):
    before = cvedb.installed()
    try: cvedb.update()
    except updates.UpdateError as e:
        left = [p.name for p in cvedb.folder().iterdir()] if cvedb.folder().is_dir() else []
        return words in str(e) and cvedb.installed() == before and len(left) == (2 if before else 0) or (str(e), left)
    return "not refused"

print("== only a release signed with a key Toner has")
check("nothing here yet", cvedb.installed() is None and cvedb.manifest() is None)
offer(k=other); r = refused("not signed"); check("another key's signature is refused, and nothing is fetched or kept", r is True and "/cve.sqlite.xz" not in asked, r)
offer(); m = json.loads(served["/manifest.json"]); m["payload"] = m["payload"].replace('"sequence": 100', '"sequence": 101'); served["/manifest.json"] = json.dumps(m).encode()
r = refused("not signed"); check("a manifest changed after signing is refused", r is True, r)
for junk in (b"", b"<html>", b"[]", b'{"payload": 1, "signatures": {}}', b'{"payload": "{}", "signatures": {"%s": "!!"}}' % F.key_id(old).encode(), b'{"payload": "{}", "signatures": [1]}'):
    served["/manifest.json"] = junk; r = refused("could not be read" if junk in (b"", b"<html>", b"[]") else "not signed"); check(f"junk is refused: {junk[:30]}", r is True, r)
served["/manifest.json"] = b"x" * (cvedb.MANIFEST_MAX + 1); r = refused("could not be read"); check("a manifest far too large is not read to its end", r is True, r)
offer(schema=2); r = refused("newer version of Toner"); check("a format this Toner doesn't know says so", r is True, r)
offer(url="https://example.com/cve.sqlite.xz"); r = refused("example.com"); check("a file from somewhere else is refused, signed or not", r is True, r)

print("== the file itself")
offer(sha256="0" * 64); r = refused("checksum"); check("another checksum is refused", r is True, r)
offer(size=10); r = refused("10 bytes"); check("more bytes than stated is refused", r is True, r)
offer(unpacked_size=len(DATA) - 1); r = refused("larger than"); check("more than stated once unpacked is refused", r is True, r)
offer(unpacked_size=len(DATA) + 1); r = refused("cut short"); check("less than stated is refused", r is True, r)
offer(data=F.database([FORTI], user_version=2)); r = refused("could not be read"); check("a file of another format than its manifest says is refused", r is True, r)
offer(data=b"not a database" * 100); r = refused("could not be read"); check("a file that is not a database is refused", r is True, r)
offer(); served["/cve.sqlite.xz"] = None; r = refused("404"); check("a missing file is refused", r is True, r)
stop = threading.Event(); stop.set(); offer()
try: cvedb.update(cancel=stop); check("cancelling stops it", False)
except updates.UpdateError as e: check("cancelling stops it", str(e) == "cancelled" and cvedb.installed() is None, e)

print("== putting it in place")
steps = []
offer(); got = cvedb.update(progress=lambda a, b: steps.append((a, b)))
check("a good release is kept, with its signed manifest and nothing else", got is True and cvedb.installed() == 100 and sorted(p.name for p in cvedb.folder().iterdir()) == ["toner-cve-100.db", "toner-cve-100.json"])
check("progress is told, in bytes of the download", steps and steps[-1][0] == steps[-1][1] == len(served["/cve.sqlite.xz"]), steps[-1:])
asked.clear(); check("the same release again: nothing new, nothing downloaded", cvedb.update() is False and asked == ["/manifest.json"], asked)
offer(99); r = refused("older"); check("an older release than the one accepted is refused", r is True, r)
offer(200, new); check("the second key works too, and the older copy is removed", cvedb.update() is True and cvedb.installed() == 200 and len(list(cvedb.folder().iterdir())) == 2)
offer(300, signers=[other, new]); check("a release with an unknown signature beside a known one is accepted (a key being changed)", cvedb.update() is True and cvedb.installed() == 300)
(cvedb.folder() / "toner-cve-300.json").write_bytes(b"{}")
check("a copy whose manifest is not signed is not used", cvedb.installed() is None and cvedb.manifest() is None)
offer(250); r = None
try: cvedb.update()
except updates.UpdateError as e: r = str(e)
check("...and an older release still isn't taken in its place", "older" in (r or ""), r)
offer(300); check("...the same one is", cvedb.update() is True and cvedb.installed() == 300)

print("== kept up to date when it is used")
def due(kind, checked_hours_ago, always=False):
    db.set_setting("cve_update", kind)
    db.set_setting("cve_checked", (datetime.now(timezone.utc) - timedelta(hours=checked_hours_ago)).strftime(cvedb.FMT) if checked_hours_ago is not None else "")
    asked.clear(); cvedb.refresh(always); return bool(asked)
check("once a day: after a day, not before", due("daily", 25) and not due("daily", 23))
check("before every scan", due("scan", 0))
check("once a week", due("weekly", 24 * 7 + 1) and not due("weekly", 24 * 6))
check("only by hand: never", not due("manual", None) and not due("manual", 9999, always=True))
check("Check CVEs asks each time, unless it is by hand only", due("daily", 1, always=True))
check("a clock that was set back does not stop it", due("daily", -48))
offer(400); due("daily", 25); check("a new release is taken then", cvedb.installed() == 400 and db.get_setting("cve_error") == "")
check("...and it is not asked for again the same day", (asked.clear(), cvedb.refresh(), asked)[2] == [])
served["/manifest.json"] = None
due("daily", 25); check("a failure keeps the copy that is here, says why, and tries again next time", cvedb.installed() == 400 and "404" in db.get_setting("cve_error") and (asked.clear(), cvedb.refresh(), asked)[2] == ["/manifest.json"], db.get_setting("cve_error"))
offer(400); cvedb.refresh(); check("...and the reason goes once it works", db.get_setting("cve_error") == "")
for p in list(cvedb.folder().iterdir()): p.unlink()
check("with no copy here it is fetched, whatever the last check", due("daily", 1) and cvedb.installed() == 400)

print("== how old it is")
def at(built, now, read=None, kind="daily"):
    for p in list(cvedb.folder().iterdir()): p.unlink()
    db.set_setting("cve_update", kind)
    F.install(F.database([FORTI]), 500, built)
    cvedb.now = lambda: datetime.fromisoformat(now)
    return cvedb.date(), cvedb.stale()
real_now = cvedb.now
check("its date is the day it was built; three days old is not yet out of date", at("2026-12-20T10:00:00Z", "2026-12-23T09:00:00+00:00") == ("2026-12-20", False))
check("...more is", at("2026-12-20T10:00:00Z", "2026-12-23T11:00:00+00:00") == ("2026-12-20", True))
check("...or ten days when it is only fetched weekly or by hand", at("2026-12-20T10:00:00Z", "2026-12-29T11:00:00+00:00", kind="weekly")[1] is False and at("2026-12-20T10:00:00Z", "2026-12-31T11:00:00+00:00", kind="manual")[1] is True)
cvedb.now = real_now
for p in list(cvedb.folder().iterdir()): p.unlink()
cvedb.KEYS = (F.public(old),); offer(600, sources={"nvd": {"read_at": "2026-12-01T00:00:00Z", "records": 1, "carried": True}, "cve": {"read_at": "2026-12-22T10:00:00Z"}, "kev": {}}); cvedb.update()
cvedb.now = lambda: datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
check("a source that has not been read for days makes it out of date too", cvedb.stale() is True)
cvedb.now = real_now

print("== what it says about a version")
for p in list(cvedb.folder().iterdir()): p.unlink()
S, SW, CX = "fortinet:fortios", "hpe:arubaos-switch", "hpe:arubaos-cx"
F.install(F.database([FORTI,
    {"cve": "CVE-2026-23813", "product": CX, "start": "10.13.0000", "end": "10.13.1161"}, {"cve": "CVE-2023-39266", "product": SW, "start": "16.10.0000", "end": "16.11.0013", "condition": "KB/WC"},
    {"cve": "CVE-2025-0001", "product": S, "start": "7.0.0", "end": "7.2.0", "cvss": 5.0, "summary": "A thing. More.", "condition": "cisco:catalyst_9200, SRX Series"},
    {"cve": "CVE-2025-0002", "product": S, "precise": False, "cvss": 9.8, "kev": "2025-02-02"}, {"cve": "CVE-2025-0003", "product": S, "data": "none", "status": "Received"},
    {"cve": "CVE-2025-0004"}, {"cve": "CVE-2025-0005", "status": "Received"}, {"cve": "CVE-2025-0006", "status": "Rejected"}], schemes={"mikrotik:routeros": "newer"}), 700)
a = cvedb.lookup(S, "v7.0.10")
check("the CVEs that affect it, newest first, with score, title, fix, conditions and CISA's date", a.state == "affected" and [(h["cve"], h["cvss"], h["title"], h["summary"], h["fixed"], h["conditions"], h["kev"]) for h in a.hits]
      == [("CVE-2025-0001", 5.0, "", "A thing. More.", [], ["cisco:catalyst_9200, SRX Series"], False), ("CVE-2024-55591", 9.6, FORTI["title"], "", ["7.0.17"], [], True)], a)
check("the ones it can't settle, and the ones that state no version, apart", [h["cve"] for h in a.maybe] == ["CVE-2025-0002"] and a.maybe[0]["kev"] is True and a.unread == ["CVE-2025-0003"])
check("a version with no match in a network product is not called clean", cvedb.lookup(S, "9.9.9").state == "unconfirmed")
check("a version it can't compare says so", cvedb.lookup(S, "FL.10.13").readable is False and a.readable is True)
check("Windows with no match is clean", cvedb.lookup("microsoft:windows_server_2022", "10.0.20348.9999").state == "clean")
check("a product it doesn't hold: None", cvedb.lookup("some:thing", "1.0") is None)
check("HPE's switch versions are compared without the letters in front of them", [[h["cve"] for h in cvedb.lookup(p, v).hits] for p, v in ((CX, "FL.10.13.1160"), (CX, "10.13.1160"), (CX, "FL.10.13.1161"))] == [["CVE-2026-23813"]] * 2 + [[]])
check("...but a CVE for some hardware lines is left out for the others", [[h["cve"] for h in cvedb.lookup(SW, v).hits] for v in ("KB.16.10.0024", "WB.16.10.0024")] == [["CVE-2023-39266"], []])
check("a product whose versions this Toner can't compare is not covered, and the others still are", (cvedb.lookup("mikrotik:routeros", "7.12"), cvedb.lookup(S, "v7.0.10").state) == (None, "affected"))
rec = lambda c, p=S: cvedb.record(c, p)
check("one CVE: known and naming the product, known and not, not analysed, withdrawn, unknown", (rec("CVE-2024-55591"), rec("CVE-2025-0004"), rec("CVE-2025-0005"), rec("CVE-2025-0006"), rec("CVE-2099-1"))
      == ("listed", "not listed", "not analysed", "rejected", ""))
check("which of some CVEs CISA lists", cvedb.exploited(["CVE-2024-55591", "CVE-2025-0001", "CVE-2099-1"] + [f"CVE-2000-{i}" for i in range(1200)]) == {"CVE-2024-55591"})
reads = []; real_ask = cvedb._ask; cvedb._ask = lambda q: (reads.append(1), real_ask(q))[1]
first = cvedb.lookup(S, "v7.0.11"); again = cvedb.lookup(S, "v7.0.11")
check("the same version is read once: many devices run it, and Check CVEs asks per CVE", len(reads) == 1 and first == again and len(first.hits) == 2, reads)
cvedb._ask = real_ask
(cvedb.folder() / "toner-cve-700.db").write_bytes(b"SQLite format 3\x00" + b"\xff" * 5000)
try: cvedb.lookup(S, "7.0.12"); r = "no error"
except cvedb.Unreadable as e: r = str(e)
check("a damaged copy says so, and is let go so the next update fetches it again", "damaged" in r and cvedb.installed() is None, r)
check("without a copy there is no answer", cvedb.lookup(S, "7.0.10") is None and cvedb.record("CVE-2024-55591", S) is None and cvedb.exploited(["CVE-2024-55591"]) is None)

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
