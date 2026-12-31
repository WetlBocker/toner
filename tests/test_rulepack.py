# Run directly (python tests/test_rulepack.py) or all together (python tests/run_all.py). Its own throw-away database, a small web server, no network.
# The hardening rules as a pack of their own: the copy Toner brings, a signed newer one, what is refused, the sandbox the rules run in, and Settings > Scanning.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import base64, copy, http.server, json, os, threading, time
from datetime import datetime, timedelta, timezone
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "rules%d" % int(time.time()), "toner.db"); os.environ["APPDATA"] = SP
os.makedirs(os.path.dirname(os.environ["NETCHECK_DB"]), exist_ok=True)
from core import db
db.init()
from core import advisories, cvedb, hardening as H, rulepack as K, rulerun as R, updates
import _cvefixture as F

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def wrong(data, what=ValueError):
    try: K.parse(data)
    except what as e: return str(e)
    return ""

BROUGHT = json.loads(K.BUNDLED.read_text("utf-8"))
def pack(version="2027.01.15", **over):
    return {**copy.deepcopy(BROUGHT), "version": version, **over}
def more(data, **rule):
    """The pack with one more Cisco rule."""
    data["vendors"][0]["rules"].append({"id": "x new", "name": "A new rule", "severity": "WARN", "why": "Because <b>.", "fix": "Do it.", "links": [["Guide & more", "https://example.com/a?b=1&c=2"]],
                                        "added": data["version"], "check": {"require": "x ", "finding": "no x"}, **rule})
    return data

print("== the copy Toner brings")
p = K.current()
check("it is read, and is the one in use", p.version == BROUGHT["version"] and p.sequence == K.number(p.version) and not K.downloaded())
check("eleven vendors, every rule with a reason, a fix and a page of its vendor", len(p.vendors) == 11 and len(H.rules()) >= 162 and all(r.why and r.fix and r.links for r in H.rules()))
check("the ids are unique", len({r.id for r in H.rules()}) == len(H.rules()))
check("every platform a rule names is one its format can tell", all(set(r.platforms) <= {"cisco_ios", "cisco_xe", "cisco_nxos", "cisco_asa", "aruba_aoscx", "aruba_osswitch"} for r in H.rules()))
check("reading it again costs nothing: the same object", K.current() is p)

print("== what a pack has to be")
check("versions grow", K.number("2026.12.29") < K.number("2026.12.29.2") < K.number("2027.01.01"))
for v in ("", "1.0", "2026.13.01", "2026.12.29.123", None):
    check(f"no version: {v}", wrong(pack(v)) != "")
check("a later format, or functions this Toner lacks, need a newer Toner", all("newer version of Toner" in wrong(pack(**o), K.NeedsNewer) for o in ({"schema": 2}, {"level": R.LEVEL + 1})))
for what, data in {"a list": [], "nothing in it": {"schema": 1, "level": 1}, "no vendors": pack(vendors=[]), "a script that isn't one": pack(common="def x(:"), "a script that loads another": pack(common='load("x.star", "y")')}.items():
    check(f"refused: {what}", wrong(data) != "", wrong(data))
for what, rule in {"an id twice": {"id": "telnet"}, "an odd id": {"id": "X<1>"}, "another severity": {"severity": "CRITICAL"}, "a script and a check": {"script": "telnet"}, "a page without https": {"links": [["a", "http://example.com"]]},
                   "a link that runs something": {"links": [["a", "javascript:alert(1)"]]}, "no reason": {"why": ""}, "an odd version": {"added": "soon"}}.items():
    check(f"refused: a rule with {what}", wrong(more(pack(), **rule)) != "")
check("a good one is taken", wrong(more(pack())) == "", wrong(more(pack())))

print("== rules can only answer")
def rule(script, text="hostname x", limit=None, **r):
    v = R.Vendor("cisco", "Cisco", "Cisco", "cisco", (R.Rule("a", "A", "FAIL", script="a", **r), R.Rule("b", "B", "WARN", script="b")), R.compiled("t.star", script + "\ndef b():\n    return 'b'\n"))
    had, R.LIMIT = R.LIMIT, limit or R.LIMIT
    try: return R.run(R.compiled("c.star", "def na(x):\n    return ('na', x)\n"), v, text)
    finally: R.LIMIT = had
other = ("b", "WARN", "b")
check("a finding, a lesser one, one that can't be told, and none", [rule(f"def a():\n    return {x}\n")[0][1:] for x in ("'f'", "('warn', 'w')", "na('n')", "None")] == [("FAIL", "f"), ("WARN", "w"), ("N/A", "n"), ("OK", R.KEPT)])
check("a rule that fails answers N/A and the next one goes on", rule("def a():\n    return 1 // 0\n") == [("a", "N/A", R.BROKEN), other])
check("so does one that answers nonsense", rule("def a():\n    return 5\n")[0] == ("a", "N/A", R.BROKEN) and rule("def a():\n    return ('fine', 'x')\n")[0] == ("a", "N/A", R.BROKEN))
t = time.monotonic(); got = rule("def a():\n    n = 0\n    for i in range(1000000000):\n        n += 1\n    return None\n", limit=0.3)
check("one that never ends is stopped", got == [("a", "N/A", R.BROKEN), other] and time.monotonic() - t < 5, (got, time.monotonic() - t))
check("one that calls itself without end too", rule("def a():\n    return a()\n") == [("a", "N/A", R.BROKEN), other])
for name in ("open", "exec", "eval", "__import__", "getattr", "print_file", "os", "input"):
    try: got = rule(f"def a():\n    return str({name})\n")
    except Exception as e: got = [("a", "N/A", R.BROKEN), other]
    check(f"there is no {name}", name == "getattr" or got[0][2] == R.BROKEN, got)
check("a finding that quotes a line hides its secret", "s3cr3t" not in rule("def a():\n    return quote(lines('snmp')[0])\n", "snmp-server community s3cr3t RO")[0][2])

served, asked = {}, []
class Web(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        asked.append(self.path); body = served.get(self.path)
        self.send_response(200 if body is not None else 404); self.send_header("Content-Length", str(len(body or b""))); self.end_headers()
        try: self.wfile.write(body or b"")
        except OSError: pass                                     # (hung up on: far too large)
web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web); threading.Thread(target=web.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{web.server_address[1]}"

print("== a newer one")
check("it is the latest release's, on GitHub", K.URL == "https://github.com/WetlBocker/toner-rule-pack/releases/latest/download/toner-rules.json" and K.HOSTS == updates.ALLOWED_HOSTS)
check("once a day unless changed, kept for the whole program", db.get_setting("rules_update") == "daily" and {"rules_update", "rules_checked", "rules_sequence", "rules_error"} <= db.GLOBAL_ONLY)
SHIPPED = K.KEYS
check("the key shipped is the one the rule releases are signed with", [updates.signedfile.key_id(k) for k in SHIPPED] == ["6d56f6d58435d84b"], SHIPPED)
K.URL, K.HOSTS, updates.ALLOW_HTTP, K.KEYS = base + "/r.json", ("127.0.0.1",), True, ()
def said():
    try: return K.update()
    except updates.UpdateError as e: return str(e)
check("without a key nothing is downloaded", "no key" in said() and asked == [])
old, new, stranger = F.key(), F.key(), F.key()
K.KEYS = (F.public(old), F.public(new))
def offer(data, k=old):
    text = json.dumps(data)
    served["/r.json"] = json.dumps({"payload": text, "signatures": {F.key_id(k): base64.b64encode(k.sign(text.encode())).decode()}}).encode()
def refused(words):
    before = K.current().sequence; got = said()
    return isinstance(got, str) and words in got and K.current().sequence == before and db.get_setting("rules_error") == got and not [f for f in (os.listdir(K.folder()) if K.folder().is_dir() else []) if "part" in f] or got
offer(pack(), stranger); r = refused("not signed"); check("another key's signature is refused", r is True, r)
offer(pack()); served["/r.json"] = served["/r.json"].replace(b"Telnet sends", b"Telnet sendz"); r = refused("not signed"); check("rules changed after signing are refused", r is True, r)
for junk in (b"", b"<html>", b"[]"):
    served["/r.json"] = junk; r = refused("could not be read"); check(f"junk is refused: {junk}", r is True, r)
served["/r.json"] = b"x" * (K.MAX + 1); r = refused("far larger"); check("a file far too large is not read to its end", r is True, r)
served.clear(); r = refused("404"); check("a missing release says so", r is True, r)
offer(pack(level=R.LEVEL + 1)); r = refused("newer version of Toner"); check("rules that need a newer Toner say so", r is True, r)
offer(pack(common="def x(:")); r = refused("discarded"); check("signed rules that can't be read are discarded", r is True, r)
offer(pack(BROUGHT["version"])); check("the same version as Toner brought: nothing to do", said() is False and not K.downloaded() and db.get_setting("rules_error") == "" and db.get_setting("rules_checked") != "")
offer(pack("2020.01.01")); check("an older one than Toner brought: nothing to do", said() is False and not K.downloaded())
offer(more(pack())); check("a newer one is taken and used at once", said() is True and K.downloaded() and K.current().version == "2027.01.15" and H.names()["x new"] == "A new rule")
check("...by the next scan too", ("x new", "WARN", "no x") in H.findings("hostname r1", "cisco_ios"))
offer(pack("2027.01.10")); r = refused("older"); check("an older release than the one accepted is refused", r is True, r)
offer(more(pack("2027.02.01")), new); check("the second key works too, and the older file is removed", said() is True and os.listdir(K.folder()) == ["toner-rules-2027020100.json"], os.listdir(K.folder()))
f = K.folder() / "toner-rules-2027020100.json"; good = f.read_bytes(); f.write_bytes(good.replace(b"Telnet sends", b"Telnet sendz"))
check("a file changed on this computer isn't used: the copy Toner brought is", K.current().version == BROUGHT["version"])
offer(more(pack("2027.01.20"))); r = refused("older"); check("...and an older release isn't taken in its place", r is True, r)
f.write_bytes(good); check("put right, it is used again", K.current().version == "2027.02.01")
K.KEYS = (F.public(stranger),); check("a key that is no longer known: its rules aren't used", not K.downloaded()); K.KEYS = (F.public(old), F.public(new))
(K.folder() / "toner-rules-2027030100.json").write_bytes(good); check("a file that says another version than its name isn't used", K.current().version == "2027.02.01"); os.remove(K.folder() / "toner-rules-2027030100.json")

print("== looked for before a scan")
def due(kind, hours, always=False):
    asked.clear(); db.set_setting("rules_update", kind)
    db.set_setting("rules_checked", (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime(K.FMT) if hours is not None else "")
    K.refresh(always); return bool(asked)
offer(more(pack("2027.02.01")), new)
check("each choice looks when it is time", [due(k, h) for k, h in (("scan", 0), ("daily", 23), ("daily", 25), ("weekly", 25), ("weekly", 24 * 8), ("manual", None), ("daily", None), ("daily", -5))] == [True, False, True, False, True, False, True, True])
db.set_setting("rules_update", "daily"); db.set_setting("rules_checked", ""); db.set_setting("scan_enabled", False); asked.clear()
advisories.scan_all([{"name": "r1", "vendor": "cisco", "enabled": 1}])
check("a scan looks, even with the vulnerability look-ups off", asked == ["/r.json"], asked)
served.clear(); db.set_setting("rules_checked", ""); rows = advisories.scan_all([{"name": "r1", "vendor": "cisco", "enabled": 1}])
check("a failure doesn't stop the scan, and is kept for Settings", len(rows) == 2 and "404" in db.get_setting("rules_error"), rows)
K.KEYS = (); asked.clear(); check("without a key a scan asks nobody", not due("scan", None) and asked == []); K.KEYS = (F.public(old), F.public(new))

print("== Settings > Scanning")
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication
app = QApplication([])
from ui import settings_diff as SD
from ui.settings_pages.scanning import ScanningPage
def wait(cond, secs=10):
    end = time.time() + secs
    while not cond() and time.time() < end: app.processEvents(); time.sleep(0.01)
    app.processEvents()
cvedb.now = lambda: datetime(2027, 3, 1, tzinfo=timezone.utc)
db.set_setting("rules_error", ""); db.set_setting("rules_checked", ""); db.set_setting("rules_update", "daily"); db.set_setting("cve_update", "manual"); db.set_setting("hardening_off", ["http"])
os.remove(f); db.set_setting("rules_sequence", 0)
page = ScanningPage(); page.load(); box, L = page.rule_data, page.rules
item = lambda name: next(it for it in L.rules() if it.text(0).startswith(name))
check("the version, and that it came with Toner", box.status.text() == f"Version {BROUGHT['version']}, which came with Toner.", box.status.text())
check("how often, in the same words as the CVE database", [page.rules_update.itemText(i) for i in range(4)] == [page.cve_update.itemText(i) for i in range(4)] and page.rules_update.currentData() == "daily")
before = SD.snapshot(page); had = len(L.rules())
item("Telnet allowed").setCheckState(0, Qt.CheckState.Unchecked)
offer(more(pack("2027.02.15"))); box.button.click(); wait(lambda: box.worker is None)
check("Update now: the new version, and the list has the new rule, marked", box.status.text().startswith("Version 2027.02.15. Last looked for newer ones ") and len(L.rules()) == had + 1 and item("A new rule").text(0) == "A new rule (new)", box.status.text())
diff = SD.changes(before, SD.snapshot(page))
check("ticks that weren't saved yet stand, and the new rule is no change of the person's", [(d[1], d[2]) for d in diff] == [("on", "off")] and "Telnet allowed" in diff[0][0], diff)
item("A new rule").setCheckState(0, Qt.CheckState.Unchecked); check("...until they switch it off", any("A new rule" in d[0] and "(new)" not in d[0] and d[2] == "off" for d in SD.changes(before, SD.snapshot(page))))
page.save(); check("saved: all three are off", set(db.get_setting("hardening_off")) == {"http", "telnet", "x new"}, db.get_setting("hardening_off"))
L.show_.setCurrentIndex(L.show_.findData("new")); check("New rules shows only it", [it.text(0) for it in L._shown()] == ["A new rule (new)"]); L.show_.setCurrentIndex(0)
check("nothing is said about a rule until one is chosen", L.about.isHidden())
L.tree.setCurrentItem(item("A new rule")); text = L.about.text()
check("a chosen rule says why, how to fix it, where the vendor says so and since when", not L.about.isHidden() and "Because &lt;b&gt;." in text and "Do it." in text and '<a href="https://example.com/a?b=1&amp;c=2">Guide &amp; more</a>' in text and "2027.02.15" in text, text)
L.tree.setCurrentItem(L.vendors()[0]); check("a vendor's own row has nothing to say", L.about.isHidden())
cvedb.now = lambda: datetime(2027, 6, 1, tzinfo=timezone.utc); check("after 60 days it isn't new any more", not K.is_new(next(r for r in H.rules() if r.id == "x new")))
served.clear(); box.button.click(); wait(lambda: box.worker is None); check("a failure is said beside the version still in use", box.status.text().startswith("Version 2027.02.15.") and "The last update failed: " in box.status.text() and "404" in box.status.text(), box.status.text())
page.rules_update.setCurrentIndex(page.rules_update.findData("manual")); page.save(); check("how often is saved", db.get_setting("rules_update") == "manual")
K.KEYS = (); quiet = ScanningPage(); quiet.load()
check("without a key: no button and no choice, only the version", quiet.rule_data.button.isHidden() and quiet.rules_update.parent() is None and quiet.rule_data.status.text().startswith("Version "))
K.KEYS = SHIPPED

web.shutdown()
print(f"\n{ok} passed, {bad} failed")
_sys.stdout.flush(); _os._exit(1 if bad else 0)
