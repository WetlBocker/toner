# Run directly (python tests/test_iplookup.py) or all together (python tests/run_all.py). The IP look-up with any provider's API URL and key
# (Adjustments before Part 4, item 10). Throw-away database, fake credential store: nothing on this computer is touched.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import io, json, logging, os, sys, time, urllib.error
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "iplookup_%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingiplookup_%d" % int(time.time()))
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
from core import iplookup
from PySide6.QtWidgets import QApplication
app = QApplication([])
from ui.widgets import layout_at, widget_at       # not lay.itemAt(i).widget(): see ui/widgets.py _let_go

HINT = "Use {ip} where the address goes, and {key} for the key"
class Reply(io.BytesIO):
    pass
def serving(body, calls=None):
    def opener(req, timeout=0):
        if calls is not None: calls.append((req.full_url, timeout))
        return Reply(body if isinstance(body, bytes) else json.dumps(body).encode())
    return opener
def failing(exc, calls=None):
    def opener(req, timeout=0):
        if calls is not None: calls.append(req.full_url)
        raise exc
    return opener

print("== the URL")
for bad_url in ("https://example.com/json?key={key}", "", "   "):
    try:
        iplookup.set_url(bad_url); refused = ""
    except ValueError as e:
        refused = str(e)
    check(f"a URL without {{ip}} is refused before saving: {bad_url!r}", refused == HINT and iplookup.get_url() == iplookup.DEFAULT_URL, refused)
try:
    iplookup.set_url("file:///{ip}"); refused = ""
except ValueError as e:
    refused = str(e)
check("only http and https addresses are accepted", refused != "" and iplookup.get_url() == iplookup.DEFAULT_URL, refused)
iplookup.set_url("https://geo.example.com/v1/{ip}?token={key}")
check("a good URL is saved as a setting", iplookup.get_url() == "https://geo.example.com/v1/{ip}?token={key}")
check("{ip} and {key} are URL-encoded into place", iplookup.build("https://x.test/{ip}?k={key}", "2001:db8::1", "a b&c/d") == "https://x.test/2001%3Adb8%3A%3A1?k=a%20b%26c%2Fd")

print("== an existing ipstack user")
db.set_setting("iplookup_url", iplookup.DEFAULT_URL)
check("the default URL is ipstack's", iplookup.DEFAULT_URL == "https://api.ipstack.com/{ip}?access_key={key}" and db.DEFAULT_SETTINGS["iplookup_url"] == iplookup.DEFAULT_URL)
with db.connect() as c:
    c.execute("DELETE FROM settings WHERE key='iplookup_url'")
iplookup.set_key("oldkey")
check("only a key saved: the URL is ipstack's, the key is where it always was (vault name 'ipstack')", iplookup.get_url() == iplookup.DEFAULT_URL and ("ipstack" in [u for _s, u in STORE]) and iplookup.get_key() == "oldkey")
RECORD = {"ip": "8.8.8.8", "city": "Mountain View", "country_name": "United States"}
calls = []
check("and it still works", iplookup.lookup("8.8.8.8", opener=serving(RECORD, calls)) == RECORD and calls[0][0] == "https://api.ipstack.com/8.8.8.8?access_key=oldkey", calls)

print("== ipstack's own fallbacks, only at ipstack")
calls = []
def opener105(req, timeout=0):
    calls.append(req.full_url)
    if req.full_url.startswith("https://"):
        return Reply(json.dumps({"success": False, "error": {"code": 105, "info": "Access Restricted - HTTPS"}}).encode())
    return Reply(json.dumps(RECORD).encode())
check("ipstack: https refused (105), the same address over http", iplookup.lookup("8.8.8.8", opener=opener105) == RECORD and [u[:5] for u in calls] == ["https", "http:"], calls)
calls = []
def opener401(req, timeout=0):
    calls.append(req.full_url)
    if "api.ipstack.com" in req.full_url:
        raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, io.BytesIO(b"{}"))
    return Reply(json.dumps(RECORD).encode())
check("ipstack: a refused key tries APILayer's gateway", iplookup.lookup("8.8.8.8", opener=opener401) == RECORD and "api.apilayer.net/ipstack/" in calls[-1], calls)
iplookup.set_url("https://geo.example.com/v1/{ip}?token={key}")
calls = []
def other105(req, timeout=0):
    calls.append(req.full_url)
    return Reply(json.dumps({"success": False, "error": {"code": 105, "info": "nope"}}).encode())
try:
    iplookup.lookup("8.8.8.8", opener=other105); said = ""
except iplookup.LookupError_ as e:
    said = str(e)
check("another provider: exactly the URL given, once, no http retry", calls == [("https://geo.example.com/v1/8.8.8.8?token=oldkey")] and "nope" in said, (calls, said))
calls = []
try:
    iplookup.lookup("8.8.8.8", opener=failing(urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO(b'{"message": "bad token"}')), calls)); said = ""
except iplookup.LookupError_ as e:
    said = str(e)
check("another provider: no gateway fallback after a 401, and its own words come back", len(calls) == 1 and said == "HTTP 401 Unauthorized: bad token", (calls, said))

print("== the answer as fields")
rows = iplookup.fields({"ip": "8.8.8.8", "location": {"city": "Mountain View", "geo": {"lat": 37.4}}, "languages": ["en", "es"], "ok": True, "none": None})
check("nested keys are joined with dots, lists shown as their items", rows == [("ip", "8.8.8.8"), ("location.city", "Mountain View"), ("location.geo.lat", "37.4"), ("languages.0", "en"), ("languages.1", "es"), ("ok", "true"), ("none", "null")], rows)
check("a list of objects is flattened too", iplookup.fields({"a": [{"b": 1}, {"b": 2}]}) == [("a.0.b", "1"), ("a.1.b", "2")])
check("cut at 200 rows", len(iplookup.fields({f"k{i}": i for i in range(500)})) == 200 and len(iplookup.fields(list(range(1000)))) == 200)
check("an empty object or list is a row of its own", iplookup.fields({"a": {}, "b": []}) == [("a", "{}"), ("b", "[]")])

print("== when it goes wrong")
try:
    iplookup.lookup("8.8.8.8", opener=serving(b"<html>Not JSON at all</html>")); said = ""
except iplookup.LookupError_ as e:
    said = str(e)
check("an answer that is not JSON says so, with the start of what came", "could not read" in said and "Not JSON at all" in said and "geo.example.com" in said, said)
try:
    iplookup.lookup("8.8.8.8", opener=failing(TimeoutError("timed out"))); said = ""
except iplookup.LookupError_ as e:
    said = str(e)
check("a timeout shows a readable message", said == "Couldn't reach geo.example.com: timed out", said)
try:
    iplookup.lookup("8.8.8.8", opener=failing(urllib.error.URLError(TimeoutError("timed out")))); said = ""
except iplookup.LookupError_ as e:
    said = str(e)
check("a timeout inside URLError reads the same", said == "Couldn't reach geo.example.com: timed out", said)
check("the request carries a timeout", (lambda c: (iplookup.lookup("8.8.8.8", opener=serving(RECORD, c)), c[0][1])[1])([]) == 10)
okay, text = iplookup.test_key("oldkey", opener=serving(RECORD))
check("Test key: ok, with the place when the answer names one", okay and text == "The key works: 8.8.8.8 is in Mountain View, United States.", text)
okay, text = iplookup.test_key("oldkey", opener=serving({"x": 1}))
check("Test key: ok for any provider's answer", okay and text.startswith("The key works"), text)

print("== the key never leaks")
SECRETKEY = "sEcR3t/k e y&1"
echo = urllib.error.HTTPError("https://geo.example.com/v1/8.8.8.8?token=sEcR3t%2Fk%20e%20y%261", 403, "Forbidden", {}, io.BytesIO(json.dumps({"message": "bad key sEcR3t/k e y&1 (sEcR3t%2Fk%20e%20y%261)"}).encode()))
try:
    iplookup.lookup("8.8.8.8", SECRETKEY, opener=failing(echo)); said = "", ""
except iplookup.LookupError_ as e:
    said = str(e), repr(e)
check("a provider echoing the key back is masked in the message", "sEcR3t" not in said[0] and "sEcR3t" not in said[1] and "{key}" in said[0], said)
try:
    iplookup.lookup("8.8.8.8", SECRETKEY, opener=failing(OSError("refused for https://geo.example.com/v1/8.8.8.8?token=sEcR3t%2Fk%20e%20y%261"))); said = ""
except iplookup.LookupError_ as e:
    said = str(e)
check("a network error carrying the address is masked", "sEcR3t" not in said and "{key}" in said, said)
class Catch(logging.Handler):
    def __init__(self): super().__init__(); self.lines = []
    def emit(self, r): self.lines.append(r.getMessage())
h = Catch(); lg = logging.getLogger("toner"); lg.addHandler(h); lg.setLevel(logging.DEBUG)
try:
    iplookup.lookup("8.8.8.8", SECRETKEY, opener=failing(echo))
except iplookup.LookupError_:
    pass
iplookup.lookup("8.8.8.8", SECRETKEY, opener=serving(RECORD))
iplookup.lookup("8.8.8.8", SECRETKEY, opener=serving(RECORD), template="https://geo.example.com/v1/{ip}?token=PaStEd99&lang=en")
iplookup.lookup("8.8.8.8", SECRETKEY, opener=serving(RECORD), template="https://geo.example.com/PaThKeY77/{ip}?lang=en")
lg.removeHandler(h)
check("each request is logged as its scheme and host only", h.lines and all("sEcR3t" not in l and "%2F" not in l for l in h.lines)
      and any(l.endswith("GET https://geo.example.com") for l in h.lines) and not any("?" in l or "8.8.8.8" in l for l in h.lines), h.lines)
check("a key pasted straight into the URL is not logged, in the query or the path", h.lines and not any("PaStEd99" in l or "token" in l or "PaThKeY77" in l for l in h.lines), h.lines)
class ErrBody(io.BytesIO):
    pass
err_fp = ErrBody(b'{"error": {"info": "no"}}')
try:
    iplookup.lookup("8.8.8.8", SECRETKEY, template="https://geo.example.com/v1/{ip}?token={key}",
                    opener=failing(urllib.error.HTTPError("https://geo.example.com/", 500, "Server Error", {}, err_fp)))
except iplookup.LookupError_:
    pass
check("an HTTP error's answer is closed too", err_fp.closed)
held = []
def holding(req, timeout=0):
    held.append(Reply(json.dumps(RECORD).encode()))
    return held[-1]
iplookup.lookup("8.8.8.8", SECRETKEY, opener=holding)
check("the answer's connection is closed once read", held and held[-1].closed)

print("== key safety")
for t in ("https://x.test/a b/{ip}?k={key}", "https://x.test/{ip}\x01?k={key}", "https:///{ip}?k={key}"):
    try:
        iplookup.check_url(t); r = ""
    except ValueError as e:
        r = str(e)
    check(f"a malformed URL is refused before saving: {t!r}", r == "API URL: " + HINT, r)
try:
    iplookup.lookup("8.8.8.8", "Zq91xv", template="https://x.test/{ip}?k={key}", opener=failing(ValueError("bad url https://x.test/8.8.8.8?k=Zq91xv"))); r = ""
except Exception as e:
    r = str(e)
check("any other error naming the key is masked", r and "Zq91xv" not in r and "{key}" in r, r)
for t in ("https://{key}.evil.test/{ip}", "https://{ip}.evil.test/x?k={key}", "https://u:{key}@evil.test/{ip}"):
    try:
        iplookup.check_url(t); r = ""
    except ValueError as e:
        r = str(e)
    check(f"{{key}} or {{ip}} in the host part is refused: {t}", r == "API URL: " + HINT, r)
import http.server, threading
seen = []
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        seen.append(self.path)
        if self.path.startswith("/start"):
            self.send_response(302); self.send_header("Location", f"http://127.0.0.1:{self.server.other}/stolen?k=1"); self.end_headers()
        else:
            self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
a, b = http.server.HTTPServer(("127.0.0.1", 0), H), http.server.HTTPServer(("127.0.0.1", 0), H)
a.other = b.server_address[1]
for srv in (a, b): threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    iplookup.lookup("8.8.8.8", "Zq91xv", template=f"http://127.0.0.1:{a.server_address[1]}/start/{{ip}}?k={{key}}"); r = ""
except iplookup.LookupError_ as e:
    r = str(e)
check("a redirect is an HTTP error, not followed", r.startswith("HTTP 302") and seen == ["/start/8.8.8.8?k=Zq91xv"] and "Zq91xv" not in r, (r, seen))
a.shutdown(); b.shutdown()
big = b'{"a": "' + b"x" * (3 * 1024 * 1024) + b'"}'
try:
    iplookup.lookup("8.8.8.8", "Zq91xv", opener=serving(big)); r = ""
except iplookup.LookupError_ as e:
    r = str(e)
check("a 3 MB body is refused with the could-not-read message", "could not read" in r, r[:100])
deep = b"[" * 100000 + b"]" * 100000
try:
    iplookup.lookup("8.8.8.8", "Zq91xv", opener=serving(deep)); r = ""
except iplookup.LookupError_ as e:
    r = str(e)
check("100,000-deep nesting gives the readable message", "could not read" in r, r[:100])
d = cur = []
for _ in range(50000): cur.append([]); cur = cur[0]
check("fields() copes with any depth", isinstance(iplookup.fields(d), list))

print("== the settings page")
from ui.settings_pages.general import ConnectionsPage
cp = ConnectionsPage(); cp.load()
check("the page has API URL and API key, and the approved hint", "API URL" in [x.text() for x in (widget_at(cp.form, i, cp.form.ItemRole.LabelRole) for i in range(cp.form.rowCount())) if x]
      and "API key" in [x.text() for x in (widget_at(cp.form, i, cp.form.ItemRole.LabelRole) for i in range(cp.form.rowCount())) if x]
      and any(HINT in w.text() for w in cp.findChildren(__import__("PySide6.QtWidgets", fromlist=["QLabel"]).QLabel)))
check("it shows the saved URL", cp.api_url.text() == "https://geo.example.com/v1/{ip}?token={key}")
from ui.kit import SettingGroup
def group_of(w):
    while not isinstance(w, SettingGroup): w = w.parentWidget()
    return w.title(), w.note.text()
check("a heading over the location data says what it is for, and one over the two boxes", group_of(cp.location) == ("IP address look-up", "For Subnet Calculator and WHOIS Lookup.")
      and group_of(cp.api_url)[0] == group_of(cp.ipstack)[0] == "Your own look-up provider", (group_of(cp.location), group_of(cp.api_url)))

print("== changing the API URL removes the saved key")
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QMessageBox
GEO, OTHER = "https://geo.example.com/v1/{ip}?token={key}", "https://other.test/{ip}?k={key}"
box_seen = {}
def answer_box(tries=[0]):
    b = QApplication.activeModalWidget()
    if isinstance(b, QMessageBox):
        box_seen.update(title=b.windowTitle(), text=b.text(), buttons=sorted(x.text() for x in b.buttons()))
        next(x for x in b.buttons() if x.text() == "Cancel").click()
    elif tries[0] < 200:
        tries[0] += 1
        QTimer.singleShot(20, answer_box)
QTimer.singleShot(20, answer_box)
said_yes = cp.confirm_url_change()
check("the question has the approved title, text and buttons", box_seen.get("title") == "Change the API URL?"
      and box_seen.get("text") == "Changing the API URL removes the saved API key, so it is never sent to a different provider. Enter the new provider's key after saving."
      and box_seen.get("buttons") == ["Cancel", "Continue"] and said_yes is False, box_seen)
asked, answer = [], [False]
cp.confirm_url_change = lambda: (asked.append(1), answer[0])[1]
iplookup.set_url(GEO); iplookup.set_key("savedKEY1"); cp.load()
cp.save()
check("the URL unchanged: no question, the key stays", asked == [] and iplookup.get_key() == "savedKEY1")
cp.api_url.setText(OTHER); cp.ipstack.setText("typedKEY9"); held_back = cp.save()
check("a new URL with a key saved asks first; Cancel saves nothing for IP lookup", asked == [1] and iplookup.get_url() == GEO and iplookup.get_key() == "savedKEY1",
      (asked, iplookup.get_url()))
check("...and the page says it held its edits back, leaving them in the boxes", held_back is False and cp.api_url.text() == OTHER and cp.ipstack.text() == "typedKEY9")
cp.ipstack.clear(); asked.clear()
for same in ("https://GEO.Example.com/v1/{ip}?token={key}", "HTTPS://geo.example.com/v1/{ip}/?token={key}"):
    cp.load(); cp.api_url.setText(same); cp.save()
    check(f"capitals in the host or a trailing '/' are the same URL: no question, the key stays ({same})", asked == [] and iplookup.get_key() == "savedKEY1", asked)
iplookup.set_url(GEO)
real_delete = keyring.delete_password
def stuck(s, u):
    raise keyring.errors.PasswordDeleteError("The vault would not delete the key")
import keyring.errors
keyring.delete_password = stuck
cp.load(); cp.api_url.setText(OTHER); answer[0] = True; asked.clear(); held_back = cp.save()
check("Continue, but the vault keeps the key: the new URL is not saved beside it, and the vault's words are shown", held_back is False and iplookup.get_url() == GEO
      and iplookup.get_key() == "savedKEY1" and cp.ipstack_result.text() == "The vault would not delete the key", (held_back, iplookup.get_url(), cp.ipstack_result.text()))
cp._forget_ipstack()
check("Forget key when the vault keeps it shows the vault's words and keeps the placeholder", iplookup.get_key() == "savedKEY1" and cp.ipstack.placeholderText() == cp.KEY_SAVED)
keyring.delete_password = real_delete
answer[0] = False; asked.clear()
import ui.settings as ST
S = ST.SettingsTab(); S.show(); app.processEvents()
page = next(p for p in S.pages if isinstance(p, ConnectionsPage))
page.confirm_url_change = lambda: False
S.select_page(page.title); page.api_url.setText(OTHER); S.save(); app.processEvents()
check("after Cancel, Settings does not say Saved and the page keeps its unsaved-changes dot", S.status.text() == "" and S.pages.index(page) in S.dirty_pages()
      and S.unsaved.text() == "1 unsaved change", (S.status.text(), S.dirty_pages(), S.unsaved.text()))
S.check_dirty(True)
check("...and stays marked when looked at again", S.pages.index(page) in S.dirty_pages())
S.hide(); S.reload(announce=False)
cp.load(); answer[0] = False
cp.load(); cp.api_url.setText(OTHER); answer[0] = True; cp.save()
check("Continue saves the new URL and removes the saved key", iplookup.get_url() == OTHER and not iplookup.has_key())
asked.clear(); cp.api_url.setText(GEO); cp.save()
check("no key saved: no question", asked == [] and iplookup.get_url() == GEO)
iplookup.set_key("savedKEY1"); cp.load(); cp.api_url.setText(OTHER); cp.ipstack.setText("newKEY2"); cp.save()
check("a key typed in the same save is kept as the new key", asked == [1] and iplookup.get_url() == OTHER and iplookup.get_key() == "newKEY2")
sent, real_test = [], iplookup.test_key
iplookup.test_key = lambda key, template=None, **k: (sent.append(key), (True, "The key works"))[1]
def run_test():
    cp._test_ipstack()
    end = time.time() + 5
    while getattr(cp, "_tester", None) is not None and cp._tester.isRunning() and time.time() < end:
        app.processEvents(); time.sleep(0.02)
    app.processEvents()
cp.load(); cp.api_url.setText(GEO); run_test()
check("Test with a changed URL and no typed key does not send the saved key", "newKEY2" not in sent and cp.ipstack_result.text() == "Type the key first.", (sent, cp.ipstack_result.text()))
cp.api_url.setText(OTHER); run_test()
check("...while with the saved URL it tests the saved key", sent == ["newKEY2"], sent)
iplookup.test_key = real_test
cp.load()
from PySide6.QtWidgets import QLabel
HTTP_NOTE = "This URL uses http, so the address and key travel unencrypted."
notes = [w for w in cp.findChildren(QLabel) if w.text() == HTTP_NOTE]
check("an https URL shows no http note", notes and all(n.isHidden() for n in notes), len(notes))
cp.api_url.setText("http://x.test/json/{ip}?key={key}")
check("an http URL shows the note under the API URL", notes and not notes[0].isHidden())
cp.api_url.setText("https://x.test/json?key={key}")
check("back to https, the note goes", notes and notes[0].isHidden())
check("a URL without {ip} is refused by the page before saving", cp.validate() and HINT in cp.validate()[0], cp.validate())
cp.api_url.setText("https://x.test/json/{ip}?key={key}")
check("a good one passes and Save stores it", not cp.validate() and (cp.save() or iplookup.get_url() == "https://x.test/json/{ip}?key={key}"))

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
