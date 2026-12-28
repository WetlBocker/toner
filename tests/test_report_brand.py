# Run directly (python tests/test_report_brand.py). A company's name and logo on the reports in place of Toner's (core/brand, Settings > Reports).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, re, sys, time
from datetime import datetime, timedelta
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "brand%d.db" % int(time.time())); os.environ["APPDATA"] = SP
from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QImage, QPainter
from PySide6.QtWidgets import QApplication, QFileDialog
app = QApplication([])
from core import brand, db, notify, reportdoc as D, reports as R, scanreports, trends
from drivers.base import Result
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def picture(name, ink, back=None, size=(400, 200), box=(100, 50, 200, 100)):
    """A picture file: a shape of `ink` on `back` (None: see-through)."""
    img = QImage(*size, QImage.Format.Format_ARGB32)
    img.fill(QColor(back) if back else Qt.GlobalColor.transparent)
    p = QPainter(img); p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(ink)); (p.drawRect if back else p.drawEllipse)(QRectF(*box)); p.end()
    img.save(os.path.join(SP, name)); return os.path.join(SP, name)
def refused(path):
    try: brand.read_logo(path); return ""
    except ValueError as e: return str(e)
rows = [Result("sw1", "cpu", "FAIL", "99%", "Toner could not read this setting on this computer."), Result("prn", "toner", "WARN", "4%", "Toner is low: Toner cartridge 4%")]
scan = [Result("sw1", R.SOFTWARE, "N/A", "1.0", "No list, so Toner could not confirm it is clean")]
HOME = "Sentinel Technologies"

print("== nothing set: Toner's own")
rep = R.report(rows); page = D.html(rep)
check("title, logo and foot are Toner's", rep.title == "Toner Health Report" and D.LOGO in page and "Made by Toner" in page and "<img" not in page)
check("messages are left as they are", "Toner could not read" in page)
check("file names start with Toner", brand.file_word() == "Toner")

print("== a company name")
db.set_setting("report_brand", HOME)
rep = R.report(rows); page = D.html(rep)
check("it takes Toner's place in the title", rep.title == HOME + " Health Report", rep.title)
check("...of the scan reports", [R.report(scan, title=k[1], kind=R.SCAN).title for k in scanreports.KINDS.values()] == [HOME + " Vulnerability Report", HOME + " Hardening Report"])
check("...and at the foot, and Toner's logo is gone", f"Prepared by {HOME}" in page and D.LOGO not in page and "<img" not in page)
check("a client does not read the program's name", not re.search(r"\bToner\b", D.html(R.report([rows[0], *scan]))) and "The monitoring software could not read" in page
      and "so the monitoring software could not confirm" in D.html(R.report(scan, kind=R.SCAN)))
check("a printer's cartridge is still toner", "Toner cartridge 4%" in page)
check("the rows given are not changed", rows[0].message.startswith("Toner could not"))
db.set_setting("report_title", "Monthly network review")
check("a title of one's own is kept as typed", R.report(rows).title == "Monthly network review")
db.set_setting("report_title", "Toner Health Report")
db.set_setting("report_brand", "Müller & Söhne / IT <b>")
check("a name with signs is safe in a file name and in the page", brand.file_word() == "Müller-Söhne-IT-b" and "<b>" not in D.html(R.report(rows)).split("<header")[1].split("</header>")[0], brand.file_word())
db.set_setting("report_brand", "///")
check("...and one of signs only falls back", brand.file_word() == "Toner")
db.set_setting("report_brand", HOME)

print("== files and email")
db.save_run([Result("sw1", "cpu", "OK", "5%")]); now = datetime.now()
made = [trends.make(SP, "weekly", now)]
check("the trend report's file carries the name", os.path.basename(made[0]).startswith("Sentinel-Technologies-trend-"), made)
sent = []; real = notify.mail_files
notify.mail_files = lambda to, subject, body, files: (sent.append(body), (True, ""))[1]
trends.mail("Trend report", "weekly", "a@example.com", made, now); trends.mail("Trend report", "", "a@example.com", made, now)
notify.mail_files = real
check("the email says who it is from", len(sent) == 2 and all(f"from {HOME} is attached" in b and "Toner" not in b for b in sent), sent)
raw = open(made[0], "rb").read()
check("the PDF names the company as its maker", "Toner".encode("utf-16-be") not in raw and HOME.encode("utf-16-be") in raw)

print("== a logo")
dark, light, white, navy = picture("dark.png", "#1a2b3c"), picture("light.png", "#ffffff"), picture("white.jpg", "#aa0000", "#ffffff"), picture("navy.png", "#ffffff", "#102030")
got = brand.read_logo(dark)
check("its empty edges are cut off", abs(got["w"] - 200) < 3 and abs(got["h"] - 100) < 3, (got["w"], got["h"]))
check("a dark one gets a white plate, a light one does not", got["plate"] and not brand.read_logo(light)["plate"])
check("one with its own white background gets the plate, one with light letters on a dark background does not", brand.read_logo(white)["plate"] and not brand.read_logo(navy)["plate"])
two = QImage(300, 100, QImage.Format.Format_ARGB32); two.fill(Qt.GlobalColor.transparent)
p = QPainter(two); p.fillRect(0, 0, 120, 100, QColor("#0f766e")); p.fillRect(150, 30, 150, 40, QColor("#ffffff")); p.end(); two.save(os.path.join(SP, "two.png"))
check("one with white letters beside a coloured mark has no plate: they would be lost on it", not brand.read_logo(os.path.join(SP, "two.png"))["plate"])
large = brand.read_logo(picture("large.png", "#1a2b3c", None, (4000, 1200), (0, 0, 4000, 1200)))
check("a large one is made smaller, in proportion", large["w"] == brand.WIDE and large["h"] == 216, (large["w"], large["h"]))
svg = os.path.join(SP, "logo.svg"); open(svg, "w").write('<svg xmlns="http://www.w3.org/2000/svg" width="40" height="20"><rect width="40" height="20" fill="#0a7"/></svg>')
drawn = brand.read_logo(svg)
check("a small SVG is drawn large enough to be sharp", drawn["h"] == brand.HIGH and abs(drawn["w"] - 2 * drawn["h"]) <= 2, (drawn["w"], drawn["h"]))
text = os.path.join(SP, "not.png"); open(text, "w").write("hello")
check("what can't be used says why", "not a picture" in refused(text) and "does not exist" in refused(os.path.join(SP, "gone.png")) and "transparent" in refused(picture("empty.png", "#00000000")))
db.set_setting("report_logo", got)
rep = R.report(rows); page = D.html(rep)
check("the page carries the picture itself, on its plate", f'src="data:image/png;base64,{got["png"]}"' in page and "class=plate" in page and f'alt="{HOME}"' in page and D.LOGO not in page)
check("the trend report has it too", trends.report(trends.compute(7)).logo == got)
def corner(name):
    """The colours at the right of the head of a report's PDF, drawn back as a picture."""
    from PySide6.QtPdf import QPdfDocument
    from PySide6.QtCore import QSize
    path = os.path.join(SP, name); R.save_pdf(rows, path)
    doc = QPdfDocument(); doc.load(path); img = doc.render(0, QSize(595, 842)); doc.close()
    return [img.pixelColor(x, y) for x in range(330, 575, 3) for y in range(5, 90, 3)]
seen = corner("dark.pdf")
check("the PDF draws it on a white plate", sum(c.name() == "#ffffff" for c in seen) > 30 and sum(abs(c.red() - 0x1a) + abs(c.green() - 0x2b) + abs(c.blue() - 0x3c) < 6 for c in seen) > 30)
db.set_setting("report_brand", "")
page = D.html(R.report(rows))
check("a logo without a name: the title stays, Toner's logo does not", "Toner Health Report" in page and "<img" in page and D.LOGO not in page)
db.set_setting("report_brand", HOME)

print("== an organization")
from core import orgs
org = orgs.create("Client", "CLI")
with db.within(org):
    check("it follows Global's name and logo", brand.name() == HOME and brand.logo() == got)
    db.set_setting("report_brand", "Other Partner"); db.set_setting("report_logo", {})
    check("...or has its own", R.report(rows).title == "Other Partner Health Report" and brand.logo() is None)
check("Global's are not changed", brand.name() == HOME and brand.logo() == got)
with db.within(org): db.save_run([Result("c1", "cpu", "OK", "5%")])
made = [trends.make(SP, "weekly", datetime.now() + timedelta(minutes=1))]
with db.within(org): made.append(trends.make(SP, "weekly", datetime.now() + timedelta(minutes=1)))
check("Global's trend report and an organization's: each under its own name", [os.path.basename(p).split("-trend-")[0] for p in made] == ["Sentinel-Technologies", "Other-Partner"], made)
with db.within(org): db.follow_global("report_brand"); db.follow_global("report_logo")
db.set_setting("report_org", HOME)
with db.within(org): check("the name is not said again under the title", R.whose()[1] == "", R.whose())
db.set_setting("report_org", "")

print("== Settings > Reports")
from ui import settings as ST
from ui.settings_pages.appearance import ReportsPage
page = ReportsPage(); page.load()
check("it shows the stored name and logo", page.brand.text() == HOME and page.logo == got and not page.logo_view.isHidden() and not page.logo_clear.isHidden())
before = ST.signature(page)
QFileDialog.getOpenFileName = staticmethod(lambda *a, **k: (light, ""))
page.logo_pick.click()
check("choosing another is an unsaved change, and nothing is stored yet", ST.signature(page) != before and brand.logo() == got and page.logo["file"] == "light.png")
page.brand.setText("  New Name "); page.save()
check("Save keeps both", brand.name() == "New Name" and brand.logo()["file"] == "light.png")
QFileDialog.getOpenFileName = staticmethod(lambda *a, **k: (text, ""))
page.logo_pick.click()
check("a file that is no picture says so and keeps the logo", "not a picture" in page.logo_said.text() and page.logo["file"] == "light.png")
page.logo_clear.click(); page.save()
check("Remove takes it away", brand.logo() is None and page.logo_view.isHidden() and page.logo_clear.isHidden())
check("both have a name on the Reset to Global line", {"report_brand", "report_logo"} <= set(ST.KEY_LABELS))

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
