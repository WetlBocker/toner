# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The frame every dialog gets (ui/dialogframe.py): margins, forms and buttons, where the focus starts, the marks in message boxes, and the
# dialogs that lay themselves out.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if _sys.platform == "win32":                            # off-screen text widths are wrong without the fonts
    _os.environ.setdefault("QT_QPA_FONTDIR", _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
import os, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "frame%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingframe%d" % int(time.time()))
from core import db
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (QApplication, QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit, QMessageBox, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout)
app = QApplication([])
from ui import dialogframe, theme
from ui.theme import SPACE
theme.apply(app, "Light")
dialogframe.install_everywhere(app)
B = QDialogButtonBox.StandardButton
def made(*first, form=None, own=False, main=B.Save, harm=False):
    d = QDialog(); lay = QVBoxLayout(d); d.yes = 0
    if own: d.setProperty("ownFrame", True)
    if form is not None: lay.addLayout(form)
    for w in first: lay.addWidget(w)
    d.box = QDialogButtonBox(main | B.Cancel); d.box.accepted.connect(d.accept); d.box.rejected.connect(d.reject); lay.addWidget(d.box)
    if harm: d.box.button(B.Cancel).setDefault(True)
    return d
def shown(d):
    d.show(); d.activateWindow(); QTest.qWait(60); return d
def margins(d):
    m = d.layout().contentsMargins(); return m.left(), m.top(), m.right(), m.bottom()

print("== the frame")
form = QFormLayout(); form.addRow("Name", QLineEdit()); form.addRow("A longer name", QLineEdit())
d = shown(made(form=form))
check("the page's margins", margins(d) == (SPACE["page"], SPACE["gap"], SPACE["page"], SPACE["gap"]), margins(d))
check("a form's spacing, labels on the left", form.horizontalSpacing() == SPACE["gap"] and form.verticalSpacing() == SPACE["control"]
      and form.labelAlignment() & Qt.AlignmentFlag.AlignLeft)
check("room above the buttons", d.box.contentsMargins().top() >= SPACE["control"])
check("never too narrow to read", d.width() >= dialogframe.LEAST, d.width())
before = margins(d), d.box.contentsMargins().top(), d.size(); d.hide(); shown(d)
check("shown again, nothing is added twice", (margins(d), d.box.contentsMargins().top(), d.size()) == before)
d.close()
d = made(QLabel("x")); d.resize(500, 300); shown(d)
check("a dialog with a size of its own keeps its content's room", d.width() >= 500 and d.height() >= 300, d.size()); d.close()
d = made(QLabel("x")); d.setFixedSize(300, 120); shown(d)
check("a fixed size stays", (d.width(), d.height()) == (300, 120), d.size()); d.close()
d = made(QLabel("x"), own=True); was = margins(d); shown(d)
check("a dialog that lays itself out is left alone", margins(d) == was); d.close()

print("== where the focus starts")
def tree():
    t = QTreeWidget(); t.addTopLevelItem(QTreeWidgetItem(["one"])); return t
d = shown(made(tree()))
check("on the main button, not on a list", d.focusWidget() is d.box.button(B.Save), d.focusWidget())
QTest.keyClick(d.focusWidget(), Qt.Key.Key_Return); check("Enter answers it", d.result() == QDialog.DialogCode.Accepted)
box = QLineEdit(); d = shown(made(box, tree())); check("a box to fill in keeps it", d.focusWidget() is box, d.focusWidget()); d.close()
d = shown(made(tree(), harm=True)); check("where Cancel is the default, on Cancel", d.focusWidget() is d.box.button(B.Cancel), d.focusWidget()); d.close()
t = tree(); d = shown(made(t)); t.setFocus(); d.activateWindow(); QTest.qWait(60)
check("only as it opens: a list chosen later keeps it", d.focusWidget() is t, d.focusWidget()); d.close()

print("== message boxes")
for icon in (QMessageBox.Icon.Warning, QMessageBox.Icon.Critical, QMessageBox.Icon.Question):
    m = QMessageBox(icon, "Title", "What happened."); plain = m.iconPixmap().toImage(); shown(m)
    lab = m.findChild(QLabel, "qt_msgboxex_icon_label")
    check(f"{icon.name}: Toner's mark, and the box still knows its kind", m.icon() == icon and lab is not None and not lab.pixmap().isNull()
          and lab.pixmap().toImage() != plain)
    m.close()

print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
