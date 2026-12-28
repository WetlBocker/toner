"""Settings pages: Appearance, Terminal and Reports."""

import base64
import os
import threading

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont, QPixmap
from PySide6.QtWidgets import QColorDialog, QComboBox, QFileDialog, QFontComboBox, QLabel, QLineEdit, QPushButton
from core import brand, db, reportdoc, reports, scanreports, trends
from ui import terminal, theme
from ui.kit import Switch
from ui.settings_base import Page, compact_row, result_line, row_of, spin


# ------------------------------------------------------------------ Appearance
class AppearancePage(Page):
    title = "Appearance"
    STATUSES = ["OK", "WARN", "FAIL", "ERROR"]
    preview = Signal(object)                # the look to show at once, before Save (a dict: theme, motion, contrast); Settings puts it back if not saved

    def __init__(self):
        super().__init__()
        from PySide6.QtCore import QTimer
        from ui import themes
        from ui.themecards import ThemeGrid
        self.grid = ThemeGrid()
        self.grid.picked.connect(lambda _name: self._preview())
        self.motion = QComboBox()
        self.motion.addItems(themes.MOTIONS)
        self.contrast = QComboBox()
        self.contrast.addItems(themes.CONTRASTS)
        self.font = spin(0, 24, " pt")
        self.font.setSpecialValueText("default")
        self.icons_folder = QLineEdit()
        self.icons_folder.setPlaceholderText("blank = Documents\\Vendor Icons when that folder exists")
        self.icons_browse = QPushButton("Browse...")
        self.icons_browse.clicked.connect(self.browse_icons)
        self.preset = QComboBox()
        self.preset.addItems(reports.COLOR_PRESETS)
        self.colors = {}
        self.swatch = {}
        for s in self.STATUSES:
            b = QPushButton(s)
            b.clicked.connect(lambda _=False, s=s: self.pick(s))
            self.swatch[s] = b
        form = self.form
        form.section("Look")
        form.add("Theme", self.grid, "The accent colour is the one picked in Windows (Settings > Personalization > Colors).", wide=True)
        form.add("Contrast", self.contrast)
        form.add("Text size", self.font)
        form.add("Motion", self.motion, "Subtle fades and grows things as they change; Lively also lifts the Overview's cards and gives the logo a heartbeat. "
                 "Everything is still when Windows' animation effects are turned off.")
        form.section("Statuses")
        form.add("Status colours", self.preset, "The status word is always shown, so colour is never the only signal.")
        form.add("One status", row_of(*self.swatch.values()), "Click a status to choose its colour. Its text turns dark or white by itself so it stays readable.")
        form.section("Vendor icons")
        form.add("Vendor icons folder", row_of(self.icons_folder, self.icons_browse), "PNG files named after the vendor (CISCO.png, PALO ALTO.png) are shown beside a "
                 "device's name in its window and in the details pane. A vendor without a file gets the mark Toner has built in.")
        self.preset.currentTextChanged.connect(self.use_preset)
        self._debounce = QTimer(self)                         # a quick flick through the boxes restyles the window once
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(120)
        self._debounce.timeout.connect(lambda: self.preview.emit(self.look_dict()))
        for box in (self.motion, self.contrast):
            box.currentTextChanged.connect(lambda _t: self._preview())
        self._loading = False

    # ---- the look as one dict
    def look_dict(self):
        return dict(theme=self.grid.current(), motion=self.motion.currentText(), contrast=self.contrast.currentText())

    def _preview(self):
        if not self._loading:
            self._debounce.start()

    def browse_icons(self):
        d = QFileDialog.getExistingDirectory(self, "Vendor icons folder", self.icons_folder.text() or os.path.expanduser("~"))
        if d:
            self.icons_folder.setText(d)

    def validate(self):
        f = self.icons_folder.text().strip()
        return [f"Appearance: the vendor icons folder '{f}' does not exist."] if f and not os.path.isdir(f) else []

    def describe_extra(self):
        """The theme is not a box, so Settings is told about it here (the unsaved dot, the Save list)."""
        return [("Theme", self.grid.current())]

    def restyle(self):
        self.grid.restyle()
        self.paint()

    def use_preset(self, name):
        self.colors = dict(reports.COLOR_PRESETS.get(name, reports.DEFAULT_COLORS))
        self.paint()

    def paint(self):
        edge = (theme.current() or {}).get("edge", "#868686")
        for s, b in self.swatch.items():
            bg = self.colors[s]
            b.setStyleSheet(f"background:{bg}; color:{reports.fg_for(bg)}; border:1px solid {edge};")

    def pick(self, status):
        c = QColorDialog.getColor(QColor(self.colors[status]), self, f"Colour for {status}")
        if c.isValid():
            self.colors[status] = c.name()
            self.paint()

    def load(self):
        from ui import themes
        self._loading = True
        for box, key in ((self.motion, "motion"), (self.contrast, "contrast")):
            box.blockSignals(True)
            box.setCurrentText(str(db.get_setting(key)))
            box.blockSignals(False)
        self.grid.set_current(themes.legacy_name(db.get_setting("theme")))
        self._loading = False
        self.font.setValue(int(db.get_setting("font_size")))
        self.icons_folder.setText(str(db.get_setting("vendor_icons_folder") or ""))
        self.preset.blockSignals(True)
        self.preset.setCurrentText(db.get_setting("color_preset"))
        self.preset.blockSignals(False)
        self.colors = {**reports.COLOR_PRESETS.get(self.preset.currentText(), reports.DEFAULT_COLORS),
                       **db.get_setting("status_colors")}
        self.paint()

    def save(self):
        preset = self.preset.currentText()
        base = reports.COLOR_PRESETS.get(preset, reports.DEFAULT_COLORS)
        for key, value in self.look_dict().items():
            db.set_setting(key, value)
        theme.write_plain(self.grid.current())      # the sign-in windows wear it
        db.set_setting("font_size", self.font.value())
        db.set_setting("vendor_icons_folder", self.icons_folder.text().strip())
        from ui import brandicons
        brandicons.forget_vendor_icons()
        db.set_setting("color_preset", preset)
        db.set_setting("status_colors", {s: c for s, c in self.colors.items() if c != base[s]})


# ------------------------------------------------------------------ Terminal
class TerminalPage(Page):
    title = "Terminal"

    def __init__(self):
        super().__init__()
        self.family = QFontComboBox()
        self.family.setFontFilters(QFontComboBox.FontFilter.MonospacedFonts)
        self.size = spin(6, 32, " pt")
        self.scrollback = spin(100, 100_000, " lines", choices=(1000, 5000, 10000, 50000))
        self.scheme = QComboBox()
        self.scheme.addItems(terminal.SCHEMES)
        self.syntax = Switch("Colour command output by vendor")
        self.paging = QLineEdit()
        self.rdp = QComboBox()
        self.rdp.addItem("Inside Toner, as a tab in Sessions", True)
        self.rdp.addItem("In Windows' own Remote Desktop window", False)
        form = self.form
        form.section("Text")
        form.add("Font", self.family)
        form.add("Size", self.size)
        form.add("Colours", self.scheme, "Font, size and colours apply to open consoles as soon as you save.")
        form.add("", self.syntax, "Comments, keywords, addresses, numbers, interface names, permit and deny, up and down are coloured to fit the scheme above, by the "
                 "vendor of the session's inventory device (Cisco-style when it has none). Colours a device sends itself are kept.")
        form.section("Sessions")
        form.add("Scrollback", self.scrollback, "A new length applies from the next connection.")
        form.add("Paging command", self.paging, "Each vendor has its own; the one here is used for every vendor once you change it from the default. It is sent after "
                 "login when 'Disable paging' is ticked.")
        form.add("Remote Desktop", self.rdp, "Inside Toner uses the Remote Desktop control Windows ships. If this computer cannot host it, Windows' own client is used "
                 "instead.")

    def load(self):
        self.family.setCurrentFont(QFont(db.get_setting("term_font")))
        self.size.setValue(int(db.get_setting("term_font_size")))
        self.scheme.setCurrentText(db.get_setting("term_scheme"))
        self.syntax.setChecked(bool(db.get_setting("term_syntax")))
        self.scrollback.setValue(int(db.get_setting("term_scrollback")))
        self.paging.setText(db.get_setting("paging_cmd"))
        self.rdp.setCurrentIndex(0 if db.get_setting("rdp_embedded") else 1)

    def save(self):
        db.set_setting("rdp_embedded", bool(self.rdp.currentData()))
        db.set_setting("term_font", self.family.currentFont().family())
        db.set_setting("term_font_size", self.size.value())
        db.set_setting("term_scheme", self.scheme.currentText())
        db.set_setting("term_syntax", self.syntax.isChecked())
        db.set_setting("term_scrollback", self.scrollback.value())
        db.set_setting("paging_cmd", self.paging.text().strip() or "terminal length 0")


# ------------------------------------------------------------------ Reports
PER_ORG = ("Global's own report has a row for each organization. These have the organization's devices, are saved with its code in the name, and are emailed "
           "only to an address set in that organization. One with a schedule of its own follows that instead.")
AS_GLOBAL = "global"                     # an organization's schedule box: it has none of its own
TREND = "Saved into the default folder (a PDF from the window, HTML from the background service) while Toner is running."


class ReportsPage(Page):
    title = "Reports"
    NOTE = ("Each report is saved to the default folder and emailed to its addresses through the first Email channel in Settings > Notifications. "
            "The vulnerability and hardening reports use the latest scan.")
    sent = Signal(str, str)                 # report, the text beside its Send now button (from the worker thread)

    def __init__(self):
        super().__init__()
        self.report_title, self.org, self.folder = QLineEdit(), QLineEdit(), QLineEdit()
        self.org.setPlaceholderText("shown under the title, e.g. a client or site name")
        self.folder.setPlaceholderText("where the Save dialog opens (blank = wherever it opened last)")
        browse = QPushButton("Browse...")
        browse.clicked.connect(self.browse)
        self.include_all = Switch("Include the full per-device listing (HTML only for more than 40 devices)")
        form = self.form
        self.brand, self.logo = QLineEdit(), None
        self.brand.setPlaceholderText("Toner")
        self.logo_view, self.logo_pick, self.logo_clear = QLabel(), QPushButton("Choose..."), QPushButton("Remove")
        self.logo_said = result_line()
        self.logo_pick.clicked.connect(self.choose_logo)
        self.logo_clear.clicked.connect(lambda: self.set_logo(None))
        form.section("Every report")
        form.add("Company name", self.brand, "Takes Toner's place in every report's title, file name and email.")
        form.add("Logo", compact_row(self.logo_view, self.logo_pick, self.logo_clear), "PNG, JPEG or SVG, shown as here: a dark one gets white behind it.")
        form.addRow(self.logo_said)
        form.add("Report title", self.report_title, "The title of the health and trend reports. The company name replaces \"Toner\" at its start.")
        form.add("Organisation", self.org)
        form.add("Default folder", row_of(self.folder, browse))
        form.add("", self.include_all)
        form.section("Scheduled reports", self.NOTE)
        self.schedule, self.email, self.send, self.result, self.per_org, self._sending = {}, {}, {}, {}, {}, set()
        for report, label in (("trend", "Trend report"), *((k, v[0]) for k, v in scanreports.KINDS.items())):
            box, email, btn, res = QComboBox(), QLineEdit(), QPushButton("Send now"), result_line()
            for text, key in trends.SCHEDULES:
                box.addItem(text, key)
            email.setPlaceholderText("a@example.com, b@example.com")
            btn.setProperty("notSetting", True)
            btn.setAutoDefault(False)
            btn.clicked.connect(lambda _=False, r=report: self.send_now(r))
            email.textChanged.connect(lambda _t, r=report: self._enable(r))
            form.add(label, box, TREND if report == "trend" else "")
            form.add("Email it to", row_of(email, btn), res)
            self.schedule[report], self.email[report], self.send[report], self.result[report] = box, email, btn, res
            self._enable(report)
            self.per_org[report] = Switch("Also one report per organization")      # Global, with organizations
            form.add("", self.per_org[report], PER_ORG if report == "trend" else "")
        self.trend, self.trend_email = self.schedule["trend"], self.email["trend"]
        self.sent.connect(self._sent)

    def _enable(self, report):
        self.send[report].setEnabled(bool(self.email[report].text().strip()) and report not in self._sending)

    def send_now(self, report):
        """Make the report now and mail it to the addresses in its box, on a worker thread (its last time is left alone)."""
        problems = self._address_problems(report)
        if problems:
            self.result[report].setText(" ".join(problems))
            return
        to, kind, org = self.email[report].text().strip(), self.schedule[report].currentData(), db.home()
        kind = db.get_setting(f"{report}_schedule") if kind == AS_GLOBAL else kind
        self._sending.add(report)
        self._enable(report)
        self.result[report].setText("")

        def work():
            try:
                with db.within(org):
                    text = scanreports.send_now(report, kind, to)
            except Exception as e:                       # (mail_files catches its own; this is making the file)
                text = f"Couldn't send the report: {type(e).__name__}: {e}"
            try:
                self.sent.emit(report, text)
            except RuntimeError:                         # Settings was closed meanwhile: nobody to tell
                pass
        threading.Thread(target=work, daemon=True).start()

    def _sent(self, report, text):
        self._sending.discard(report)
        self._enable(report)
        self.result[report].setText(text)

    def choose_logo(self):
        path, _ = QFileDialog.getOpenFileName(self, "Logo", "", "Pictures (*.png *.jpg *.jpeg *.svg *.webp *.bmp *.gif)")
        if path:
            try:
                self.set_logo(brand.read_logo(path))
            except ValueError as e:
                self.logo_said.setText(f"{str(e)[:1].upper()}{str(e)[1:]}")

    def set_logo(self, logo):
        """Show this logo as a report's head will; Save keeps it."""
        self.logo = logo or None
        self.logo_said.setText("")
        self.logo_clear.setVisible(bool(logo))
        self.logo_view.setVisible(bool(logo))
        if logo:
            plate = bool(logo["plate"])
            pic = QPixmap()
            pic.loadFromData(base64.b64decode(logo["png"]))
            dpr = self.devicePixelRatioF()
            pic = pic.scaled(round(180 * dpr), round(40 * dpr), Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            pic.setDevicePixelRatio(dpr)
            self.logo_view.setPixmap(pic)
            self.logo_view.setFixedSize(round(pic.width() / dpr) + 24, round(pic.height() / dpr) + 16)
            self.logo_view.setStyleSheet(f"background: {'#ffffff' if plate else reportdoc.NAVY}; border-radius: 6px; padding: 8px 12px;")
            self.logo_view.setAccessibleName(f"Logo: {logo['file']}")

    def describe_extra(self):
        """The logo is not a box, so Settings is told about it here (the unsaved dot, the Save list)."""
        return [("Logo", f"{self.logo['file']} ({self.logo['w']} x {self.logo['h']})" if self.logo else "Toner's, or none with a company name")]

    def browse(self):
        d = QFileDialog.getExistingDirectory(self, "Default report folder", self.folder.text())
        if d:
            self.folder.setText(d)

    def load(self):
        self.report_title.setText(db.get_setting("report_title"))
        self.brand.setText(db.get_setting("report_brand"))
        self.set_logo(brand.logo())
        self.org.setText(db.get_setting("report_org"))
        self.folder.setText(db.get_setting("report_folder"))
        self.include_all.setChecked(bool(db.get_setting("report_include_all")))
        inside = db.home() != db.GLOBAL
        for report, box in self.schedule.items():
            kind, to = db.get_setting(f"{report}_schedule"), db.get_setting(f"{report}_email")
            if box.itemData(0) == AS_GLOBAL:
                box.removeItem(0)
            if inside:                                   # what Global makes for it, and its own schedule and addresses alone
                with db.within(db.GLOBAL):
                    theirs = db.get_setting(f"{report}_schedule") if db.get_setting(f"{report}_per_org") else ""
                box.insertItem(0, f"As Global ({box.itemText(max(0, box.findData(theirs)))})", AS_GLOBAL)
                kind = kind if db.overridden(f"{report}_schedule") else AS_GLOBAL
                to = to if db.overridden(f"{report}_email") else ""
            box.setCurrentIndex(max(0, box.findData(kind)))
            self.email[report].setText(to)
            self.result[report].setText("")
        several = db.home() == db.GLOBAL and bool(db.org_rows())
        for report, box in self.per_org.items():
            box.setChecked(bool(db.get_setting(f"{report}_per_org")))
            self.form.setRowVisible(box, several)

    def _name(self, report):
        return "trend report" if report == "trend" else scanreports.KINDS[report][0].lower()

    def _address_problems(self, report):
        text = self.email[report].text()
        if not text.strip():
            return []
        from core import notify
        wrong = notify.bad_addresses(text)
        if wrong:
            return [f"Reports: '{a}' is not a valid email address." for a in wrong]
        if not notify.email_channel():
            return [f"Reports: add an Email channel in Settings > Notifications before emailing the {self._name(report)}."]
        return []

    def validate(self):
        f = self.folder.text().strip()
        if f and not os.path.isdir(f):
            return [f"Reports: the folder '{f}' does not exist."]
        for report, box in self.schedule.items():
            if box.currentData() not in ("", AS_GLOBAL) and not f:
                return [f"Reports: choose a default folder to save the scheduled {self._name(report)} into."]
            problems = self._address_problems(report)
            if problems:
                return problems
        return []

    def save(self):
        db.set_setting("report_title", self.report_title.text().strip() or "Toner Health Report")
        db.set_setting("report_brand", self.brand.text().strip())
        db.set_setting("report_logo", self.logo or {})
        db.set_setting("report_org", self.org.text().strip())
        db.set_setting("report_folder", self.folder.text().strip())
        db.set_setting("report_include_all", self.include_all.isChecked())
        for report, box in self.schedule.items():
            kind, to = box.currentData(), self.email[report].text().strip()
            if db.home() == db.GLOBAL:
                db.set_setting(f"{report}_schedule", kind)
                db.set_setting(f"{report}_email", to)
                db.set_setting(f"{report}_per_org", self.per_org[report].isChecked())
                continue
            for key, value, own in ((f"{report}_schedule", kind, kind != AS_GLOBAL), (f"{report}_email", to, bool(to))):
                if own:                                  # its own, also when Global has the same today
                    db.set_setting(key, value, own=True)
                else:
                    db.follow_global(key)
