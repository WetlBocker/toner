import json
import logging
import os
import sys
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path

from PySide6.QtCore import QEvent, QTimer, Qt, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QApplication, QMainWindow, QMenu, QMessageBox, QSplitter, QStackedWidget, QStatusBar, QSystemTrayIcon, QVBoxLayout, QWidget
from core import agents, audit, checks, db, demarc, dircheck, display, legacyssh, notify, paths, perms, reports, roles, session, sessionlog, sessions, threads, trends, trust, tunnel, updates
from ui import theme
from ui.about import AboutTab
from ui.configs import ConfigsTab
from ui.dashboard import DashboardTab
from ui.device_view import DeviceView
from ui.history import HistoryTab
from ui.nav import NavStack
from ui.inventory import InventoryTab
from ui import modals, otpprompt, scheduler
from ui.widgets import while_alive
from ui.notifier import Notifier
from ui.palette import CommandPalette
from ui.results import ResultsTab
from ui.scanning import ScanningTab
from ui.scheduler import Schedules
from ui.sessions import SessionsTab
from ui.automation import AutomationTab
from ui.assistant import AssistantPanel, SideButton, PANEL_WIDTH
HEADER_CLEAR = 72                                   # the Assistant button stays below a section's title row (Run checks lives there)
from core import assistant as AI
from core import quiet
from ui.settings import SettingsTab
from ui.tools import ToolsTab

log = logging.getLogger("toner")


def data_dir():
    return paths.data_dir()


def setup_logging():
    """A rolling log file next to the database, and a handler that turns an unexpected crash into a readable dialog."""
    handler = RotatingFileHandler(data_dir() / "toner.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.DEBUG if os.environ.get("TONER_DEBUG") else logging.INFO)

    def hook(kind, value, tb):
        text = "".join(traceback.format_exception(kind, value, tb))
        log.error("Unhandled exception:\n%s", text)
        try:
            if QApplication.instance():
                box = QMessageBox(QMessageBox.Icon.Critical, "Toner hit a problem",
                                  f"Something unexpected happened:\n\n{value}\n\nThe details were saved to:\n"
                                  f"{data_dir() / 'toner.log'}\n\nToner will keep running; if it misbehaves, restart it.")
                box.setDetailedText(text)
                box.exec()
        except Exception:
            quiet.ignored()
        sys.__excepthook__(kind, value, tb)
    sys.excepthook = hook


def app_icon(accent=None):
    """The Toner logo: a network plug with one lit pin, sending out signal waves (see ui/logo.py). It keeps its own colours."""
    from ui import logo
    return logo.icon()


_look = None                 # the look last applied; applying the same one again restyles every widget and changes nothing


def apply_look(app):
    """Theme, text size and status colours from Settings > Appearance, and Windows' light or dark and accent. Returns False when they
    are what is shown already."""
    global _look
    look = theme.saved_look()
    ctx = theme.context(app, look)
    key = (json.dumps(look, sort_keys=True), int(db.get_setting("font_size")), db.get_setting("color_preset"),
           json.dumps(db.get_setting("status_colors"), sort_keys=True), ctx["accent"], look["theme"] == "System" and ctx["system_dark"])
    if key == _look:
        return False
    reports.apply_colors(db.get_setting("color_preset"), db.get_setting("status_colors"))
    theme.apply(app, look, int(db.get_setting("font_size")), ctx=ctx)
    app.setWindowIcon(app_icon(theme.current().get("accent", "#2563eb")))
    _look = key
    return True


def plain_look(app):
    """The look before anyone signs in: the theme defaults, but for the theme's name, kept in plain beside netcheck.keys (nothing is
    read from the database, which stays encrypted until then)."""
    global _look
    _look = None                                         # what is shown is not the saved look any more: the next sign-in applies it again
    look = theme.plain_look()
    theme.apply(app, look, ctx=theme.context(app, look))
    app.setWindowIcon(app_icon())


class Desk(QWidget):
    """Everything Toner shows: the lock swaps it for the sign-in page (ui/lockscreen.py), so whatever floats over the sections is its
    child, not the window's."""
    resized = Signal()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.resized.emit()


class Main(QMainWindow):
    ai_state_changed = Signal(object, str)          # the Assistant's connection was checked (on another thread): connected?, the sentence
    rules_changed = Signal()                        # roles told its listeners, maybe on the directory check's thread

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Toner")
        self.resize(1280, 800)
        self.setMinimumSize(900, 560)
        self._quitting = False
        self._discarding = False                         # the lock's "Discard changes and close"
        self._signing_out = False                        # Sign out: closing ends the process, and app.main starts Toner again
        self._told_about_tray = False
        self.views = {}                                  # open device windows by name
        self.dashboard = DashboardTab()
        self.results, self.inventory, self.history = ResultsTab(), InventoryTab(), HistoryTab()
        self.tools = ToolsTab()
        self.sessions = SessionsTab()
        self.automation = AutomationTab()
        self.configs = ConfigsTab()
        self.scanning = ScanningTab()
        self.settings = SettingsTab()
        self.settings.reset_requested.connect(self.factory_reset)
        self._wiped = False                              # a factory reset happened: nothing may be written while quitting
        self.about = AboutTab()
        self.scheduler = Schedules(self.results, self.configs, self.scanning)
        self.scheduler.background_done.connect(self.on_background_run)         # other organizations' schedules
        self.scheduler.scanned.connect(self._scan_ended)
        self.dashboard.check_orgs.connect(self.scheduler.ask)
        self.scheduler.asked.connect(self._orgs_asked)
        # Windows pop-ups come from a tray icon, shown while a desktop channel is enabled or the app runs in the background.
        self.tray = QSystemTrayIcon(app_icon(), self)
        self.tray.setToolTip("Toner")
        self.tray.activated.connect(self._tray_clicked)
        menu = QMenu()
        menu.addAction("Open Toner", self.show_window)
        menu.addAction("Run checks now", lambda: (self.show_window(), self.go("Results"), self.results.start()))
        menu.addAction("Back up configurations now", lambda: self.configs.start())
        menu.addSeparator()
        menu.addAction("Quit Toner", self.quit_for_real)
        self.tray_menu = menu
        self.tray.setContextMenu(menu)
        self.notifier = Notifier(QSystemTrayIcon.isSystemTrayAvailable())
        self.notifier.desktop.connect(self.show_desktop)
        for page in self.settings.pages:
            if hasattr(page, "desktop_cb"):
                page.desktop_cb = self.show_desktop
        self.results.run_finished.connect(self.on_run_finished)
        self.results.run_finished.connect(self.inventory.update_values)    # the versions and states the run just read
        self.results.run_started.connect(self.inventory.pane.run_started)  # the details pane counts the device's checks as they run
        self.results.check_done.connect(self.inventory.pane.check_done)
        self.results.run_finished.connect(self.inventory.pane.run_finished)
        self.results.run_finished.connect(self.dashboard.refresh)
        self.dashboard.open_org.connect(self.set_org)
        self.dashboard.open_found.connect(lambda org, name: self.dashboard.finder.hide() if self.open_found(org, name, details=True) else None)
        self.dashboard.attention_count.connect(lambda n, failing, words: self.tabs.setBadge(self.results, n, "FAIL" if failing else "WARN", words))
        self.inventory.changed.connect(self.tools.refresh)
        self.inventory.changed.connect(self.configs.refresh)
        self.inventory.changed.connect(self.dashboard.refresh)
        self.configs.backed_up.connect(self.on_backup_finished)
        self.results.run_finished.connect(self.history.refresh)
        self.inventory.changed.connect(self.results.refresh_groups)
        self.inventory.changed.connect(self.history.refresh)
        self.inventory.changed.connect(self.settings.refresh_dynamic)
        self.inventory.open_ssh.connect(self.open_ssh_console)
        self.inventory.sessions_imported.connect(self.sessions.refresh)
        self.inventory.orgs_created.connect(lambda: (self.refresh_orgs(), self.inventory.refresh(), self.settings.refresh_dynamic()))
        self.inventory.open_org.connect(self.open_found)
        self.sessions.open_org.connect(self.open_found)
        self.scanning.open_org.connect(self.open_found)
        self.inventory.open_rdp_tab.connect(self.open_rdp_console)
        self.inventory.open_details.connect(self.open_device_view)
        self.inventory.run_checks.connect(self.results.run_devices)
        self.inventory.tool_requested.connect(self.open_tool)                # right-click > Open in Tools
        self.dashboard.tool_requested.connect(self.open_tool)        # right-click > Run Checks (progress in the status bar)
        self.inventory.scan_vulns.connect(lambda keys: (self.go("Scanning"), self.scanning.run_devices(keys)))
        self.scanning.open_device.connect(self.open_device_by_name)
        self.inventory.open_agent_settings.connect(self.open_agent_settings)
        self.results.open_device.connect(self.open_device_by_name)
        self.dashboard.open_device.connect(self.open_device_by_name)
        self.dashboard.goto.connect(self.go)
        self.inventory.scan_requested.connect(lambda: self.show_tool(self.tools.discovery))
        self.dashboard.device_action.connect(self.on_device_action)
        self.dashboard.show_results.connect(lambda what: (self.go("Results"), self.results.show_filter(what)))
        self.dashboard.action.connect(self.dashboard_action)
        self.dashboard.run_requested.connect(lambda: (self.go("Results"), self.results.start()))
        self.dashboard.backup_requested.connect(lambda: (self.go("Configs"), self.configs.start()))
        self.tools.inventory_changed.connect(self.inventory_reloaded)
        topo = self.tools.topology                               # a box on the map: open the device, a session, checks, a ping, or add it
        topo.open_device.connect(self.open_device_by_name)
        topo.open_ssh.connect(lambda key: self.open_ssh_console(db.find_device(key)) if db.find_device(key) else None)
        topo.run_checks.connect(self.results.run_devices)
        topo.ping.connect(self.quick_ping)
        topo.add_device.connect(lambda info: (self.go("Inventory"), self.inventory.add(info)))
        topo.inventory_action.connect(self.inventory.act_on)       # Edit..., Scan for vulnerabilities, Edit tags..., Delete... as on the Inventory tab
        self.settings.changed.connect(self.settings_applied)
        self.settings.look_preview.connect(self.preview_look)
        self.settings.look_reset.connect(self.reset_look)
        self.settings.changed.connect(self.automation.refresh)
        self.inventory.changed.connect(self.automation.refresh)
        self.automation.edit_requested.connect(self.edit_playbook)
        self.automation.settings_requested.connect(self.open_ansible_settings)
        self.tools.playbooks.run_requested.connect(self.run_playbook)
        self.tools.playbooks.settings_requested.connect(self.open_ansible_settings)
        self.tools.playbooks.library_changed.connect(self.automation.refresh)
        self.about.update_available.connect(self._update_available)
        self.about.update_cleared.connect(lambda: self.tabs.setBadge(self.about, False))
        self.about.quit_requested.connect(self.quit_after_update)           # the installer has been started
        tabs = self.tabs = NavStack("Toner")
        # the sections, in the order Ctrl+1..9 and go() know them, each under its group in the sidebar
        for page, label, icon, group in ((self.dashboard, "Overview", "dashboard", "Observability"), (self.results, "Results", "results", "Observability"),
                                         (self.inventory, "Inventory", "inventory", "Network"), (self.configs, "Configs", "configs", "Network"),
                                         (self.scanning, "Scanning", "scanning", "Network"),
                                         (self.history, "History", "history", "Observability"),
                                         (self.tools, "Tools", "tools", "Work"), (self.sessions, "Sessions", "sessions", "Work"),
                                         (self.automation, "Automation/AI", "automation", "Work"),
                                         (self.settings, "Settings", "settings", NavStack.BOTTOM),
                                         (self.about, "About", "about", NavStack.BOTTOM)):
            tabs.addTab(page, label, icon, group)
        # the Assistant's panel sits beside the sections and pushes them narrower when it is open; its width is remembered
        from ui.widgets import remember_sizes
        self.assistant = AssistantPanel(self.screen_context)
        self.assistant.hide()
        self.body = QSplitter(Qt.Orientation.Horizontal)
        self.body.setChildrenCollapsible(False)
        self.body.setHandleWidth(1)
        tabs.setMinimumWidth(600)                          # the sections can give the panel room (the sidebar folds to icons by itself)
        self.body.addWidget(tabs)
        self.body.addWidget(self.assistant)
        self.body.setStretchFactor(0, 1)
        self.body.setStretchFactor(1, 0)
        remember_sizes(self.body, "assistant_panel")
        self.body.splitterMoved.connect(lambda *_: self._place_ai_button())
        self.desk = Desk()
        desk = QVBoxLayout(self.desk)
        desk.setContentsMargins(0, 0, 0, 0)
        desk.setSpacing(0)
        desk.addWidget(self.body, 1)
        self.swap = QStackedWidget()
        self.swap.addWidget(self.desk)
        self.setCentralWidget(self.swap)
        self.ai_button = SideButton(self.desk)             # the round button at the right edge, on every section, while connected (not a
        self.ai_button.setAutoFillBackground(True)         # child of the splitter, which would make it a pane)
        self.ai_button.hide()
        self.ai_button.clicked.connect(lambda: self.show_assistant(not self.assistant_open()))
        self.ai_button.moved.connect(self._ai_button_moved)
        self.desk.resized.connect(self._place_ai_button)   # (also when the window was resized while the desk was away)
        self.ai_state_changed.connect(self._ai_state)
        while_alive(self, AI.add_listener, AI.remove_listener, lambda on, text: self.ai_state_changed.emit(on, text))
        self.automation.assistant_page.open_requested.connect(self.open_assistant_conversation)
        self.automation.assistant_page.settings_requested.connect(lambda: (self.go("Settings"), self.settings.select_page("AI")))
        self.assistant.turn_done.connect(self.automation.assistant_page.refresh_when_seen)
        from ui.statusstrip import StatusStrip
        self.strip = StatusStrip(self)
        status = QStatusBar()
        status.addWidget(self.strip, 1)
        status.setSizeGripEnabled(False)
        status.setStyleSheet("QStatusBar { border: 0; padding: 0; } QStatusBar::item { border: 0; }")
        desk.addWidget(status)
        self.strip.navigate.connect(self._strip_go)
        self.results.progress.connect(self.strip.on_progress)
        self.results.progress.connect(self.dashboard.set_progress)       # the Overview's Run checks says Checking... and fills a line
        self.results.run_started.connect(self.dashboard.run_started)      # the map rings the devices being checked
        self.results.device_done.connect(self.dashboard.device_done)
        self.scanning.progress.connect(self.strip.on_progress)
        self.results.run_finished.connect(self.strip.refresh)
        self.dashboard.org_board.totals.connect(self.strip.on_totals)
        self.palette = CommandPalette(self)
        self.palette_shortcut = QShortcut(QKeySequence("Ctrl+K"), self, activated=self.open_palette)
        for i in range(min(9, tabs.count())):
            QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self, activated=lambda i=i: tabs.setCurrentIndex(i))
        tabs.search_requested.connect(self.open_palette)
        self._add_headers()
        tabs.org_changed.connect(self.set_org)
        tabs.leave_guard = lambda was, _to: tabs.stack.widget(was) is not self.settings or self.settings.confirm_leave()
        self.settings.orgs_changed.connect(self.refresh_orgs)
        self.refresh_orgs()
        self.assistant.set_org(db.home())
        tabs.currentChanged.connect(lambda _i: self.update_headers(if_changed=True))
        self.results.run_finished.connect(self.update_headers)
        self.inventory.changed.connect(self.update_headers)
        self.relook_timer = QTimer(self)                                 # another accent colour picked in Windows
        self.relook_timer.setInterval(60000)
        self.relook_timer.timeout.connect(self.relook)
        self.relook_timer.start()
        try:
            QApplication.instance().styleHints().colorSchemeChanged.connect(self._scheme_changed)     # System (Qt 6.5+); a method: it goes with the window
        except Exception:
            quiet.ignored()
        tabs.setCollapsed(bool(db.get_setting("sidebar_collapsed")))
        tabs.collapsed_changed.connect(lambda on: db.set_setting("sidebar_collapsed", on))
        QShortcut(QKeySequence("Ctrl+B"), self, activated=lambda: tabs.setCollapsed(not tabs.collapsed()))
        self.restore_layout()
        self.scheduler.looked.connect(self.strip.show_schedule)
        self.scheduler.apply()
        QTimer.singleShot(0, self.strip.refresh)
        self.update_tray()
        agents.apply()                                  # the Windows agent receiver, if it is turned on
        demarc.apply()                                  # sends to Demarc once it is connected (Settings > Connections > Demarc)
        self.housekeeping = QTimer(self)                # things that happen now and then: a scheduled trend report, the agent certificate
        self.housekeeping.setInterval(30 * 60 * 1000)
        self.housekeeping.timeout.connect(self.do_housekeeping)
        self.housekeeping.start()
        QTimer.singleShot(5000, self.do_housekeeping)
        QTimer.singleShot(0, AI.check_in_background)   # the same test as Settings > AI > Test, when a key is stored
        self.user_menu = QMenu(self)                    # who is signed in, Lock, Security keys... and Sign out
        self.fill_user_menu()
        self.lock_shortcut = QShortcut(QKeySequence("Ctrl+Shift+L"), self, activated=self.lock)
        from ui.lockscreen import LockScreen
        self.lock_screen = LockScreen(self, self.swap)
        self.apply_permissions()
        self.rules_changed.connect(lambda: (self.apply_permissions(), self.settings.apply_role()),
                                   Qt.ConnectionType.QueuedConnection)
        while_alive(self, roles.on_change, roles.off_change, self.rules_changed.emit)   # e.g. an Admin changing their own role, or the directory demoting them
        while_alive(self, session.on_change, session.off_change,                     # the directory check runs while a session is open or locked
                    lambda st: dircheck.stop() if st == "signed_out" else dircheck.start())
        if session.state() != "signed_out":
            dircheck.start()

    def apply_permissions(self):
        """Once the window is built, and again whenever the rules change (safe to call again): what the signed-in role may not use is
        hidden. Sessions follow tool:sessions. Automation/AI holds Ansible (tool:automation) and the Assistant's page (ai), so the section
        goes only when both are off."""
        self.tools.apply_permissions()
        self.automation.apply_permissions()
        t, ai = self.tabs, perms.allowed("ai")
        t.setTabVisible(self.tools, self.tools.any_allowed())
        t.setTabVisible(self.sessions, perms.allowed("tool:sessions"))
        t.setTabVisible(self.automation, perms.allowed("tool:automation") or ai)
        if not ai:
            self.show_assistant(False)
            self.ai_button.hide()
        else:                                              # allowed again while signed in: the button is back without a new check
            self.ai_button.setVisible(bool(AI.state().get("connected")))
        self.strip.show_ai()

    # ---------- signing in (core/session.py)
    def fill_user_menu(self):
        """The menu under the signed-in account's name (each sign-in builds a new window, and with it this menu)."""
        from ui import keysdialog
        self.user_menu.clear()
        if session.user():
            self.user_menu.addAction(session.user()).setEnabled(False)
            self.user_menu.addSeparator()
            self.user_menu.addAction("Lock (Ctrl+Shift+L)", self.lock)
            if keysdialog.offered():                   # local, AD and LDAP accounts: never SSO
                self.user_menu.addAction("Security keys...", self.security_keys)
            self.user_menu.addAction("Sign out", self.sign_out)
            self.tabs.set_user(session.user(), self.user_menu)

    def security_keys(self):
        from ui.keysdialog import KeysDialog
        dlg = KeysDialog(self)
        dlg.exec()
        dlg.reject()                                   # (Sign out quits exec() before the dialog has ended: end it, its Jobs handed on)
        dlg.deleteLater()                              # nothing typed in it outlives it

    def lock(self):
        """Ctrl+Shift+L: the lock screen covers the window until the password is entered (a recovery-key session can't lock)."""
        if session.state() == "open" and session.user() is not None:
            session.lock()

    def sign_out(self):
        """Sign out (the user menu, or Sign in as someone else): the usual questions before closing first; if one is refused, nothing
        happens. Then the data key closes and this window goes; app.main shows the sign-in page and builds a new window for whoever
        signs in. Toner stays open (the owner's choice over starting a fresh copy, which came back late or behind other windows)."""
        self._signing_out = self._quitting = True
        if not self.close():
            self._signing_out = self._quitting = False
            return
        session.sign_out()
        QApplication.quit()

    # ---------- the Assistant (core/assistant, ui/assistant.py)
    def _ai_state(self, connected, text):
        """The connection check finished (startup, Test, Save): the strip's words, and the side button only while connected."""
        if self._signing_out:
            return                                     # a check that ended after Sign out: the data is closed and this window is going
                                                       # (not session.state(): with sign-in off it always reads signed_out)
        self.strip.show_ai()
        self.ai_button.set_provider(AI.provider_id())
        connected = bool(connected) and perms.allowed("ai")
        self.ai_button.setVisible(connected)
        if not connected and self.assistant_open():
            self.show_assistant(False)
        self.assistant.show_model()
        self.automation.assistant_page.refresh_when_seen()
        self._place_ai_button()

    PANEL_MS = 220                                                      # the panel's slide and fade

    def show_assistant(self, on=True):
        """Open the panel (the sections get narrower, never covered) or close it."""
        on = bool(on) and perms.allowed("ai")
        from ui import motion
        motion.stop(getattr(self, "_panel_slide", None))                # a slide under way ends at once, where it was going
        if getattr(self, "_panel_finish", None):
            self._panel_finish()
        if on != self.assistant.isHidden():               # (not isVisible(): that says no while Toner is locked or in the tray)
            return
        width = 0
        if on:
            remembered = (db.get_setting("splitters") or {}).get("assistant_panel")
            width = remembered[1] if remembered and len(remembered) == 2 and remembered[1] >= self.assistant.minimumWidth() else PANEL_WIDTH
        self._slide_panel(on, width)
        self.ai_button.setChecked(on)
        self._place_ai_button()

    def assistant_open(self):
        """Is the panel open, or on its way open? (While it slides the real panel is hidden; this is where it is going.)"""
        target = getattr(self, "_panel_target", None)
        return not self.assistant.isHidden() if target is None else target

    def _slide_panel(self, on, width):
        """The panel slides in from the right edge (or out), ease-out, no bounce, no fade, and the page narrows (or widens) with it frame
        by frame, as it does beside the sidebar. While it moves the page stands alone in the splitter, its contents held back by a right
        margin the panel's width so far, and a picture of the panel rides over that margin; the real panel takes its place at the end.
        (A margin, not a maximum width: the splitter, and the window's body with it, would shrink to that.) With motion off it all happens
        at once."""
        from PySide6.QtCore import QEasingCurve, QPoint
        from PySide6.QtWidgets import QLabel
        from ui import motion
        total = sum(self.body.sizes())
        least = self.assistant.minimumWidth()
        margins = self.tabs.contentsMargins()
        if on:
            width = min(width, max(least, total - self.tabs.minimumWidth()))    # the page keeps its least width (a remembered width may not fit)
        else:
            width = self.assistant.width()

        def settle():
            self.tabs.setContentsMargins(margins)                        # the page's own room back
            self.assistant.setMinimumWidth(0)                           # (the splitter may take it to nothing)
            if on:
                self.assistant.setVisible(True)
                self.body.setSizes([max(0, total - width), width])
            else:
                self.body.setSizes([total, 0])
                self.assistant.setVisible(False)
            self.assistant.setMinimumWidth(least)
            self._place_ai_button()
            if on:
                self.assistant.input.setFocus()
        if not (motion.enabled() and self.isVisible()):
            settle()
            return
        if on:
            self.assistant.resize(width, self.body.height())            # laid out at its full width once, then photographed
            self.assistant.layout().activate()
        shot = self.assistant.grab()
        self.assistant.setVisible(False)                                # the picture stands in for it until the end
        top, full = self.body.mapTo(self.desk, QPoint(0, 0)), self.body.width()
        edge = top.x() + full
        cover = QLabel(self.desk)                                       # a child of the desk, not of the splitter (which would adopt it)
        cover.setObjectName("assistantSlide")
        cover.setPixmap(shot)
        cover.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        cover.resize(width, self.body.height())
        cover.show()
        b = self.ai_button
        shut_x, open_x = full - b.width() - 8, full - width - b.width() // 2

        def step(p):
            q = p if on else 1 - p                                      # q: how far in the panel is
            shown = round(width * q)
            self.tabs.setContentsMargins(margins.left(), margins.top(), margins.right() + shown, margins.bottom())
            cover.move(edge - shown, top.y())
            self._place_ai_button(round(shut_x + (open_x - shut_x) * q))
        step(0.0)

        def done():
            if self._panel_finish is not done:
                return
            self._panel_slide = self._panel_finish = self._panel_target = None
            cover.setParent(None)
            cover.deleteLater()
            settle()
        self._panel_finish, self._panel_target = done, on
        self._panel_slide = motion.animate(self, self.PANEL_MS, step, curve=QEasingCurve.Type.OutCubic, on_done=done)

    def open_assistant_conversation(self, conv_id, org):
        """Automation/AI > Assistant > Open: that conversation in the panel (its organization is picked first when it is another)."""
        if not perms.allowed("ai"):
            return
        if org != db.home():
            self.set_org(org)
        self.assistant.open_conversation(conv_id, org)
        self.show_assistant(True)

    def _ai_button_moved(self, side, y):
        """Dropped after a drag: it snaps to that side edge at that height, and the place is remembered on this computer."""
        db.set_setting("assistant_button", {"side": side, "y": round(y, 3)})
        self._place_ai_button()

    def _place_ai_button(self, slide_x=None):
        """Pinned at a side edge of the window (the right by default) at the remembered height; at the panel's left edge while the
        panel is open on that side. slide_x: where it rides while the panel slides."""
        from ui.assistant import button_place
        b = self.ai_button
        if b.dragging():
            return
        side, frac = button_place()
        if side == "left":
            x = 8
        elif slide_x is not None:
            x = slide_x
        else:
            x = (self.assistant.x() - b.width() // 2) if not self.assistant.isHidden() else (self.body.width() - b.width() - 8)
        y = int(round(frac * self.body.height() - b.height() / 2))
        y = max(HEADER_CLEAR, y)                                                # never over a section's title row and its buttons
        from PySide6.QtCore import QPoint
        b.settle(self.body.mapTo(self.desk, QPoint(max(0, x), min(max(0, y), max(0, self.body.height() - b.height())))))   # by rubber band after a drop
        b.raise_()

    def screen_context(self):
        """What the Assistant is told about the screen: the section and page, the organization, and what the page says about itself."""
        from core import orgs
        page = self.tabs.currentWidget()
        out = {"section": self.tabs.tabText(self.tabs.currentIndex()), "organization": orgs.name(db.home())}
        inner = getattr(page, "tabs", None) or getattr(page, "pages", None)
        if inner is not None and hasattr(inner, "currentWidget") and hasattr(inner, "tabText") and hasattr(inner, "indexOf"):
            sub = inner.currentWidget()
            try:
                i = inner.indexOf(sub) if sub is not None else -1
                if i >= 0:
                    out["page"] = inner.tabText(i)
            except Exception:
                quiet.ignored()
            if hasattr(sub, "screen_context") and not hasattr(page, "screen_context"):
                page = sub
        fn = getattr(page, "screen_context", None)
        if callable(fn):
            try:
                detail = fn() or {}
            except Exception as e:                                # noqa: BLE001  (a page that cannot describe itself does not stop the question)
                detail = {"note": f"This page could not describe itself: {e}"}
            if "page" in detail and "page" not in out:
                out["page"] = detail.pop("page")
            elif "page" in detail:
                detail.pop("page")
            out.update(detail)
        return out

    # ---------- section headers
    HEADERS = (("inventory", "Inventory"), ("configs", "Configs"), ("history", "History"), ("tools", "Tools"),
               ("sessions", "Sessions"), ("automation", "Automation/AI"), ("settings", "Settings"))
    REFRESHABLE = ("inventory", "configs", "history")        # sections whose header gets a Refresh button (Overview, Results and Scanning make their own)

    def _add_headers(self):
        """The same top line on every section: its name and a line of context (Overview and Results make their own; About is its own page)."""
        from ui.widgets import RefreshButton, SectionHeader
        self.headers = {}
        for attr, title in self.HEADERS:
            page = getattr(self, attr)
            h = SectionHeader(title)
            if attr in self.REFRESHABLE:
                h.add(RefreshButton(lambda p=page: (p.refresh(), self.update_headers())))
            page.layout().insertWidget(0, h)
            self.headers[attr] = h
        self.headers["tools"].offer_pages(self.tools.tabs.pick, self.tools.tabs.go_home)
        for pages in (self.tools.tabs, self.automation.pages, self.settings.stack):      # their page is part of the title: "Tools > Subnet Calculator"
            pages.currentChanged.connect(lambda _i: self.set_titles())
        self.tabs.names_shown.connect(lambda _on: self.set_titles())
        self.update_headers()

    def update_headers(self, if_changed=False):
        """Refill the context lines: after a run, when the inventory changes, and when a section is shown (if_changed: then only
        when a data file changed since the last fill, by a run from the tray, the service or the device window). In Global each
        fill reads every organization's file several times over. Returns whether it filled."""
        if not getattr(self, "headers", None):
            return False
        stamp = db.data_stamp()
        if if_changed and stamp == getattr(self, "_headers_stamp", None):
            return False
        self._headers_stamp = stamp
        try:
            from core import scope
            devs = scope.keep(db.list_devices())
            health = db.device_health()
        except Exception:
            return False
        on = [d for d in devs if d["enabled"]]
        bad = {s: sum(1 for d in on if (health.get(d["key"]) or {}).get("status") == s) for s in ("FAIL", "ERROR", "WARN")}
        bits = [f"{len(devs)} device{'s' if len(devs) != 1 else ''}"]
        if bad["FAIL"] + bad["ERROR"]:
            bits.append(f"{bad['FAIL'] + bad['ERROR']} failing")
        if bad["WARN"]:
            bits.append(f"{bad['WARN']} with warnings")
        if len(on) < len(devs):
            bits.append(f"{len(devs) - len(on)} disabled")
        self.headers["inventory"].set_context(", ".join(bits))
        try:
            from core import backup
            mine = {d["key"] for d in devs}
            summ = {k: v for k, v in backup.summary().items() if k in mine}
            last = max((v.get("last") or "" for v in summ.values()), default="")
            n = sum(1 for v in summ.values() if v.get("versions"))
            self.headers["configs"].set_context(f"{n} device{'s' if n != 1 else ''} backed up" + (f", last backup {display.ago(last)}" if last else ""))
        except Exception:
            quiet.ignored()
        run = db.last_run()
        self.headers["history"].set_context((f"Last run {display.ago(run['started_at'])}" if run else "No runs yet") + "; reports (CSV, HTML, PDF) and the trend report")
        self._page_context()
        try:
            saved = len(sessions.list_sessions())
            live = self.sessions.count_open()
            opened = len(self.sessions.panes())
            self.headers["sessions"].set_context(f"{saved} saved" + (f", {opened} open" if opened else "") + (f", {live} connected" if live else ""))
        except Exception:
            quiet.ignored()
        return True

    def _page_context(self):
        self.headers["tools"].set_context(self.tools.tabs.about() or "Troubleshooting, discovery, SNMP, file transfer and certificates")
        self.headers["settings"].set_context(self.settings.about())
        self.headers["automation"].set_context(self.automation.about())

    # ---------- window size and place, remembered between runs
    def restore_layout(self):
        try:
            import base64
            raw = db.get_setting("window_geometry")
            if raw:
                self.restoreGeometry(base64.b64decode(raw))
        except Exception:
            log.exception("could not restore the window layout")

    def remember_layout(self):
        try:
            import base64
            db.set_setting("window_geometry", base64.b64encode(bytes(self.saveGeometry())).decode("ascii"))
        except Exception:
            log.exception("could not save the window layout")

    # ---------- Ansible: the editor (Tools) and the runner (Automation) hand over to each other
    def show_tool(self, tool):
        """Tools, at this tool. A role that may not use it is told so and stays where it is."""
        if not self.tools.tool_allowed(tool):
            self._not_allowed()
            return False
        self.go("Tools")
        self.tools.tabs.setCurrentWidget(tool)
        return True

    def _not_allowed(self):
        from ui.toast import toast
        toast(self, perms.REASON, problem=True)

    def edit_playbook(self, name):
        if self.show_tool(self.tools.playbooks):
            self.tools.edit_playbook(name)

    def run_playbook(self, name):
        if not perms.allowed("tool:automation"):
            return self._not_allowed()
        self.go("Automation")
        self.automation.select_playbook(name)

    def open_ansible_settings(self):
        self.go("Settings")
        self.settings.select_page("Ansible")

    # ---------- navigation
    def go(self, section):
        names = [self.tabs.tabText(i) for i in range(self.tabs.count())]
        for i, name in enumerate(names):
            if name == section:
                self.tabs.setCurrentIndex(i)
                return
        for i, name in enumerate(names):                      # "Automation" still opens "Automation/AI"
            if name.split("/")[0] == section:
                self.tabs.setCurrentIndex(i)
                return

    def show_window(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def inventory_reloaded(self):
        """Devices were added outside the Inventory tab (discovery)."""
        self.inventory.refresh()
        self.inventory.changed.emit()

    # ---------- the organization being looked at
    def refresh_orgs(self):
        """The sidebar's list of organizations, after Settings > Organizations changed it (the open one may have been archived)."""
        from core import orgs
        was = db.home()
        db.set_home(orgs.current())
        self.fill_switcher()
        if db.home() != was:
            self._show_org()
        else:
            self.set_titles()
            self._redraw_lists()                           # in Global, a removed or archived organization's rows must go

    def fill_switcher(self):
        """The organizations to pick from, and an archived one while it is on screen."""
        from core import orgs
        from ui import viewonly
        here = db.home()
        self.tabs.set_orgs([(o["id"], viewonly.named(o["id"]), o["colour"]) for o in orgs.list_orgs()
                            if not o["archived"] or o["id"] == here], here)

    def set_titles(self):
        """Each section's title says where you are ('Inventory', 'Tools > Subnet Calculator'). The organization is in the sidebar's switcher;
        while the sidebar is folded to icons it is named over the title instead, as the switcher can't be read then. An archived one is
        always named there."""
        from ui import viewonly
        self.tabs.show_org(db.home())
        named = not viewonly.looking() and (self.tabs.org.isHidden() or self.tabs.names_organization())      # (hidden: there is only Global)
        for attr, title in self.HEADERS:
            section = getattr(self, attr)
            page = section.page_name() if hasattr(section, "page_name") else ""
            self.headers[attr].set_page(page)
        self._page_context()
        for h in (*self.headers.values(), self.dashboard.header, self.results.header, self.scanning.header):
            h.set_org("" if named else viewonly.named(db.home()))

    def set_org(self, org):
        """Every section shows that organization, or Global. Unsaved settings belong to the one being left. An archived one is only
        looked at (ui/viewonly.py), and is in the switcher for as long."""
        from core import orgs
        from ui import viewonly
        if org == db.home() or (org and orgs.get(org) is None):
            return
        if not self.settings.confirm_leave("switching organization", reload=False):
            self.fill_switcher()
            return
        archived = viewonly.looking() or viewonly.looking(org)
        orgs.set_current(org)
        if archived:
            self.fill_switcher()
        self._show_org()

    def _show_org(self):
        self.set_titles()
        self.assistant.set_org(db.home())
        self.settings.reload(announce=False)           # its settings take effect here, once (the schedules too: the organization
        self.settings_applied(lists=False)             # being looked at runs through the sections)
        self._redraw_lists()

    def open_found(self, org, name="", details=False):
        """Go to an organization (as the switcher does: it may be refused over unsaved settings) and to a device there, by name.
        True when it is on screen."""
        self.set_org(org)
        if db.home() != org:
            return False
        dev = db.find_device(name) if name else None
        if dev:
            self.go("Inventory")
            self.inventory.select_device(dev["id"], dev["org"])
            if details:
                self.open_device_view(dev)
        return bool(dev)

    def _redraw_lists(self):
        self.results.reset_view()
        self.scanning.reset_view()
        self.inventory.pane.run_finished()             # a run still going is of the organization before
        self.dashboard.run_started([])
        self.tools.topology.reset_view()
        self.sessions.elsewhere.clear()
        self.sessions.refresh()
        self.inventory.org_switched()
        self.inventory.changed.emit()                  # everything that follows the inventory refills itself, the headers too

    def _strip_go(self, section, page):
        self.go(section)
        if page:
            self.settings.select_page(page)

    def on_device_action(self, what, name):
        """What the Overview's Needs attention asks for on one device."""
        dev = db.find_device(name)
        if dev is None:
            return
        if what == "open":
            self.open_device_view(dev)
        elif what == "run":
            self.go("Results")
            self.results.run_devices([name])
        elif what == "ssh":
            self.open_ssh_console(dev)
        elif what == "rdp":
            self.open_rdp_console(dev)

    def open_rdp_console(self, dev):
        """Inventory > Open Remote Desktop, the device window and the palette: a Remote Desktop tab in Sessions (or Windows' own client, per Settings > Terminal)."""
        if not perms.allowed("tool:rdp") or (sessions.use_embedded() and not perms.allowed("tool:sessions")):
            return
        if sessions.use_embedded():
            self.tabs.setCurrentWidget(self.sessions)
            self.sessions.open_rdp_device(dev)
            return
        from ui import rdpprompt
        rdpprompt.start(self, sessions.rdp_for_device(dev))       # (Linux: FreeRDP, after asking for the password)

    def quick_ping(self, key):
        """Right-click > Ping on a device anywhere: the small window that sends five echoes."""
        from ui.pingpop import ping_popup
        dev = db.find_device(key)
        if dev and dev.get("host") and perms.allowed("tool:ping"):
            ping_popup(self, dev["name"], dev["host"])

    def open_ssh_console(self, dev):
        """Inventory > right-click > Open SSH session, the device window and the palette: an SSH tab in Sessions."""
        if not perms.allowed("tool:sessions"):
            return
        self.tabs.setCurrentWidget(self.sessions)
        self.sessions.open_device(dev)

    def open_tool(self, name, dev):
        widget = {"ping": self.tools.liveping, "snmp": self.tools.snmp, "tls": self.tools.tls, "mtr": self.tools.mtr}[name]
        if not self.tools.tool_allowed(widget):
            return
        self.tabs.setCurrentWidget(self.tools)
        self.tools.show_tool(widget, dev)
        if name == "ping":                                   # asked to ping this device: start pinging it, not just fill in the box
            if widget.running():
                widget.halt()
            widget.start()
        self.raise_()
        self.activateWindow()

    def dashboard_action(self, name):
        """The steps of the Overview's getting-started card."""
        if name == "add":
            self.go("Inventory")
            self.inventory.add()
        elif name == "scan":
            self.show_tool(self.tools.discovery)
        elif name == "notify":
            self.go("Settings")
            self.settings.select_page("Notifications")

    def open_agent_settings(self):
        self.go("Settings")
        self.settings.select_page("Agents")

    def open_device_by_name(self, name):
        dev = db.find_device(name)                     # a key from Global's lists, or a plain name
        if dev:
            self.open_device_view(dev)

    def open_device_view(self, dev):
        key = db.qualified(dev["name"], dev.get("org"))        # two organizations can have a device of the same name
        view = self.views.get(key)
        if view is None:
            view = DeviceView(dev, self)
            # what these open takes over the main window, so the details page gets out of the way (it would otherwise stay in front)
            view.ssh_requested.connect(lambda d, v=view: (v.close(), self.open_ssh_console(d)))
            view.rdp_requested.connect(lambda d, v=view: (v.close(), self.open_rdp_console(d)))
            view.tool_requested.connect(lambda name, d, v=view: (v.close(), self.open_tool(name, d)))
            view.edit_requested.connect(lambda d: self.inventory.edit_device(d))
            view.changed.connect(self._view_changed)
            view.finished.connect(lambda _=0, n=key: self.views.pop(n, None))
            self.views[key] = view
        else:
            view.reload()
        view.show()
        view.raise_()
        view.activateWindow()

    def _view_changed(self):
        self.dashboard.refresh()
        self.history.refresh()
        self.configs.refresh()

    def open_palette(self):
        from core import orgs
        entries = []
        can = perms.allowed
        for i in range(self.tabs.count()):
            name = self.tabs.tabText(i)
            if not self.tabs.shown(i):
                continue
            entries.append((f"Go to {name}", f"Ctrl+{i + 1}" if i < 9 else "", lambda i=i: self.tabs.setCurrentIndex(i)))
        entries += [("Run checks", "all enabled devices", lambda: (self.go("Results"), self.results.start())),
                    ("Back up configurations", "all enabled devices", lambda: (self.go("Configs"), self.configs.start())),
                    ("Check for updates", "About", lambda: (self.go("About"), self.about.check(True))),
                    ("Add a device", "", lambda: (self.go("Inventory"), self.inventory.add()))]
        if can("tool:sessions"):
            entries.append(("New session", "Sessions", lambda: (self.go("Sessions"), self.sessions.new_session())))
        if can("tool:find-devices"):
            entries.append(("Scan the network for devices", "discovery", lambda: (self.go("Tools"), self.tools.tabs.setCurrentWidget(self.tools.discovery))))
        for i in range(self.tools.tabs.count()):
            if i in self.tools.tabs._off:
                continue
            entries.append((f"Tool: {self.tools.tabs.tabText(i)}", "",
                            lambda i=i: (self.go("Tools"), self.tools.tabs.setCurrentIndex(i))))
        from ui import themes
        for other in themes.NAMES:                        # the other themes, as Settings > Appearance > Theme
            if other != db.get_setting("theme") and can("settings:Appearance"):
                entries.append((f"Theme: {other}", "Settings > Appearance", lambda o=other: self.set_theme(o)))
        if can("tool:playbook-editor"):
            entries.append(("New playbook", "Tools > Playbook Editor", lambda: (self.go("Tools"), self.tools.playbooks.new_playbook())))
        try:
            from core import ansible
            for pb in ansible.list_playbooks() if can("tool:playbook-editor") else []:
                entries.append((f"Playbook: {pb['name']}", "edit in Tools > Playbook Editor", lambda n=pb["name"]: self.edit_playbook(n)))
        except Exception:
            log.exception("could not list the playbooks for the search")
        for s in sessions.list_sessions() if can("tool:sessions") else []:
            entries.append((f"Session: {s['name']}", " - ".join(x for x in (sessions.NAMES[s["kind"]], sessions.path_of(s)) if x),
                            lambda s=s: (self.go("Sessions"), self.sessions.open_session(s["id"], s["org"]))))
        if db.above_orgs():                                              # Global: go to an organization, or look for a device in all of them
            entries.append(("Find a device", "in every organization", lambda: (self.go("Overview"), self.dashboard.find_device())))
            entries.append(("Check organizations", "run the checks of those you choose", lambda: (self.go("Overview"), self.dashboard._check_orgs())))
            entries += [(f"Organization: {o['name']}", o["code"], lambda o=o: self.open_found(o["id"])) for o in orgs.list_orgs(archived=False)]
        for d in db.list_devices():
            entries.append((f"Device: {d['name']}", d["host"], lambda d=d: self.open_device_view(d)))
            if d["vendor"] in ("cisco", "juniper", "arista", "hpe", "mikrotik") and can("tool:sessions"):
                entries.append((f"SSH to {d['name']}", d["host"], lambda d=d: self.open_ssh_console(d)))
            if d["vendor"] == "windows" and can("tool:rdp"):
                entries.append((f"Remote Desktop to {d['name']}", d["host"], lambda d=d: self.open_rdp_console(d)))
        # found by typing, so they come after what the list shows first: sections, tools, sessions and devices
        for title in self.settings.page_titles():                       # any page of Settings by name
            entries.append((f"Settings: {title}", "", lambda t=title: (self.go("Settings"), self.settings.select_page(t))))
        for tab, hint in (("Schedule", "when the checks run, and the certificate check"), ("Custom", "checks you write yourself")):
            entries.append((f"Settings: Checks > {tab}", hint, lambda t=tab: (self.go("Settings"), self.settings.select_page("Checks", t))))
        for key, label in db.THRESHOLD_LABELS.items():
            entries.append((f"Threshold: {label}", "Settings > Thresholds", lambda: (self.go("Settings"), self.settings.select_page("Thresholds"))))
        shown = set()
        for d in db.list_devices():                                     # the checks of the kinds of device that are in use
            for _key, label in checks.CATALOG.get(d["vendor"], []):
                if label not in shown:
                    shown.add(label)
                    entries.append((f"Check: {label}", "Settings > Checks", lambda: (self.go("Settings"), self.settings.select_page("Checks"))))
        self.palette.set_entries(entries, (lambda org, name: self.open_found(org, name, details=True)) if db.above_orgs() else None)
        self.palette.popup()

    # ---------- tray and background running
    def _tray_clicked(self, reason):
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self.show_window()

    def _update_available(self, version):
        self.tabs.setBadge(self.about, True)
        if self.tray.isVisible():
            self.tray.showMessage("Toner update available", f"Version {version} is ready. Open Toner > About to install it.",
                                  QSystemTrayIcon.MessageIcon.Information, 8000)

    def show_desktop(self, title, body):
        self.update_tray(force=True)
        self.tray.showMessage(title, body, QSystemTrayIcon.MessageIcon.Warning, 10000)

    def background_mode(self):
        return bool(db.get_setting("run_in_background")) and self.notifier.tray_available

    def update_tray(self, force=False):
        wanted = force or self.background_mode() or any(
            c["type"] == "desktop" and c.get("enabled", True) for c in notify.channels())
        if wanted and self.notifier.tray_available:
            self.tray.show()
        else:
            self.tray.hide()

    def close_blocker(self):
        """Why Toner can't close while locked, without asking: (words, pending) -- pending when only unsaved changes stand in the way."""
        from core import extstore
        if self.automation.running():
            return "a playbook is running.", False
        if self.tools.firmware.transferring():
            return "a firmware transfer is still running.", False
        if self.tools.playbooks.dirty():
            return "a playbook has unsaved changes.", True
        if extstore.unsent():
            return "some changes haven't reached the password vault yet.", True
        if self.settings.unsaved_count():
            return "there are unsaved settings.", True
        if self.lock_screen.waiting():
            return "a dialog is still open.", True
        return "", False

    def discard_and_close(self):
        self._discarding = self._quitting = True
        if not self.close():
            self._discarding = self._quitting = False

    def quit_after_update(self):
        self._quitting = True                              # the installer has started: Toner goes whatever a closing question says
        self.close()
        QApplication.quit()

    def quit_for_real(self):
        self._quitting = True
        if self.close():                                   # a closing question answered No/Cancel keeps Toner running
            QApplication.quit()

    def on_run_finished(self):
        self.notifier.handle_run(self.results.ran, self.results.last_ran, self.results.last_scheduled)

    def on_background_run(self, org, results, ran, scheduled=True):
        """An organization's checks or backups finished in the background (stored already): alert, and refresh what shows them: its row
        in Global's list, or every section when it is the one being looked at (Check organizations, then a click on its row)."""
        if results:
            self.notifier.handle_run(results, ran, scheduled)
        if org != db.home():
            if db.in_global():
                self.dashboard.org_board.look([org])
        else:
            if getattr(self, "_soon_timer", None) is None:
                self._soon_timer = QTimer(self)      # the window's own timer (it goes with the window)
                self._soon_timer.setSingleShot(True)
                self._soon_timer.timeout.connect(self._refresh_sections)
            if not self._soon_timer.isActive():
                self._soon_timer.start(self.SOON)

    SOON = 3000                                 # ms

    def _refresh_sections(self):
        self.results.load_stored()
        self.inventory.update_values()
        self.dashboard.refresh()
        self.history.refresh()
        self.update_headers()

    def on_backup_finished(self, results, ran, scheduled):
        """Backups are recorded in history and run through the same alerting as health checks."""
        db.save_run(results)
        self.inventory.update_values()                 # a backup may have read a version
        self.history.refresh()
        self.dashboard.refresh()
        self.notifier.handle_run(results, ran, scheduled)

    def _orgs_asked(self, asked):
        from ui.toast import toast
        toast(self, f"{len(asked)} organization{'s' if len(asked) != 1 else ''} will be checked. The list shows how far each one is.")
        self.dashboard.org_board.look(asked)

    def _scan_ended(self):
        """An organization's scheduled scan has ended: the Scanning page shows its newest; in Global, once the last one is over."""
        QTimer.singleShot(1000, self, lambda: None if db.in_global() and self.scheduler.scanning_now() else self.scanning.reload())

    def do_housekeeping(self):
        from core import scanreports, scansched
        from ui import viewonly
        # Each report on its own: one that fails (a full folder) is logged and tried again next time (every 30 minutes, as the service
        # retries each tick), and never stops another report, the scheduled scan or the certificate check.
        def scan_waits():      # the scan reports wait for a scheduled scan that is due or still running, and are the schedule's owner's to make
            return not scheduler._ours() or scansched.scan_due() or self.scheduler.scanning_now()
        made = [("Trend report", trends.due, trends.generate_scheduled)] + [
            (label, lambda r=r: not scan_waits() and scanreports.due(r), lambda r=r: scanreports.generate_scheduled(r)) for r, (label, _t, _w) in scanreports.KINDS.items()]
        for label, due, generate in made:
            try:
                # an archived organization is only looked at: no report of its own, and Global's are made meanwhile as if Global was picked
                with db.everywhere() if viewonly.looking() else db.within(None):
                    path = generate() if due() else ""
                    if path:
                        log.info("%s saved to %s", label, path)
                        audit.log(f"{label.lower()} made", path)
            except Exception:
                log.exception("%s failed", label.lower())
        try:
            if agents.running():
                agents.check_cert()
        except Exception:
            log.exception("housekeeping failed")
        try:
            scheduler.start_topology(self.tools.topology, self.notifier.desktop.emit if self.notifier.tray_available else None)
        except Exception:
            log.exception("topology discovery failed")

    def set_theme(self, name):
        """Switch the theme (System, Light, Dark) from Ctrl+K; the same setting as Settings > Appearance. Every Settings page is read
        again, so unsaved edits are asked about first, as on leaving Settings."""
        if not self.settings.confirm_leave("changing the theme"):
            return
        db.set_setting("theme", name)
        theme.write_plain(name)
        self.settings.reload()
        self.settings_applied()

    def preview_look(self, look):
        """Settings > Appearance: show a look at once, before it is saved. `look` is the dict the page holds (theme, motion, contrast);
        a theme name alone still works."""
        app = QApplication.instance()
        global _look
        if not isinstance(look, dict):
            look = dict(theme.saved_look(), theme=look)
        self._previewing = True                        # until Save or Cancel: relook leaves it on screen
        theme.apply(app, look, int(db.get_setting("font_size")), ctx=theme.context(app, look))
        _look = None                                   # what is shown is not the saved look any more
        self._restyle()

    def reset_look(self):
        """Edits dropped: the saved look again (nothing to do when it is what is shown)."""
        self._previewing = False
        if theme.current().get("accent") is None:
            return
        if apply_look(QApplication.instance()):
            self._restyle()

    def _scheme_changed(self, *_):
        QTimer.singleShot(0, self, self.relook)        # (after, not inside, a look being applied: asking for light or dark says "changed" too)

    def relook(self):
        """Windows may have switched light or dark, or its accent colour: apply the look again if so. Costs nothing otherwise. An unsaved
        preview stays as it is."""
        if getattr(self, "_previewing", False):
            return
        try:
            if apply_look(QApplication.instance()):
                self._restyle()
        except Exception:
            log.exception("could not re-apply the look")

    def _restyle(self):
        app = QApplication.instance()
        app.setWindowIcon(app_icon(theme.current().get("accent", "#2563eb")))
        self.tabs.restyle()
        self.strip.restyle()
        self.ai_button.restyle()
        self.inventory.refresh()
        self.dashboard.restyle()
        self.history.restyle()
        self.scanning.restyle()
        for page in self.settings.pages:                   # the theme cards' outlines follow the window's colours
            if hasattr(page, "restyle"):
                page.restyle()

    def settings_applied(self, lists=True):
        """Make a saved (or imported) settings change take effect everywhere, without a restart. lists=False leaves out the lists
        that follow the inventory: switching organization refills those once itself."""
        self._previewing = False
        apply_look(QApplication.instance())
        self.tabs.restyle()
        self.dashboard.restyle()
        self.update_tray()
        if lists:
            self.inventory.refresh()
        for tab in (self.results, self.scanning):
            if lists or tab.running():
                tab.repopulate()
        self.history.show_rows()
        self.sessions.apply_settings()
        self.scheduler.apply()
        agents.apply()
        self.strip.restyle()
        self.strip.show_ai()
        self.ai_button.set_provider(AI.provider_id())
        self.ai_button.restyle()
        if lists:
            self.results.refresh_groups()
            self.scanning.refresh_groups()
            self.dashboard.refresh()

    def factory_reset(self):
        """Settings > Data and logs > Reset Toner to factory settings: ask, stop everything, delete Toner's data, quit (ui/factoryreset.py)."""
        from ui import factoryreset
        factoryreset.perform(self)

    def closeEvent(self, event):
        if self._wiped:
            event.accept()                         # Toner's data is gone: write nothing new, just go
            return
        self.remember_layout()
        if not self._quitting and self.background_mode():
            event.ignore()                         # keep scheduled checks and backups running from the tray
            self.hide()                            # (a lock up goes with the window and is there when Toner is opened)
            self.update_tray()
            if not self._told_about_tray:
                self._told_about_tray = True
                self.tray.showMessage("Toner is still running", "Scheduled checks and backups continue. "
                                      "Use the tray icon to open Toner or quit.", QSystemTrayIcon.MessageIcon.Information, 6000)
            return
        discard = False
        if self.lock_screen.locked and not self.lock_screen._passing:
            reason, pending = self.close_blocker()
            discard = bool(reason) and pending and self._discarding
            if reason and not discard:                       # no question while locked: it would wait for the unlock
                self._quitting = self._signing_out = self._discarding = False
                if not self.isVisible():
                    self.show_window()                       # quitting from the tray: the lock comes back with the line
                self.lock_screen.ask_unlock(reason, pending)
                event.ignore()
                return
        self._discarding = False
        if not discard:                                      # "Discard changes and close" (the lock): nothing is asked, saved or sent
            if not self.tools.playbooks.leave():                 # an unsaved playbook: the person chose to keep editing
                self._quitting = self._signing_out = False
                event.ignore()
                return
            from core import extstore, extvault
            n = extstore.unsent()
            if n:
                name = extvault.LABELS[extstore.active()]
                text = (f"1 change hasn't reached {name} yet and will be lost if Toner closes. Close anyway?" if n == 1 else
                        f"{n} changes haven't reached {name} yet and will be lost if Toner closes. Close anyway?")
                if QMessageBox.question(self, "Toner", text) != QMessageBox.StandardButton.Yes:
                    self._quitting = self._signing_out = False
                    event.ignore()
                    return
            if self.settings.unsaved_count():
                if not self.isVisible():
                    self.show_window()                           # quitting from the tray: show what the question is about
                self.go("Settings")
                if not self.settings.confirm_leave("closing Toner", reload=False):
                    self._quitting = self._signing_out = False
                    event.ignore()
                    return
        if self.automation.running() and QMessageBox.question(self, "A playbook is running", "Ansible is still running a playbook. Stop it and quit?") != QMessageBox.StandardButton.Yes:
            self._quitting = self._signing_out = False
            event.ignore()
            return
        if self.tools.firmware.transferring() and not self.tools.firmware.ask_stop():
            self._quitting = self._signing_out = False
            event.ignore()
            return
        for search in (self.palette.search, self.dashboard.finder and self.dashboard.finder.search):
            if search:
                search.stop()                  # a look through the organizations' files
        for v in list(self.views.values()):
            v.close()
        self.assistant.shutdown()      # a question still being answered is stopped
        self.tools.shutdown()          # stop any running ping/scan/transfer before exiting
        self.automation.shutdown()     # stop a playbook that is still running
        self.sessions.shutdown()       # close every open terminal and finish its log
        self.configs.shutdown()
        self.results.shutdown()        # a health-check run or a scan still going: it would go on reaching devices after Sign out
        self.scanning.shutdown()
        self.settings.shutdown()
        self.dashboard.org_board.shutdown()    # the organizations' summaries still being worked out wait for the next start
        self.scheduler.shutdown()
        if getattr(self, "_soon_timer", None) is not None:
            self._soon_timer.stop()
        agents.stop()
        demarc.stop()
        if not self._signing_out:
            self.about.apply_on_exit()     # a downloaded update installs as Toner closes, if automatic updating is on (not at Sign out: Toner stays)
        self.about.shutdown()
        self.lock_screen.release()
        super().closeEvent(event)


def console_streams():
    """Toner.exe has no console of its own (it is a window program). When it runs `cli ...` it borrows the one it was started from;
    with none (Task Scheduler, a service wrapper) its output goes to toner-service.log in the data folder instead."""
    if sys.stdout is not None and sys.stderr is not None:
        return None
    try:
        import ctypes
        import msvcrt
        handle = ctypes.windll.kernel32.GetStdHandle(-11)             # output that was redirected to a file or pipe (> file, a service wrapper)
        if handle not in (None, 0, ctypes.c_void_p(-1).value):
            sys.stdout = sys.stderr = os.fdopen(msvcrt.open_osfhandle(handle, os.O_WRONLY), "w", encoding="utf-8", errors="replace", buffering=1)
            return "redirected"
        if ctypes.windll.kernel32.AttachConsole(-1):                 # the console of the program that started us
            sys.stdout = sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
            return "console"
    except Exception:
        quiet.ignored()
    sys.stdout = sys.stderr = open(data_dir() / "toner-service.log", "a", encoding="utf-8", errors="replace", buffering=1)
    return "log"


def run_cli(args):
    """`Toner.exe cli service` and friends: Toner without a window (see cli.py), including the agent receiver."""
    console_streams()
    trust.install()
    from core import passvault
    passvault.install()                            # saved passwords come from Toner's vault...
    from core import datakey

    def ready():
        try:
            db.init()                              # cli.main does this too; the move below needs the database first
            tunnel.migrate()
            legacyssh.apply()
        except Exception:
            quiet.ignored("cli.main reports a database problem in its own words")
        try:
            from core import extstore
            if extstore.memory_only():             # ...or only from the password manager: read them now, keep them in step
                extstore.sync_once()
                extstore.start()
        except Exception:
            log.exception("could not read the passwords from the password manager")
    import cli
    if datakey.exists() or datakey.missing():
        return cli.main(args, ready)               # the vault opens through sign-in, so cli.main runs this after it
    passvault.unlock_remembered()                  # ...which opens by itself when it is remembered on this computer
    ready()
    return cli.main(args)


def watch_password_manager(win):
    """Keep the chosen password manager in step, and say so once at start when it can't be reached (Toner then uses its copies)."""
    from core import extstore
    if extstore.active() == "toner":
        return
    extstore.start()

    def tell():
        s = extstore.status()
        if not s.get("at"):
            QTimer.singleShot(1000, win, tell)               # the first round is still running (win: it stops with the window)
        elif not s.get("connected"):
            from ui.toast import toast
            toast(win, extstore.status_text(s))
    QTimer.singleShot(1500, win, tell)


def sign_in_at_start():
    """The first start (a new install or an upgrade) or the sign-in window; then whatever is still plain gets encrypted (looked at
    every start: a session log left open last time, or a first start that stopped halfway). False: the person quit."""
    from core import datakey, lockdown
    from ui import setupdlg
    if not datakey.exists():
        if not setupdlg.run_first_start():
            return False
    elif not signed_in():
        return False
    if lockdown.pending() and not setupdlg.encrypt():
        return False
    if roles.backups_public():
        setupdlg.split_backups()                   # (every sign-in: passwords in old backups go behind the backups key)
    setupdlg.carry_credential_manager()            # (every start: a first start that stopped halfway left them there)
    return True


def signed_in():
    """The sign-in window; then, when keys are required and the account has none, adding one before anything else opens (never
    after a recovery-key sign-in, which is how an account that lost its key gets back in). Closing that signs out and asks again.
    False: the person quit."""
    from PySide6.QtWidgets import QDialog
    from ui.keysdialog import KeysDialog, must_add
    from ui.signinwindow import SignInWindow
    while True:
        w = SignInWindow()
        if w.exec() != QDialog.DialogCode.Accepted:
            return False
        try:
            if w.pages.currentWidget() is w.reset_page or not must_add() or KeysDialog(must_add=True).exec() == QDialog.DialogCode.Accepted:
                return True
        except Exception:                              # fails closed: signed out, back to the sign-in window
            quiet.ignored()
        session.sign_out()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "cli":
        sys.exit(run_cli(sys.argv[2:]))
    setup_logging()
    from ui import webchart
    webchart.prepare_application()                 # the charts' QtWebEngine shares OpenGL contexts with the window
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(True)
    plain_look(app)                                # the saved look is in the database, encrypted until someone signs in
    from ui import watch
    from ui.widgets import MenuPlacer
    app._menu_placer = MenuPlacer(app)             # drop-down menus open upward when there is no room below
    watch.add(app._menu_placer)
    from ui.widgets import KeyboardAccess
    app._keys = KeyboardAccess(app)                 # Tab gets out of lists; icon buttons and boxes have names for screen readers
    watch.add(app._keys)
    from ui import tablefit
    tablefit.install_everywhere(app)               # every table and tree: columns fit their text and can always be dragged
    from ui import dialogframe
    dialogframe.install_everywhere(app)            # every dialog and message box: the same margins, spacing and marks
    modals.install()                               # a dialog's exec() goes on waiting while the lock has it out of sight
    from ui import ipmenu
    ipmenu.install(app)                            # right-click on a selected IP address anywhere: Ping and WHOIS Lookup
    from core import passvault
    passvault.install()                            # saved passwords live in Toner's vault, which signing in opens
    first = True
    while True:
        win = signed_in_window(app, first)
        first = False
        if win is None:                            # the person quit at the sign-in page
            session.sign_out()
            threads.leave(0)
        code = app.exec()
        tunnel.close_all()
        log.info("Toner stopped" if not win._signing_out else "Signed out")
        if not win._signing_out:
            threads.leave(code)
        threads.hush()                             # what is still going outlives the window and says nothing more to it
        from core import extstore
        extstore.stop()                            # the password manager's rounds belong to the session that ended
        win.deleteLater()
        app.sendPostedEvents(None, QEvent.Type.DeferredDelete)       # the window and its listeners (ui.widgets.while_alive) go now
        plain_look(app)                            # the sign-in page in the look it has before anyone signs in


def signed_in_window(app, first=True):
    """The sign-in page, then everything that needs the data open, then the main window. None when the person quit."""
    if not sign_in_at_start():
        return None
    db.init()
    trust.install()                                # web requests also trust what Windows trusts (HTTPS inspection)
    legacyssh.apply()                              # ssh-rsa and SHA-1 key exchange for older devices, unless turned off
    tunnel.migrate()                               # 1.5.2-1.5.5: the SSH tunnel was a proxy type; it is its own section now
    from core import orgs
    orgs.start()                                   # the organization picked last time
    sessionlog.purge(int(db.get_setting("ssh_log_days")))
    audit.purge(max(365, int(db.get_setting("ssh_log_days"))))
    try:
        updates.prune()                            # keep the installers of the newest few versions, for going back
    except OSError:
        pass
    apply_look(app)
    theme.write_plain(theme.saved_look()["theme"])    # (every start: existing users get the plain copy without visiting Settings)
    otpprompt.install()
    win = Main()
    if first and "--minimized" in sys.argv and win.background_mode():
        win.update_tray()                          # started with Windows: wait in the tray
    else:
        win.show()
    win.about.start_background_checks()
    watch_password_manager(win)                    # Bitwarden, Vaultwarden, Keeper or 1Password, when one is chosen
    if tunnel.enabled() and tunnel.settings()["autostart"]:
        QTimer.singleShot(1500, win.strip.connect_tunnel)          # Settings > Proxy > SSH Tunnel > Connect when Toner starts
    log.info("Toner started")
    return win


if __name__ == "__main__":
    main()
