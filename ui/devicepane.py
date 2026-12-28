"""The selected device, beside the inventory's list."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget
from core import db, display, vendors
from ui import brandicons, icons, theme, viewonly
from ui.kit import CommandBar
from ui.panels import ProgressLine
from ui.theme import SPACE
from ui.widgets import can_connect, StatusChip


class DetailsPane(QWidget):
    """The selected device, beside the list: its name and status, its facts and latest checks, and what can be done with it."""
    closed = Signal()
    run_checks = Signal(dict)
    connect_requested = Signal(dict)
    details_requested = Signal(dict)
    edit_requested = Signal(dict)
    run_all = Signal(list)                      # several devices selected: check them all (their keys)
    edit_all = Signal()
    PLACEHOLDER = "Choose a device to see its details, latest checks and actions here."

    def __init__(self):
        super().__init__()
        from ui.device_view import DeviceSummary
        self.dev = None
        self.setMinimumWidth(300)
        self.setMaximumWidth(460)
        self.title = QLabel("")
        self.title.setProperty("subtitle", True)
        self.title.setWordWrap(True)
        self.sub = QLabel("")
        self.sub.setProperty("muted", True)
        self.sub.setWordWrap(True)
        self.chip = StatusChip()
        self.checked = QLabel("")                                      # "checked 31 Oct 2026 at 19:32", beside the chip (the Status row wrapped and was cut)
        self.checked.setProperty("muted", True)
        self.checked.setWordWrap(True)                                 # unwrapped, it widened the pane past its width and the facts lost lines
        self.mark = QLabel()                                           # the maker's mark beside the name
        self.mark.setFixedSize(32, 32)
        self.mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.close_btn = QPushButton()
        self.close_btn.setProperty("ghost", True)
        self.close_btn.setFixedSize(32, 32)
        self.close_btn.setProperty("iconOnly", True)
        self.close_btn.setToolTip("Close details")
        self.close_btn.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.close_btn.clicked.connect(self.closed)
        head = QHBoxLayout()
        head.setContentsMargins(0, 0, 0, 0)
        head.setSpacing(SPACE["control"])
        head.addWidget(self.mark, 0, Qt.AlignmentFlag.AlignTop)
        head.addWidget(self.title, 1)
        head.addWidget(self.close_btn, 0, Qt.AlignmentFlag.AlignTop)
        self.running = QLabel("")                                      # "Running: 3 of 12" while this device's checks run
        self.running.setProperty("muted", True)
        self.running.hide()
        self.progress = ProgressLine()                                 # and the line that fills under it
        self._done, self._total = 0, 0
        self.buttons = {}
        acts = CommandBar()                                            # four buttons: they wrap in a narrow pane
        for key, text, sig in (("run", "Run checks", self.run_checks), ("connect", "Connect", self.connect_requested),
                               ("details", "Details\u2026", self.details_requested), ("edit", "Edit\u2026", self.edit_requested)):
            b = QPushButton(text)
            b.setAutoDefault(False)
            b.clicked.connect(lambda _=False, s=sig: s.emit(self.dev) if self.dev else None)
            acts.add(b, main=key == "run")
            self.buttons[key] = b
        self.summary = DeviceSummary(stacked=True)
        self.placeholder = QLabel(self.PLACEHOLDER)
        self.placeholder.setProperty("muted", True)
        self.placeholder.setWordWrap(True)
        self.placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.many = CommandBar()                                        # what can be done with several at once
        self.many_run, self.many_edit = QPushButton("Run checks"), QPushButton("Edit selected\u2026")
        for b in (self.many_run, self.many_edit):
            b.setAutoDefault(False)
        self.many.add(self.many_run, self.many_edit, main=True)
        self.many_run.clicked.connect(lambda: self.run_all.emit([d.get("key") or d["name"] for d in self.chosen]))
        self.many_edit.clicked.connect(self.edit_all)
        self.chosen = []
        self.body = QWidget()
        bl = QVBoxLayout(self.body)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.setSpacing(SPACE["control"])
        bl.addLayout(head)
        bl.addWidget(self.sub)
        bl.addWidget(self.running)
        bl.addWidget(self.progress)
        status_row = QHBoxLayout()
        status_row.setContentsMargins(0, 0, 0, 0)
        status_row.setSpacing(SPACE["control"])
        status_row.addWidget(self.chip, 0, Qt.AlignmentFlag.AlignLeft)
        status_row.addWidget(self.checked, 1)
        bl.addLayout(status_row)
        bl.addWidget(acts)
        bl.addSpacing(SPACE["half"])
        bl.addWidget(self.summary, 1)
        frame = QFrame()
        frame.setProperty("card", True)
        fl = QVBoxLayout(frame)
        fl.setContentsMargins(SPACE["card"], SPACE["row"], SPACE["card"], SPACE["card"])
        fl.addWidget(self.body)
        fl.addWidget(self.placeholder, 1)
        fl.addWidget(self.many)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(frame)
        lay.addStretch(1)                                              # the card ends under its content, like the list beside it
        self.set_device(None)

    def show_icons(self):
        """The Close button's icon, in the theme's colours."""
        t = theme.current() or {}
        self.close_btn.setIcon(icons.icon("close", t.get("icon", t.get("muted", "#888888")), t.get("text", "#000000")))

    def restyle(self):
        self.show_icons()
        if self.dev:
            self.set_device(self.dev)

    def set_many(self, devs, editable=True):
        """Several devices are selected: how many, how they are, and what can be done with all of them. Fewer than two: nothing chosen."""
        self.chosen = list(devs) if len(devs) > 1 else []
        self.many.setVisible(bool(self.chosen))
        side = Qt.AlignmentFlag.AlignLeft if self.chosen else Qt.AlignmentFlag.AlignHCenter
        self.placeholder.setAlignment(side | Qt.AlignmentFlag.AlignVCenter)
        self.many_edit.setEnabled(editable)
        viewonly.gate(self.many_run)
        if not self.chosen:
            self.placeholder.setText(self.PLACEHOLDER)
            return
        health = db.device_health()
        states = [(health.get(d["name"]) or {}).get("status") for d in self.chosen]
        parts = [f"{states.count(s)} {s}" for s in ("FAIL", "ERROR", "WARN", "OK") if s in states]
        self.placeholder.setText(f"<b>{len(self.chosen)} devices selected</b>" + (f"<br>{', '.join(parts)}" if parts else ""))

    def set_device(self, dev):
        """Show this device, or the placeholder for None."""
        self.dev = dev
        self.body.setVisible(dev is not None)
        self.placeholder.setVisible(dev is None)
        self.placeholder.setText(self.PLACEHOLDER)
        self.many.hide()
        if not dev:
            return
        plat = vendors.mode_label(dev["vendor"]) or (display.platform_name(dev.get("platform")) if dev.get("platform") else "")
        self.title.setText(dev["name"])
        self.sub.setText(f"{display.vendor_name(dev['vendor'])} {plat}, {dev['host']}" + (f":{dev['port']}" if dev.get("port") else ""))
        self.mark.setPixmap(brandicons.vendor_icon(dev["vendor"]).pixmap(32, 32))
        self.mark.setToolTip(display.vendor_name(dev["vendor"]))
        health = db.device_health().get(dev["name"])
        status = health["status"] if health else ""
        self.chip.setVisible(bool(status))
        self.checked.setText(f"checked {display.read_on(health['at'])}" if health else "no results yet")
        if status:
            self.chip.setText(status)
            self.chip.updateGeometry()
        kind = "rdp" if dev["vendor"] == "windows" else "ssh" if vendors.ssh_reachable(dev["vendor"]) else ""
        self.buttons["connect"].setVisible(bool(kind) and can_connect(kind))
        self.buttons["connect"].setText({"rdp": "Remote Desktop", "ssh": "SSH"}.get(kind, "Connect"))
        for key in ("run", "edit"):
            viewonly.gate(self.buttons[key], org=dev.get("org"))
        self.summary.set_device(dev)

    # ---- the checks running on this device (Run checks here, or anywhere else)
    def _mine(self, name_or_keys):
        if not self.dev:
            return False
        if isinstance(name_or_keys, str):
            return name_or_keys == self.dev["name"]
        return (self.dev.get("key") or self.dev["name"]) in name_or_keys

    def _say_running(self):
        self.running.setText(f"Running: {self._done} of {self._total}" if self._total else f"Running: {self._done} so far")
        self.running.setVisible(True)
        self.progress.set_progress(min(self._done, max(1, self._total) - 1), max(1, self._total))

    def run_started(self, keys):
        """A run began: when this device is in it, the line under its name counts its checks as they come (as many as it had last time)."""
        if not self._mine(keys):
            return
        self._done, self._total = 0, self.summary.checks.rowCount()
        self._say_running()

    def check_done(self, name, _check):
        if self._mine(name) and self.running.isVisible():
            self._done += 1
            if self._done > self._total:
                self._total = 0                                        # more checks than last time: count without a total
            self._say_running()

    def run_finished(self):
        self.running.hide()
        self.progress.set_progress(1, 1)                               # hides the line
        self._done = self._total = 0
