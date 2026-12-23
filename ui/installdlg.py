"""Install...: a missing tool installed from Toner (core/installer.py). On Linux the person picks apt, pip or npm (only those on
this computer are offered) and the install's output shows as it runs; on Windows Toner fetches the tool into its own folder
(core/owntools.py) or runs winget."""
import threading

from PySide6.QtCore import QProcess, QThread, Signal
from PySide6.QtWidgets import (QApplication, QButtonGroup, QDialog, QDialogButtonBox, QLabel, QPlainTextEdit, QProgressBar,
                               QPushButton, QRadioButton, QVBoxLayout)

from core import audit, installer, owntools, updates

NO_PASSWORD_WINDOW = "Toner can't ask for the administrator password here. Copy the command and run it in a terminal."
DOWNLOAD = ("Toner can install {label} for you. It downloads version {version} ({size:.0f} MB) from {host}, checks that the file is "
            "genuine, and keeps it in its own folder. Nothing else on this computer changes.")
WINGET = "Windows downloads it from its maker and may ask for permission. Installing it accepts the program's own licence."


def offered(tool):
    """True when Install... should be shown for this tool here (some way to install it is on this computer)."""
    return bool(installer.methods(tool))


def button(tool, parent=None, done=None):
    """An Install... button for a missing tool; `done()` is called after a successful install."""
    b = QPushButton("Install...")
    if not offered(tool):
        b.hide()                                                   # (never shown from here: without a parent yet, it would open as a window)
    b.clicked.connect(lambda: install(tool, parent or b.window(), done))
    return b


def refresh(b, tool, path):
    """Show the button when the tool is missing (`path` is the program in use, '' for none), or as Update... when Toner's own copy
    is older than the one this Toner knows; hide it otherwise."""
    update = owntools.outdated(tool, path)
    b.setText("Update..." if update else "Install...")
    b.setVisible((update or not path) and offered(tool))


def install(tool, parent=None, done=None):
    dlg = InstallDialog(tool, parent)
    dlg.exec()
    if dlg.ok and done:
        done()
    return dlg.ok


_leaving = set()                                                   # cancelled downloads still on their way out


class Fetch(QThread):
    """owntools.install off the window's thread. `error` is '' when it went well."""
    progress = Signal(int, int)

    def __init__(self, tool, parent=None):
        super().__init__(parent)
        self.tool, self.error, self.cancel = tool, "", threading.Event()

    def run(self):
        try:
            owntools.install(self.tool, progress=self.progress.emit, cancel=self.cancel)
        except updates.UpdateError as e:
            self.error = str(e)
        except Exception as e:                                     # said in the window, never a download that ends in silence
            self.error = f"{type(e).__name__}: {e}"


class InstallDialog(QDialog):
    def __init__(self, tool, parent=None):
        super().__init__(parent)
        self.tool, self.ok, self.proc, self.fetch = tool, False, None, None
        label = installer.TOOLS[tool]["label"]
        self.label = label
        self.setWindowTitle(f"Install {label}")
        self.setMinimumWidth(520)
        self.methods = installer.methods(tool)
        self.choice = QButtonGroup(self)
        lay = QVBoxLayout(self)
        own = bool(self.methods) and self.methods[0].kind == "download"
        if own:
            d = owntools.DOWNLOADS[tool]
            says = QLabel(DOWNLOAD.format(label=label, version=d.version, size=max(1, d.size / 1e6), host=d.host))
            says.setWordWrap(True)
            lay.addWidget(says)
        else:
            lay.addWidget(QLabel(f"Toner can install {label} for you. Choose how:"))
        for i, m in enumerate([] if own else self.methods):
            r = QRadioButton(m.text)
            self.choice.addButton(r, i)
            lay.addWidget(r)
            if i == 0:
                r.setChecked(True)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMinimumHeight(140)
        self.output.hide()
        if self.methods and self.methods[0].kind == "winget":
            note = QLabel(WINGET)
            note.setWordWrap(True)
            lay.addWidget(note)
        self.bar = QProgressBar()
        self.bar.hide()
        lay.addWidget(self.bar)
        self.result = QLabel("")
        self.result.setWordWrap(True)
        lay.addWidget(self.output)
        lay.addWidget(self.result)
        self.buttons = QDialogButtonBox()
        self.go = self.buttons.addButton("Install", QDialogButtonBox.ButtonRole.ActionRole)
        self.go.setProperty("primary", True)
        self.copy = self.buttons.addButton("Copy command", QDialogButtonBox.ButtonRole.ActionRole)
        self.cancel = self.buttons.addButton("Cancel", QDialogButtonBox.ButtonRole.ActionRole)   # (one role: they stay in this order)
        self.copy.setVisible(not own)                              # (nothing to run by hand)
        self.go.clicked.connect(self.start)
        self.copy.clicked.connect(self.copy_command)
        self.cancel.clicked.connect(self.reject)
        lay.addWidget(self.buttons)
        self.choice.idToggled.connect(lambda *_: self._check_root())
        self._check_root()

    def method(self):
        return self.methods[max(0, self.choice.checkedId())] if self.methods else None   # (-1: a single way, with no choice shown)

    def _check_root(self):
        m = self.method()
        blocked = bool(m and m.root and not installer.can_elevate())
        self.go.setEnabled(bool(m) and not blocked and self.proc is None)
        self.result.setText(NO_PASSWORD_WINDOW if blocked else "")

    def copy_command(self):
        m = self.method()
        if m:
            QApplication.clipboard().setText(m.shown)

    def start(self):
        m = self.method()
        if not m or self.proc is not None or self.fetch is not None:
            return
        if m.kind == "download":
            self._download()
            return
        argv = installer.command(m)
        self.output.show()
        self.output.appendPlainText("$ " + m.shown)
        self.go.setEnabled(False)
        for b in self.choice.buttons():
            b.setEnabled(False)
        self.proc = QProcess(self)
        self.proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.proc.readyReadStandardOutput.connect(self._read)
        self.proc.finished.connect(self._finished)
        self.proc.errorOccurred.connect(lambda _e: self._finished(-1, None))
        self.proc.start(argv[0], argv[1:])

    def _download(self):
        self.go.setEnabled(False)
        self.result.setText("")
        self.bar.setRange(0, 0)
        self.bar.show()
        self.fetch = Fetch(self.tool, self)
        self.fetch.progress.connect(self._progress)
        self.fetch.finished.connect(self._fetched)
        self.fetch.start()

    def _progress(self, got, total):
        self.bar.setRange(0, 1000 if total else 0)
        if total:
            self.bar.setValue(int(got * 1000 / total))

    def _fetched(self):
        if self.fetch is None:
            return
        error, self.fetch = self.fetch.error, None
        self.bar.hide()
        if error or not installer.installed(self.tool):
            self.result.setText(f"The install didn't finish: {error or 'the program was not found afterwards'}")
            self.go.setEnabled(True)
            return
        self._installed(f"{owntools.DOWNLOADS[self.tool].version}, {self.method().shown}")

    def _installed(self, how):
        self.ok = True
        self.result.setText(f"{self.label} is installed.")
        audit.log("tool installed", f"{self.label} ({how})")
        self.cancel.setText("Close")

    def _read(self):
        text = bytes(self.proc.readAllStandardOutput()).decode("utf-8", "replace")
        for line in text.splitlines():
            if line.strip(" \b-\\|/") and "\u2588" not in line and "\u2592" not in line:    # (winget draws its spinner and bar as text)
                self.output.appendPlainText(line)

    def _finished(self, code, _status):
        if self.proc is None:
            return
        log = self.output.toPlainText()
        self.proc = None
        if code == 0 and installer.installed(self.tool):
            self._installed(self.method().shown)
            return
        if installer.needs_terminal(log):
            why = NO_PASSWORD_WINDOW
        elif code == 0:
            why = f"The install finished, but Toner could not find {self.label} afterwards. Restart Toner, or choose the program on its page."
        else:
            last = next((l for l in reversed(log.splitlines()) if l.strip() and not l.startswith("$ ")), "it stopped")
            why = f"The install didn't finish: {last}"
        for b in self.choice.buttons():
            b.setEnabled(True)
        self._check_root()
        self.result.setText(why)                                   # (last: _check_root writes its own line there)

    def reject(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.waitForFinished(2000)
            self.proc = None
        if self.fetch is not None:
            fetch, self.fetch = self.fetch, None
            fetch.cancel.set()
            if not fetch.wait(1000):                               # a server gone silent: it ends by itself, without holding the window
                fetch.setParent(None)
                _leaving.add(fetch)
                fetch.finished.connect(lambda: _leaving.discard(fetch))
        super().reject()
