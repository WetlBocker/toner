"""Settings > Audit log > Send to syslog...: where every audit entry is also sent (core/auditsend.py). It acts by its own Save, not the
page's: the change is itself an audit entry, and the server that was in use hears of it."""
from PySide6.QtCore import Signal
from PySide6.QtWidgets import QComboBox, QDialog, QDialogButtonBox, QFormLayout, QLineEdit, QPushButton, QVBoxLayout

from core import auditsend
from core.threads import Thread
from ui.kit import Switch
from ui.settings_base import note, result_line, spin


class TestLine(Thread):
    done = Signal(str)                             # '' or why it failed

    def __init__(self, cfg):
        super().__init__()
        self.cfg = cfg

    def run(self):
        self.done.emit(auditsend.test(self.cfg))


class ForwardDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Send the audit log to syslog")
        self.setMinimumWidth(480)
        cfg = auditsend.settings()
        self.on = Switch("Send every audit entry to a syslog server")
        self.on.setChecked(cfg["on"])
        self.host, self.port, self.kind = QLineEdit(cfg["host"]), spin(1, 65535), QComboBox()
        self.host.setPlaceholderText("syslog.example.com or 10.0.0.5")
        for key, label in auditsend.KINDS:
            self.kind.addItem(label, key)
        self.kind.setCurrentIndex(self.kind.findData(cfg["kind"]))
        self.port.setValue(cfg["port"])
        self._usual = auditsend.PORTS[cfg["kind"]]
        self.kind.currentIndexChanged.connect(self._kind_picked)
        self.test_btn = QPushButton("Send a test line")
        self.test_btn.clicked.connect(self.test)
        self.result = result_line()
        self.worker = None
        form = QFormLayout()
        form.addRow("Server", self.host)
        form.addRow("Protocol", self.kind)
        form.addRow("Port", self.port)
        form.addRow("", self.test_btn)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        self.buttons.accepted.connect(self.save)
        self.buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(note("A copy on another machine shows what the log said, whatever happens to this one. Entries of every organization are sent, "
                           "from the next one on. If the server is away they wait. UDP can't tell whether an entry arrived; TCP and TLS are safer."))
        lay.addWidget(self.on)
        lay.addLayout(form)
        lay.addWidget(self.result)
        lay.addWidget(self.buttons)

    def _kind_picked(self, _i):
        """The usual port follows the protocol, unless another was typed."""
        usual = auditsend.PORTS[self.kind.currentData()]
        if self.port.value() == self._usual:
            self.port.setValue(usual)
        self._usual = usual

    def values(self):
        return {"on": self.on.isChecked(), "host": self.host.text().strip(), "port": self.port.value(), "kind": self.kind.currentData()}

    def _missing(self):
        host = self.host.text().strip()
        return "Enter the server's name or address first." if not host else "The server's name can't have a space in it." if " " in host else ""

    def test(self):
        if self.worker is not None and self.worker.isRunning():
            return
        why = self._missing()
        if why:
            self.result.setText(why)
            return
        cfg = self.values()
        self.test_btn.setEnabled(False)
        self.result.setText("Sending...")
        self.worker = TestLine(cfg)
        self.worker.done.connect(lambda why, udp=cfg["kind"] == "udp": self._tested(why, udp))
        self.worker.start()

    def _tested(self, why, udp):
        self.test_btn.setEnabled(True)
        self.result.setText(why or ("Sent. UDP doesn't say whether it arrived: look for it on the server." if udp else "Sent."))

    def save(self):
        why = self._missing() if self.on.isChecked() else ""
        if why:
            self.result.setText(why)
            return
        auditsend.save(self.values())
        self.accept()
