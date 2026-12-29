"""Settings > Agents: looks, on a thread, whether Windows Firewall keeps the agents' reports out (core/winfirewall.py)."""
import logging
import time

from PySide6.QtCore import QObject, Signal

from core import agents, winfirewall
from core.platforms import WINDOWS
from core.threads import Thread

log = logging.getLogger(__name__)
FRESH = 60                                       # seconds an answer is good for: opening the page again soon does not look again
HEARD = 65                                       # minutes: another computer that connected this lately proves the way is open (an agent reports every hour or oftener)


class _Look(Thread):
    looked = Signal(int, object)                 # the port, what winfirewall.check found

    def __init__(self, port):
        super().__init__()
        self.port = port

    def run(self):
        try:
            found = winfirewall.check(self.port)
        except Exception as e:                   # PowerShell is not allowed, the firewall's service is off: nothing is known, so nothing is said
            log.info("Windows Firewall could not be read: %s", e)
            found = None
        self.looked.emit(self.port, found)


class FirewallCheck(QObject):
    done = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker, self.port, self.found, self.at = None, None, None, None

    def look(self, again=False):
        """Look, unless a look is going on, the last answer is fresh (again=True looks anyway) or no firewall matters."""
        s = agents.status()
        if not WINDOWS or not s["running"] or agents.local_only() or self.worker is not None:
            return False
        if not again and self.port == s["port"] and time.monotonic() - self.at < FRESH:
            return False
        self.worker = _Look(s["port"])
        self.worker.looked.connect(self._looked)
        self.worker.finished.connect(self._ended)
        self.worker.start()
        return True

    def _looked(self, port, found):
        self.port, self.found, self.at = port, found, time.monotonic()

    def _ended(self):
        self.worker = None
        self.done.emit()

    def blocked(self):
        """What is in the way of the port that is listened on now, or None."""
        s = agents.status()
        return self.found if s["running"] and s["port"] == self.port and not agents.local_only() and not agents.reached(HEARD) else None
