"""Toner's background threads. Every one is a `Thread`, which stays alive until its work has ended, whatever becomes of the window
that started it: Qt ends the whole program ("QThread: Destroyed while thread '' is still running") when a thread's object goes first."""
import logging
import os
import sys
import time

from PySide6.QtCore import QThread

log = logging.getLogger("toner")
_running = set()                                             # started and not yet let go: the reference that keeps each one alive


class Thread(QThread):
    """A QThread that is kept from start() until it has ended. It takes no parent: Qt deletes children with their parent, running or not."""

    def __init__(self):
        super().__init__()
        self.setObjectName(type(self).__name__)              # Qt's own messages then say which one
        self.finished.connect(self._let_go)                  # (on the thread that made it, the window's: never from inside run())

    def start(self, *args):
        for t in [t for t in _running if t.isFinished()]:    # those hush() silenced
            _running.discard(t)
        _running.add(self)
        super().start(*args)

    def _let_go(self):
        if not self.isRunning():                             # (started again meanwhile: kept)
            self.wait()
            _running.discard(self)


def hush():
    """Sign out: the windows go while Toner stays open, so nothing a thread still says may reach them. The work itself carries on."""
    for t in _running:
        t.blockSignals(True)


def leave(code=0, seconds=3):
    """End Toner. Work still going (a device that does not answer) gets `seconds` more, then ends with the process: Python's usual way
    out (PySide's exit function) would delete its thread as it runs."""
    end = time.monotonic() + seconds
    for t in list(_running):
        t.wait(max(0, int((end - time.monotonic()) * 1000)))
    left = [t.objectName() for t in _running if t.isRunning()]
    if not left:
        sys.exit(code)
    log.info("Closed with work still going: %s", ", ".join(sorted(left)))
    logging.shutdown()
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:                               # (none in the installed app, which has no console)
            stream.flush()
    if sys.platform == "win32":                              # os._exit runs every DLL's clean-up there, PySide's too, with Python gone
        import ctypes
        ctypes.WinDLL("kernel32").TerminateProcess(ctypes.c_void_p(-1), code)      # -1: this process
    os._exit(code)
