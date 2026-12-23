"""End a test's process at once, with nothing run on the way out.

os._exit does that on Linux. On Windows it still runs every DLL's own clean-up: PySide then goes through its table of Python objects after Python is
gone, which now and then crashes, and the crash becomes the exit code of a test whose checks all passed."""
import os
import sys


def leave(code=0):
    sys.stdout.flush(); sys.stderr.flush()
    if sys.platform == "win32":
        import ctypes
        ctypes.WinDLL("kernel32").TerminateProcess(ctypes.c_void_p(-1), code)      # -1: this process
    os._exit(code)
