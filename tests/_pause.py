"""pause(ms) in place of QTest.qWait where a test waits for another thread. qWait keeps Python's lock while it waits, so the thread gets
one step per call: 281 queries a second beside it here, 949,000 beside an event loop. On Windows, whose timer is coarser, seven small
files took over 30 s that way. The app itself runs an event loop, so this only ever slowed the tests."""
from PySide6.QtCore import QEventLoop, QTimer


def pause(ms):
    loop = QEventLoop()
    QTimer.singleShot(ms, loop.quit)
    loop.exec()
