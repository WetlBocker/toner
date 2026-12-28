"""Waiting for a background thread in a test: pause(ms) lets it run, ended() makes sure the window has heard that it is done."""
from PySide6.QtCore import QCoreApplication, QEventLoop, QTimer


def pause(ms):
    """In place of QTest.qWait where a test waits for another thread. qWait keeps Python's lock while it waits, so the thread gets one
    step per call: 281 queries a second beside it here, 949,000 beside an event loop. On Windows, whose timer is coarser, seven small
    files took over 30 s that way. The app itself runs an event loop, so this only ever slowed the tests."""
    loop = QEventLoop()
    QTimer.singleShot(ms, loop.quit)
    loop.exec()


def ended():
    """After a wait for isRunning() to turn False. Qt turns it False just before it sends `finished`, so a test that looks at once can
    find the window as it was during the work. The app has no such gap: its windows act on `finished` itself."""
    from core import threads
    for t in list(threads._running):
        if not t.isRunning():
            t.wait()                                         # (until `finished` has been sent)
    QCoreApplication.processEvents()
