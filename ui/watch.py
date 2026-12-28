"""Event filters for every widget in Toner, without putting them on the application.

A filter written in Python must never go on the QApplication: there it is handed every object in the program, the browser engine's
own ones too (QtWebEngine draws the charts), and PySide crashes making a Python object for some of those, as a chart loads or gets
the focus. The app's style is called once for each widget, before it first shows, and only for widgets: `polished` puts the filters
on there. A filter sees the same events of the same widgets as it would on the application, Polish included."""
from PySide6.QtCore import QEvent
from PySide6.QtWidgets import QApplication

_filters = []                         # in the order added: Qt asks the newest first, on a widget as on the application
_SEEN = "tonerWatched"


def add(f):
    """`f` (a QObject with an eventFilter) on every widget there is and will be, until remove(f) or its end."""
    if f in _filters:
        return
    _filters.append(f)
    f.destroyed.connect(lambda _o=None, f=id(f): _drop(f))
    for w in QApplication.allWidgets():
        if w.property(_SEEN):
            w.installEventFilter(f)


def remove(f):
    if f in _filters:
        _drop(id(f))
        for w in QApplication.allWidgets():
            w.removeEventFilter(f)


def _drop(ident):
    _filters[:] = [f for f in _filters if id(f) != ident]


def polished(w):
    """From the style (ui.theme): `w` is about to show for the first time, or its look changed (nothing to do then)."""
    if w.property(_SEEN):
        return
    w.setProperty(_SEEN, True)
    for f in _filters:
        w.installEventFilter(f)
    for f in reversed(_filters):      # Qt has asked the widget's filters about this event already: they were not on it yet
        f.eventFilter(w, QEvent(QEvent.Type.Polish))
