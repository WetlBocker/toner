"""Settings > Scanning: which hardening rules are here (core/rulepack.py), and a button to fetch newer ones now. The button acts at once,
not on Save changes, and isn't there while this Toner has no key to check downloaded rules with."""
from PySide6.QtCore import Signal

from core import db, rulepack
from ui.cvedata import UpdateBox, local

EVERY = (("scan", "Before every scan"), ("daily", "Once a day"), ("weekly", "Once a week"), ("manual", "Only when I press Update now"))


class RuleData(UpdateBox):
    changed = Signal()                       # there are other rules than before

    def __init__(self, parent=None):
        super().__init__(parent)
        self.button.setVisible(bool(rulepack.KEYS))
        self._had = None

    def fetch(self):
        return rulepack.update

    def refresh(self):
        pack, checked, error = rulepack.current(), local(db.get_setting("rules_checked")), db.get_setting("rules_error")
        said = [f"Version {pack.version}" + ("." if rulepack.downloaded() else ", which came with Toner."),
                f"Last looked for newer ones {checked}." if checked else "", f"The last update failed: {error}" if error else ""]
        self.status.setText(" ".join(filter(None, said)))
        had, self._had = self._had, pack.sequence
        if had not in (None, pack.sequence):
            self.changed.emit()
