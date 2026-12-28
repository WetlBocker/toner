"""An archived organization can be opened from the Overview (Show archived), to look at what it had: nothing in it is added, changed,
moved, deleted, checked, backed up or scanned until it is restored in Settings > Organizations."""
from core import db

TIP = "Archived organizations can only be viewed."
TAG = " (archived)"


def looking(org=None):
    """That organization (None: the one Toner shows) is archived."""
    return (db.home() if org is None else org) in db.archived_ids()


def gate(btn, enabled=True, org=None):
    """Enable a button only when `enabled` and the organization is not archived; its tooltip says why when it is."""
    held = looking(org)
    if held and btn.toolTip() != TIP:
        btn.setProperty("tipBefore", btn.toolTip())
    elif not held and btn.toolTip() == TIP:
        btn.setToolTip(btn.property("tipBefore") or "")
    if held:
        btn.setToolTip(TIP)
    btn.setEnabled(bool(enabled) and not held)


def refused(widget, org=None):
    """True, with a word about it over `widget`, when the organization is archived: whatever asked for the work stops there."""
    if not looking(org):
        return False
    from ui.toast import toast
    toast(widget, TIP)
    return True


def named(org):
    """'Acme', or 'Acme (archived)'."""
    return db.org_name(org) + (TAG if looking(org) else "")
