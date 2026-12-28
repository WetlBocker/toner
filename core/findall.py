"""Find a device by name, address or anything else the Inventory's search box looks in, in every organization: one file after another,
keeping only what matches. Nothing about the devices is kept anywhere else, so it always answers from what is there now."""
import logging

from core import db, display

log = logging.getLogger("toner")
LIMIT = 200                                              # matches; more than that is no answer, the text has to say more
FIELDS = "id, name, host, vendor, platform, location, details, tags, site"


def text_of(d):
    """What a device is found by (the lists' search boxes look in the same)."""
    return " ".join(str(x) for x in (d.get("name"), d.get("host"), display.vendor_name(d.get("vendor") or ""), d.get("location"), d.get("details"),
                                     d.get("tags"), d.get("site"), d.get("platform")) if x)


def devices(text, limit=LIMIT, stop=None, own=True):
    """Yields {org, id, name, host, vendor, location} for each device that has every word of `text`, Global's own first (own=False:
    without them), then each organization that is not archived, in the order of the lists. stop() is asked before each file. One
    that can't be read is left out, and logged."""
    words = (text or "").lower().split()
    if not words:
        return
    left = limit
    for org in db.each_org():
        if not org and not own:
            continue
        if stop and stop():
            return
        try:
            with db.within(org):
                with db.connect() as c:
                    rows = [dict(r) for r in c.execute(f"SELECT {FIELDS} FROM devices ORDER BY name COLLATE NOCASE")]
        except Exception:
            if org in db.each_org():                     # (not one that was just removed)
                log.exception("Find a device: organization %s could not be read", org)
            continue
        for d in rows:
            hay = text_of(d).lower()
            if all(w in hay for w in words):
                yield {"org": org, **{k: d[k] or "" for k in ("id", "name", "host", "vendor", "location")}}
                left -= 1
                if left <= 0:
                    return
