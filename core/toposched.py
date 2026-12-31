"""Topology discovery on a schedule (Tools > Topology > Discover automatically), and the alert when a link that was there is gone. Each
organization has its own map; one that does not set a schedule of its own follows Global's, as a separate run. The window runs it on a
thread (ui/scheduler.py), the service from its tick; either way only the process that owns the schedule (service.owns_schedule)."""
from datetime import datetime

from core import audit, db, l3map, maintenance, notify, periods, topology

SINGLY = 5                                                        # more lost links than this are one alert


def due_orgs(now=None):
    """The organizations whose map is due, Global first."""
    out = []
    for org in [db.GLOBAL] + [o["id"] for o in db.org_rows() if not o["archived"]]:
        with db.within(org):
            if periods.is_due(db.get_setting("topology_schedule"), db.get_setting("topology_schedule_last"), now):
                out.append(org)
    return out


def run(org, now=None, desktop=None):
    """Discover one organization's network, keep it and alert when that is ticked. The time is noted before the work, so one that fails is
    not started again each minute. Returns a line for the log."""
    with db.within(org):
        db.set_setting("topology_schedule_last", (now or datetime.now()).strftime(periods.FMT))
        devices = topology.devices()
        if not devices:
            return "no devices to ask"
        audit.log("topology", f"{len(devices)} device(s) (on schedule)")
        before = topology.last()
        rows, l3, errors = topology.collect(devices)
        rows, l3 = topology.keep_unanswered(rows, l3, [d["key"] for d in devices if d["key"] not in errors])
        topology.remember(rows, l3, errors)
        gone = lost(rows, l3, before["rows"], before["l3"])
        told = alert(gone, desktop) if gone and db.get_setting("topology_alert") else 0
        return f"{len(devices)} asked, {len(errors)} failed, {len(gone)} link(s) gone" + (f", {told} alert(s) sent" if told else "")


def lost(rows, l3, prev_rows, prev_l3):
    """[(device, what is gone)]: links between devices Toner can ask, routing neighbours, and networks that were there in the discovery
    before. A neighbour that Toner can't ask may be a laptop or a phone that was unplugged, so it is not news."""
    boxes = topology.one_box(rows + prev_rows)
    nodes, links = topology.build_graph(rows, boxes)
    before, prev = topology.build_graph(prev_rows, boxes)
    nodes, links = topology.mark_changes(nodes, links, prev)
    nodes3, links3 = l3map.build(l3, nodes, links)
    nodes3, links3 = l3map.mark_changes(nodes3, links3, l3, *l3map.build(prev_l3, nodes, links), prev_l3)
    out = []
    names = {**before, **nodes3, **nodes}
    for l in links:
        if l["change"] == "gone" and not l.get("unasked"):
            out.append((l["a"], f"{' '.join(x for x in (topology.label_of(l['a'], names), l['a_port']) if x)} to {' '.join(x for x in (topology.label_of(l['b'], names), l['b_port']) if x)}"))
    for l in links3:
        if l["change"] == "gone":
            a, b = (topology.label_of(l[end], names) for end in "ab")
            out.append((l["of"] if l.get("net") else l["a"], f"VPN between {a} and {b}" if l.get("vpn") else f"{a} to network {b}" if l.get("net") else f"{l['protocol']} between {a} and {b}"))
    return out


def alert(gone, desktop=None):
    """Tell the notification channels, unless the device is in maintenance. Returns how many alerts went out."""
    held = set(maintenance.devices_in_maintenance())
    gone = [(d, what) for d, what in gone if db.split_key(d)[0] not in held and d not in held]
    if len(gone) > SINGLY:
        return notify.announce("Topology", "topology", f"{len(gone)} links are gone", "; ".join(what for _d, what in gone[:SINGLY]) + "; ...", desktop=desktop)
    return sum(notify.announce(db.label(d), "topology", "a link is gone", what, desktop=desktop) for d, what in gone)
