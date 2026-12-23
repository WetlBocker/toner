"""The themes Toner has (System, Light, Dark) and what a theme's name saved by an older Toner means now.

Older versions had about thirty themes, with looks, panel styles and an accent to pick. An old name opens as Light or Dark, whichever
it was. Only names here: the colours are in ui/themes.py."""
SYSTEM, LIGHT, DARK = "System", "Light", "Dark"
NAMES = [SYSTEM, LIGHT, DARK]

_OLD_LIGHT = ("Daylight", "Constellation Light", "Nebula Light", "Tide Light", "Linen", "Mist", "Sand", "Arctic", "Clay")
_OLD_DARK = ("Midnight", "Constellation", "Aurora", "Nebula", "Tide", "Ember", "Harbor", "Moss", "Slate", "Dusk", "Carbon", "Nordic", "Plum",
             "Cocoa", "Steel", "Lagoon", "High contrast", "Your colour", "Follows health", "Follows organization")
OLD = {**{n: LIGHT for n in _OLD_LIGHT}, **{n: DARK for n in _OLD_DARK}, "Time of day": SYSTEM}

# settings only the old themes read; their rows are dropped at the next start
GONE_SETTINGS = ("ui_style", "look", "panels", "custom_accent", "custom_base", "custom_tint", "panel_opacity")


def current(name):
    """The theme a saved name means now; System for a name Toner never had."""
    if not isinstance(name, str):
        return SYSTEM
    return name if name in NAMES else OLD.get(name, SYSTEM)
