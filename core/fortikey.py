"""FortiGate: make a REST API token over SSH with an administrator's user name and password.
FortiOS gives out API keys only on its own command line or web interface, so Toner signs in once over SSH (the password is not kept), adds a
REST API administrator called "toner" with Fortinet's built-in read-only profile, and asks for its key. The key can read what Toner checks and
change nothing. Not every firewall takes that profile (and System > Admin Profiles never lists it), so Toner then makes a read-only one of its
own; it never uses one that can change something. An API administrator already called "toner" is left alone: making a new key for it would stop the key someone else is using.
The commands are Fortinet's: https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/399023 (REST API administrator)."""
import re
import time

from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException, ReadTimeout

from core import cmdrun, db, nettools, quiet
from core.netconn import any_mode

NAME = "toner"
PROFILE = "super_admin_readonly"
OWN_PROFILE = "toner_readonly"                       # made only on a firewall that refuses PROFILE
NEEDED = ("sysgrp", "netgrp")                        # what the checks can't do without; a model may not have some of the others
PARTS = NEEDED + ("secfabgrp", "ftviewgrp", "authgrp", "loggrp", "fwgrp", "vpngrp", "utmgrp", "wanoptgrp", "wifi")
BY_HAND = "Make the token in its web interface with a read-only profile (System > Administrators > Create New > REST API Admin)."
READ_TIMEOUT = 30
REFUSED = re.compile(r"command fail|command parse error|value parse error|unknown action|not found in datasource|permission denied", re.I)
KEY = re.compile(r"New API key:\s*(\S+)", re.I)


def create_token(dev, username, password):
    """(API key, a note or ''). Raises ValueError with a reason a person can act on."""
    from core import perms
    perms.require("push")                            # it adds an administrator to the firewall
    username, password = (username or "").strip(), password or ""
    if not username or not password:
        raise ValueError("Enter the administrator's user name and password.")
    where = f"{dev['host']}:{int(db.get_setting('default_ssh_port') or 22)}"
    try:
        with cmdrun.open_cli(dev, username, password, device_type="fortinet_readonly") as c:
            return _make(c)
    except NetmikoAuthenticationException:
        raise ValueError("The firewall refused that user name or password. An administrator with two-factor sign-in cannot be used here: make the "
                         "token in the firewall's web interface instead (System > Administrators > Create New > REST API Admin).") from None
    except ReadTimeout:
        raise ValueError(f"The firewall at {where} stopped answering, or this is not a FortiGate. If System > Administrators now lists a REST API "
                         f"administrator called '{NAME}' that you don't use, delete it.") from None
    except (NetmikoTimeoutException, OSError, EOFError) as e:
        problem = nettools.host_key_problem(e)
        if problem:
            raise ValueError("The firewall's SSH host key " + ("is not the one saved for this address" if problem == "changed" else "is not known yet, and Settings > "
                             "Security rejects unknown hosts") + ", so nothing was sent. Open an SSH session to it first and check the key.") from None
        if isinstance(e, EOFError) or "paramiko SSHException" in str(e):
            raise ValueError(f"The firewall at {where} answered, but the SSH connection could not be set up" + (f": {str(e).strip().splitlines()[-1].strip()}" if str(e).strip() else ".")) from None
        raise ValueError(f"Could not reach the firewall at {where} over SSH. Check the address, the SSH port (Settings), and that its management "
                         "interface allows SSH from this computer.") from None


def _make(c):
    prompt = any_mode(c)

    def say(command):
        return c.send_command(command, expect_string=prompt, read_timeout=READ_TIMEOUT)

    vdoms = getattr(c, "_vdoms", False)
    if vdoms:
        say("config global")                         # with VDOMs, administrators are kept there
    name = _free(NAME, _names(say, "api-user"))
    refused = _add_user(say, name, PROFILE)
    own = made = ""                                  # Toner's own profile, when it is used, and when it was made just now
    if refused:
        own, made = _own_profile(say, vdoms, refused)
    try:
        if own:
            again = _add_user(say, name, own)
            if again:
                raise ValueError(_neither(refused, again))
        found = KEY.search(say(f"execute api-user generate-key {name}"))
        if not found:
            raise ValueError(f"The firewall made the REST API administrator '{name}' but did not give a key" +
                             (", so it was removed again." if _remove(say, "api-user", name) else ". It is still there: delete it in System > Administrators."))
    except ValueError:
        if made:
            _remove(say, "accprofile", made)         # (refused while the administrator that uses it is still there)
        raise
    notes = []
    if own:
        notes.append(f"This firewall did not take Fortinet's read-only profile ({PROFILE}), so the token uses one Toner made, '{own}'. It can read "
                     "everything and change nothing.")
    if name != NAME:
        notes.append(f"The firewall already had a REST API administrator called '{NAME}', which was left as it is. This token belongs to a new one, "
                     f"'{name}'. If nothing uses the old one, delete it in System > Administrators.")
    return found.group(1), "\n\n".join(notes)


def _names(say, table):
    return re.findall(r'^\s*edit "?([^"\r\n]+?)"?\s*$', say(f"show system {table} | grep edit"), re.M)


def _free(name, taken):
    return name if name not in taken else f"{name}-{time.strftime('%Y%m%d-%H%M%S')}"


def _words(reply):
    """The firewall's own words, on one line."""
    return "; ".join(x.strip() for x in reply.splitlines() if x.strip())[:200]


def _neither(refused, again):
    return (f"The firewall took neither Fortinet's read-only profile (it said: {_words(refused)}) nor one made by Toner (it said: {_words(again)}), "
            f"so nothing was made. {BY_HAND}")


def _add_user(say, name, profile):
    """Add the REST API administrator. Returns '' or, when the firewall doesn't take the profile, what it said; nothing is kept then."""
    if REFUSED.search(say("config system api-user")):
        raise ValueError("This administrator may not add a REST API administrator. FortiOS allows that only with the super_admin profile.")
    reply = say(f'edit "{name}"')
    if REFUSED.search(reply):
        say("abort")
        raise ValueError(f"The firewall did not accept a new REST API administrator, so nothing was made. It said: {_words(reply)}")
    reply = say(f'set accprofile "{profile}"')
    if REFUSED.search(reply):
        say("abort")                                 # leaves without keeping the entry
        return reply
    say('set vdom "root"')                           # not every FortiOS takes it, and the profile covers every VDOM: a refusal doesn't matter
    reply = say("end")
    if REFUSED.search(reply):
        say("abort")
        raise ValueError(f"The firewall did not accept the new REST API administrator, so nothing was made. It said: {_words(reply)}")
    return ""


def _reads_only(say, name):
    """Whether the profile on the firewall reads what the checks need and can change nothing."""
    has = dict(re.findall(r"^\s*set (\S+) (.+?)\s*$", say(f'show system accprofile "{name}" | grep set'), re.M))
    return all(has.get(x) == "read" for x in NEEDED) and not any(v in ("read-write", "custom") or k.startswith("cli-") and v == "enable" for k, v in has.items())


def _own_profile(say, vdoms, refused):
    """(its name, its name again when it was made just now). The one from an earlier time is used again as long as it still only reads."""
    taken = _names(say, "accprofile")
    if OWN_PROFILE in taken and _reads_only(say, OWN_PROFILE):
        return OWN_PROFILE, ""
    name = _free(OWN_PROFILE, taken)
    reply = say("config system accprofile")
    if REFUSED.search(reply):
        raise ValueError(_neither(refused, reply))
    replies = [say(f'edit "{name}"')]
    say('set comments "Made by Toner. Reads everything, changes nothing."')
    if vdoms:
        replies.append(say("set scope global"))
    for part in PARTS:
        reply = say(f"set {part} read")
        if part in NEEDED:
            replies.append(reply)
    bad = next((x for x in replies if REFUSED.search(x)), "")
    if not bad:
        reply = say("end")
        bad = reply if REFUSED.search(reply) else ""
    if bad:
        say("abort")
        raise ValueError(_neither(refused, bad))
    if not _reads_only(say, name):
        _remove(say, "accprofile", name)
        raise ValueError(f"The firewall did not keep Toner's profile '{name}' as read-only, so no token was made. {BY_HAND}")
    return name, name


def _remove(say, table, name):
    try:
        gone = not REFUSED.search(say(f"config system {table}") + say(f'delete "{name}"'))
        return not REFUSED.search(say("end")) and gone
    except Exception:
        quiet.ignored()
        return False
