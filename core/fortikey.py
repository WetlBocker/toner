"""FortiGate: make a REST API token over SSH with an administrator's user name and password.
FortiOS gives out API keys only on its own command line or web interface, so Toner signs in once over SSH (the password is not kept), adds a
REST API administrator called "toner" with Fortinet's built-in read-only profile, and asks for its key. The key can read what Toner checks and
change nothing. Not every firewall takes that profile (and System > Admin Profiles never lists it), so Toner then makes a read-only one of its
own; it never uses one that can change something. When there already is a "toner", the person says whether to replace it (Existing): its key stops
working then, wherever it is used.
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
REFUSED = re.compile(r"command fail|command parse error|value parse error|unknown action|not found in datasource|permission denied|"
                     r"incorrect password|password (?:is )?(?:incorrect|invalid)|authentication fail", re.I)
KEY = re.compile(r"New API key:\s*(\S+)", re.I)
STAMPED = re.compile(NAME + r"-\d{8}-\d{6}")          # the longer name _stamped gives
UNFINISHED = re.compile(r"temporary entry with the same name", re.I)
QUESTION = re.compile(r"\(y/n\)[ \t]*\Z", re.I)
PASSWORD = re.compile(r"\badmin\w*(?: \w+)? password[ \t]*:[ \t]*\Z", re.I)      # 'Please enter current administrator password:', before it saves an administrator
DRASTIC = re.compile(r"reboot|restart|shut ?down|reset|log ?out|disconnect|delete|remove|erase|format|overwrit", re.I)


class Existing(ValueError):
    """The firewall already has API administrators Toner made (`names`), or holds an unfinished "toner": replace them or not?"""
    def __init__(self, names, unfinished=False):
        super().__init__("The firewall already has a REST API administrator for Toner.")
        self.names, self.unfinished = names, unfinished


def create_token(dev, username, password, replace=None):
    """(API key, a note or ''). Raises ValueError with a reason a person can act on. `replace` says what to do with a "toner" that is already
    there: True removes it, False leaves it and gives the new one a longer name, None raises Existing before anything is changed."""
    from core import perms
    perms.require("push")                            # it adds an administrator to the firewall
    username, password = (username or "").strip(), password or ""
    if not username or not password:
        raise ValueError("Enter the administrator's user name and password.")
    where = f"{dev['host']}:{int(db.get_setting('default_ssh_port') or 22)}"
    try:
        with cmdrun.open_cli(dev, username, password, device_type="fortinet_readonly") as c:
            return _make(_Cli(c, where, password), replace)
    except NetmikoAuthenticationException:
        raise ValueError("The firewall refused that user name or password. An administrator with two-factor sign-in cannot be used here: make the "
                         "token in the firewall's web interface instead (System > Administrators > Create New > REST API Admin).") from None
    except ReadTimeout:                              # while signing in: nothing has been changed yet
        raise ValueError(f"The firewall at {where} stopped answering, or this is not a FortiGate. Nothing was made.") from None
    except (NetmikoTimeoutException, OSError, EOFError) as e:
        problem = nettools.host_key_problem(e)
        if problem:
            raise ValueError("The firewall's SSH host key " + ("is not the one saved for this address" if problem == "changed" else "is not known yet, and Settings > "
                             "Security rejects unknown hosts") + ", so nothing was sent. Open an SSH session to it first and check the key.") from None
        if isinstance(e, EOFError) or "paramiko SSHException" in str(e):
            raise ValueError(f"The firewall at {where} answered, but the SSH connection could not be set up" + (f": {str(e).strip().splitlines()[-1].strip()}" if str(e).strip() else ".")) from None
        raise ValueError(f"Could not reach the firewall at {where} over SSH. Check the address, the SSH port (Settings), and that its management "
                         "interface allows SSH from this computer.") from None


class _Cli:
    """The firewall's command line, one command at a time. Not netmiko's send_command: that waits for the command to come back exactly as it
    was sent, which a FortiGate doesn't do with one longer than its screen is wide, and it doesn't know the questions FortiOS may put."""

    def __init__(self, c, where, password):
        self.c, self.where, self.password, self.prompt = c, where, password, re.compile(any_mode(c) or r"[#$]\s*$")
        self.vdoms = getattr(c, "_vdoms", False)
        self.editing = self.dead = False             # inside `config system ...`; no longer answering
        self.asked = []

    def say(self, command, timeout=None, deletes=False):
        """What the firewall says to a command, without the command and the prompt. A question is answered with yes, as everything asked here
        is about the entry Toner is adding, unless it speaks of something drastic (`deletes`: deleting is what was asked for). When it wants the
        administrator's password again before it saves, it gets the one it was just signed in to with, once. ValueError when it stops answering."""
        if self.dead:
            raise ValueError("The firewall stopped answering.")
        self.c.read_channel()                        # whatever came after the last prompt
        self.c.write_channel(command + "\n")
        out, reply, answered, no, given = "", "", -1, "", False
        last = time.monotonic()
        end = last + (timeout or READ_TIMEOUT)
        while time.monotonic() < end:
            new = self.c.read_channel()
            if new:
                out, last = out + new, time.monotonic()
            elif out and time.monotonic() - last > 0.1:                         # it has paused: is it done, or asking?
                text = re.sub(r"\r+\n", "\n", self.c.strip_ansi_escape_codes(out))
                if given:
                    text = text.replace(self.password, "(hidden)")              # in case it shows what is typed
                _, seen, reply = text.partition(command[:8])
                _, entered, reply = reply.partition("\n")
                if seen and entered and self.prompt.search(reply):
                    reply = reply.rpartition("\n")[0]
                    if no:
                        raise ValueError(f"The firewall asked something Toner doesn't say yes to by itself, so nothing was made. It said: {no}")
                    if command.startswith("config system") and not REFUSED.search(reply):
                        self.editing = True
                    elif command == "abort" or command == "end" and not REFUSED.search(reply):
                        self.editing = False
                    return reply
                if PASSWORD.search(reply) and len(out) > answered:
                    if given:
                        raise _Stopped(f"The firewall asked for the administrator's password again after '{command}' and did not take it, so nothing was made. It said: {_words(reply)}")
                    given, answered = True, len(out)
                    self.c.write_channel(self.password + "\r")                  # (what the Enter key sends)
                elif QUESTION.search(reply) and len(out) > answered:
                    drastic = {x.lower() for x in DRASTIC.findall(reply)} - ({"delete", "remove"} if deletes else set())
                    no = _words(reply) if drastic else ""
                    if not drastic:
                        self.asked.append(_words(QUESTION.sub("", reply)))
                    answered = len(out)
                    self.c.write_channel("n" if drastic else "y")               # one key, no Enter
            time.sleep(0.02)
        words = _words(reply)
        raise _Stopped(f"The firewall at {self.where} stopped answering after '{command}'." + (f" The last it said: {words}" if words else ""))

    def back_out(self, stopped):
        """Leave the entry being edited without keeping it: one left open stays on the firewall, unfinished, and blocks its name."""
        try:
            if stopped:
                self.c.write_channel("\x03")
                time.sleep(0.3)
            if self.editing:
                self.say("abort", 5)
        except Exception:
            quiet.ignored()
            self.dead = True


class _Stopped(ValueError):
    pass


def _make(cli, replace):
    if cli.vdoms:
        cli.say("config global")                     # with VDOMs, administrators are kept there
    user = own = made = ""                           # what is on the firewall now; Toner's own profile, and whether it was made just now
    taken = _names(cli, "api-user")
    old, gone, left = [x for x in taken if x == NAME or STAMPED.fullmatch(x)], [], []
    if old and replace is None:
        raise Existing(old)
    if replace and NAME in taken:                    # its name is needed, so it goes first; the others once the new token is there
        if not _remove(cli, "api-user", NAME):
            raise ValueError(f"The firewall did not let Toner remove '{NAME}', so no new one was made. "
                             "Delete it in System > Administrators, or keep it and let Toner add another.")
        gone.append(NAME)
    first = NAME if replace or NAME not in taken else _stamped(NAME)
    try:
        name, refused = _add_user(cli, first, PROFILE, replace)
        if refused:
            own, made = _own_profile(cli, refused)
            name, again = _add_user(cli, first, own, bool(replace))
            if again:
                raise ValueError(_neither(refused, again))
        user = name
        reply = cli.say(f"execute api-user generate-key {name}")
        found = KEY.search(reply)
        if not found:
            raise ValueError(f"The firewall made the REST API administrator '{name}' but did not give a key. It said: {_words(reply)}")
    except Existing:
        cli.back_out(False)
        raise
    except ValueError as e:
        cli.back_out(isinstance(e, _Stopped))
        said = str(e)
        if user:
            said += " It was taken away again." if _remove(cli, "api-user", user) else f" '{user}' is still there: delete it in System > Administrators."
        if made and not _remove(cli, "accprofile", made):                       # (refused while the administrator that uses it is still there)
            said += f" The profile Toner made, '{made}', is still there: delete it in System > Admin Profiles."
        if gone:
            said += f" The old '{NAME}' had been removed by then, so its token no longer works."
        raise ValueError(said) from None
    if replace:
        for x in old:
            if x != NAME:
                (gone if _remove(cli, "api-user", x) else left).append(x)
    notes = []
    if gone:
        notes.append(f"Removed from the firewall: {_quoted(gone)}. The new token belongs to '{name}'.")
    if left:
        notes.append(f"The firewall did not let Toner remove {_quoted(left)}. Delete it in System > Administrators.")
    if own:
        notes.append(f"This firewall did not take Fortinet's read-only profile ({PROFILE}), so the token uses one Toner made, '{own}'. It can read "
                     "everything and change nothing.")
    if NAME in taken and not replace:
        notes.append(f"The firewall already had a REST API administrator called '{NAME}', which was left as it is. This token belongs to a new one, "
                     f"'{name}'. If nothing uses the old one, delete it in System > Administrators.")
    elif name != NAME:
        notes.append(f"The firewall still holds an unfinished '{NAME}' from an earlier try, so this token belongs to '{name}'. The unfinished one does nothing.")
    if cli.asked:
        notes.append("The firewall asked this, and Toner answered yes: " + " / ".join(dict.fromkeys(cli.asked)))
    return found.group(1), "\n\n".join(notes)


def _names(cli, table):
    return re.findall(r'^\s*edit "?([^"\r\n]+?)"?\s*$', cli.say(f"show system {table} | grep edit"), re.M)


def _quoted(names):
    return ", ".join(f"'{x}'" for x in names)


def _stamped(name):
    return f"{name}-{time.strftime('%Y%m%d-%H%M%S')}"


def _words(reply):
    """The firewall's own words, on one line, without a key."""
    return "; ".join(x.strip() for x in KEY.sub("New API key: (hidden)", reply).splitlines() if x.strip())[:300]


def _neither(refused, again):
    return (f"The firewall took neither Fortinet's read-only profile (it said: {_words(refused)}) nor one made by Toner (it said: {_words(again)}), "
            f"so nothing was made. {BY_HAND}")


def _edit(cli, name, replace=False):
    """Start a new entry: (its name, what the firewall said). A name it still holds unfinished, from a session that broke off, is left alone,
    since someone may be editing it: another one is used, unless the person wants it replaced (`replace`, for the REST API administrator)."""
    reply = cli.say(f'edit "{name}"')
    if UNFINISHED.search(reply) and replace is None:
        raise Existing([], unfinished=True)
    if UNFINISHED.search(reply) and replace:
        cli.say("abort")
        cli.say(f"diagnose sys cmdb force-delete-temp system.api-user {name}", deletes=True)      # the firewall's own advice
        cli.say("config system api-user")
        reply = cli.say(f'edit "{name}"')
    if UNFINISHED.search(reply):
        name = _stamped(name)
        reply = cli.say(f'edit "{name}"')
    return name, reply


def _add_user(cli, name, profile, replace):
    """Add the REST API administrator. (its name, '' or, when the firewall doesn't take the profile, what it said; nothing is kept then).
    `replace` is create_token's, for an unfinished one of this name."""
    if REFUSED.search(cli.say("config system api-user")):
        raise ValueError("This administrator may not add a REST API administrator. FortiOS allows that only with the super_admin profile.")
    name, reply = _edit(cli, name, replace)
    if REFUSED.search(reply):
        raise ValueError(f"The firewall did not accept a new REST API administrator, so nothing was made. It said: {_words(reply)}")
    reply = cli.say(f'set accprofile "{profile}"')
    if REFUSED.search(reply):
        cli.say("abort")                             # leaves without keeping the entry
        return name, reply
    cli.say('set vdom "root"')                       # not every FortiOS takes it, and the profile covers every VDOM: a refusal doesn't matter
    reply = cli.say("end")
    if REFUSED.search(reply):
        raise ValueError(f"The firewall did not accept the new REST API administrator, so nothing was made. It said: {_words(reply)}")
    return name, ""


def _reads_only(cli, name):
    """Whether the profile on the firewall reads what the checks need and can change nothing."""
    has = dict(re.findall(r"^\s*set (\S+) (.+?)\s*$", cli.say(f'show system accprofile "{name}" | grep set'), re.M))
    return all(has.get(x) == "read" for x in NEEDED) and not any(v in ("read-write", "custom") or k.startswith("cli-") and v == "enable" for k, v in has.items())


def _own_profile(cli, refused):
    """(its name, its name again when it was made just now). The one from an earlier time is used again as long as it still only reads."""
    taken = _names(cli, "accprofile")
    if OWN_PROFILE in taken and _reads_only(cli, OWN_PROFILE):
        return OWN_PROFILE, ""
    reply = cli.say("config system accprofile")
    if REFUSED.search(reply):
        raise ValueError(_neither(refused, reply))
    name, reply = _edit(cli, OWN_PROFILE if OWN_PROFILE not in taken else _stamped(OWN_PROFILE))
    replies = [reply]
    cli.say('set comments "Made by Toner"')
    if cli.vdoms:
        replies.append(cli.say("set scope global"))
    for part in PARTS:
        reply = cli.say(f"set {part} read")
        if part in NEEDED:
            replies.append(reply)
    bad = next((x for x in replies if REFUSED.search(x)), "")
    if not bad:
        reply = cli.say("end")
        bad = reply if REFUSED.search(reply) else ""
    if bad:
        raise ValueError(_neither(refused, bad))
    if not _reads_only(cli, name):
        _remove(cli, "accprofile", name)
        raise ValueError(f"The firewall did not keep Toner's profile '{name}' as read-only, so no token was made. {BY_HAND}")
    return name, name


def _remove(cli, table, name):
    try:
        gone = not REFUSED.search(cli.say(f"config system {table}") + cli.say(f'delete "{name}"', deletes=True))
        return not REFUSED.search(cli.say("end")) and gone
    except Exception as e:
        quiet.ignored()
        cli.back_out(isinstance(e, _Stopped))
        return False
