"""FortiGate: make a REST API token over SSH with an administrator's user name and password.
FortiOS gives out API keys only on its own command line or web interface, so Toner signs in once over SSH (the password is not kept), adds a
REST API administrator called "toner" with Fortinet's built-in read-only profile, and asks for its key. The key can read what Toner checks and
change nothing. An API administrator already called "toner" is left alone: making a new key for it would stop the key someone else is using.
The commands are Fortinet's: https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/399023 (REST API administrator)."""
import re
import time

from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException, ReadTimeout

from core import cmdrun, db, nettools, quiet
from core.netconn import any_mode

NAME = "toner"
PROFILE = "super_admin_readonly"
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

    if getattr(c, "_vdoms", False):
        say("config global")                         # with VDOMs, administrators are kept there
    taken = re.findall(r'^\s*edit "?([^"\r\n]+?)"?\s*$', say("show system api-user | grep edit"), re.M)
    name = NAME if NAME not in taken else f"{NAME}-{time.strftime('%Y%m%d-%H%M%S')}"
    if REFUSED.search(say("config system api-user")):
        raise ValueError("This administrator may not add a REST API administrator. FortiOS allows that only with the super_admin profile.")
    say(f'edit "{name}"')
    if REFUSED.search(say(f'set accprofile "{PROFILE}"')):
        say("abort")                                 # leaves without keeping the entry
        raise ValueError(f"This firewall has no {PROFILE} profile, so Toner made nothing. Make the token in its web interface with a read-only "
                         "profile of your own (System > Administrators > Create New > REST API Admin).")
    say('set vdom "root"')                           # not every FortiOS takes it, and the profile covers every VDOM: a refusal doesn't matter
    if REFUSED.search(say("end")):
        say("abort")
        raise ValueError("The firewall did not accept the new REST API administrator, so nothing was made.")
    found = KEY.search(say(f"execute api-user generate-key {name}"))
    if not found:
        raise ValueError(f"The firewall made the REST API administrator '{name}' but did not give a key" +
                         (", so it was removed again." if _remove(say, name) else ". It is still there: delete it in System > Administrators."))
    return found.group(1), "" if name == NAME else (f"The firewall already had a REST API administrator called '{NAME}', which was left as it is. "
                                                    f"This token belongs to a new one, '{name}'. If nothing uses the old one, delete it in System > Administrators.")


def _remove(say, name):
    try:
        gone = not REFUSED.search(say("config system api-user") + say(f'delete "{name}"'))
        return not REFUSED.search(say("end")) and gone
    except Exception:
        quiet.ignored()
        return False
