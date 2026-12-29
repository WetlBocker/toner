# Toner 2.1.0

A new Windows 11 look, a topology map with routes and live traffic, vulnerability scans that need no API key, new reports with your
company's name and logo, and a Global view that stays quick with 100 organizations. If you are updating from 1.14.1 or earlier, read the
[2.0.0 notes](https://github.com/WetlBocker/toner/releases/tag/v2.0.0) first: that upgrade can't be undone.

## After you update

- **An organization with its own report schedule needs its own email address.** Without one, its reports used to go to Global's
  address. They are now saved and not emailed until you enter an address under Settings > Reports in that organization.
- **Global lists its own and Shared devices only.** Switch to an organization to see its devices, or use **Find a device** on the
  Overview or Ctrl+K. A device of one organization can no longer be the Ansible server for playbooks run from Global, and those
  playbooks no longer have `org_<name>` groups.
- **Expect new hardening findings** on some devices that were green. Several rules said OK on a device that had the problem.
- **Themes are System, Light or Dark.** A saved theme opens as Light or Dark, whichever it was. The other themes, looks, panel
  styles and the custom accent color are gone.
- **Topology:** press **Re-run layout** once. Older versions saved the place of every tile at any click, which hides the new layout.
- **Command line:** `run` and `backup` now put the organization behind the device's name, `sw1 (Acme)`, also in `--json`. Check
  scripts that compare device names.
- **Agents update themselves and get a new token.** Nothing is needed from you. A script from Get agent script can't take a new
  token: it keeps working, and Settings > Agents points it out. If you later restore an older copy of Toner's data, computers that
  got a new token since then are turned away; the README says what to do.
- **Ctrl+V in a terminal pastes.** It no longer sends a literal ^V to the device.

## The new look

- **One look, modelled on Windows 11**, in light and dark. System follows Windows, and so does the accent color.
- **Tools opens on a page of cards**, in groups, with a search box. Every tool has the same form.
- **Settings:** each setting is a row with its name, what it does and its control. Save and Discard show only when something is
  unsaved.
- **Every section** has one title and one bar of buttons, with the main button first.
- **Inventory** shows a device's details beside the list, and with several selected offers Run checks and Edit selected.
- **Sessions:** in Split view each session has one Actions menu. Its buttons were cut off before.
- **Long drop-down lists scroll** after ten rows.
- **Edit device lists only what fits the device.** A FortiGate has 7 limits there instead of 33.
- A clearer Toner logo that also shows in dark mode.

## Topology

- **The map is drawn as a tree**, with lines at right angles and a label for each port. Draw.io and Visio files look the same.
- **Layer 3 shows networks, the internet, VPNs and routes.** A **Routes** tab has every routing table that was read. Type an address
  to see the way there, router by router.
- **Path to...** on a device's card lights up the way to another device, along the cables or by the routing tables.
- **Live** colors each link by how full it is, from readings every 30 seconds while the map is open. It is off by default.
- **Devices by MAC address** adds devices that announce nothing over CDP or LLDP, on the switch port that sees them. It is off by
  default.
- **Discovery can run on a schedule**, compare with any of the last 20 discoveries that found something else, and alert when a link
  is gone.
- **Only tiles you drag are saved**, and a device that doesn't answer keeps its last known links, drawn faint.
- An organization with no discovery of its own showed Global's map. Each one now has only its own.

## Scanning

- **No account or API key is needed.** Versions are looked up in a CVE database kept on your computer. The first scan downloads it
  (7 MB, 120 MB unpacked), and its signature is checked before it is used. Settings > Scanning has its date, **Update now** and how
  often to look for a newer one.
- **Cisco PSIRT is optional.** With an account it is still asked first for Cisco devices.
- **HPE Aruba switches** (AOS-CX and AOS-S) are looked up, and so are Windows 11 26H1 and 26H2.
- **May be affected** is a new row for CVEs whose published data doesn't settle the version. They are not counted as found.
- **11 new hardening rules** for Cisco, FortiGate, Palo Alto, Juniper SRX, Arista, MikroTik and Windows domain controllers. The two
  for domain controllers show N/A until the agent there has updated.
- **Hardening rules were reviewed.** False OKs and false alarms are fixed, and a rule for another platform no longer has a row.

## Reports

- **A new design that starts with the answer**, such as "8 of 15 devices need attention", then what to do, then each device. PDF and
  HTML look alike.
- **More than 40 devices get a summary on page one**, and the pages after it go by problem. Every result of every device is then in
  the HTML and CSV only.
- **Your company's name and logo** replace Toner's: Settings > Reports > **Company name** and **Logo**. An organization can have its
  own.
- **Global's scheduled reports have one row per organization**, the worst first. **Also one report per organization** makes those too.
- An organization's own schedule is followed whichever organization is picked. Before, it ran only while that one was on screen.

## Many organizations

- **Global opens in seconds.** In a test with 100 organizations and 50,000 simulated devices it took 8 seconds. Before, it was not
  open after almost 9 minutes.
- **New statuses in the list of organizations.** ERROR: shared equipment is down. FAIL: shared equipment has a failing check.
  Overdue: scheduled checks are late. WARN: a PC has a failing check, or anything has a warning. PCs that are down are counted and
  don't change the status. **Can turn its organization red**, on each device, is for the exceptions.
- **10 organizations are checked at once**, and the rest wait their turn. Settings > Checks > Schedule has the number, with Global
  picked. What fell due while Toner was closed runs when it starts.
- **Check organizations** runs the checks of the ones you tick, and each row shows its progress.
- **Show archived** lets you look at an archived organization without changing it.
- **Command line:** `run`, `backup` and `status` take `--org`.

## FortiGate and Palo Alto

- **Create API token on the firewall** (FortiGate, Edit device > Access) signs in over SSH, adds a read-only API administrator and
  fills in its key. It asks before it replaces one it made earlier. The token works from any address until you set Trusted Hosts.
- **An SSH login is enough without an API key.** CPU, memory, uptime and version are then read over SSH, and one row says what the
  key would add. Topology and hardening scans still need the key.

## Agents

- **Settings > Agents says why reports don't arrive.** It warns when Windows Firewall probably keeps them out and when Windows has
  reserved the port, with a button that copies the command to fix it. Toner never changes the firewall itself.

## Smaller changes

- **Install...** on Windows gets iperf3, the Bitwarden CLI, the 1Password CLI, nmap, TigerVNC or OpenSSL for you, without touching
  PATH.
- **The port scanner no longer needs nmap.** It takes ranges and networks up to a /16, and can sweep, scan all TCP ports and name
  services.
- **WHOIS Lookup and the Subnet Calculator show where an address is without an API key**, after one download of 60 MB
  ([IP Geolocation by DB-IP](https://db-ip.com)).
- **Ctrl+C in a terminal** copies the selected text. With nothing selected it interrupts the device, as before.

## Fixes

- **Crashes:** closing a window while its work was still going, changing theme, and opening or clicking a chart could each end Toner.
- **Linux and macOS:** scheduled checks could freeze Toner.
- **Lock:** a locked Toner can always be moved, minimised and closed. Other Toner windows are hidden until you unlock, and dialogs
  come back with what was typed in them.
- **Importing from Global** could give a device another organization's credential profile.
- **SSH sessions** to UniFi consoles and Cisco ISE, FMC and SD-WAN Manager used the port of the API.

## Not yet run against real devices

Most of the topology work, the new hardening rules and the HPE lookups were tested against simulated devices. If something reads wrong
on yours, please open an issue with the device's output.

**Full changelog:** https://github.com/WetlBocker/toner/compare/v2.0.3...v2.1.0
