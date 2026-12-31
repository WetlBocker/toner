# Toner

A Windows desktop tool for checking, documenting and troubleshooting a multi-vendor network, from one window.

## Contents

- [Get started](#get-started)
- [Signing in](#signing-in)
- [The sections](#the-sections)
- [Supported devices and checks](#supported-devices-and-checks)
- [Monitoring in detail](#monitoring-in-detail)
  - [Windows computers](#windows-computers)
  - [UniFi](#unifi)
  - [API keys from the device](#api-keys-from-the-device)
  - [Per-device checks and thresholds](#per-device-checks-and-thresholds)
  - [Monitoring profiles](#monitoring-profiles)
  - [Interfaces](#interfaces)
  - [Custom checks and support dates](#custom-checks-and-support-dates)
  - [Certificates](#certificates)
  - [Maintenance windows](#maintenance-windows)
  - [Proxy](#proxy)
  - [Demarc](#demarc)
  - [Wi-Fi and cloud status pages](#wi-fi-and-cloud-status-pages)
- [Tools in detail](#tools-in-detail)
  - [API Tester](#api-tester)
  - [OpenSSL](#openssl)
  - [SSH keys](#ssh-keys)
  - [File servers (TFTP, SFTP / SCP and FTP)](#file-servers-tftp-sftp--scp-and-ftp)
  - [Firmware Transfer (Cisco)](#firmware-transfer-cisco)
  - [SCP and xcopy](#scp-and-xcopy)
  - [iperf3](#iperf3)
- [Automation (Ansible)](#automation-ansible)
- [Assistant](#assistant)
- [The audit log](#the-audit-log)
- [Without the window](#without-the-window)
- [Updates and About](#updates-and-about)
- [Build and test](#build-and-test)

## Get started

Run from source:

    pip install -r requirements.txt
    python app.py

Or use the installer. Its first page asks how to set Toner up:

- **Install on this computer**: Start Menu and desktop shortcuts, an entry in Installed apps, an uninstaller and an optional
  start-with-Windows entry. Data is kept in `%APPDATA%\NetCheck`.
- **Portable**: copies Toner to a folder you choose (a USB drive, a share) and nothing else. A `portable.flag` beside
  `Toner.exe` keeps the database, settings, logs and updates in a `data` folder next to it, so copying the folder moves
  everything. Delete the folder to remove it. It still checks for updates and updates itself in place.

From a script: `Toner-Setup-1.1.0.exe /VERYSILENT /MODE=portable /DIR="E:\Toner"`.

### On Linux

Download `Toner-<version>-x86_64.AppImage` from the release, put it somewhere you can write to (for example
`~/Applications/Toner.AppImage`), make it runnable and start it:

    chmod +x ~/Applications/Toner.AppImage
    ~/Applications/Toner.AppImage

Everything is in that one file. Data is kept in `~/.local/share/NetCheck`. Toner updates the AppImage in place, keeping its name.
**Settings > General > Start Toner when I sign in** adds it to your desktop's autostart.

Some tools use programs the system provides. Where one is missing, an **Install...** button beside the message installs it with
apt, pip (pipx) or npm, and the system asks for the administrator password in its own window:

| For | Program | Ubuntu / Debian |
|---|---|---|
| Remote Desktop | FreeRDP | `sudo apt install freerdp3-x11` |
| VNC | TigerVNC | `sudo apt install tigervnc-viewer` |
| Port scans | nmap | `sudo apt install nmap` |
| Throughput | iperf3 | `sudo apt install iperf3` |
| Copy Files | rsync | `sudo apt install rsync` |
| Wi-Fi | NetworkManager | `sudo apt install network-manager` |
| Ansible | Ansible | `sudo apt install ansible` or `pipx install ansible-core` |
| Bitwarden, Vaultwarden | Bitwarden CLI | `npm install -g @bitwarden/cli` |

On Windows an **Install...** button does the same without touching PATH. iperf3, the Bitwarden CLI and the 1Password CLI are fetched
from their publishers, checked against the SHA-256 this version of Toner expects, and kept in Toner's own data folder (`tools`);
**Update...** appears when a newer Toner knows a newer one. nmap, TigerVNC and OpenSSL come through winget (part of Windows 10, 11
and Server 2025), with their own installers. Ansible needs WSL.

**Differences from Windows:**
- **Remote Desktop:** opens in FreeRDP in its own window. Toner asks for the password and hands it over without storing it. The
  tab inside Toner is Windows-only.
- **"This computer" monitoring of Windows:** Windows-only. Agents and WinRM work the same.
- **The tray icon:** needs a desktop that shows tray icons. On GNOME, that's the AppIndicator extension.

**The scheduled service with systemd.** To run scheduled checks without the window:

1. Save this as `~/.config/systemd/user/toner.service`:

       [Unit]
       Description=Toner scheduled checks
       [Service]
       ExecStart=%h/Applications/Toner.AppImage cli service
       Restart=on-failure
       [Install]
       WantedBy=default.target

2. Run `systemctl --user enable --now toner`.
3. Run `loginctl enable-linger $USER` so it keeps running while you're signed out.

While sign-in is set up, the service is off (see [Signing in](#signing-in)). Scheduled checks and backups run while someone is
signed in to Toner's window.

**Your data stays on your computer.** The database is `%APPDATA%\NetCheck\netcheck.db` and the logs sit next to it. Passwords,
tokens and SNMP communities are in Toner's own encrypted vault, `netcheck.vault` beside the database, never in the database itself.
The vault opens when someone signs in (see [Signing in](#signing-in)). **Settings > Data and logs
> Export saved passwords** writes them to a separate file with its own password, for another copy of Toner.
**Settings > Security > Store passwords in** keeps them in Bitwarden, Vaultwarden, Keeper or 1Password instead, one collection per
organization, with Toner's vault as the copy. Removing an organization removes its collection and items there on the next round;
**Remove collections of organizations that no longer exist...** lists any left behind from before and deletes the ones you tick.
**Settings > Data and logs > Reset Toner to factory settings** deletes everything Toner keeps on this computer (every organization's
data, the vault, the accounts, logs, settings and what the system keyring remembered for Toner) and quits. Windows agents and Demarc are not
touched, but must be enrolled again. Type RESET to confirm.

**Shortcuts:** **Ctrl+K** searches sections, tools, devices, organizations, Settings pages, limits, checks and actions. **Ctrl+1** to **Ctrl+9**
switch sections. **Ctrl+B** folds the sidebar to icons and back (remembered); folded, the fold button sits astride the sidebar's
edge. **Ctrl+F** goes to the search box of the page you are on.

**The same on every main page:** the lists end under their last row instead of filling the page; a **Refresh** button at the top
right of the Overview, Results, History, Inventory, Configs and Scanning reads the page again from what Toner has stored (a run
from the tray, the service or a device window may have moved things on); folders start closed each time Toner opens; and
right-clicking a device anywhere (Inventory, Results, the Overview's Needs attention, a session, a tile on the topology map)
offers **Ping**, a small window that sends five echoes and shows each reply, with **Ping Again** and **OK**.

**Search and filter** work the same on every list: a search box on the right (several words must all match) and a funnel beside it
with menus of tick boxes (Vendor, Location, Folder and Tag for devices; Status on Results; Type and Device on Sessions; Kind,
Severity and Device on Listeners). Configs, Results, History, Command Runner, Playbooks and Topology have them; **Back up now**
and **Run checks** act on the devices shown (all of them when nothing is typed or ticked).

## Signing in

Toner's data is encrypted and opens only when someone signs in. The first time Toner starts, it asks you to create the first admin
account and shows a recovery key once. Save the key somewhere safe, like your password manager. It is the only way back in if every
password is forgotten (**Use the recovery key** on the sign-in window). Keep `netcheck.keys` with Toner's data too. Without it the
recovery key can't open anything.

Toner locks after 15 minutes without use, or at once with **Ctrl+Shift+L**. Your name in the sidebar under Search opens a menu
with **Lock** and **Sign out**. Change the
time, add accounts, reset passwords or make a new recovery key in **Settings > Accounts**. Copies that had a master password ask for it
once, then it is gone.

Every account has a role: Admin, Engineer or Tech. Admins can do everything. An admin chooses what Engineers and Techs can do in **Settings > Accounts**: push changes to devices, see passwords in config backups, the AI assistant, each tool and each Settings page. A tool or the AI that a role can't use is hidden, an action it can't take is greyed out, and a Settings page it can't change shows read-only. Passwords in config backups are encrypted separately, so a role that can't see them really can't.

People can also sign in with their Active Directory or LDAP account, or through single sign-on with Entra, Okta, Google Workspace, Duo SSO or any other OpenID Connect provider. An admin adds the connection in **Settings > Accounts > External Identities** and maps its groups to Admin, Engineer and Tech. Google sends no groups, so everyone from a Google connection gets the role the admin picks. For AD and LDAP, a Duo push or a Duo code can be required as a second step. Single sign-on uses the provider's own page and MFA, in your browser. The first time someone signs in on a computer, they choose a PIN for it (6 digits protected by the security chip on Windows, at least 8 characters elsewhere), and an admin approves it at that computer: a local admin, the recovery key, or an admin from the directory who has signed in there before. If the directory or provider turns an account off, Toner locks within 15 minutes.

An admin can turn on **Let group members sign in without approval** in **Settings > Accounts**. Anyone in a mapped group can then sign in on that computer for the first time without an admin. Turning it on installs Toner's helper service, which needs administrator rights. The helper keeps a spare copy of Toner's key and checks each of these sign-ins itself. Programs running as you can't reach that copy, but an administrator of the computer can. Turning the switch off deletes it. Portable copies can't use it.

On the command line, Toner asks for a username and password, and for directory accounts also Duo and the PIN. Single sign-on accounts sign in through the browser, then type their PIN. A first sign-in on a computer has to happen in the window. The scheduled service (`cli service`) is off while sign-in is set up.

## The sections

| Section | What it does |
|---|---|
| **Overview** | How the network is doing, from stored results: healthy, warning and failing devices (click a number to see them in Results), what needs attention, **Network at a glance** (the devices as a small map, with the links Tools > Topology found; a device that is down pulses, one being checked is ringed; click a dot to open it), availability over 24 hours / 7 / 30 days, configuration changes, what changed since the last run, and a panel for Windows computers and certificates running out. Each row of **Needs attention** leads with its status and has its own Open, Run checks and SSH or Remote Desktop buttons, plus ··· for **Acknowledge** and **Snooze** (see below; they also act on the selected row from under the list); the Results entry in the sidebar shows how many devices need attention. With Global picked the cards add up every organization, [the list of organizations](#the-list-of-organizations) shows how each one is doing, and the panels about single devices cover Global's own (hidden when it has none). A device Toner cannot reach reads "Down for 2 h 15 min" and offers Ping; each status has its own mark (round OK, triangle WARN, square FAIL, hollow ring ERROR), and ERROR is the one solid chip. The worst 50 devices are listed, then "Show 41 more". While checks run the button says Checking… and a line fills under the header. A new installation shows a one-line getting-started reminder with the steps left. |
| **Results** | Runs the health checks, and opens on every device's latest stored results. One row per device; open it for its checks. Checks that do not apply to a device (N/A) are folded into one row under it, "3 checks do not apply", which opens to list them. The **Result** column shows the status chip and the value together; a line under the table explains FAIL (the check ran and the device failed it) and ERROR (Toner couldn't run the check). Click a chip above the table (All, OK, WARN, FAIL, ERROR) to list only those rows; the funnel still filters to problems, warnings, failures or healthy devices. Right-click a check that says "unexpected output" to see what the device said (passwords masked) for a bug report. |
| **Inventory** | Folders and devices (drag to organise), tags, credential profiles, jump hosts, bulk edit, import and export (CSV, JSON, YAML). Each device shows its status and when it was last checked. Selecting a device opens a details pane beside the list: its facts, latest checks, and Run checks, SSH or Remote Desktop, Details and Edit (Close hides the pane; a window narrower than 1100 px hides it by itself). While the device's checks run, "Running: 3 of 12" and a line that fills sit under its name, and the pane and the list show the new state when the run ends. Right-click > **Move to organization...** picks the organization from a list that scrolls and can be searched. **Version**: the software version each device runs, read by the checks (Cisco, Juniper, Arista, HPE Aruba, MikroTik, Fortinet, Palo Alto, OPNsense, Proxmox VE, TrueNAS, the UniFi Network and Protect APIs, Windows); on Cisco the running image and, on IOS XE, the INSTALL or BUNDLE mode come with it (hover the cell), and a change is written to the audit log. **Details** opens one window per device: checks, history, configuration, quick actions (SSH, ping, SNMP, web page). **Agents** lists Windows computers that report by agent. Right-click a heading to choose columns. Cisco devices that need a separate password for enable mode can have one, on the device or on its credential profile; without one, Toner tries the login password. |
| **Configs** | Backs up configurations (see below), keeps only versions that differ, shows diffs and searches every stored configuration. Passwords and keys are masked in stored copies by default. |
| **Scanning** | Known vulnerabilities for the software each device runs, as the checks last read it, looked up in [a CVE database Toner keeps on this computer](#the-cve-database): no account or API key is needed. With a Cisco API account under Settings > Scanning, Cisco PSIRT openVuln is asked first for IOS, IOS XE, NX-OS and ASA; a FortiOS version the database has nothing for is also looked up in Fortinet's advisory feed (its 50 newest advisories). Toner says so when it could not confirm a version is clean (nothing published settles it, or a Windows agent has not yet reported its full build), and a **May be affected** row names the CVEs whose published data does not say whether the version is affected. Every CVE found is checked against CISA's known-exploited list and given its EPSS score. A scan fills [two tabs, **Vulnerabilities** and **Hardening**](#the-scanning-tabs), each with the number of devices it found a problem on. An advisory is a FAIL when CISA lists it as exploited or CVSS is 9 or more, and a WARN from 7; double-click its name to open its page, which the reports link too. By device, there is also a Software version row as bad as the worst advisory, and rows saying what was checked when nothing was found. A device whose checks have not read a version gets it from its newest configuration backup (FortiOS, PAN-OS, Junos), and so does the Inventory. Scan the devices shown, or right-click devices or a folder on the Inventory tab > Scan for vulnerabilities. **Check CVEs...** takes a list of CVE ids and says which devices are affected; with Global picked it goes through every organization and gives a line for each. Export... asks what to write (Vulnerabilities, Hardening or Both) and as what: CSV, HTML or PDF. The HTML and PDF list each advisory and each broken hardening rule once, the most urgent first, with the devices it is on; more than five CVEs fixed by the same Windows build are one line, their ids under the device. Settings > Scanning can scan the chosen devices on a schedule (Daily, Weekly, Bi-Weekly or Monthly) while Toner or its background service is running. Results are kept per organization; online lookups are cached for a day. **Configuration hardening:** a scan also reads a device's newest configuration backup against a rule list, one row per rule that applies to it, so a router gets none of the switch rules (a Windows computer is read from the settings its agent last reported instead, and its findings end "(read" and the date; [UniFi, vCenter and ESXi](#unifi-and-vmware-in-a-scan) are asked for their settings during the scan). There are about 200 rules for Cisco (IOS, IOS XE, NX-OS, ASA), FortiGate, Palo Alto, Juniper, Arista, HPE Aruba, MikroTik, UniFi, VMware vCenter and ESXi, and Windows: what lets someone in, such as Telnet or a well-known SNMP community, is a FAIL, and what weakens the device, such as no lockout or no log server, a WARN. [They are updated apart from Toner](#the-hardening-rules). A setting Toner could not read shows N/A, never a pass. Rules that need a secret itself say when the stored backup masks it. Untick rules under Settings > Scanning: a row per vendor opens to its rules, and what a search finds can be switched off or on together. A chosen rule shows why it is there, how to fix what it finds, and the vendor's page about it. [One finding of one device can be accepted instead](#accepted-hardening-findings), with a reason and a last day. |
| **History** | Every run, and the checks of the one chosen. Click a check's row to put that device and check on the chart. Charts any checks over time; hover for values. Checks on very different scales get their own chart. Uptime shows restarts. The **reports** live here too: Export CSV, HTML report and PDF report write the chosen run's checks (for the devices shown), and the **Trend report** (7, 30 or 90 days) compares with the period before: availability, worst offenders, repeat failures, what is still wrong, configuration changes, busiest CPUs and growing disks. Every report opens with its answer ("8 of 15 devices need attention"), then what to do, then each device. A health report over several runs shows each check as the newest run found it, how many runs it was wrong in, and what went wrong but is fine now. **More than 40 devices** get a layout of their own: page one is a summary for someone who reads nothing else (the answer, the main problems in plain words, how each location does; without locations on the devices, each folder or vendor), and the pages after it go by problem and software version instead of by device, so 300 devices still make a few pages. Every result of every device is then in the HTML and CSV only. While an organization is picked, its reports carry its name, "Prepared by" the name in Global's Settings > Reports. **Your company's name and logo** (Settings > Reports) take Toner's place on every report, in its file name and in its email, so a client gets a "Sentinel Technologies Vulnerability Report"; an organization can have its own. Settings > Reports can make it on a schedule (Weekly, Bi-Weekly, Monthly or Quarterly), and a **Vulnerability report** and a **Hardening report** from the latest scan the same way. Each is saved to the default folder, emailed to its own addresses, and has a Send now button. In Global they have [a row for each organization](#reports-over-every-organization). |
| **Tools** | Command runner (the same commands on many devices, read-only by default: Cisco, Juniper, Arista, HPE and MikroTik by SSH, Windows computers by PowerShell, Fortinet and Palo Alto firewalls by SSH with a login set on the device), ping, traceroute, DNS, live ping graph, path monitor (MTR), port scanner (built in: ranges and networks up to a /16, ping sweep, all TCP ports, what each service says it is; nmap is used instead when it is installed), TLS certificate checker, subnet calculator, device discovery, a **topology map** with a Layer 2 diagram (LLDP / CDP neighbours by SNMP, by SSH on Cisco, Arista, Juniper, HPE and MikroTik, or by the API on Fortinet, Palo Alto and OPNsense), a Layer 3 diagram, a Links table and a Routes table, both with a CSV download. The **Layer 3 diagram** has every network a router is in (its name, VLAN and addresses, once for all routers in it, with each router's own address on the line), the internet, VPNs and tunnel interfaces (a VPN that has the name of another router on the map is marked on both routers' lines to the internet, or is a line between the two; click it for its tunnel addresses), the routers that routes point to with the networks behind them, and the BGP, OSPF and EIGRP adjacencies, coloured by protocol and labelled with the state and AS; click a network to see the devices in it, or untick **Networks on the Layer 3 map** for the adjacencies alone. The **Routes table** has the routing table of every device that was asked: type a whole address and it shows the route each router takes and the way there, router by router. Networks and routes come from a UniFi console (its own live table), SNMP, the FortiGate, Palo Alto or OPNsense API, or show commands on Cisco, Arista, Juniper and MikroTik; a table of more than 2000 routes is read without its BGP routes, or not at all over SNMP, and the page says so. Devices are tiles coloured by role (router, layer 3 switch, switch, firewall, wireless controller, access point, IP phone, server) with a health dot, the name and the management address; endpoints can be grouped per switch, hidden or shown one by one; links show the port at each end, dashed amber when seen from one end only, red when a port is down, and marked new or gone since the discovery before, or since any of the last 20 that found something else (**Compare with**; each organization has its own). **Path to...** on a tile's card, then a click on the other end, lights up the way between two devices and lists it: port by port along the cables on Layer 2 (a switch may block one of two ways that are as short), router by router by the routing tables on Layer 3. **Automatically** repeats the discovery daily to quarterly while Toner or its service runs, with every device that can be asked; organizations follow Global's choice until they make their own. **Alert when a link is gone** then tells the notification channels about links between your own devices, routing neighbours and networks that were there before, not about devices that did not answer or are in maintenance. **Live** reads each port's traffic, errors and state from the devices on the map every 30 seconds while the map is open (those read over SSH every 5 minutes, a UniFi console with a user name every 2) and colours each link by how full its busier direction is, at the limits of Interface utilization in Settings > Thresholds; a port or device that goes down turns red without a new discovery, and a click on a link shows its traffic, speed and new errors. A device that was not asked or did not answer keeps its last known links, drawn faint with the time they were last checked. A neighbour that gives only a MAC address goes by its maker (Utilities > MAC OUI Lookup > Update OUI database has them all), and a link counts as one-way only when Toner could have asked both ends. The funnel chooses which devices are asked; the search only lights up the map. **Devices by MAC address** (off at first) adds the devices that announce nothing over CDP or LLDP: a discovery then also reads the switches' MAC address tables and the ARP tables (from the UniFi console, SNMP, or show commands on Cisco, Arista, Juniper, HPE and MikroTik), and each device is drawn on the port where it was seen, with its name, IP address or maker, on a line of its own kind. A port with several devices is one tile such as "8 devices on Port 5", often a switch that announces nothing. Ticking the box starts a discovery when the last one did not read these tables. A MAC address says which port a device is behind, not that it is plugged straight in; a port that already has a CDP or LLDP neighbour is left out. Devices that only a router's or firewall's ARP table knows, with no switch port to put them on, are in the Links table as **by ARP**, with the router and the interface. An **OPNsense** firewall also gives the names and addresses of its DHCP clients (Dnsmasq, Kea or ISC), so a device that a switch knows by its MAC address alone gets its name; its key's user needs to be allowed Interfaces: Overview, Diagnostics: ARP Table and Routing Table, and the DHCP server's leases, and it tells its own neighbours only with the plugin os-lldpd (BGP and OSPF: os-frr). A UniFi console gives no ARP table: its wired clients are on their ports, and its wireless ones are left out. **VLANs** on the Layer 2 map: a discovery also reads each port's VLANs, by show commands on Cisco IOS, IOS XE and NX-OS, Arista, Juniper, HPE Aruba and MikroTik, by SNMP on Cisco and any switch with the standard VLAN tables (Dell, Extreme and others), from a UniFi console, from a FortiGate's, Palo Alto's or OPNsense's VLAN interfaces, from Proxmox (bridges, bonds and the tags of its guests) and from a vCenter (port groups, and the switch port each host says it is plugged into). A click on a link shows each end: access or trunk, the native VLAN and the VLANs by name. **Each in its colour** draws access links in their VLAN's colour with its number at the port, and trunks thick; picking one VLAN lights up only the links that carry it, tagged or untagged. A link whose two ends don't match gets an exclamation mark, and is listed under Checks and in the Links table: another native VLAN, a VLAN that one end lets through and the other does not, a trunk against an access port, or access ports in different VLANs. Both ends have to be read for that; a Cisco neighbour that was not read still tells its native VLAN over CDP. Of a firewall or a virtual machine host Toner knows the VLANs in use, so it only says which of those the switch does not let through. Meraki, Mist and a single ESXi host are not read. **Virtual machines** (on at first) hangs the machines and containers of each Proxmox node and of each host of a vCenter under it: one tile for a host, such as "6 VMs, 2 containers", with their names, addresses and VLANs on its card, or each its own with Endpoints on Each; one that is in the inventory always has its own tile, and one that is off says so. **Wi-Fi clients** (off at first) hangs who is on Wi-Fi under the access point, one tile for each Wi-Fi name. They come from whatever runs the access points: a UniFi console, a FortiGate, the Meraki dashboard, Mist, a Cisco Catalyst 9800 (SSH or SNMP) or older Cisco controller (SNMP), Aruba Instant and Aruba controllers (SNMP), a Ruckus ZoneDirector (SNMP), and MikroTik's own radios or its CAPsMAN (SSH). Ruckus SmartZone and Unleashed do not give their clients over SNMP, so theirs are not shown. An access point that no switch announced still gets a tile, with nothing above it. **Unfold** on the card or the right-click of such a tile (or a double-click) draws that one's devices each and leaves the other tiles; **Fold** on its host, its access point or one of the devices puts them back. Virtual machines and Wi-Fi clients are not part of what **Compare with** and the alerts look at. **Addresses** are checked too, and listed under Checks: two devices on one IP address (by their MAC addresses, by the addresses of the routers' interfaces, or two entries of the inventory), and an address outside its network: a device or virtual machine whose address is not in the network of its VLAN, one that gave itself a 169.254 address because no DHCP server answered, a cable between two routers whose ends are in different networks, and a VLAN whose routers have different masks. A click on a line shows the device. More is found with Devices by MAC address on, as that reads who has which address. The same address at two places that no cable joins is not a mistake, and neither is one that a router pair shares by VRRP, HSRP or GLBP. A link that runs over a **Port-Channel** is one thicker line labelled with the channel (Po1): on Cisco IOS, IOS XE and NX-OS devices reached by SSH the discovery also reads the port-channel summary, so Toner says a channel is there only when the device reported one; click the line for a card listing the member ports (the legend shows before the first discovery too). Tiers draws each device under the one it hangs from, with its name beside it, a port label at each end of a line and many single devices folded into columns; Organic spreads them out. Boxes you drag stay where you put them, a tile can be pinned to the top tier, and the legend lists what is on the map. **By hand** (or a right-click) adds what no device tells of: a link between two devices, or to something you name yourself, such as a provider's box, with its ports and what it is; a note about a device, which stands beside its name; and a note anywhere on the map. A discovery neither changes nor removes them. A link that a discovery finds later is drawn as found, with your text on its card. **Folded** draws all devices of a folder or a location as one tile, with the worst health result in it; its links to the rest stay, several to the same device as one line whose card lists them, and a double-click unfolds it. The Links table still has every link. A click opens a detail card, a double-click the device, a right-click the inventory's own actions (Details, Edit, SSH session, Run Checks, Scan for vulnerabilities, tags, Delete) plus Ping, or Add to inventory for a neighbour that is not in it; the search fades everything but the matching tiles and their neighbours; **Save as...** writes the map as a PNG or SVG picture, or as a **draw.io diagram** (.drawio) or a **Visio drawing** (.vsdx) with the boxes, their colours, the lines and the port labels, ready to edit; its **Copy that is safe to share** writes the same, or the Links table, with public IP addresses, domain names, e-mail addresses and public AS numbers taken out (the same address gets the same number everywhere, so the copy can still be followed). Device names, Wi-Fi names, MAC addresses and private addresses stay in it. The **Subnet Calculator** works in IPv4 or IPv6: the facts about an address (network, mask, wildcard, broadcast, host range, hosts, private or public), a **Split** tree that breaks the network into smaller subnets (Split in two, Split into a prefix you pick, Join to merge the subnets you select), and for a public address a **Look up** of where it is, without an API key from [DB-IP](https://db-ip.com)'s free location data (a 60 MB download Toner offers the first time; look-ups then happen on this computer) or with your IP lookup provider (the API URL and key go under Settings > Connections). The TLS Certificates audit shows the certificate of whichever row you choose. Tools with results have a **Reset** button that clears them and keeps what you typed. Select an IP address anywhere in Toner (a terminal, an output box, a text box, a label) and right-click for **Ping** and **WHOIS Lookup**: the registry's own record of who holds the address (network, range, holder, country, abuse contact) and where it is; neither needs a key. SNMP (v1, v2c, v3), syslog and trap receivers, a **MAC OUI Lookup**, **Wake-on-LAN** and the Subnet Calculator under Utilities, a Wi-Fi scanner under Discover, file servers (TFTP, SFTP / SCP, FTP), a Cisco **Firmware Transfer** (a new image onto many IOS, IOS XE, NX-OS and ASA devices, MD5-checked, never reloaded), SCP and xcopy, OpenSSL, SSH keys, iperf3, an **API Tester** (a small Postman), and the Ansible **Playbook Editor**. |
| **Sessions** | Saved connections in a folder tree (drag, rename, search, duplicate): SSH, Telnet and Serial open in tabs inside Toner, follow Settings > Terminal, and are logged. Command output is coloured by vendor (comments, keywords, addresses, numbers, interface names, permit and deny, up and down); Settings > Terminal switches it off. **Ctrl+C** copies the selected text, or interrupts the device when nothing is selected; **Ctrl+V** pastes (Ctrl+Shift+C and Ctrl+Shift+V, and the right-click menu, do the same). An SSH session can keep its password in the vault or use an inventory device's login, jump host and proxy. A session to a Cisco device that lands at a `>` prompt enters enable mode by itself, with the enable password stored on the device or its credential profile (the login password when none is stored, as the checks do), before turning paging off. Editing a session linked to no device picks the device at its address, or the one with its name; Save keeps that. More > Link sessions to devices... does the same for every session at once. Serial has a Send break button for ROMMON. Open sessions can be shown side by side in an equal grid (Split view), popped out into their own window, or typed into all at once (Type in all sessions, with a Leave out tick on any session that should not get it); the session list can be hidden to give the terminals the whole width. An SSH session has a Files panel: this computer on one side, the device on the other (SFTP over the same login), with drag and drop, Upload and Download buttons, progress and Cancel. **Remote Desktop** runs inside a Toner tab, using the Remote Desktop control Windows ships (the one `mstsc.exe` is built on): Windows asks for the password and Toner never stores it. Fill the window or use a fixed size; clipboard, drives, printers, the console session and a gateway are options. Settings > Terminal can send it to Windows' own window instead. **Sessions from other programs:** Inventory > More > Import... also reads a MobaXterm export (`.mobaconf`), a PuTTY export (`.reg`) and SecureCRT (its `.xml` export, or any `.ini` in its Sessions folder); More > Import PuTTY sessions on this computer reads PuTTY's own list. They become sessions (not devices), in the same folders (for MobaXterm the root every bookmark shares, such as `My Sessions`, is left out); one already there is skipped. A MobaXterm "Stored Passwords" export adds the SSH passwords to the vault (importing it again fills in sessions that have none). An imported session with the same name and address as an inventory device is linked to it, so it uses the device's login, jump host and proxy. Browser, VNC, FTP and other kinds Toner does not open are counted and skipped. |
| **Automation/AI** | Runs **Ansible** playbooks on Inventory devices: pick a playbook and devices, check first (nothing changes), then run for real after a confirmation naming the playbook and devices. Output streams live, with a recap per device and a history. See [Automation (Ansible)](#automation-ansible). Its **AI** section shows the **Assistant**: provider, connection, what it has cost this month here and across every organization, and the conversations (open or delete them). See [Assistant](#assistant). |
| **Settings** | Thresholds (overrides per vendor, folder, tag or device), which checks run and when (Checks has tabs for the list, the schedule and your own checks), monitoring profiles (checks and limits for one vendor, assigned to groups or single devices), timeouts, config backups, notifications (email with a password or a Microsoft 365 or Google sign-in (OAuth 2.0), Teams, Slack, Discord, ntfy, webhook, desktop), credential profiles, proxy, agents, maintenance, appearance, terminal, reports, security (host keys, and older SSH algorithms: ssh-rsa and SHA-1 key exchange for devices such as older Cisco ASAs that offer nothing newer, tried last and on unless turned off), audit log, data and logs. Pages with unsaved edits are marked, and Save and Revert list exactly what changes. In Settings, Tools and Automation the page list can be folded away to give the page the whole width (the button beside it); each stays as it was left. |
| **About** | Version, how this copy was installed, locations, library versions, license. **Copy details** puts it all on the clipboard for a bug report. |

Every section has the same header: its name and a line of context. The line along the bottom of the window shows the last run (or
the progress of the one going), the next scheduled run and backup, the agent receiver and notifications; click a part to go where it is
set. **Light and dark.** Toner looks like a Windows 11 app: Settings > Appearance > **Theme** is **System** (light or
dark, following Windows), **Light** or **Dark**; click one to see it at once, Save to keep it, or switch from **Ctrl+K** > *Theme*. The
accent colour is the one picked in Windows (a blue elsewhere), and on Windows 11 the title bar takes the page's colour. Two more settings
work on either theme: **Contrast** (Normal, More, Most) and **Motion** (Off, Subtle, Lively; everything is still when Windows' animation
effects are turned off). The themes, looks and panel styles of older versions are gone: a light one opens as Light, a dark one as Dark.
Status colours are one set everywhere (chips, text, dots, numbers), stay readable on both themes, can be changed on the same page, and
marks use shapes as well as colours (circle OK, triangle WARN, square FAIL, ring ERROR). A device's window and the
Inventory's details pane show its maker's mark beside its name: your own PNG from the **Vendor icons folder** (Settings > Appearance;
files named after the vendor, such as CISCO.png or PALO ALTO.png; Documents\Vendor Icons is used when it exists), else the mark Toner
has built in.

**Clients.** The top-level folders of the Inventory are treated as clients. Pick one at the top of the sidebar and every section shows
only that client: the Overview, Results, Inventory, Configs and History (with its reports), and the runs and backups you start by hand (scheduled
ones keep their own groups). The window title names the client.

### Global and the organizations

Each organization has a file of its own, and nothing about its devices is shared with another. With **Global** picked, Toner reads
Global's own file and a short summary of each organization, not every device, so it opens in seconds with 100 organizations too.
That has a price: every section lists Global's own and Shared devices only. Switch to an organization to see its devices.

What still covers every organization with Global picked:

- **The Overview's cards and list**, from the summaries (below).
- **Find a device** (on the Overview) and **Ctrl+K** look for a name, address, vendor or location in one organization after another.
  Opening a match switches to its organization. The first 200 matches are listed.
- **Scanning > Check CVEs...** says how many devices of each organization are affected.
- **Settings:** the audit log, credential profiles, custom checks and maintenance windows list every organization's. Where a setting asks
  for groups of devices, the groups of every organization are offered. Settings > Agents counts the agents of each organization, with
  the silent ones and the older scripts; the list of computers is in the organization itself.
- **Adding or importing devices** can put them in any organization. Toner then says where they went, with a button that opens it.
- **The scheduled reports** have a row for each organization ([below](#reports-over-every-organization)).
- **The Assistant** reads each organization's summary and finds which organization a device is in. For more, pick the organization first.
- **The command line and the metrics page** cover every device of every organization ([Without the window](#without-the-window)).

**Archived organizations** can still be looked at: tick **Show archived** above the list and click one. The sidebar and the title say
"(archived)". Its devices, results, configurations and settings can be read and exported, but not changed, checked, backed up or
scanned, no agent can be revoked, Find devices can't add to it and no report is made of it on a schedule. The other tools and playbooks
still work there, and keep their own history. It is not part of the cards. Restore it under Settings > Organizations to work in it again.

### The list of organizations

On Global, the Overview lists every organization, worst first. A click on a row switches to it, and its arrow (or the Right key)
unfolds its five worst problems. A click on a heading sorts by it; a third click goes back to worst first.

| Status | When |
|---|---|
| ERROR | A server, firewall, switch or other shared equipment is down |
| FAIL | Shared equipment has a failing check |
| Overdue | Its scheduled checks are more than half an interval late (an hourly schedule: 90 minutes since the last ones that went well) |
| WARN | A PC has a failing check, or anything has a warning |
| OK | None of the above. Some PCs may be down |
| Not checked | No results yet |

- **PCs that are down never change the status.** They are counted under Down and come last among the problems.
- **Windows PCs and Macs are PCs**; Toner tells them from servers by the system version it has read. Linux computers, and computers it
  has not read yet, count as servers.
- **Can turn its organization red**, on each device (and when editing several), is for the exceptions: *Never* for a printer that
  sleeps, *Always* for the PC that runs the front desk. In an import file the column is `turns_red`: `on`, `off` or empty.
- **An agent that has stopped reporting counts as down.**
- Acknowledged and snoozed devices are left out.

Each organization keeps these numbers in its own file, and the list reads only them. They are worked out again in the background after
a run or a change; until then the row shows the ones before. After an update that adds them, the rows fill in one by one the first time.

**While an organization is being checked**, backed up or scanned, Last run says how far along it is, whether this window or the service
does it. **Check organizations**, above the list, runs the checks of the ones you tick now. They cover every enabled device, and alert as
a run by hand does.

**Schedules run one organization at a time in a queue.** 10 organizations are checked or backed up at once (Settings > Checks > Schedule >
*Organizations at once*, from 1 to 25, with Global picked), and 2 are scanned at once, because the vendors' sites limit how often they can
be asked. The others wait, and the one that is latest goes first. The organization you are looking at runs at once, outside that number,
and so does anything you start by hand in a section. When Toner starts, whatever fell due while it was closed runs then. One organization's
failure is in the log and leaves the others alone.

### Reports over every organization

With Global picked, the three reports under Settings > Reports sum up every organization that is not archived, one row each and the worst first:

| Report | An organization's row |
|---|---|
| Trend | The share of runs in which a device was healthy and reachable, and the change since the period before |
| Vulnerability | Devices with a critical or exploited vulnerability, with one of high severity, those that could not be checked, and the last scan |
| Hardening | Devices with a serious problem, the serious and moderate findings, and the last scan |

Which device has what is in the organization's own report, never in Global's. **Also one report per organization**, which each of the
three has, makes those in the same round: they are saved in the same folder with the organization's code in the name, and emailed only to an
address set in that organization, never to Global's. **Send now** sends the summary alone.

With an organization picked, Settings > Reports starts with **As Global (Weekly)**, which says what Global makes for it. Pick a schedule there and the
organization has its own: it is followed whichever organization is picked, and Global's round leaves that organization out. *Off* counts too. The
addresses there are the organization's own; without one its reports are saved and not emailed. If Toner closes in the middle of a round, the rest are made
after the next start. A report that fails is tried again about half an hour later and holds up no other. An organization that could not be read says so in
Global's report.

**Acknowledge and snooze.** On the Overview, *Acknowledge* puts a device's problems aside while they stay the same or get better; a new
problem, or one getting worse, brings it back. *Snooze* puts them aside for 1 hour to 7 days (sooner if something gets worse). Put-aside
devices leave Needs attention (*Show put aside* lists them, marked) and are not announced by notifications, but their checks still run,
are recorded and count in the numbers. Each one is in the audit log.

## Supported devices and checks

| Vendor | How | Checks |
|---|---|---|
| Cisco (IOS, IOS XE, NX-OS, ASA) | SSH | CPU, memory, uptime, interfaces and error counters, BGP, OSPF, EIGRP, fans / power / temperature, NTP, unsaved configuration, flash, switch stack, HSRP / VRRP, port-channels, ASA failover |
| Juniper (Junos) | SSH | CPU, memory, uptime, chassis alarms, interfaces, BGP, OSPF, fans / power / temperature, NTP, uncommitted changes, core dumps, BFD, storage, virtual chassis |
| Arista (EOS) | SSH | CPU, memory, uptime, temperature, interfaces, BGP, OSPF, fans and power, MLAG, NTP, flash |
| HPE Aruba (AOS-CX, AOS-S) | SSH | CPU, memory, uptime, interfaces, BGP, OSPF, fans / power / temperature, NTP |
| MikroTik (RouterOS) | SSH | CPU, memory, uptime, version, interfaces, BGP, OSPF, temperature and voltage, flash, RouterBOARD firmware, NTP |
| Fortinet (FortiGate) | REST API token | CPU, memory, uptime, firmware, WAN links, HA, IPsec, FortiCare / FortiGuard subscriptions, certificates, interfaces and errors, HA sync, FortiAPs and FortiSwitches, log disk, BGP, OSPF |
| Palo Alto (PAN-OS) | XML API key | CPU, memory, uptime, version, sessions, HA, interfaces, BGP, OSPF, subscriptions, content update age, disk, Panorama connection, last commit |
| Cisco Meraki | Dashboard API key | device status, appliance uplinks, licenses, alerts, configuration changes, site-to-site VPN, uplink loss and latency |
| Proxmox VE | API token | cluster quorum and nodes, node CPU / memory / uptime, storage, VMs and containers, failed tasks, backup jobs |
| TrueNAS (CORE, SCALE) | API key | pool health, errors and space, active alerts, load, uptime, disks (SMART and temperature), dataset space, services |
| Cisco ISE (Vendor Cisco > How to monitor) | Open API user and password | deployment nodes connected, version and patches, licensing, active sessions (MnT) |
| Cisco SD-WAN Manager (Vendor Cisco > How to monitor) | user and password | devices reachable, control connections, BFD sessions, open alarms, the Manager's CPU and memory, version |
| Cisco FMC (Vendor Cisco > How to monitor) | user and password | managed devices' health and software, deployments waiting, HA pairs, version |
| VMware vCenter | user and password | hosts connected, VMs powered on, datastore space, appliance health lights, version |
| VMware ESXi (standalone) | SNMP (`esxcli system snmp`) | CPU, memory, storage, uptime, interfaces, errors, utilisation, ESXi version, VMs powered on |
| Dell PowerSwitch (OS10, OS9, OS6) | SSH | CPU, memory, uptime, interfaces, fans and power supplies |
| Sophos Firewall (SFOS) | SNMP | CPU, memory, storage, uptime, interfaces, errors, utilisation, firmware version, disk, services, HA, licences |
| SonicWall (SonicOS 6.5, 7) | SonicOS API user and password | firmware, uptime, CPU and memory, interfaces, HA, licences |
| Extreme Networks (Switch Engine / EXOS, Fabric Engine / VOSS) | SSH | CPU, memory, uptime, ports, BGP, OSPF, fans and power supplies |
| Juniper Mist | API token and organization ID | devices connected with version and uptime, open alarms, CPU and memory on switches and gateways |
| OPNsense | API key and secret | updates waiting, memory, disk, uptime, each gateway's state, delay and loss, BGP and OSPF (with the FRR plugin) |
| UniFi | console login, or API key (see [UniFi](#unifi)) | per type: site health, device state, uptime, CPU, memory, firmware, Wi-Fi retries, Protect cameras and sensors, WAN and ISP health |
| Windows | agent, WinRM or this computer | CPU, memory, disks, uptime, reboots, services, event errors, certificates, update age, disk health, BitLocker, antivirus, firewall, clock, sign-in failures, activation, RDP sessions, scheduled tasks, Active Directory, Hyper-V, backup age, changes |
| Generic SNMP (anything else) | SNMP v1/v2c/v3 | reachability, CPU, memory, storage, uptime, temperature, interfaces, errors, utilisation, fans / power / sensors, load, UPS battery and load, printer toner and paper, Synology and QNAP disks |
| Cloud status page | public Statuspage JSON | overall status, components, open incidents, planned maintenance |
| This PC's Wi-Fi | `netsh wlan` | connection, signal strength, link speed |

**Configuration backup** works for Cisco, Juniper, Arista, HPE, MikroTik (SSH), Fortinet and Palo Alto (API, or SSH when an SSH login is stored on the device).

**Added in 1.14 and not yet proven on real units:** the ISE, SD-WAN Manager, FMC, vCenter, SonicWall and Mist drivers follow the
published shape of each API, and the Dell, Extreme and Sophos readers the documented command output and MIB objects. Each check
that a unit does not answer is left out rather than failed, and a reply Toner cannot read becomes an ERROR row with the reply kept
for a bug report. Cisco ISE, FMC and the SD-WAN Manager sit under the Cisco vendor as ways to monitor it, beside the SSH way that
keeps the IOS, IOS XE, NX-OS and ASA platform list. Their one account serves the API, SSH sessions and the Command Runner (an SSH
password of its own can be stored when the SSH login differs), and with SNMP set up on them (the device's SNMP tab) they also get
CPU, memory, storage, uptime and interface checks by SNMP, as do vCenter and SonicWall.

**Filled in via SNMP or SSH.** A device reached by SSH or by its own API, with SNMP also set up on it (the device's SNMP tab),
gets via SNMP whichever of CPU, memory, storage, uptime, interface status and interface errors its main method does not report or
failed to read. The row's message says "via SNMP", with the reason when a check failed. A Fortinet or Palo Alto with an SSH login
stored on the device gets CPU, memory, uptime and its version over SSH when neither the API nor SNMP gives them ("via SSH"); these
checks never change a FortiGate's configuration, and a FortiGate with VDOMs is not read over SSH. An SSH login is enough on its own:
a Fortinet or Palo Alto saved with an SSH user name and password and no API key is checked over SSH (and SNMP when set up), with one
N/A row saying what the API key would add, and opens an SSH session on the SSH port rather than the API's. Import files can carry
it in an `ssh_password` column. Devices monitored through a vendor's cloud
(Meraki, Mist, UniFi Site Manager), Windows computers and status pages are not filled, nor is a device that does not answer at all.

**N/A.** A chosen check that does not apply to a device still gets a grey **N/A** row, so it never just goes missing: BGP, OSPF or
EIGRP that is not configured, fans and sensors on a virtual appliance, ASA failover that is off. N/A is never a problem and never
alerts. A routing protocol that is configured but has no neighbors is a WARN. A Cisco ASA reads its own commands for CPU
(`show cpu usage`), memory (`show memory`), uptime, interfaces (`show interface`, with error counters), BGP, OSPF, EIGRP and disk
(`dir disk0:`). EIGRP lists only the neighbors that are up, so a drop in the count since the last run is a WARN.

The parsers for the SSH and API vendors, Proxmox, TrueNAS and OPNsense, and the SNMP checks for UPS, printers and NAS boxes, were
written from the vendors' documented output and tested against samples, not real hardware. If a check says "unexpected output",
the raw output is saved so it can be fixed from a real sample.

## Monitoring in detail

### Windows computers

Add a device with Vendor **Windows** and choose how to monitor it:

- **Agent**: a small program on the computer reports to Toner over HTTPS. Nothing connects to the computer, so it suits laptops,
  computers outside the domain and anything behind a firewall. There are two: **toner-agent**, one binary that runs as a
  service (Windows, and Linux and macOS hosts too; see `docs/agent-design.md` and `agent/README.md`), and the older
  PowerShell script on a scheduled task. A Toner built from a release carries the binary and the package installs it;
  the script is in the package as a fallback. Both read the same `agent.json`, so a computer moves from one to the other by
  running the new installer once; reports it could not send (a laptop away from the network) wait in a queue and are sent later.
  1. In Settings > **Agents** turn on "Receive reports" (port 8750, while Toner runs; the tray is fine) and "Let computers sign
     themselves up", save, then **Download agent package**.
  2. Copy the zip to the computer, unzip it and double-click **Install-TonerAgent.cmd** (it asks for administrator permission).
     The computer signs itself up and appears in the Inventory. The same package works for every computer.

  If Settings > Agents says that Windows has reserved the port, Hyper-V, WSL or Docker had Windows set aside a block of ports that holds
  it, and no program can listen there. **Copy commands** gives what makes Windows let go of the port and never reserve it again: run
  them in PowerShell as an administrator, then restart Toner. Another port under Advanced works too, but agents that are
  already installed know the old one and need a new package or script.

  If it says that Windows Firewall is probably keeping other computers out, no rule lets the agents' reports in on a network this computer
  is on. That can happen after months of working: Windows takes a network for a new one (a new router or Wi-Fi card) and calls it public,
  while the rules are for private ones. **Copy command** gives the rule to add, for every kind of network. Toner looks when the page is
  opened, and says nothing when another computer has connected in the last hour or the firewall can't be read.

  The binary agent is a Windows service ("Toner Agent", LocalSystem) in `C:\ProgramData\Toner Agent`; the script agent is a scheduled task
  running as SYSTEM in the same folder. Either only sends: no port, no commands. Toner is
  identified by its certificate fingerprint built into the package, and each computer gets its own token, good for
  its own organization only. The package holds a
  sign-up key, so keep it private and turn sign-up off when done (a new key makes old packages useless). For one computer by
  hand: add a device with How to monitor: Agent, then its Windows tab > Get agent script.

  A silent computer becomes a warning, then a failure. Inventory > **Agents** lists each one (system, last report, version, notes
  like "silent" or "reboot pending") and can **Revoke** an agent or **Remove** the computer. Agents **update themselves** when
  Toner is newer (the agent version is always Toner's version), can get **a new token every N days** (the old one works for a week after the new one is first used), and can have their **reporting
  interval changed from Toner** (Settings > Agents > Report every N minutes > *Also change computers that already have the agent*).
  "Older script" in the notes marks a script from Get agent script made by an earlier Toner, or before its computer moved to another
  organization: it keeps working, and a script made again lets Toner find its reports faster. A computer moved to another organization
  keeps reporting. After an older copy of Toner's data is restored, a computer that was given a new token since then is turned away:
  remove it and run the package on it again.
  Toner warns when a computer signs itself up that you did not add, and when the agent certificate is within 90 days of expiring.
- **WinRM**: PowerShell remoting, nothing installed. Leave the user name empty to sign in as the account Toner runs as, or give
  `DOMAIN\user`, `user@domain` or `.\user` and a password. HTTP (5985) or HTTPS (5986). The server needs `Enable-PSRemoting`, the
  firewall open, and an account in Remote Management Users and Event Log Readers.
- **This computer**: reads the computer Toner runs on.

**Services.** A Windows computer's device window has a **Services** button: every service with its state and startup type, a search box,
and filters (running, stopped, automatic but not running). Select one or more and **Start**, **Stop** or **Restart** them (Restart only for running ones), or right-click
for the same plus **Startup type** (Automatic, Automatic (Delayed Start), Manual, Disabled) and copying names; Toner asks
first, warns about services that matter (Remote Management, Remote Desktop, Netlogon, Active Directory, DNS...), says what a restart
stops along with it, shows the reason when Windows refuses, and logs each change in the audit log. It works on this PC and over WinRM.
A computer that reports by agent is listed from its last report, because an agent only sends and takes no commands; **Sign in to manage...**
lists it live and controls it over WinRM with an administrator account typed for that window only (never saved).

All three give the same checks, including **Changes** (software installed or removed, local administrators added or removed, ports
that started or stopped listening). Services: automatic services that are stopped (trigger-start and per-user services ignored),
plus a list that must be running. Limits are in Settings > Thresholds and each check can be switched off in Settings > Checks.
Proxies and jump hosts do not apply to Windows devices.

### UniFi

Add a device with vendor *UniFi* and pick **How to monitor**:

- **Console login**: user name and password; also covers port errors, uplinks and channel utilisation.
  *Site LAN*, *Site WLAN*, *Site WAN*, *Site WWW* and *Site VPN* are UniFi's own ratings of the site; for one that is not ok, Toner
  names the devices or VPNs that are not connected, where UniFi says so. *Site VPN* is OK when every VPN is connected, whatever the rating.
- **Network API**, **Protect API**: an API key made on the console (developer.ui.com says to create keys at unifi.ui.com). The Site
  field picks a Network site (`default`, a name, or `*` for all). A console running both gets two devices.
- **Site Manager in the cloud**: one key reads every console and site on the account through api.ui.com; the Site field can narrow it.

Each device the API reports is listed under its console in the Inventory, with its own page. A device that stops being reported stays
listed, greyed out, until you remove it. For Site Manager, adding the key lists the account's sites, and each site you tick becomes its
own entry.

In import files that is `vendor: unifi` with `platform: login`, `network`, `protect` or `cloud`. Each type has its own checks and limits.

### API keys from the device

New devices check the HTTPS certificate of the device's API (**Verify SSL certificate** on the Access tab), as **Settings > General >
Verify SSL certificates on new devices** says; untick it for a device with a self-signed certificate. Devices already stored keep
the choice they were saved with; imports, discovery and agents signing up follow the setting unless the file says otherwise.

For **Palo Alto** and **Proxmox**, the **Get API key / token** button on the device's Access tab signs in once with an
administrator's user name and password, asks the device for a key and fills it in. The password is sent over HTTPS in the request
body and never kept; only the key is saved. Proxmox gets a read-only token called `toner` (PVEAuditor on `/`), and an account with
two-factor sign-in cannot be used.

For **FortiGate**, the **Create API token on the firewall** button does the same over SSH (the SSH port in Settings), since FortiOS gives
out keys only on its command line and web interface. Sign in with an administrator that has the `super_admin` profile and no two-factor
sign-in; the password is not kept (FortiOS may ask for it again before it saves an administrator, and Toner then gives it). Toner adds a
REST API administrator called `toner` with Fortinet's read-only profile (`super_admin_readonly`) and fills in its key. When the firewall
already has one that Toner made, Toner asks first: **Replace** removes it, and its token stops working wherever it is used; **Keep and add
another** leaves it and gives the new one a longer name, with the date and time. If the firewall doesn't take Fortinet's profile, Toner adds
a read-only one of its own, `toner_readonly`, and says so; it never uses a profile that can change something. The token works from any
address that reaches the management interface, so set **Trusted Hosts** for it in System > Administrators to limit it to this computer. FortiOS may refuse a full configuration backup to a read-only token; store an SSH login on the device for those. The role needs
permission to change devices, for this and for Proxmox. For other products paste a key made in their own interface.

**Command line on firewalls.** Fortinet and Palo Alto are checked through their API, so for the Command Runner their device dialog also has an
**SSH user name** and **SSH password** (Access tab; separate from the API key, kept in the vault). Without them the firewall is listed greyed.
Each SSH device's last Command Runner session is written to `ssh-logs\command-runner-<device>.log` next to Toner's data (passwords
left out), and a failure says where it is; a failed SSH config backup leaves `ssh-logs\backup-<device>.log`, masked like a stored
backup. A Cisco ASA is given time to show its prompt before the first command, since one that
authorises the shell over TACACS+ or RADIUS drops what is typed before then.
Config changes can be sent as plain lines (`conf t`, the changes, `end`, `wr`): each line waits for the device's prompt in whatever mode
it is in, such as `fw1(config)#` or `[edit]` `user@srx#`.
On Windows, the Command Runner works for this PC and for computers reached over WinRM; one that reports by agent is listed greyed, because an agent takes no
commands. Read-only mode lets PowerShell *look* (Get-..., Where-Object on `$_`, hostname, ipconfig, netstat ...) and asks before anything that could change a computer. A rejected key is reported once,
in words, instead of once per check.

### Per-device checks and thresholds

Edit device > **Checks** lets one device run its own list of checks and use its own WARN / FAIL limits. A device with nothing set
follows its monitoring profile if one applies (below), otherwise Settings > Checks and Settings > Thresholds; its own list and
limits beat the profile and the overrides in Settings. Only what fits the device is listed: the checks its vendor and platform run
(ASA failover on an ASA, switch stack members on a Catalyst) and the limits those checks use. On a Windows device,
**Choose...** beside the service fields lists the computer's services (live over WinRM or on this PC; from the last report for an
agent) so you tick them instead of typing names.

### Monitoring profiles

Settings > **Monitoring profiles** gives a group of devices its own checks and limits without editing each device. A profile is
made for one vendor: choose the vendor, tick the checks that run, set the limits that differ, then assign it to All devices, a
location, a folder, a tag or single devices. A device it applies to runs the profile's checks instead of the list in Settings >
Checks, and uses the profile's limits; a limit the profile leaves alone stays as Settings > Thresholds has it. When two profiles
apply to one device the more specific assignment wins: a single device, then a folder, then a tag or location, then All devices.
What is set on the device itself (Edit device > Checks) still beats the profile, and that tab says which profile the device
follows. Global is the default: a device with no profile behaves as before.

### Interfaces

The *interfaces* row is a **FAIL** when any interface that should be up is down (ports an administrator switched off are not
counted; an err-disabled port is a WARN). Edit device > Checks > **Check only some of this device's interfaces** > **Choose
interfaces...** asks the device for its list (using the address and login typed in the dialog, saved or not) and you tick the
ones that matter. Only those are read, for the interfaces row and for error and utilisation checks. A chosen port that is
switched off counts as down; one the device no longer has is a WARN, so a rename is noticed.

### Custom checks and support dates

**Custom checks** (Settings > Checks > Custom) need no code: run a command over SSH, read an SNMP object, fetch a web page, test a
TCP port, count the days left on a certificate, ping, or run an **iperf3** throughput test on every scheduled run (the speed is kept
for History, and WARN / FAIL fire below your limits). Each turns the answer into OK / WARN / FAIL.

**Support dates**: put `support=2027-06`, `warranty=2026-12-31`, `eol=...` or `licence_expires=...` in a device's custom fields (Edit
device > Tags and fields) and the days left appear as a result, graded by Settings > Thresholds.

### Certificates

Settings > Checks > Schedule > "Also check the HTTPS certificate of every device" adds a days-left row for each device that answers TLS on
the ports you list. It warns at 30 days and fails at 7; devices with nothing listening are skipped.

### Maintenance windows

Settings > Maintenance holds back alerts for planned work: one-off or weekly (e.g. Saturday 22:00-02:00), for all devices or chosen
groups. Checks still run and are recorded and the Overview marks the devices. When the window ends, a problem still there is
announced and a fixed one is reported as recovered.

### Proxy

Settings > Proxy has two sections.

**Proxy** sends Toner's SSH, Telnet and TCP connections through an HTTP (CONNECT), SOCKS5 or SOCKS4 proxy, with an optional user
name and password and a "do not use it for" list (names, `*.corp.example.com`, addresses, networks). Choose no proxy or one you
enter; a **Test** button tries it. Any device can override it on its Access tab. The checks, backups, sessions, the Command Runner
and port and reachability checks use it. Web connections never do: the vendor APIs, the Scanning lookups, the AI providers,
notifications, web and certificate checks and Demarc connect directly, ignoring the Windows proxy as well; SNMP, ping, traceroute,
the listeners and the file servers use UDP or ICMP or listen for connections, so they never do either.

**Reachability through a proxy.** Ping cannot go through a proxy, so Cisco, Juniper, Arista, HPE, MikroTik, Fortinet and Palo Alto
devices get a **Reachable (TCP to the management port)** check: a TCP connection to SSH, through the proxy or SSH tunnel when the
device uses one (or to the API port for Fortinet and Palo Alto, directly, as their API connects). A connection the device refuses still means it is up; only no
answer is a FAIL. It runs before the login, so "the device is down" and "the login failed" are told apart. Tools > Ping, Live
ping and Path, and the Ping custom check, have **Through the proxy (TCP)**: unticked they use ordinary ICMP; ticked, Ping makes
TCP connections through the device's proxy instead, and Traceroute and Path are off (a route cannot be traced through a proxy).

**SSH Tunnel** does what PuTTY's Dynamic port forwarding (`ssh -D`) does, with no PuTTY needed: Toner signs in to an SSH server
and opens a SOCKS5 port on this computer (**Local SOCKS Port**, 1080 by default). Point the proxy at it (SOCKS5, `127.0.0.1`,
port 1080; **Use it for the proxy above** fills that in), or only the devices that need it. Use the same server, user name and
password as with PuTTY. When the server asks for a Duo option (type `1` for a push, then approve it), a one-time code or a
YubiKey touch, a box appears; the saved password answers its "Password:" question. It can also sign in with a **key file**
(OpenSSH or PEM: RSA, ECDSA, Ed25519); the Password box is then the key's passphrase, and Toner asks for it when the key is
protected and none is saved (a PuTTY `.ppk` key must be exported to OpenSSH format in PuTTYgen first). **Connect** and
**Disconnect** open and close it, **Connect when Toner starts** opens it at start, and a connection through its port while it
is closed signs in first. The status strip shows it as connected or disconnected; click it when it is disconnected to sign in.
The port is on this computer only, and only Toner can use it. Each sign-in is written step by step to
`ssh-tunnel.log` next to Toner's data (the algorithms agreed, the methods the server offered, the questions it asked; never a
password, passphrase or code), and a failed sign-in says where it stopped. A tunnel signed in with a Duo push or a YubiKey
cannot sign in again by itself, so checks that run by themselves use it while it is open.

For a proxy with two-step sign-in, set **One-time code**: Toner adds the current code to the end of the password (or sends it alone
when there is no password). **Ask me for it when connecting** shows a box for the code; **Make it from a secret key** works the
code out itself from the authenticator's secret key (kept in the vault), which is what checks that run by themselves
need. When a proxy answers in a way Toner does not understand, the error says what it sent (for example an SSH banner or a sign-in
method Toner cannot do) instead of "invalid response".

### Demarc

Toner can send its organizations, devices and check results to Demarc, a separate server that shows every organization in one
browser view. In Demarc, create an enrollment code under Toners. In Toner, open Settings > Connections > Demarc, enter Demarc's
address and the code, and check the certificate fingerprint before you confirm. Toner always connects out to Demarc over HTTPS and
never sends passwords or other secrets from its vault. If Demarc can't be reached, changes wait for up to 7 days or 500 MB. With Demarc 0.0.3 or newer, each check result's value goes too, for Demarc's graphs. With Demarc 0.0.8 or newer, config backups and the backup log go too, always masked: passwords, keys and SNMP
communities are replaced with `<masked>` before they leave Toner, even when Toner keeps unmasked copies itself. **Config history**
chooses what the first full copy sends: every version Toner holds, or only each device's newest. The one exception is Demarc's **Receive
unmasked configs**, off unless an administrator turns it on for an organization in Demarc: then each backup Toner takes of that
organization's devices is also sent unmasked, straight from the device, and Demarc stores it encrypted. Toner never writes that
copy to its own database or its queue, so if Demarc can't be reached at that moment, it isn't sent.

### Wi-Fi and cloud status pages

- **Wi-Fi**: Tools > Wi-Fi Scanner lists the networks this computer can hear (signal, channel, band, security, maker) and suggests the
  quietest 2.4 GHz channel (Windows needs Location access on). Add "This PC's Wi-Fi" (host `localhost`) to check a laptop's connection,
  signal and link speed on every run.
- **Cloud status**: add a "Cloud status page" device (GitHub, Cloudflare, Zoom, Meraki, Duo, Discord and any other Atlassian
  Statuspage) for its overall status, affected components and open incidents. Microsoft 365 is not included: its health is only
  available through an authenticated Microsoft Graph app.

## Tools in detail

Tools opens on a page with every tool on a card, in groups; type in its search box to find one by name or by what it does. With a
tool open, click its name at the top of the page to change to another, and *Tools* (or Alt+Left) to go back to all of them. Ctrl+K
finds a tool from anywhere.

### API Tester

Tools > Connect > API Tester sends one HTTP request at a time and shows the reply: pick the method, type the URL, fill in query
parameters, headers and a body (JSON, XML, form or plain text), and choose how to sign in: a bearer token, basic user name and
password, an API key in a header or query parameter, or one of Toner's credential profiles, whose password or token is read from
the vault when you send and never shown. Requests go through the proxy in Settings > Proxy, with a timeout and a "Verify
certificate" switch for devices with self-signed certificates. The reply shows the status, time taken, size and headers, with JSON
and XML pretty-printed.

Save requests in folders per organization; Global's can be marked Shared so every organization has them. Write `{{name}}` in any
field and set the value on the Variables tab, per organization, so one Shared request works against each organization's own host;
tick Secret for keys and passwords, which then live in the vault. History keeps the last 100 requests sent (you can change the
number) and loads one back with a click. Tokens, passwords and keys are kept in the vault, never in the database, and are masked
in the audit log. Not included: scripts and tests, environments, importing or exporting collections, mocks and flows.

### Where an address is

WHOIS Lookup and the Subnet Calculator show where a public address is without an API key. The first time, Toner offers to download
DB-IP's City Lite database (60 MB, 125 MB unpacked); after that the place is found on this computer, without asking anyone
(WHOIS Lookup still asks the registry who holds the address). When it is used in a later month, Toner fetches that month's file in the background. Settings > Connections shows which month
is here and can remove it. With an API key saved there, that provider is asked instead.

[IP Geolocation by DB-IP](https://db-ip.com): DB-IP City Lite, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

### The Scanning tabs

**Vulnerabilities** and **Hardening** each list what was found in one of two ways. Pick one above the list; each tab keeps its own.

- **Group by vulnerability** or **Group by rule** (how they start) lists each one once, the worst first, with how many devices it is on.
  Open it to see them. A rule says how many of the devices it was checked on break it, such as 14 of 62.
- **Group by device** has a row per device with everything found on it, as on Results.

Grouped by vulnerability, a Windows update is one line, such as "10 CVEs, fixed in build 20348.3207": open it for the computers, and a
computer for its CVEs. **Could not be checked** lists the devices whose version or configuration Toner could not read, with the reason, and
**No known vulnerabilities** the ones that came out clean. Rules that no device breaks are one line at the end.

The search box, the filter and the counts above the list work on the open tab. Export... writes Vulnerabilities, Hardening or Both, whichever
tab is open and however it is grouped, for the devices and results that the search box and the filter leave.

### Accepted hardening findings

Some findings stay for a while on purpose: an old monitoring system still needs SNMP v2c, a lab switch has no banner. On the Scanning
page, select one or more hardening findings, right-click > **Accept this finding...**, say why, and pick how long (30, 90 or 180 days,
or 1 year at most). Until its last day the row says **Accepted**, by whom, until when, why and what was found. It is no problem for the
device's status any more, and the hardening reports list it under Accepted findings, not under what to fix.

- **It comes back by itself** when the last day has passed, when it gets worse, or when a scan finds something else than what was
  accepted (one more port, another line). A finding names only the first of several ports or lines, so another port in place of one
  that was fixed is not noticed.
- Right-click > **Stop accepting this finding** ends it sooner. Both leave a line in the audit log.
- It covers that rule on that device only, and goes along when the device is renamed or moved to another organization. The scan's own
  results are not changed. To leave a rule out for every device, untick it under Settings > Scanning.
- Advisories (CVEs) can't be accepted. It takes the permission for Settings > Scanning, which Techs don't have unless an admin gives it.

### The CVE database

Scanning and Check CVEs look versions up in a copy of [toner-cve-data](https://github.com/WetlBocker/toner-cve-data), which is built
every two hours from NIST's NVD, the CVE List and CISA's exploited list. Toner downloads it from GitHub at the first scan (about 7 MB,
120 MB unpacked), then looks for a newer one once a day when it scans; Check CVEs looks each time. Settings > Scanning shows which day's it is, changes how
often (before every scan, once a day, once a week, or only when you press **Update now**), and says when it is out of date or could not
be updated. Every release is signed, and Toner uses only one signed with the key it carries, so a changed or older copy is refused.

Which software a device runs is compared on this computer and not sent anywhere. Two things are still asked online: EPSS scores (FIRST
is sent the CVE IDs found), and Cisco PSIRT or Fortinet's feed as described above. If the database can't be downloaded and there is no
copy yet, NIST's NVD is asked online instead, which is what the optional NVD API key is for.

HPE Aruba switches are covered when they run AOS-CX or AOS-S (ProCurve). Those with other software (Comware, OfficeConnect, Aruba Instant
On) are not, nor is a development build. A switch on a fixed release shows "could not confirm" rather than OK, like the other network vendors.

This product uses the NVD API but is not endorsed or certified by the NVD. CVE is a trademark of The MITRE Corporation; its
[terms of use](https://www.cve.org/Legal/TermsOfUse) apply to the CVE List.

### UniFi and VMware in a scan

**Vulnerabilities** come from the CVE database, by the version the checks last read. A UniFi console runs two softwares with a version of
their own, the Network application and UniFi OS, and both are looked up. An ESXi host is compared by its build number, since VMware names
its fixes by it. UniFi Protect, UniFi OS Server and the UniFi cloud are not covered.

**Hardening:** these have no configuration backup, so a scan signs in and reads their settings. It only reads, and keeps nothing: of a Wi-Fi
password a rule learns whether it is shorter than 12 characters, and of an SNMP community whether it is public or private.

| | Where the settings come from | What the login needs |
|---|---|---|
| UniFi | The console, with its login or its Network API key | A view-only admin of the site; one that isn't shown Wi-Fi passwords gets N/A for that rule |
| vCenter | The appliance, and its distributed switches | The Read-only role, and an account that may read the appliance's own settings (port 5480) |
| ESXi | The vCenter that manages the host, which has to be in the same organization's Inventory (or shared). ESXi answers SNMP only, which has no settings | The same |

What an account may not read shows N/A, never a pass. A host without a vCenter, or one that vCenter doesn't list, gets one row that says so. A
host is found in vCenter by its address, else by its name.

### The hardening rules

The rules are written and tested in [toner-rule-pack](https://github.com/WetlBocker/toner-rule-pack), with the reason, the fix and the
vendor's own page for each. Toner brings a copy, so there are always rules. It can also look for newer ones before a scan, once a day
unless Settings > Scanning says otherwise, so a new rule doesn't have to wait for a new Toner. New rules are switched on when they arrive
and marked as new for 60 days. A rule keeps its place: one that was switched off stays off, and accepted findings stay accepted.

Every release is signed, and Toner uses only one signed with a key it carries, never an older one than it had. A rule can only answer: it
has no access to files, the network or anything else on the computer, and one that fails or takes too long shows N/A while the others go on.
Nothing about your devices is sent anywhere.

### OpenSSL

Tools > Crypto works without installing anything. *Create* makes a private key (RSA 2048/3072/4096, ECDSA P-256/P-384,
Ed25519), a CSR with alternative names, or a self-signed or CA certificate. *Read* describes any certificate, request, key, DER
file or .pfx, says whether a key belongs to a certificate, and can fetch what a server presents. *Convert* goes between PEM, DER and
.pfx and adds or removes a passphrase. *Hash and random* does digests, base64 and random bytes. *openssl.exe* runs the real
program if the computer has one (Git for Windows includes it, and **Install...** gets it otherwise). Toner stores none of the keys or results.

### SSH keys

Tools > Crypto > SSH Keys makes key pairs without installing anything: Ed25519 (recommended), RSA 2048/3072/4096 or ECDSA
256/384/521, with a comment and an optional passphrase. *Save key pair* writes the private key (readable only by you) and the .pub
beside it in OpenSSH's own format, and *Save for PuTTY* writes a .ppk for PuTTY and WinSCP. *Read a key* shows the type, size,
fingerprint and public-key line of any private key, .ppk or public key, and changes or removes a private key's passphrase. *Put on
a device* adds the public key to a Linux or other Unix-like device's ~/.ssh/authorized_keys over SSH, like ssh-copy-id, using the
device's saved login, jump host and proxy. Toner stores none of the keys.

Toner saves each device's SSH host key the first time it connects and refuses a device whose key has changed, so a device that
answers on another device's address can't collect Toner's passwords. Settings > Security lists the saved keys. Choose **Reject
unknown hosts** to only accept devices whose key was saved from the console first.

### File servers (TFTP, SFTP / SCP and FTP)

Each serves one folder you choose, nothing outside it, and is off until you start it. Read-only until you tick "Allow uploads";
replacing or deleting needs a second tick; you can limit them to named devices; they stop after a time you set. Every transfer is
listed, and starts, stops, uploads, deletions, refusals and logins go to the audit log. TFTP has no passwords by design, so name
the devices in "Allowed clients" whenever uploads are on. SFTP needs a user name and password (in the vault), has no
shell, shows its fingerprint and locks an address out for five minutes after five wrong passwords; the same server also answers
SCP (`copy scp://user:password@host/image.bin flash:`), for devices such as Cisco IOS and ASA that have an SCP client but no SFTP
client. FTP needs a user name and password too, sends them in clear text as FTP always does, serves both active and passive
mode (Cisco IOS uses active mode unless `ip ftp passive` is set) with a passive port range you choose, and is the fastest way to
get a large image onto a device. Whole drives and system folders are refused.

### Firmware Transfer (Cisco)

Tools > File transfer > **Firmware Transfer** puts a new software image on Cisco IOS, IOS XE (INSTALL or BUNDLE mode, standalone
or stacked), NX-OS and ASA devices, inside one organization (pick it in the sidebar first). It works in six steps:

1. **Devices**: tick the Cisco devices. Other vendors' devices are listed, greyed, with the reason.
2. **Image server**: where the images are. One of Toner's own file servers that is running (FTP, SFTP, SCP on the SFTP / SCP
   server, or TFTP) at the address the devices see, or another FTP, SFTP, SCP, TFTP, HTTP or HTTPS server, whose login can be
   remembered for the organization (the password in the vault). *Test and list files* lists the folder, and that list is what
   you pick from. TFTP, HTTP and HTTPS cannot list a folder: there you type the image file names, one per line, and *Check
   files* asks the server for each one and its size (a self-signed HTTPS certificate can be skipped for Toner's own check; the
   devices check it their own way). Each device pulls its image itself, so the server must be reachable from the devices, not
   only from this computer.
3. **Check devices**: Toner signs in to each device the way the checks do (its login and credential profile, jump host and
   proxy, the host key checked per Settings > Security), up to 8 at once, and reads the version, the install mode, the free
   space on every flash (every stack member's) and the boot statement, then checks from the device itself that the server
   answers: ping (through the VRF on NX-OS) and, on IOS and IOS XE, the port with the device's own telnet. Nothing is changed.
   A device that cannot take part is held back with the reason, for example IOS and ASA, which have no SFTP client.
4. **Clean up**: make room. IOS XE in INSTALL mode runs `install remove inactive`. Elsewhere each flash is listed with old
   images pre-ticked; the running image and the files in the boot statement cannot be ticked. One confirmation lists every file
   on every device before anything is deleted.
5. **Images**: choose the image for each device and paste its MD5 from Cisco's download page. Toner does not go on without a
   hash, and warns when an image will not fit on some member.
6. **Transfer**: 4 devices at once unless you change **Simultaneous Transfers** under the list (1 to 16), which you can do while devices copy. Each copies its image with a progress bar (a second session watches the file grow on
   flash), checks the MD5 against the one you typed (a mismatch stops that device; the others go on), and copies it to every
   stack member and checks it there. Then IOS XE in INSTALL mode runs `install add` only; IOS XE in BUNDLE mode and IOS get a new
   boot statement and `write memory`; NX-OS gets `boot nxos` and `copy running-config startup-config`; ASA has its old
   `boot system` line replaced and `write memory`. Each change is read back. If install add is refused because the configuration
   has unsaved changes, the Step shows a Verify button: it lists what a save would write, and on your approval saves the
   configuration and runs install add again. A device whose image is verified but whose install add fails counts as
   "failed staging".

**Toner never reloads, activates or commits anything**: do that in your maintenance window (`install activate` and
`install commit` on IOS XE in INSTALL mode; a reload elsewhere). Stop lets devices that are copying finish their copy and changes
nothing else on them. Passwords in copy URLs are masked on screen, in the audit log and in the session logs
(`firmware-<device>.log` in the SSH logs folder). Every deletion, `install remove inactive`, copy, `install add` and boot change
has its own audit line.

### SCP and xcopy

Tools > File transfer. **SCP** copies files and folders to or from a device over SSH using its saved login, jump host and proxy
(the device must allow it; Cisco IOS: `ip scp server enable` and a privilege-15 user). Names a device sends are checked so nothing
is written outside your folder, and Stop leaves no half-written files. **xcopy** runs Windows xcopy between this computer and a
network share, for example to move what the TFTP, SFTP and FTP servers received. Preview shows what would be copied, and overwriting
asks first.

### iperf3

Run, not bundled: **Install...** on the page gets it, or choose an `iperf3` program you already have. Test against
another iperf3 server (TCP or UDP, upload or download, several streams) or act as the server; it shows sent and received rates and
retransmits with a live graph.

## Automation (Ansible)

Ansible does not run on Windows, so Toner runs it somewhere that does and shows you the result. Choose where in **Settings > Ansible**:

- **This PC, through WSL.** Needs WSL with a Linux distribution that has Ansible (`wsl --install -d Ubuntu`, then
  `sudo apt install ansible` inside it). Toner never installs anything for you; **Test** says what is missing.
- **A Linux server, over SSH.** Use an Inventory device as the server (its address, SSH port, user and saved password), or type the
  address, user, key file and password (the password goes to the vault). Toner copies the playbook folder to a private
  temporary folder on the server, runs it and removes the folder.

**Playbooks** are ordinary `.yml` files in a folder you can change (default: a `ansible\playbooks` folder in Toner's data folder; point
it at a Git checkout if you like). **Tools > Playbook Editor** lists them, makes new ones from templates (ping, show commands on Cisco IOS,
restart a Windows service, install Windows updates, set NTP on Cisco IOS), highlights YAML, checks it as you type, and can run Ansible's own
`--syntax-check`.

**The inventory is made for you** from Toner's Inventory: every device with its address and connection settings for its kind
(network devices over `network_cli`, Windows over WinRM, Fortinet and Palo Alto through their APIs), plus groups for each vendor, folder
(`folder_Acme_Branch`), location and tag (`tag_core`). Add your own variables as custom fields named `ansible_...`. Passwords and tokens
are never in the inventory or any playbook: they go in a second file that exists only for the run and is deleted afterwards.

**Running.** Automation > Playbooks starts in **check mode** (`--check --diff`: shows what would change, changes nothing). Turn it off for
a real run, which asks first and names the playbook and the devices. You can add tags and variables (`ntp=10.0.0.1`), raise verbosity, and
stop a run. Every check and run is kept (newest 200 by default) under Automation > Run history, with its output and totals, and in the
audit log.

## Assistant

The Assistant is an AI agent inside Toner that answers questions about the organization you are looking at from Toner's own
data. Ask it on any section from the round button at the edge of the window (drag the button to the left or right edge and to any
height you like; Toner remembers where you put it): a panel slides out beside the page (the page gets narrower, nothing is
covered) with the conversation, the steps it takes as it takes them ("Reading core-sw1's history…"),
and a line under each answer with the tokens used and what they cost. **Send**, **Stop** and **New conversation** are the buttons;
Enter sends and Shift+Enter makes a new line. The **X** at the top of the panel closes it, and so does the round button; an answer
still being written carries on. While the Assistant is not connected the round button is hidden, and **Automation/AI > Assistant >
Open** opens a stored conversation. Switching organization switches to that organization's conversation.

**What it can see.** Only what Toner already holds, through a fixed set of read-only tools: the device list and each device's
details (with its software version as last read by the checks), the latest check results and each device's history, configuration backups (the masked copy only, never the unmasked one)
and what changed between two versions, the Firmware Transfer check results, the audit log, terminal session logs, and what is on
screen: the section and page, the organization, what is selected and the visible content on Inventory, Results, History, Configs,
Tools > Command Runner and Firmware Transfer, Sessions, and Automation/AI. Every password, key and community string in Toner's
vault is replaced by **** before anything leaves Toner, and what a device printed (session logs, command output, a terminal on screen)
is also searched for passwords, keys and communities the vault doesn't know, which become `<masked>`. No screenshot is ever taken. The Assistant cannot change anything on a
device, change settings or send anything; every tool call is written to the audit log ("assistant", "read core-sw1's history").

In **Global** it also reads the summary of each organization that the Overview lists (status, how many devices are down, failing or warned, the five
worst problems, the last run), and can find which organization a device is in by name or address. That is all it gets of an organization there:
to ask about its devices, pick it in the sidebar. With an organization picked, it hears nothing of any other.

**Show commands on devices.** Off by default. Tick **Let the Assistant run show commands on devices** under Settings > AI and the
Assistant may also send commands that only look (show, display, get, dir, ping, traceroute on network devices and firewalls;
Get-… and the other looking commands in PowerShell on Windows) to the devices the Command Runner can command, over the same stored
logins, jump hosts and proxies, when the stored results are too old or do not hold the answer. The Command Runner's read-only
block applies with no way past it, and a command that would write its output to a file (`| redirect`, `| append`, `| tee`,
`| save`, `>`) is refused too; a refused command is never sent and the Assistant is told why. At most ten commands go in one
login, each with 60 seconds to answer, and the output is masked like everything else. Every run is one audit line with the
commands in full ("ran on core-sw1: show interfaces; show logging | include Gi1/0/24"; "refused on core-sw1: reload (could change
the device)") and one session log of type ASSISTANT under Sessions > Session logs with each command and what the device answered.
While the box is unticked the Assistant is not offered the ability at all.

**Searching the internet.** On by default; untick **Let the Assistant search the internet** under Settings > AI to stop it. The
Assistant searches through the provider's own web search (Claude, OpenAI or Gemini; with Claude it can also read the pages it
finds) for public information: security advisories and CVEs ("are these switches affected by CVE-2026-0235"), release notes,
end-of-life dates, documentation. It is told never to put anything from your network in a search: no device, organization or
people's names, no addresses, serial numbers or configuration lines; product names, versions and advisory ids only. Toner cannot
stop a search the provider runs on its side, so a query that does name a device, an address or the organization is marked in the
panel and the audit log with "(named a device)". Every search is one audit line ("searched the web: CVE-2026-0235 Catalyst 9300")
and a step in the panel as it happens ("Searching the web for …"; Gemini reports its queries only with the answer, so there the
line reads "Searched the web for …" after it). Under the answer, **Sources** lists the pages it rests on as links, and the usage
line counts the searches. A search costs about USD 0.01 (Claude, OpenAI), 0.014 (Gemini 3 and newer, per query, after 5,000 free
a month) or 0.035 (Gemini 2.5, per answer that searched, after 1,500 free a day) on top of tokens; the free allowances are not
modelled, so the figure Toner shows can be above the bill. Some Gemini models refuse a request that carries both Toner's tools
and Google Search; Toner then asks again without search and the answer's note says **Search was not available with this model.**
While the box is unticked the search tools are not offered at all and the Assistant says so when a question needs the internet.

**Set it up** under **Settings > AI**: the **Provider** (Claude, OpenAI or Gemini, through each company's official library),
your **API key** (kept in Toner's vault, never in the settings or an exported settings file), the **Model** (the list fills from
the provider after **Test**; a sensible default is chosen for each provider), the **Depth** (**Quick / Normal / Thorough**: how hard
the model thinks before it answers; it maps to each provider's own setting for that), the **Monthly spend limit (USD)**, 20 by
default, **Let the Assistant run show commands on devices** and **Let the Assistant search the internet** (see above). **Test** says **Connected: Claude Opus 5.5.** or why not (**Not connected: the API key was refused.** / **Not connected: no
answer from api.openai.com.**). When Toner starts it runs the same test in the background; the line along the bottom of the window
says **Assistant: connected** or **Assistant: not connected**, and the round button is only there while it is connected. One key
serves the whole installation; conversations and their cost are kept per organization, in that organization's own file.

**Cost.** Each answer's tokens in and out, and its web searches, are recorded with the price of the model that served it (a small
table in Toner, updated with each release; a model Toner has no price for is counted as 0 and the panel says so). The limit is the installation's total
over every organization for the calendar month: when it is reached nothing more is sent and the panel says **This organization's
monthly spend limit (USD 20) is reached. Raise it under Settings > AI.** The **Automation/AI > Assistant** page shows this
organization's month (conversations, tokens, cost), **USD 14.90 of 20 across all organizations**, what the Assistant can see, and
the conversation list; in Global it shows every organization's month side by side and the total.

## The audit log

Settings > Audit log lists what was changed in Toner, by whom and when. Entries are kept for a year.

- **Every entry is sealed to the one before it** (a SHA-256 chain), so an entry can't be changed or removed without breaking the seals
  after it. **Check for changes** goes through them all and says where the first break is. Entries from before this version were
  sealed as they were when Toner was updated.
- **Send to syslog...** (admins, with Global picked) also sends every entry of every organization, with its seal, to a syslog server
  over UDP, TCP or TLS (the certificate is always checked). This is what proves the log: someone who can write Toner's database and
  knows how it works could seal a changed list again, but not the copy on another machine. Entries wait while the server is away.
- An entry that could not be written (a full disk) is counted, and the next one says how many are missing.

## Without the window

    python cli.py run --group "Tag: core" --json --fail-on warn     checks; exit code 1 if anything is WARN or worse
    python cli.py backup                                            back up configurations
    python cli.py status --org ACME --org "Bolt Logistics"          the latest stored results of these organizations
    python cli.py service --metrics-port 9108                       keep running scheduled checks, backups and alerts
    python cli.py metrics --port 9108                               Prometheus /metrics from the stored results

`run`, `backup` and `status` cover every organization that is not archived, or those named with `--org` (the name or the code, as often as
needed; `Global` is one too). As many are checked or backed up at once as Settings > Checks > Schedule says, and the results come in the order of the
organizations, each device with its organization behind its name. One that can't be done is named on stderr, makes the exit code 1 and stops no other. An
unknown name is exit code 2.

The metrics page covers every device too. Toner keeps each organization's part and makes it again only after something in that organization has
changed, so reading it often costs little.

`service` uses the schedules from Settings > Checks > Schedule and Config backups, so it can run from Task Scheduler or any service
wrapper. **Settings > General > Keep running in the system tray** does the same while the window is closed. The installed program
does it without Python: `Toner.exe cli service`, `Toner.exe cli run --json` (output goes to the console, or to `toner-service.log`
in the data folder when there is none). The service also runs the agent receiver when it is on, runs the scheduled scan, makes the scheduled reports
and watches the agent certificate. It uses the data folder of the account it runs as.

While sign-in is set up, `service` is refused and exits with code 3. The other commands ask for a username and password at the
terminal (or take `--user`). Run from Task Scheduler with no terminal, they print **Sign in needs a terminal.** and exit with code 3.
On Windows, run commands with TonerCli.exe.

## Charts

Toner's charts are drawn by [Apache ECharts](https://echarts.apache.org/) on a web page inside the window (Qt WebEngine), in the
theme's colours, with the same status colours as every pill and dot. Nothing is fetched from the internet: the library ships with
Toner (`assets/echarts.min.js`). Hover a chart for the values; right-click is Toner's own.

- **Overview**: **Health**, the devices by status as a ring (click a slice to open those results), and **Last runs**, the latest
  twelve runs as stacked OK / WARN / FAIL / ERROR bars.
- **History**: beside the pyqtgraph chart of a device's checks over time, **Across devices** (every device's value of one check in
  the chosen run, worst first, coloured by status) and **Failures** (when FAIL and ERROR rows happen, weekday by hour, and the
  devices with most, over the trend period).
- **Scanning**: **Advisories by vendor** (stacked by status; click a vendor to search for it) and **CVSS scores** (how many
  advisories at each level), over the list; the **Charts** button hides them.
- **A device's window**: dials for its latest readings that have limits (CPU, memory, disk, temperature, utilisation...) on the
  Overview tab, and a **Trends** tab drawing the checks chosen on the History tab as areas over time with the limits as dashed lines.

A copy built without Qt WebEngine shows a short note where a chart would be; the rest of the page is unchanged.

## Updates and About

Each release includes `SHA256SUMS.txt` with the SHA-256 of every file.

**Check for updates** looks at the newest GitHub release (daily if "Check for updates automatically" is ticked, or when you press the
button). A newer version puts a dot next to About with its release notes and **Download and install**, **View release** and **Skip
this version**. The installer comes from GitHub over HTTPS only, its SHA-256 is compared with the one GitHub published, and only
then is it run (a mismatch, or a release with no checksum, is never run). The release must also be signed with the key Toner carries
(`KEYS` in `core/updates.py`): the checksum comes from the release page, the signing key doesn't, so someone who can change a
release still can't have it installed. Your inventory, history and saved passwords are kept.
**Install updates automatically** installs a verified update when you close Toner. Copies run from source or unzipped can check but
not install.

**Earlier versions.** The installers of the 3 newest versions stay in the `updates` folder of Toner's data (older ones are deleted
when an update starts and when Toner starts), and About > **Earlier versions** has a **Revert to** button for each one older than
the running version. The installer is checked again first: against the checksum recorded when it was downloaded or, for one
downloaded before 1.5.12, against the one its GitHub release publishes (if GitHub cannot be reached, it is not run). Toner then
closes, installs that version over the same copy (a portable copy stays portable) and opens again. The version you left is
skipped, so automatic updating does not put it straight back; newer versions are still offered.

Toner's web requests (updates, notifications, status pages, vendor APIs that check certificates) trust the public certificate
authorities Toner carries **and** the ones in the Windows certificate store. So on a network that inspects HTTPS (a firewall with
SSL inspection, or antivirus that scans HTTPS), Toner works once the inspecting certificate is trusted by Windows, as a browser
does. A certificate error during an update says so and points to the release page.

## Build and test

    python tests/run_all.py            every test file, one line each
    python tests/test_custom.py        a single file

The tests use fakes (simulated devices and APIs, a local SNMP agent, local TLS and SSH servers) and a throw-away database, so they
never touch your inventory or credentials.

    powershell -File packaging\build.ps1

builds the program folder with PyInstaller, then `build\installer\Toner-Setup-<version>.exe` with
[Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`). The installer needs no administrator
rights and leaves your data and saved passwords alone on uninstall or upgrade. `Toner.exe --minimized` starts in the tray.
To publish: raise `VERSION` in `core\version.py`, build, then create a GitHub release tagged `v<version>` with
`Toner-Setup-<version>.exe` attached (GitHub adds the checksum), or push the tag and let the Release workflow do all of it.

**Signing releases.** `python packaging/sign_release.py new <file>` makes the key, once, somewhere outside the repository. Put the
file's text into the secret `TONER_UPDATE_KEY` of the `release` environment on GitHub (Settings > Environments; make yourself a
required reviewer, so nothing is signed without you, and allow the tags `v*` only), keep the file offline, and add the public key it prints to `KEYS` in
`core/updates.py`. The Release workflow then signs the installer and the AppImage, and stops if it can't. From the first release
that carries the key, Toner installs signed releases only, so one published by hand needs its `.sig` file too:
`python packaging/sign_release.py sign <installer>` with the key in `TONER_UPDATE_KEY`.
