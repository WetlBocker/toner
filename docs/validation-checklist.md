# Checking Toner against your own equipment

Toner's tests run against sample output and local stand-ins, not real network gear, a real domain or a real WinRM server. This
checklist is a quick way to confirm each part works on **your** equipment before you rely on it. Run it on a few devices of each
kind; it takes about ten minutes per kind.

Nothing here changes a device: Toner only reads. Where a step asks you to change something (stop a service, add a test
administrator), do it on a lab machine.

## Any device

1. Inventory > Add the device (or Tools > Find Devices). Open it and press **Test connection**. Expect "Connected ... N check results".
2. Overview > **Run checks**. Open the device in Results. Every check should be OK, WARN or FAIL with a sensible value. **ERROR** with
   "unexpected output" means a parser did not recognise something: open Settings > Data and logs, and send the saved raw output
   (it is kept in the diagnostics list and masked) so the parser can be fixed from a real sample.
3. Compare three numbers with the device's own display: CPU, memory, uptime. They should agree to within a few percent.
4. History: run the checks twice, ten minutes apart. The chart should show two points for each numeric check.
5. Make one check fail on purpose (unplug a link, lower a threshold in Settings > Thresholds below the current value). Confirm the
   status changes, the Overview shows it, and a notification arrives on a test channel.

## Network devices (SSH or API)

| Vendor | Confirm |
|---|---|
| Cisco IOS / IOS XE / NX-OS / ASA | CPU, memory, uptime; interface list and error counters; BGP and OSPF neighbour counts match `show ip bgp summary` / `show ip ospf neighbor` |
| Juniper | chassis alarms match `show chassis alarms`; routing-engine CPU and memory |
| Arista | temperature and CPU; BGP and OSPF |
| HPE Aruba (AOS-CX, AOS-S) | CPU, memory, uptime, interface up/down count |
| MikroTik | resource figures match `/system resource print`; RouterOS version |
| Fortinet | CPU, memory, firmware, WAN link states, HA members, IPsec tunnels against the GUI; Edit device > Access > **Create API token on the firewall** adds a REST API administrator `toner` with `super_admin_readonly` (or `toner_readonly`, which it makes when the firewall doesn't take that), and the checks work with its key (try it with VDOMs on too); a second try asks whether to replace the `toner` that is there, and Cancel changes nothing |
| Palo Alto | sessions used against the maximum, HA state, uptime |
| Meraki, UniFi | device status counts agree with the dashboard; firmware update flags |
| Anything else | Generic SNMP: reachability, storage, interface table; try v2c then v3 |

Also check the VLANs on **Tools > Topology**: for each vendor, click a trunk and an access link and compare the card with the device (`show interfaces switchport` on Cisco and Arista, `show vlans` or
`show ethernet-switching interface` on Juniper, the VLAN page of HPE Aruba, the port's profile in UniFi, a guest's tag in Proxmox, a port group in vCenter). Change the native VLAN of one end of a test trunk and discover again: the
link should get an exclamation mark.

Tick **Virtual machines** and **Wi-Fi clients** there too. For a Proxmox node and a vCenter host, compare the tile's card with the host's own list: names, VLANs, which are off. For Wi-Fi, do each kind you have (UniFi, FortiGate,
Meraki, Mist, Cisco Catalyst 9800 over SSH and over SNMP, an older Cisco controller, Aruba Instant, an Aruba controller, Ruckus ZoneDirector, MikroTik with its own radios and with CAPsMAN): pick an access point and compare how many
are on each Wi-Fi name, and one client's address and VLAN, with the controller's own client page. The access point should be the tile that the switch already announced, not a second one. None of these were tried on real equipment yet.

With an **OPNsense** firewall: its networks, VLANs and VPNs on the Layer 3 map against Interfaces > Overview, its routes against System > Routes > Status, and, with Devices by MAC address ticked, a few names against its DHCP leases. With
os-lldpd installed its cables are on the Layer 2 map too.

Read the **Addresses** lines under Checks on the same page: each has to be a real mistake. One that is not (a cluster, a pair that shares an address in a way of its own, a device with several networks) is worth a report. Then save a
**Copy that is safe to share** of both maps and the Links table, and look for your public addresses and domain names in them.
Fold a folder with **Folded**, and compare the tile's lines with the cables that leave those devices. Add a link with **By hand**, discover again, and see that it is still there; one that you add where a cable is already on the map has to become
part of that cable, not a second line.

Also check **Configs**: back up the device, change one line, back up again. Toner should show a diff of exactly that line.

## Windows computers

Do each way you plan to use.

**Agent**

1. Settings > Agents: turn on the receiver and sign-up, save, **Download agent package**.
2. On a test PC, unzip and run **Install-TonerAgent.cmd**. Allow the administrator prompt. The PC appears in Inventory within a minute.
3. In Task Scheduler there is a task named **Toner Agent** (SYSTEM, every N minutes). `C:\ProgramData\Toner Agent` is readable only by
   SYSTEM and Administrators.
4. Disconnect the PC from the network for longer than the "agent silent" limits (Settings > Thresholds). Results show the late then silent states.
5. Install a build with a higher version in `core/version.py` (the agent's version is Toner's), or wait for a release: the agent should update itself on its next report.
6. Settings > Agents > **Revoke**: the agent is turned away. **Uninstall-TonerAgent.cmd** removes the task and folder.

**WinRM**

1. On the server: `Enable-PSRemoting -Force`, allow TCP 5985 (or 5986 for HTTPS). Use an account in *Remote Management Users* and *Event Log Readers*.
2. Domain: leave the user name empty to sign in as the account Toner runs as, or give `DOMAIN\user`. Not in a domain: `.\user` with a
   password (and, for a local administrator account other than the built-in one, `LocalAccountTokenFilterPolicy`).
3. Press **Test connection**. A refused or rejected sign-in gives a plain-language reason; note it if it does not.

**Both**

- CPU, memory and per-disk figures agree with Task Manager. Stopped automatic services are the ones you expect (Services.msc).
- Add a service name under *Services to require*, stop that service on the test machine: the check goes FAIL.
- **Changes** reports a newly installed program, a user added to Administrators, and a newly listening port (on the check after the first one).
- Event errors match Event Viewer (System and Application, Critical and Error, last 24 hours).
- A certificate in *Local Machine > Personal* that expires within 90 days is listed.

## Scanning

- Scanning > **Scan** on a computer that has never scanned: Settings > Scanning then shows the day the CVE database was built. (The tests use a small stand-in.)
- Pick one CVE from a device's list and open its page: the device's version should be among the affected ones, and the "Fixed in" release among the fixed ones.
- An HPE switch, one with AOS-CX and one with AOS-S: the rows are for the software the switch runs, and "Fixed in" is a release newer than its own.
- With a Cisco API account saved, a Cisco device's rows are Cisco's own advisories (`cisco-sa-...`); without one they are CVEs.

## Look (on Windows itself; the tests draw without a screen)

- Settings > Appearance > Theme on System, then switch Windows between light and dark while Toner is open: Toner follows. Choose Dark, then System again: still Windows' own.
- Pick another accent colour in Windows: Toner's buttons take it within a minute.
- Windows 11: the title bar of the main window and of a dialog has the page's colour, in light and dark.
- Press Tab through a page: every button shows a ring; click one with the mouse: none stays.

## Notifications, updates, installer

- Settings > Notifications: send a test to each channel you use.
- About > Check for updates, from an older installed version, installs the newest release and reopens Toner. (Not covered by automated tests.)
- Install on a clean Windows PC; run once; uninstall. Data stays in `%APPDATA%\NetCheck` unless you delete it.
- Portable: copy the folder to a USB drive, run on another PC, then **Settings > Data and logs > Export / Import saved passwords** to carry the passwords.

If anything above does not behave, note the device, the vendor/OS version and the check name, and (for parser problems) the saved raw output.
