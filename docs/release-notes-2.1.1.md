# Toner 2.1.1

Hardening rules that update on their own, signed updates, findings you can accept for a time, an audit log that shows tampering, and
passwords hidden in more places. If you are updating from 1.14.1 or earlier, read the
[2.0.0 notes](https://github.com/WetlBocker/toner/releases/tag/v2.0.0) first: that upgrade can't be undone.

## After you update

- **Toner looks for new hardening rules once a day**, before a scan. They come from
  [toner-rule-pack](https://github.com/WetlBocker/toner-rule-pack) on GitHub, and nothing about your devices is sent. To change that,
  see Settings > Scanning > **Look for newer ones**.
- **A scan can find more than the one before it.** New rules are switched on when they arrive. This version brings three: SSH with
  every cipher allowed on Palo Alto, and REST API over HTTP and VPN with weak algorithms on Juniper. Rules you switched off stay off.
- **From this version on, Toner installs signed updates only.** You don't have to do anything. A release that isn't signed with
  Toner's key is refused before it is downloaded.
- **Stored backups are masked again** at the next sign-in, because Toner now knows more kinds of passwords and keys.

## Hardening rules

- **Settings > Scanning has a row per vendor** that opens to its rules, with a search box and a menu for the rules that are switched
  off, FAIL, WARN or new. A tick switches a whole vendor on or off.
- **Choose a rule** to see why it is there, how to fix what it finds, and the vendor's own page about it.
- **Rules update apart from Toner.** The page shows the version in use, with **Update now**. New rules are marked for 60 days.
  Toner uses only rules signed with its key, and always brings a copy, so scans work without the internet too.
- **Accept a finding for a time.** On the Scanning page, right-click a finding > **Accept this finding...**, with a reason and a last
  day within a year. It then doesn't count against the device, and reports list it apart. It comes back when the day has passed, when
  it gets worse, or when a scan finds something else. CVEs can't be accepted.

## Security

- **The audit log shows tampering.** Each entry is sealed to the one before it, and Settings > Audit log > **Check for changes** says
  whether one was changed or removed. Older entries are sealed as they are when you update.
- **Send the audit log to a syslog server** over UDP, TCP or TLS: Settings > Audit log > **Send to syslog...**, with Global picked.
- **Passwords are hidden in more places.** Many more kinds of passwords, keys, tokens and SNMP names are masked in backups. Command
  output, session logs and terminal text are masked the same way before the Assistant reads them. It works by patterns, so a form it
  hasn't seen can still get through.

## Fixes

- **Switching off a single hardening rule** in Settings didn't offer to save the change. It does now.

## Not yet run against real devices

The new rules and the masking were tested with sample configurations. If something reads wrong on yours, please open an issue with the
device's output, without its passwords.

**Full changelog:** https://github.com/WetlBocker/toner/compare/v2.1.0...v2.1.1
