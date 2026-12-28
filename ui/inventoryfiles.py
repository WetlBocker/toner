"""Inventory > More: bringing devices and sessions in from files, and writing the device list to one."""
from core.sqldb import sqlite3
from PySide6.QtWidgets import QFileDialog, QMessageBox
from core import audit, db, importer, sessionimport, sessions
from ui import viewonly
from ui.toast import toast


class InventoryFiles:
    """Import and export, for the Inventory section (InventoryTab)."""

    def export_file(self):
        """Write the inventory (or just the selected devices) to a file. Passwords and keys are never included."""
        devs = self.selected_devices() or self._visible(db.list_devices())
        path, _ = QFileDialog.getSaveFileName(self, "Export devices", "devices.csv",
                                              "CSV (*.csv);;JSON (*.json);;YAML (*.yaml)")
        if not path:
            return
        try:
            importer.write_rows(importer.export_rows(devs), path)
        except (ValueError, OSError) as e:
            QMessageBox.warning(self, "Export failed", str(e))
            return
        audit.log("inventory exported", f"{len(devs)} device(s) to {path}")
        QMessageBox.information(self, "Export", f"Wrote {len(devs)} device(s) to:\n{path}\n\nPasswords, tokens and "
                                "SNMP communities are not included.")

    def import_file(self):
        if viewonly.refused(self):
            return
        both = "Device lists and sessions (*.yaml *.yml *.json *.csv " + " ".join("*" + e for e in sessionimport.EXTENSIONS) + ")"
        path, _ = QFileDialog.getOpenFileName(self, "Import devices", "", f"{both};;{importer.FILE_FILTER};;{sessionimport.SESSION_FILTER}")
        if not path:
            return
        if sessionimport.is_session_file(path):               # MobaXterm, PuTTY or SecureCRT: these become sessions
            try:
                found = sessionimport.load(path)
            except Exception as e:
                QMessageBox.warning(self, "Import failed", f"Could not read the file:\n{e}")
                return
            self.import_sessions(found)
            return
        try:
            rows = importer.load_rows(path)
        except Exception as e:                       # unreadable file, bad syntax, wrong shape
            QMessageBox.warning(self, "Import failed", f"Could not read the file:\n{e}")
            return
        from ui import orgassign
        added, dupes, bad, ready = 0, [], [], []
        for i, raw in enumerate(rows, start=1):
            label = importer.label(raw, i)
            try:
                dev, secret = importer.normalize(raw)
            except ValueError as e:
                bad.append(f"{label}: {e}")
                continue
            folder = [p for p in (dev.pop("folder", "") or "").replace("\\", "/").split("/") if p.strip()]
            ssh_pw = dev.pop("ssh_password", "")
            ready.append((label, dev, (secret, ssh_pw), folder))
        made = []
        picks = orgassign.choose([(dev["name"], folder, "Device") for _l, dev, _s, folder in ready], self, made)   # Global: whose each one is
        if picks is None:
            return
        if made:
            self.orgs_created.emit()
        existing, went, names = {}, {}, {}                    # went: {organization: devices}, for the message that offers to open it
        for (label, dev, (secret, ssh_pw), folder), org in zip(ready, picks):
            with db.within(org):                              # an import only adds to the organization it goes to
                here = db.target()
                if here not in existing:
                    existing[here] = {d["name"].lower() for d in db.list_devices()}
                if dev["name"].lower() in existing[here]:
                    dupes.append(dev["name"])
                    continue
                try:
                    community = importer.finalize(dev)        # its profile and jump host are looked up where it goes
                    dev["folder_id"] = db.ensure_folder_path("/".join(orgassign.strip_top(folder, org)))
                    db.save_device({**dev, "org": here})
                except sqlite3.IntegrityError:
                    dupes.append(dev["name"])
                    continue
                except ValueError as e:
                    bad.append(f"{label}: {e}")
                    continue
                existing[here].add(dev["name"].lower())
                if secret:
                    db.set_secret(db.secret_name(dev["name"]), secret)
                if ssh_pw:
                    db.set_secret(db.secret_name(dev["name"], "ssh"), ssh_pw)
                if community:
                    db.set_secret(db.secret_name(dev["name"], "snmp"), community)
            added += 1
            went[here], names[here] = went.get(here, 0) + 1, dev["name"]
        self.refresh()
        self.changed.emit()
        lines = [f"Imported {added} of {len(rows)} device(s)."]
        if dupes:
            lines.append(f"\nAlready in the inventory (skipped): {', '.join(dupes)}")
        if bad:
            lines.append(f"\nSkipped, with reasons ({len(bad)}):")
            lines += [f"  \u2022 {b}" for b in bad[:12]] + ([f"  ...and {len(bad) - 12} more"] if len(bad) > 12 else [])
        QMessageBox.information(self, "Import", "\n".join(lines))
        self.went_to(went, names)
        if made:
            toast(self, orgassign.created_text(made))

    def import_putty_here(self):
        if viewonly.refused(self):
            return
        found = sessionimport.putty_here()
        if not found.items and not found.skipped:
            QMessageBox.information(self, "Import", "No PuTTY sessions were found on this computer.")
            return
        self.import_sessions(found)

    @staticmethod
    def sessions_summary(found):
        """'Found 1,661 sessions in 211 folders: 1,473 SSH, ... 45 browser sessions are skipped (Toner has no web sessions).'"""
        counts = found.counts()
        total = len(found.items) + sum(found.skipped.values())
        kinds = ", ".join(f"{counts[k]:,} {label}" for k, label in (("ssh", "SSH"), ("rdp", "Remote Desktop"), ("vnc", "VNC"),
                                                                   ("telnet", "Telnet"), ("serial", "Serial")) if counts.get(k))
        text = f"Found {total:,} sessions in {len(found.folders()):,} folders: {kinds or 'none Toner can open'}."
        for kind, n in found.skipped.most_common():
            word = sessionimport.SKIPPED_NAMES.get(kind, kind)
            why = "Toner has no web sessions" if kind == "browser" else f"Toner has no {word} sessions"
            text += f" {n:,} {word} sessions are skipped ({why})."
        return text

    def import_sessions(self, found):
        if not found.items:
            QMessageBox.information(self, "Import", self.sessions_summary(found))
            return
        ask = self.sessions_summary(found) + " They go to Sessions, in the same folders. Import them?"
        if QMessageBox.question(self, "Import sessions", ask) != QMessageBox.StandardButton.Yes:
            return
        passwords = {}
        if found.source == "MobaXterm":
            box = QMessageBox(QMessageBox.Icon.Question, "Import sessions",
                              'Also import passwords from a MobaXterm "Stored Passwords" export? They are kept in Toner\'s vault, '
                              "never in its database. Delete the exported file afterwards: it holds them in plain text.",
                              parent=self)
            choose = box.addButton("Choose file...", QMessageBox.ButtonRole.AcceptRole)
            box.addButton("Not now", QMessageBox.ButtonRole.RejectRole)
            box.exec()
            if box.clickedButton() is choose:
                pw_path, _ = QFileDialog.getOpenFileName(self, "MobaXterm stored passwords", "", "Text files (*.txt);;All files (*)")
                if pw_path:
                    try:
                        passwords = sessionimport.mobaxterm_passwords(sessionimport.read_text(pw_path))
                    except OSError as e:
                        QMessageBox.warning(self, "Import failed", f"Could not read the file:\n{e}")
                        return
        from ui import orgassign
        made = []
        picks = orgassign.choose([(i["name"] or i["host"], list(i["folder"]), sessions.NAMES.get(i["kind"], i["kind"])) for i in found.items], self, made)
        if picks is None:
            return
        if made:
            self.orgs_created.emit()
        by_org = {}
        for item, org in zip(found.items, picks):
            by_org.setdefault(org, []).append({**item, "folder": orgassign.strip_top(list(item["folder"]), org)})
        as_devices = sessionimport.device_items(found)        # SSH, Telnet and Remote Desktop can be monitored devices too
        answer, chosen = None, None
        if as_devices:
            from ui import vendorassign
            rows = [{**item, "org": picks[i], "folder": orgassign.strip_top(list(item["folder"]), picks[i])} for i, item in as_devices]
            answer, chosen = vendorassign.choose(rows, {n: sessionimport.device_password(row, passwords) for n, row in enumerate(rows)}, self)
            if answer is None:
                return
        r = {"added": 0, "existing": 0, "folders": 0, "passwords": 0, "bad": []}
        went, noun = {}, "session"
        new_ids = {}                                          # organization -> the ids of the sessions added there
        for org, items in by_org.items():                     # each organization gets only its own sessions
            with db.within(org):
                part = sessionimport.save(sessionimport.Found(found.source, items), passwords)
            for k in ("added", "existing", "folders", "passwords"):
                r[k] += part[k]
            r["bad"] += part["bad"]
            new_ids[org] = part["ids"]
            went[org] = part["added"]
        text = f"Imported {r['added']:,} sessions into Sessions ({r['folders']:,} folders created, {r['existing']:,} already there skipped)."
        if passwords:
            text += f" Passwords added for {r['passwords']:,} SSH sessions."
        lines = [text]
        if answer == "devices":
            d = {"added": 0, "existing": 0, "no_vendor": 0}
            by_org_dev, went, noun = {}, {}, "device"
            for (i, item), (vendor, platform) in zip(as_devices, chosen):
                by_org_dev.setdefault(picks[i], []).append({**item, "folder": orgassign.strip_top(list(item["folder"]), picks[i]),
                                                           "vendor": vendor, "platform": platform})
            for org, items in by_org_dev.items():
                with db.within(org):
                    part = sessionimport.add_devices(items, passwords)
                for k in d:
                    d[k] += part[k]
                went[org] = part["added"]
                r["bad"] += part["bad"]
            audit.log("devices imported", f"{found.source}: {d['added']} added, {d['no_vendor']} without a vendor")
            lines.append(f"Added {d['added']:,} devices to the device list ({d['existing']:,} were already there, "
                         f"{d['no_vendor']:,} without a vendor).")
            self.refresh()
            self.changed.emit()
        link = {"linked": 0, "unlinked": []}                   # after the devices, so one made from an entry counts too
        for org, ids in new_ids.items():
            with db.within(org):
                part = sessionimport.link_devices(ids)
            link["linked"] += part["linked"]
            link["unlinked"] += part["unlinked"]
        audit.log("sessions imported", f"{found.source}: {r['added']} added, {r['passwords']} passwords, {link['linked']} linked to devices")
        self.sessions_imported.emit()
        if r["added"]:
            lines.append(f"Linked {link['linked']:,} sessions to inventory devices with the same name." if link["linked"]
                         else "No new session had the same name as an inventory device, so none were linked.")
        if link["unlinked"]:
            lines.append(f"\nNot linked to a device ({len(link['unlinked'])}):")
            lines += [f"  \u2022 {b}" for b in link["unlinked"][:12]] + ([f"  ...and {len(link['unlinked']) - 12} more"] if len(link["unlinked"]) > 12 else [])
        if r["bad"]:
            lines.append(f"\nSkipped, with reasons ({len(r['bad'])}):")
            lines += [f"  \u2022 {b}" for b in r["bad"][:12]] + ([f"  ...and {len(r['bad']) - 12} more"] if len(r["bad"]) > 12 else [])
        QMessageBox.information(self, "Import", "\n".join(lines))
        self.went_to(went, noun=noun)
        if made:
            toast(self, orgassign.created_text(made))
