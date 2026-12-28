"""The line along the bottom of the window: what Toner is doing and what it will do next, without visiting each section.

Last run (or the progress of the one going now), the next scheduled run and backup, the agent receiver, and whether notifications go
out. Each part opens the place where it is set."""
import threading
import time
from datetime import datetime

from PySide6.QtCore import QTimer, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QHBoxLayout, QLabel, QWidget

from core import agents, db, display, notify, perms, proxy, tunnel
from core import assistant as AI
from ui import status as st
from ui import theme

GAP = 10                                                 # px between the strip's parts, beside the layout's own spacing (not dots)


class Part(QLabel):
    """A piece of the strip that opens its section or settings page when clicked."""
    clicked = Signal()

    def __init__(self, text=""):
        super().__init__(text)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setTextFormat(Qt.TextFormat.RichText)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()


class StatusStrip(QWidget):
    navigate = Signal(str, str)                 # (section, settings page or "")
    probed = Signal(object)                     # (proxy "host:port", answers, message), from the thread that asked it
    tunnel_done = Signal(str)                   # the sign-in to an SSH tunnel ended: "" or why it did not work

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.setObjectName("statusStrip")
        self.probe_state, self._probing = None, False
        self.opening, self.tunnel_error = False, ""
        self.proxy = Part()
        self.vault = Part()                             # where passwords are kept, and whether the password manager answers
        self.probed.connect(self._on_probe)
        self.tunnel_done.connect(self._on_tunnel_done)
        self.run, self.schedule, self.backups, self.receiver, self.notify = Part(), Part(), Part(), Part(), Part()
        self.ai, self.ai_dot = Part(), QWidget()                       # the Assistant's connection (Settings > AI), and the space before it;
        self.ai_dot.setFixedWidth(GAP)                                   # both hidden while there is no key
        from ui.panels import ShimmerBar
        self.live = QLabel("●")                                # a dot that blinks while checks run
        self.live.setProperty("muted", True)
        self.live.hide()
        self.progress = ShimmerBar()
        self.progress.setMaximumWidth(160)
        self.progress.setMaximumHeight(12)
        self.progress.setTextVisible(False)
        self.progress.hide()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 3, 14, 4)
        lay.setSpacing(8)
        lay.addWidget(self.live)
        lay.addWidget(self.run)
        lay.addWidget(self.progress)
        lay.addStretch()
        for i, w in enumerate((self.proxy, self.vault, self.schedule, self.backups, self.receiver, self.notify)):
            if i:
                lay.addSpacing(GAP)                                      # space between the parts, not dots
            lay.addWidget(w)
        lay.addWidget(self.ai_dot)
        lay.addWidget(self.ai)
        self.ai.clicked.connect(lambda: self.navigate.emit("Settings", "AI"))
        self.show_ai()
        self.proxy.clicked.connect(self._proxy_clicked)
        self.vault.clicked.connect(self._vault_clicked)
        self.run.clicked.connect(lambda: self.navigate.emit("Results", ""))
        self.schedule.clicked.connect(lambda: self.navigate.emit("Settings", "Checks/Schedule"))
        self.backups.clicked.connect(lambda: self.navigate.emit("Settings", "Config backups"))
        self.receiver.clicked.connect(lambda: self.navigate.emit("Settings", "Agents"))
        self.notify.clicked.connect(lambda: self.navigate.emit("Settings", "Notifications"))
        self.running = None                       # (done, total) while a run is going
        self.timer = QTimer(self)                 # "12 min ago" moves on, and schedules change
        self.timer.setInterval(30_000)
        self.timer.timeout.connect(self._tick)
        self.timer.start()
        self.vault_timer = QTimer(self)           # the password manager is synced in the background: follow it closely
        self.vault_timer.setInterval(2_000)
        self.vault_timer.timeout.connect(self.show_vault)
        self.vault_timer.start()
        self.restyle()

    def show_ai(self):
        """Assistant: connected / not connected, from the last check (startup, Test, Save); nothing while no key is stored."""
        s = AI.state()
        on = s.get("connected") if perms.allowed("ai") else None
        self.ai.setVisible(on is not None)
        self.ai_dot.setVisible(on is not None)
        if on is None:
            return
        self.ai.setText(AI.STRIP_ON if on else AI.STRIP_OFF)
        self.ai.setToolTip((s.get("text") or "") + chr(10) + "Settings > AI")

    def _tick(self):
        self.check_proxy()
        self.refresh()

    def restyle(self):
        t = theme.current() or {}
        self.setStyleSheet(f"QWidget#statusStrip {{ background: {t.get('surface', '#ffffff')}; border-top: 1px solid {t.get('border', '#dddddd')}; }}"
                           f"QWidget#statusStrip QLabel {{ color: {t.get('muted', '#666666')}; font-size: 8.5pt; background: transparent; }}")
        self.check_proxy()                         # also runs when Settings are saved, so a new proxy is looked at at once
        self.refresh()

    # ---------------------------------------------------------------- the proxy
    def check_proxy(self):
        """Ask the proxy chosen in Settings whether it answers, off the main thread. A proxy is not a standing connection (each
        check opens its own), so this is: does it answer now, and did the last real connection through it work."""
        cfg = proxy.global_config()
        if cfg is None or self._probing or tunnel.enabled():                # a tunnel is open or not: nothing to ask it
            return
        self._probing = True
        key = f"{cfg.host}:{cfg.port}"
        threading.Thread(target=lambda: self.probed.emit((key, *proxy.probe(cfg))), daemon=True).start()

    def _proxy_clicked(self):
        """An SSH tunnel that is down is signed in to from here (it may ask for a code); anything else opens its settings."""
        if not tunnel.enabled() or tunnel.is_open() or self.opening:
            self.navigate.emit("Settings", "Proxy")
            return
        self.connect_tunnel()

    def connect_tunnel(self):
        """Sign in to the SSH tunnel on a worker thread; the questions it asks appear as boxes on the window's thread."""
        if self.opening or tunnel.is_open() or not tunnel.enabled():
            return
        self.opening, self.tunnel_error = True, ""
        self.refresh()

        def work():
            err = ""
            try:
                tunnel.get()
            except OSError as e:
                err = str(e)
            self.tunnel_done.emit(err)
        threading.Thread(target=work, daemon=True).start()

    def _on_tunnel_done(self, err):
        self.opening, self.tunnel_error = False, err
        self.refresh()

    def _on_probe(self, result):
        self._probing = False
        self.probe_state = (*result, time.time())
        cfg = proxy.global_config()
        if cfg is not None and f"{cfg.host}:{cfg.port}" != result[0]:
            self.check_proxy()                    # the setting changed while it was asking
        self.refresh()

    def _proxy_part(self):
        """(text, tooltip) for the proxy indicator. With an SSH tunnel set up, it shows the tunnel: that is the connection that
        is really up or down, whatever proxy settings point at it."""
        dot = lambda word: f"<span style='color:{st.ink(word)}'>&#9679;</span>"
        if tunnel.enabled():
            s = tunnel.status()
            if self.opening:
                return "Proxy: signing in...", f"Signing in to {s['label']}. Answer the box, or approve the Duo push, if one comes."
            if s["open"]:
                return (f"{dot('OK')} Proxy connected",
                        f"{s['label']} is open; SOCKS5 is on 127.0.0.1:{s['port']}. Click to open Settings > Proxy.")
            why = f" The last try failed: {self.tunnel_error}." if self.tunnel_error else ""
            return f"{dot('FAIL')} Proxy disconnected", f"{s['label']} is not open.{why} Click to sign in."
        cfg = proxy.global_config()
        if cfg is None:
            how = db.get_setting("proxy").get("mode") if isinstance(db.get_setting("proxy"), dict) else "none"
            if how == "system" and proxy.system_text():
                return "Proxy: Windows settings", f"{proxy.system_text()}. Web connections follow the Windows proxy. Settings > Proxy"
            return "No proxy", "Connections go directly. Settings > Proxy"
        key = f"{cfg.host}:{cfg.port}"
        st_ =self.probe_state if self.probe_state and self.probe_state[0] == key else None
        if st_ is None:
            return "Proxy: checking...", f"Asking {cfg.label()} whether it answers"
        _k, answers, msg, at = st_
        if not answers:
            return f"{dot('FAIL')} Proxy disconnected", f"{msg}. Settings > Proxy"
        last = proxy.last_result(cfg)
        if last and not last[0] and last[1] > at - 1:
            return f"{dot('WARN')} Proxy connected, but refused the last connection", f"{cfg.label()} answers, but the last connection through it failed: {last[2]}"
        worked = f" The last connection through it worked {display.ago(datetime.fromtimestamp(last[1]).strftime('%Y-%m-%d %H:%M:%S'))}." if last and last[0] else ""
        return f"{dot('OK')} Proxy connected", f"{cfg.label()} answers. The sign-in is checked each time a connection is made.{worked} Settings > Proxy"

    # ---------------------------------------------------------------- where passwords are kept
    def _vault_part(self):
        """(text, tooltip): Toner's vault, or the password manager and whether the last round with it worked."""
        from core import extstore, extvault, passvault
        kind = extstore.active()
        if kind == "toner":
            return "Passwords: Toner's vault", "Passwords are kept in Toner's encrypted vault. Settings > Security"
        name = extvault.LABELS[kind]
        if not passvault.is_open():
            return f"{name}: connecting...", "Settings > Security"
        s = extstore.status()
        if not s.get("at") or s.get("kind") != kind:
            return f"{name}: connecting...", f"Connecting to {name}. Settings > Security"
        dot = lambda word: f"<span style='color:{st.ink(word)}'>&#9679;</span>"
        line = extstore.status_text(s)
        if not s.get("connected"):
            return f"{dot('FAIL')} {name} disconnected", f"{line} Click to try again."
        if s.get("problems"):
            return f"{dot('WARN')} {name} connected, but a collection is missing", f"{line} Settings > Security"
        n = s.get("waiting", 0)
        if n:
            return f"{dot('WARN')} {name} connected, {n} change{'s' if n != 1 else ''} waiting", f"{line} Settings > Security"
        return f"{dot('OK')} {name} connected", f"{line} Settings > Security"

    def show_vault(self):
        text, tip = self._vault_part()
        if self.vault.text() != text:
            self.vault.setText(text)
        self.vault.setToolTip(tip)

    def _vault_clicked(self):
        from core import extstore
        s = extstore.status()
        if extstore.active() != "toner" and s.get("at") and not s.get("connected"):
            extstore.kick()                       # try again now
        self.navigate.emit("Settings", "Security")

    # ---------------------------------------------------------------- the run going now
    def on_progress(self, done, total):
        self.running = (done, total) if done < total else None
        self.progress.setVisible(self.running is not None)
        self.live.setVisible(self.running is not None)
        self._blink()
        if self.running:
            self.progress.setMaximum(max(1, total))
            self.progress.setValue(done)
        self.refresh()

    def _blink(self):
        """The dot before "Checking devices" fades in and out while a run is going (still when motion is off)."""
        from ui import motion
        anim = getattr(self, "_blink_anim", None)
        if self.running and anim is None and motion.enabled():
            self._blink_anim = motion.animate(self, 1100, self._on_blink, loop=True, curve=motion.QEasingCurve.Type.InOutSine)
        elif not self.running and anim is not None:
            anim.stop()
            self._blink_anim = None
            self.live.setStyleSheet("")

    def _on_blink(self, v):
        t = theme.current() or {}
        c = QColor(t.get("accent", "#2563eb"))
        c.setAlphaF(0.35 + 0.65 * (1 - abs(2 * v - 1)))
        self.live.setStyleSheet(f"color: rgba({c.red()},{c.green()},{c.blue()},{c.alpha()});")

    # ---------------------------------------------------------------- everything else
    @staticmethod
    def _counts(run):
        total = sum(int(run.get(k) or 0) for k in ("ok", "warn", "fail", "error"))
        bits = [f"{total} check{'' if total == 1 else 's'}"]
        for key, word in (("fail", "FAIL"), ("error", "ERROR"), ("warn", "WARN")):
            n = int(run.get(key) or 0)
            if n:
                bits.append(f"<span style='color:{st.ink(word)}; font-weight:600'>{n} {word}</span>")
        if len(bits) == 1:
            bits.append(f"<span style='color:{st.ink('OK')}; font-weight:600'>all OK</span>")
        return ", ".join(bits)

    orgs_ran = ""                                 # when the newest run of any organization was, as their summaries say

    def on_totals(self, total):
        """The list of organizations has added up its summaries."""
        if total["last_run"] != self.orgs_ran:
            self.orgs_ran = total["last_run"]
            self.refresh()

    def refresh(self):
        if self.running:
            done, total = self.running
            self.run.setText(f"Checking devices: {done} of {total} done")
            self.run.setToolTip("Open Results to watch it")
        else:
            try:
                run = db.last_run()
            except Exception:
                run = None
            other = self.orgs_ran if db.above_orgs() else ""              # Global: an organization's may be newer than its own
            if other > (run["started_at"] if run else ""):
                self.run.setText(f"Last run {display.ago(other)}")
                self.run.setToolTip(f"{other}, in one of the organizations. The Overview lists them.")
            else:
                self.run.setText(f"Last run {display.ago(run['started_at'])}: {self._counts(run)}" if run else "No checks run yet")
                self.run.setToolTip(f"{run['started_at']}. Open Results." if run else "Open Results to run the checks")
        text, tip = self._proxy_part()
        self.proxy.setText(text)
        self.proxy.setToolTip(tip)
        self.show_vault()
        self.show_schedule()
        try:
            s = agents.status()
            n = 0 if db.above_orgs() else len(agents.overview())                 # (with Global picked: Settings > Agents counts every organization's)
            count = "" if db.above_orgs() else f" ({n} computer{'s' if n != 1 else ''})"
            self.receiver.setText(f"Agents: listening on {s['port']}{count}" if s["running"]
                                  else ("Agents: receiver stopped" if db.get_setting("agent_enabled") else "Agents off"))
        except Exception:
            self.receiver.setText("Agents off")
        self.receiver.setToolTip("Settings > Agents")
        if not db.get_setting("notify_enabled"):
            self.notify.setText("Notifications off")
        elif notify.snoozed():
            self.notify.setText(f"<span style='color:{st.ink('WARN')}'>Notifications snoozed</span>")
        else:
            n = sum(1 for c in notify.channels() if c.get("enabled", True))
            self.notify.setText(f"Notifications on ({n} channel{'s' if n != 1 else ''})" if n else "Notifications: no channels")
        self.notify.setToolTip("Settings > Notifications")

    def show_schedule(self):
        """When the organization being looked at runs next."""
        at = lambda kind: self.main.scheduler.next_at(kind) if getattr(self.main, "scheduler", None) else None
        nxt, bnext = at("checks"), at("backup")
        self.schedule.setText(f"Next run {self._when(nxt)}" if nxt else "Scheduled runs off")
        self.schedule.setToolTip("Settings > Checks > Schedule")
        self.backups.setText(f"Next backup {self._when(bnext)}" if bnext else "Scheduled backups off")
        self.backups.setToolTip("Settings > Config backups")

    @staticmethod
    def _when(at):
        """'14:30' today, 'tomorrow 02:00' or 'Oct 16 02:00'."""
        now = datetime.now()
        if at.date() == now.date():
            return f"{at:%H:%M}"
        if (at.date() - now.date()).days == 1:
            return f"tomorrow {at:%H:%M}"
        return f"{at:%b %d %H:%M}"
