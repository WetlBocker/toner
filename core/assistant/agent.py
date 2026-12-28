"""One turn of a conversation: ask the provider, run the tools it asks for, ask again, until it answers.

Runs on a worker thread (the panel's QThread) inside `db.within(org)`, so every tool reads that organization's files. The
panel hears about progress through `on_event(kind, payload)`: ("text", piece of the answer), ("tool", "Reading core-sw1's
history…"), ("done", {...}), ("stopped", None) or ("error", message).
"""
import threading
from datetime import datetime

from core import audit, db
from core import assistant as AI
from core.assistant import prices, providers, store, tools as T

MAX_ROUNDS = 15                 # tool rounds in one turn before the Assistant is told to answer with what it has

SYSTEM = """You are the Assistant inside Toner, a network monitoring program used by a managed service provider (MSP) to look after
its clients' networks. You are talking to the network engineer who runs Toner. Each question starts with the date and time it
was asked.

You are looking at the organization "{org}"{scope}. Everything you know about its network comes from the tools: the device list
(each device with its software version as last read by the checks), each device's latest check results and history, configuration backups (passwords masked) and their differences, the Firmware
Transfer check results, the audit log, terminal session logs, and what is on screen right now. Use them before answering a question
about this network, and say plainly when the data does not hold the answer. Never guess a value you could read.

{ability}

{internet}

Passwords, keys and community strings are masked as **** wherever they appear; never try to reconstruct them and never ask for one.

Answer in plain, concrete words for a network engineer who is busy: lead with the finding, name the devices and values, and keep
it short. Use a short list or table when comparing several devices. Do not mention tool names."""

READ_ONLY = """You can only read. You cannot run commands on devices, change settings or send anything; when asked to, say that this version of
the Assistant reads only, and suggest what the person can do in Toner instead."""
CAN_RUN = """You can run commands that only look (show, display, get, dir, ping, traceroute; Get- cmdlets in PowerShell) on a device when the
stored data is too old or does not hold the answer; prefer the stored results for anything the checks already measure. Each call
opens one login, so send the few commands you need together. Anything that could change a device is refused before it is sent; do
not try to get around that. When asked to change something, say that the Assistant cannot, and suggest what the person can do in
Toner instead."""
CAN_SEARCH = """You can search the internet through your own web search for public information: security advisories and CVEs, release notes,
end-of-life and end-of-support dates, and documentation. Never put anything from this network in a search: no device, organization
or people's names, no addresses, serial numbers or configuration lines; search by product, model, version and advisory id only. Say
which pages the answer rests on, and say when a page did not settle the question. Searching costs money: search when the question
needs current or public facts, never for what the tools hold."""
NO_INTERNET = """You cannot reach the internet. When a question needs public information you do not hold (an advisory, a CVE, a release note, an
end-of-life date), say so, answer from what you know with the date your knowledge ends, and say that searching can be allowed under
Settings > AI."""


GLOBAL_SCOPE = (" (Global: the devices here are its own and the Shared ones. Of each organization you can read a short summary, and you can find which "
                "organization a device is in; anything more about an organization's devices is seen only after the person picks that organization in "
                "Toner's sidebar, so say which one to pick)")


def system_prompt(org):
    """The same text for the whole conversation: Claude binds its thinking blocks to the system prompt, the tools and the earlier
    messages, so nothing that changes (the clock) may be in here. The time goes with each question instead."""
    name = db.org_name(org)
    scope = GLOBAL_SCOPE if not org and db.org_rows() else ""
    return SYSTEM.format(org=name, scope=scope, ability=CAN_RUN if AI.commands_allowed() else READ_ONLY,
                         internet=CAN_SEARCH if AI.search_allowed() else NO_INTERNET)


def search_step(kind, text, named=False):
    """The panel's line for a search as it happens ("Searching the web for …") or a page being read, and the audit line."""
    mark = " (named a device)" if named else ""
    if kind == "fetch":
        return f"Reading the page {text}…" + mark, f"read the page: {text}" + mark
    return f"Searching the web for {text}…" + mark, f"searched the web: {text}" + mark


def stamped(question, when=None):
    """What the model is sent for a question: when it was asked, then the words."""
    return f"Asked on {(when or datetime.now()).strftime('%A %d %B %Y at %H:%M')}:\n{question}"


def run_turn(conv_id, org, question, screen, on_event, cancel=None, provider=None):
    """Ask one question in a conversation and run it to the answer. Returns the 'done' payload, or None when stopped or failed."""
    with db.within(org):
        return _run(conv_id, question, screen, on_event, cancel or threading.Event(), provider)


def _run(conv_id, question, screen, on_event, cancel, provider):
    conv = store.get(conv_id)
    if conv is None:
        on_event("error", "This conversation no longer exists.")
        return None
    if AI.spend_reached():
        on_event("error", AI.limit_text())
        return None
    prov = provider or AI.make(conv["provider"], model=conv.get("model") or None)
    history = list(conv["history"])
    history += prov.user_message(stamped(question))
    store.set_title(conv_id, question)
    store.add_turn(conv_id, "user", question)
    system = system_prompt(db.target())
    secrets = T.secrets()
    tokens_in = tokens_out = searches = 0
    cost = 0.0
    text, model, outcome, notes, sources, after = "", prov.model, "", [], [], []
    search = AI.search_allowed()
    announced = []

    def on_search(kind, what):
        """A search (or a page read) as the provider reports it: a step in the panel and an audit line."""
        step, line = search_step(kind, what, kind == "search" and T.names_network(what))
        announced.append(what)
        audit.log("assistant", line)
        on_event("tool", step)
        store.add_turn(conv_id, "tool", step)

    try:
        for _round in range(MAX_ROUNDS):
            reply = prov.complete(system, history, T.offered(), lambda piece: on_event("text", piece), cancel, search=search, on_search=on_search)
            history += reply.native
            tokens_in += reply.tokens_in
            tokens_out += reply.tokens_out
            searches += reply.searches
            model = reply.model or model
            cost += prices.cost(model, reply.tokens_in, reply.tokens_out, reply.searches)
            text += reply.text
            for q in reply.queries:
                if q not in announced:                                   # Gemini: the queries come with the answer
                    step, line = search_step("search", q, T.names_network(q))
                    audit.log("assistant", line)
                    after.append(step.replace("Searching", "Searched", 1))
            for s in reply.sources:
                if s[1] not in [u for _t, u in sources]:
                    sources.append(s)
            if reply.note and reply.note not in notes:
                notes.append(reply.note)
            if reply.stop == "pause":
                continue                                                 # the provider paused a long search loop: ask it to go on
            if reply.stop == "tool":
                results = []
                for call in reply.calls:
                    if cancel.is_set():
                        raise providers.Cancelled()
                    step = T.BY_NAME[call[1]].step(call[2]) if call[1] in T.BY_NAME else f"Reading {call[1]}…"
                    on_event("tool", step)
                    store.add_turn(conv_id, "tool", step)
                    results.append((call, T.run(call[1], call[2], screen, secrets)))
                history += prov.tool_results(reply, results)
                continue
            if reply.stop == "refusal":
                outcome = "refusal"
            elif reply.stop == "length":
                outcome = "length"
            break
        else:
            outcome = "rounds"
    except providers.Cancelled:
        store.set_history(conv_id, history)
        if text:
            store.add_turn(conv_id, "assistant", text, model, tokens_in, tokens_out, cost)
        store.add_turn(conv_id, "note", "Stopped.")
        on_event("stopped", None)
        return None
    except providers.ProviderError as e:
        store.set_history(conv_id, history)
        store.add_turn(conv_id, "note", str(e))
        on_event("error", str(e))
        return None
    except Exception as e:                                                # noqa: BLE001  (shown in the panel, never raised into Qt)
        store.set_history(conv_id, history)
        store.add_turn(conv_id, "note", f"{type(e).__name__}: {e}")
        on_event("error", f"{type(e).__name__}: {e}")
        return None
    store.set_history(conv_id, history)
    store.add_turn(conv_id, "assistant", text, model, tokens_in, tokens_out, cost, searches, sources)
    if outcome == "refusal":
        notes.append(AI.REFUSED)
    elif outcome == "length":
        notes.append(AI.CUT_SHORT)
    elif outcome == "rounds":
        notes.append(AI.TOO_MANY_STEPS)
    note = " ".join(notes)
    if note:
        store.add_turn(conv_id, "note", note)
    for step in after:
        store.add_turn(conv_id, "tool", step)
    done = {"text": text, "model": model, "tokens_in": tokens_in, "tokens_out": tokens_out, "cost": cost, "note": note,
            "priced": prices.known(model), "searches": searches, "sources": sources, "after": after}
    on_event("done", done)
    return done
