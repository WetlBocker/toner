# Lighter Global, part 1: agent tokens. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** an agent's token says which organization it belongs to, so a report opens that organization's file and no other.

**Architecture:** a token is `<organization number>.<random text>`; Global's number is 0. The receiver reads the number, checks that the organization exists, and looks the token's hash up in that one file. Tokens from before have no number and are found by going through the files, as today, until the agent's next report brings a new one. A moved device leaves a note (hash, destination) in the file it left.

**Tech stack:** Python 3.13, SQLite through `core/db.py`. Tests are plain scripts with `check(name, cond, extra)`.

**Spec:** `docs/superpowers/specs/2026-12-28-lighter-global-design.md`, section "Windows agents".

## Global constraints

- No index, table or cache of tokens is shared between organizations, on disk or in memory.
- Installed agents and packages already downloaded keep working with no change on the computer. The agent treats a token as opaque text, so nothing under `agent/` changes.
- A script agent (no `X-Toner-Agent` header) is never offered a token.
- A token whose number is another existing organization's is refused, unless that organization's file holds a note for it.
- At least 94 reports a second with 100 organizations.
- No token, or part of one, in a log, an exception text or a test's output.

## Review focus

A fresh reviewer read the first version and found the races in the last two lines; both have tests now.

- The answer that carries a new token is lost, and the computer is then off for more than a week: it must still be let in. (Task 2)
- The vault cannot be written (locked, disk full): the report is kept and answered 200, with no token. (Task 2)
- The organization a moved computer came from is removed, and another is created: the computer keeps reporting, and the new organization does not get the old number. (Task 3)
- A device moves twice, or there and back, before its agent has reported. (Task 3)
- A token that names an organization which does not exist must not create a file for it. (Task 1)
- A report arrives while its device is being moved, revoked, renamed or deleted, or twice at once. (Tasks 2 and 3)
- The window and the service open a file from before at the same moment. (Task 1)

---

### Task 1: tokens with a number, looked up in one file

**Files:** modify `core/db.py` (migration 19), `core/agents.py`; create `tests/test_agent_tokens.py`.

**Interfaces, produces:**
- `agents.org_in(token: str) -> int | None`: the number in front, or None for a token from before.
- `agents._new_token() -> str`: for the organization being written to (`db.target()`).
- `agents._find(token: str) -> tuple[str, int | None, bool]`: (device, organization, True when it is the token before the current one). `token_owner` returns the first two.
- Migration 19, `_m19_agent_token_orgs`: column `agent_reports.token_org INTEGER` (the number in the current token, NULL for none), indexes on `token_hash` and `prev_hash`, table `agent_moved(token_hash TEXT PRIMARY KEY, org INTEGER NOT NULL)`.

- [x] Test: a new token starts with its organization's number, Global's with `0.`; `token_for` twice gives the same one.
- [x] Test: with three organizations, looking up a numbered token opens that organization's file only (count `db.connect` by `db.target()`).
- [x] Test: the same token with another organization's number in front is refused, and so is a token copied into the wrong number by hand.
- [x] Test: `999.<text>` is refused and `db.org_path(999)` does not exist afterwards.
- [x] Test: a token without a number, its hash put in the table by hand, is found in its organization.
- [x] Test: an archived organization's agent is still accepted; a previous token is accepted until `prev_until`.
- [x] Run (fail), implement, run (pass), commit.

### Task 2: old tokens replaced as agents report

**Files:** modify `core/agents.py` (`replace_token`, `do_POST`); test in `tests/test_agent_tokens.py`.

**Interfaces, produces:**
- `agents.UNTAKEN = "9999"`: `prev_until` while the new token has not been used yet. It sorts after every date.
- `agents.replace_token(device, used: str) -> str | None`: `used` is the hash of the token the agent has; it becomes `prev_hash`. None, and nothing changes, when the device no longer has that token or is being moved.
- `agents._renewal(device, org, token, old: bool) -> str | None`: what to hand a package agent. The current token again when it reported with the previous one; a new one when its token has no number, another organization's, or is due; else None. Called inside `db.within(org)`.
- `agents.RENEWAL_GAP = 0.1` seconds between two replacements, one at a time; an agent that finds it busy is asked again at its next report. Handing the current token again is not limited.

The first report with the current token turns `UNTAKEN` into now plus `TOKEN_GRACE_DAYS`.

- [x] Test over HTTPS: an old token's report answers with a numbered one; both work; the old one is refused 7 days after the new one was first used.
- [x] Test: the answer is lost, and the clock is 30 days on: the old token is accepted and the same new token is given again.
- [x] Test: no `X-Toner-Agent`: no token in the answer, and the old one works for good.
- [x] Test: `db.set_secret` raises: 200, no token, the report is stored, the old token still works; the next report gets one.
- [x] Test: the vault's copy does not match the table: the agent gets a new token and the one it used keeps working.
- [x] Test: two replacements within `RENEWAL_GAP`: the second agent's report is accepted with no token, and gets one later.
- [x] Run (fail), implement, run (pass), commit.

### Task 3: moved devices and removed organizations

**Files:** modify `core/orgs.py` (`create`, `remove`, `_move_from`, `_move_data`), `core/agents.py`, `core/db.py` (setting `org_last_id`, in `GLOBAL_ONLY` and `NOT_PORTABLE`); test in `tests/test_agent_tokens.py`.

**Interfaces, produces:**
- `agents.moving(device, dst)`: in the file a device is about to leave, before anything is copied. The note also keeps the token from being replaced until the row is gone.
- `agents.moved_in(c, rows: list[dict])`: in the destination, in the transaction that inserts them, drops notes about hashes that are here again.
- `agents.drop_notes()`: deletes the notes of the current file whose token is found nowhere any more; runs once an hour per organization, after a report is answered.

Lookup order in a file: the device's row, then a note (each organization visited once). A number or a note that leads to an organization which no longer exists falls back to going through the files.

- [x] Test: moved with and without its data, from an organization and from Global: the token still reports, into the new organization, and the next answer carries one with the new number.
- [x] Test: moved twice; moved and moved back.
- [x] Test: another organization's device with the same name is not reached by the note.
- [x] Test: revoked or deleted after the move: refused, and `drop_notes` clears the note. A note still in use stays.
- [x] Test: `orgs.remove(a, move_to=b)`, then `orgs.create`: the moved agent still reports into b, and the new organization's number was never used.
- [x] Run (fail), implement, run (pass), commit.

### Task 4: sign-up keys

**Files:** modify `core/agents.py` (`enroll_key`, `key_owner`); test in `tests/test_agent_tokens.py`.

- [x] Test: a new key starts with its organization's number, and signing up with it reads that organization's key only.
- [x] Test: a key from before (no number, already in the vault) stays as it is and still signs up to its organization.
- [x] Test: the number changed to another organization's is refused; so is an archived organization's key.
- [x] Run (fail), implement, run (pass), commit.

### Task 5: scripts that need replacing

**Files:** modify `core/agents.py` (`script_for`, `overview`), `ui/settings_pages/network.py`, `ui/agentfleet.py`, `README.md`, `docs/agent-design.md`; test in `tests/test_agent_tokens.py` and `tests/test_windows_ui.py`.

**Interfaces, produces:**
- `overview()` rows gain `old_script: bool`: the agent sends no version and reports with a token that does not name its organization. Settings > Agents counts them.
- `script_for` on such a device makes a numbered token; the script installed now keeps working until a week after the new one is first used.

Wording, Settings > Agents, after the sentence about Inventory > Agents: `{n} computers use an older agent script. They keep working. A new script lets Toner find each report faster: open the device, then its Windows tab > Get agent script.` In Inventory > Agents, Notes: `older script`.

- [x] Test: counted, listed, and gone from both once the new script has reported.
- [x] Test: Get agent script on it does not stop the installed one.
- [x] Run (fail), implement, run (pass), update the two documents, commit.

### Task 6: prove it

- [x] Every test file that names agents, organizations, the database's version or the vault; then the full suite once.
- [x] The load-test receiver run with 99 organizations: numbered tokens, then old ones, and 500 agents changing over.
- [x] A fresh reviewer reads the whole branch against the spec.
