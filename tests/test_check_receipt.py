"""Receipt checks 7 and 8: the checker, run on what a customer kept and an exported history.

Check 7 runs it as a person does, in a separate process with no DATABASE_URL. Check 8 runs it in
this process, so that an error escaping it fails the test with its traceback. The correction
round's checks 1 to 7 follow, then the rebase's three on role and monitoring-key events.
"""

import codecs
import contextlib
import io
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import psycopg
import pytest
from psycopg.rows import dict_row

from app import check_receipt, content, history, receipt, signed_note
from helpers import (KEEPER, accepted, account_id, add_measure, add_risk, approval, approved_system, broken, call,
                     complete_draft, events, forge, forge_role, give_role, make_key, named, new_key, new_system, reopen,
                     rows, send, send_result, sql, submit, verify)
from test_signed_off import approve_by_sql

ROOT = Path(__file__).parent.parent
LATER = "Only a later receipt can show they were not rewritten."
FOUND_NOTHING = "The history check found no problem."


@dataclass
class Kept:
    """A receipt kept by the customer, and what it says."""

    system: int
    version: int
    path: Path
    note: str
    entries: int
    time: str
    company: int
    answer: bytes  # the whole answer the receipt came in, as the service sent it


def kept_from(database, tmp_path, system, version, answer, asker) -> Kept:
    assert answer.status_code == 200, f"{answer.request.url.path}: {answer.status_code} {answer.text}"
    note = answer.json()["receipt"]
    path = tmp_path / "kept.receipt"
    path.write_text(note)
    lines = signed_note.opened(note)[0].splitlines()
    company = rows(database, "SELECT company_id FROM accounts WHERE id = %s", account_id(asker))[0][0]
    return Kept(system, version, path, note, int(lines[4].split()[1]), lines[6].split()[1], company, answer.content)


def keep(database, tmp_path, draft=None, approved=True, **approving) -> Kept:
    """The receipt of an approval, or one asked for while the draft is in review."""
    draft = draft or complete_draft()
    submit(draft.version)
    if approved:  # the company is the one of whoever asked
        answer = send("POST", f"/versions/{draft.version}/approve", "bob", approval(draft.version, **approving))
    else:
        answer = send("GET", f"/systems/{draft.system}/receipt", "alice")
    return kept_from(database, tmp_path, draft.system, draft.version, answer, "bob" if approved else "alice")


def asked(database, tmp_path, system) -> Kept:
    """A receipt asked for now, by alice, of a system in any state."""
    return kept_from(database, tmp_path, system, None, send("GET", f"/systems/{system}/receipt", "alice"), "alice")


def export(tmp_path, system, name="history.json") -> Path:
    path = tmp_path / name
    path.write_bytes(send("GET", f"/systems/{system}/export", "alice").content)
    return path


def checker(*arguments):
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        code = check_receipt.main([str(argument) for argument in arguments])
    return code, said.getvalue()


def check(kept, history_file, key=None):
    return checker("--key", key or receipt.signer.verifier, "--receipt", kept.path, "--history", history_file)


def matches(kept, later=0):
    lines = [f"The history matches the receipt signed by art9.test at {kept.time}: "
             f"system {kept.system}, company {kept.company}, {kept.entries} entries."]
    if later:
        lines.append(f"{later} entries came after this receipt. {LATER}")
    return "\n".join([*lines, FOUND_NOTHING]) + "\n"


@contextlib.contextmanager
def guard_dropped(database):
    """What someone with database administrator rights does: the history's guard off, then on again."""
    with psycopg.connect(database, row_factory=dict_row) as connection:
        connection.execute("ALTER TABLE events DISABLE TRIGGER events_keep_rows")
        yield connection
        connection.execute("ALTER TABLE events ENABLE TRIGGER events_keep_rows")


def rewrite(database, system, entry):
    """Entry `entry` (counted from 1) says another name, and it and every later entry get fresh hashes."""
    with guard_dropped(database) as connection:
        found = connection.execute(
            "SELECT id, company_id, system_id, version_id, actor, actor_key, actor_name, action, data::text AS data, "
            "at, previous_hash, hash FROM events WHERE system_id = %s ORDER BY id", [system]).fetchall()
        previous = found[entry - 2]["hash"] if entry > 1 else history.START
        for number, row in enumerate(found[entry - 1:], start=entry):
            event = {**row, "data": json.loads(row["data"]), "previous_hash": previous}
            if number == entry:
                event["actor_name"] = "Mallory"
            previous = content.digest({name: event[name] for name in history.HASHED})
            connection.execute("UPDATE events SET actor_name = %s, previous_hash = %s, hash = %s WHERE id = %s",
                               [event["actor_name"], event["previous_hash"], previous, row["id"]])


def later_changes(kept):
    """Two more entries after the receipt: a new version opened, and a risk added to it."""
    version = reopen(kept.system)["id"]
    add_risk(version)


# --- Check 7: an honest history, checked offline ---------------------------------------------

def offline(kept, history_file):
    """The checker as a person runs it: another process, and no database to reach."""
    environment = {name: value for name, value in os.environ.items() if name != "DATABASE_URL"}
    done = subprocess.run(
        [sys.executable, "-m", "app.check_receipt", "--key", receipt.signer.verifier, "--receipt", str(kept.path),
         "--history", str(history_file)], cwd=ROOT, env=environment, capture_output=True, text=True, timeout=120)
    return done.returncode, done.stdout + done.stderr


def test_an_honest_history_matches_its_receipt_offline(database, tmp_path):
    """Red if any check refuses an honest history."""
    kept = keep(database, tmp_path)

    # Fails with the exit code and everything the checker printed.
    assert offline(kept, export(tmp_path, kept.system)) == (0, matches(kept))


def test_entries_after_the_receipt_are_counted_and_not_vouched_for(database, tmp_path):
    """Red if the history must have exactly the receipt's count."""
    kept = keep(database, tmp_path)
    later_changes(kept)

    # Fails with the exit code and everything the checker printed.
    assert offline(kept, export(tmp_path, kept.system)) == (0, matches(kept, later=2))


# --- Check 8: what the checker finds --------------------------------------------------------

def test_a_rewrite_with_fresh_hashes_before_the_receipt_is_found(database, tmp_path):
    """Red if only the count is compared. The service's own history check finds nothing."""
    kept = keep(database, tmp_path)
    rewrite(database, kept.system, entry=3)

    # Fails with the service's answer.
    assert verify(kept.system)["ok"] is True
    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (
        1, f"Entry {kept.entries} of the history differs from the receipt: the history up to it was changed.\n")


def test_entries_removed_below_the_receipt_s_count_are_found(database, tmp_path):
    """Red if the count is not compared."""
    kept = keep(database, tmp_path)
    with guard_dropped(database) as connection:
        connection.execute("DELETE FROM events WHERE id IN (SELECT id FROM events WHERE system_id = %s "
                           "ORDER BY id DESC LIMIT 2)", [kept.system])

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (
        1, f"The receipt counts {kept.entries} entries; the history has only {kept.entries - 2}.\n")


def test_an_entry_edited_without_new_hashes_is_found(database, tmp_path):
    """Red if the checker does not recompute every entry, that is, does not run the shared check."""
    kept = keep(database, tmp_path)
    first = events(kept.system)[0]["id"]
    with guard_dropped(database) as connection:
        connection.execute("UPDATE events SET actor_name = 'Mallory' WHERE id = %s", [first])

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (1, f"Event {first} does not match its hash.\n")


def signed_variant(tmp_path, kept, started, line, replacement):
    """The kept receipt's text with one line replaced, signed with the suite's own key file."""
    text = signed_note.opened(kept.note)[0].replace(line, replacement)
    kept.path = tmp_path / "variant.receipt"
    kept.path.write_text(signed_note.sign(text, signed_note.signer(started.read_text().removesuffix("\n"))))
    return kept


def test_a_changed_receipt_is_refused(database, tmp_path):
    """Red if the signature is not checked."""
    kept = keep(database, tmp_path)
    kept.path.write_text(kept.note.replace(f"entries {kept.entries}\n", f"entries {kept.entries - 1}\n"))

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (1, "The receipt's signature by art9.test does not verify.\n")


def test_a_receipt_by_a_key_not_given_is_refused(database, tmp_path):
    """Red if the key named in the note is trusted: the key given has the same name. Correction
    check 6: red if the line does not name the key that signed, as the start of its public key."""
    kept = keep(database, tmp_path)
    other = make_key("art9.test", tmp_path / "other.key")
    name, key_id = receipt.signer.verifier.split("+")[:2]

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system), key=other) == (
        1, f"The receipt says it was signed by {name}+{key_id}, not by any key you gave. "
           "Give the public key you saved that begins with that name and key ID.\n")


@pytest.mark.parametrize("line, replacement, problem", [
    ("art9.test\n", "other.example\n",
     "The receipt names service other.example, but it is signed by the key of art9.test."),
    ("\nsystem ", "\nsystem 9", "The receipt is for system 9{system}; the history is of system {system}."),
    ("\ncompany ", "\ncompany 9", "The receipt is for company 9{company}; the history is of company {company}."),
], ids=["another-service", "another-system", "another-company"])
def test_a_receipt_for_another_service_system_or_company_is_refused(database, tmp_path, started, line, replacement,
                                                                    problem):
    """Red if the service, the system or the company is not compared."""
    kept = signed_variant(tmp_path, keep(database, tmp_path), started, line, replacement)

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (
        1, problem.format(system=kept.system, company=kept.company) + "\n")


def test_the_company_is_read_from_the_entries_not_from_the_exports_own_field(database, tmp_path, started):
    """Red if the checker compares the export's company field, which no hash covers."""
    kept = signed_variant(tmp_path, keep(database, tmp_path), started, "\ncompany ", "\ncompany 9")
    history_file = export(tmp_path, kept.system)
    exported = json.loads(history_file.read_bytes())
    exported["company_id"] = int(f"9{kept.company}")  # now it says what the receipt says
    history_file.write_text(json.dumps(exported))

    # Fails with the exit code and what the checker printed.
    assert check(kept, history_file) == (
        1, f"The receipt is for company 9{kept.company}; the history is of company {kept.company}.\n")


def test_an_approval_forged_against_the_sign_off_rules_is_found_offline(database, tmp_path):
    """Red if the checker skips the sign-off rules."""
    kept = keep(database, tmp_path, approved=False)
    approve_by_sql(database, kept.version, actor="alice")  # alice wrote the version

    # Fails with what each said.
    assert (verify(kept.system), check(kept, export(tmp_path, kept.system))) == (
        broken("Version 1 was approved by someone who worked on it."),
        (1, "Version 1 was approved by someone who worked on it.\n"))


def test_a_signed_off_version_changed_afterwards_is_found_offline(database, tmp_path):
    """Red if the checker does not run the shared check."""
    kept = keep(database, tmp_path)
    with psycopg.connect(database) as connection:
        connection.execute("UPDATE versions SET misuse_note = 'Nobody will misuse it.' WHERE id = %s", [kept.version])

    # Fails with what each said.
    assert (verify(kept.system), check(kept, export(tmp_path, kept.system))) == (
        broken("The content of version 1 differs from what was approved."),
        (1, "The content of version 1 differs from what was approved.\n"))


def test_a_rewrite_after_the_receipt_is_not_found_as_the_limits_say(database, tmp_path):
    """Red if the checker claims more than the receipt covers."""
    kept = keep(database, tmp_path)
    later_changes(kept)
    rewrite(database, kept.system, entry=kept.entries + 1)

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (0, matches(kept, later=2))


def test_the_receipt_and_the_history_swapped_cannot_be_read(database, tmp_path):
    """Red if a parse error escapes."""
    kept = keep(database, tmp_path)
    history_file = export(tmp_path, kept.system)

    # Fails with the exit code and what the checker printed.
    assert checker("--key", receipt.signer.verifier, "--receipt", history_file, "--history", kept.path) == (
        1, f"{history_file} cannot be read as a receipt.\n")


def test_the_signing_key_given_as_the_key_is_refused_and_never_printed(database, tmp_path, started):
    """Red if a parse error escapes, or if the given key is printed."""
    kept = keep(database, tmp_path)
    signing = started.read_text()

    code, said = check(kept, export(tmp_path, kept.system), key=signing)

    # Fails with the exit code and the lines printed, none of which holds the secret.
    assert (code, said) == (1, "Key 1 is a signing key, which must stay secret. "
                               "Give the public key the key command printed.\n")
    # Fails with a label only: what printed is the secret.
    assert signing.split("+", 4)[4].strip() not in said, "the checker printed the signing key's base64"


# --- Correction round 1 -----------------------------------------------------------------------

ONE_LATER = "1 entry came after this receipt. Only a later receipt can show it was not rewritten."


def exported(history_file) -> dict:
    return json.loads(history_file.read_bytes())


def version_in(held, version_id) -> dict:
    return next(version for version in held["versions"] if version["id"] == version_id)


def one_entry_system(admin="admin") -> int:
    """A system an admin recorded, and nothing else yet: its history has one entry. Giving the
    writer role a draft needs would be a second."""
    return call("POST", "/systems", admin, {"name": "CV ranking", "intended_purpose": "Rank job applications"})["id"]


def one_entry(kept) -> str:
    return (f"The history matches the receipt signed by art9.test at {kept.time}: "
            f"system {kept.system}, company {kept.company}, 1 entry.")


# Check 1: keys starting with "_sa", which only SQL can write, in the two free-form stored values.
SA_ADDED = {
    "text-changed-by": (
        "UPDATE versions SET text_changed_by = text_changed_by || jsonb_build_object('_sa_by', %s::bigint) "
        "WHERE id = %s",
        lambda version: version["text_changed_by"]["_sa_by"],
        "The content of version 1 differs from what was approved."),
    "an-accepted-set-aside-item": (
        "UPDATE versions SET accepted_set_aside = jsonb_set(accepted_set_aside, '{0,_sa_by}', to_jsonb(%s::bigint)) "
        "WHERE id = %s",
        lambda version: version["accepted_set_aside"][0]["_sa_by"],
        "The accepted_set_aside of version 1 differs from its approval event."),
}


def with_a_withdrawn_measure():
    """A complete draft with one set-aside item, a withdrawn measure, and the acceptance naming it."""
    draft = complete_draft()
    measure = add_measure(draft.risk)
    call("POST", f"/measures/{measure}/withdraw", "alice", {"reason": "r"})
    return draft, accepted(("withdrawn_measure", measure))


@pytest.mark.parametrize("field", SA_ADDED)
def test_a_key_starting_sa_added_after_an_approval_is_found_offline_as_by_the_service(database, tmp_path, field):
    """Red if the export passes through FastAPI's encoder, which drops every key starting with "_sa"."""
    draft, items = with_a_withdrawn_measure()
    kept = keep(database, tmp_path, draft, accepted_set_aside=items)
    statement, added, problem = SA_ADDED[field]
    sql(database, statement, account_id("alice"), kept.version)
    history_file = export(tmp_path, kept.system)
    held = exported(history_file)

    # Fails with a KeyError naming the key the export dropped, or with the value it holds.
    assert added(version_in(held, kept.version)) == account_id("alice")
    # Fails with what each said: the service, the shared check on the export, and the checker.
    assert (verify(kept.system), history.check(held["events"], held["versions"]), check(kept, history_file)) == (
        broken(problem), broken(problem), (1, problem + "\n"))


def test_a_key_starting_sa_written_before_an_honest_approval_checks_ok(database, tmp_path):
    """Red if the export drops the key: the checker then finds a change the service does not."""
    draft = complete_draft()
    sql(database, SA_ADDED["text-changed-by"][0], account_id("alice"), draft.version)
    kept = keep(database, tmp_path, draft)

    # Fails with what each said.
    assert (verify(kept.system), check(kept, export(tmp_path, kept.system))) == (
        {"ok": True, "events": kept.entries}, (0, matches(kept)))


# Check 2: one honest receipt, saved the ways people save it. Each form takes the note and the whole
# answer it came in; (f) is an approval's answer, (g) a receipt answer.
FORMS = {
    "a-no-final-newline": lambda note, answer: note.removesuffix("\n").encode(),
    "b-two-final-newlines": lambda note, answer: (note + "\n").encode(),
    "c-windows-line-ends": lambda note, answer: note.replace("\n", "\r\n").encode(),
    "d-utf-8-byte-order-mark": lambda note, answer: codecs.BOM_UTF8 + note.encode(),
    "e-utf-16-byte-order-mark": lambda note, answer: codecs.BOM_UTF16_LE + note.encode("utf-16-le"),
    "f-the-approval-answer": lambda note, answer: answer,
    "g-the-receipt-answer": lambda note, answer: answer,
    "h-what-jq-receipt-prints": lambda note, answer: (json.dumps(note, ensure_ascii=False) + "\n").encode(),
}


@pytest.mark.parametrize("form", FORMS)
def test_an_honest_receipt_saved_the_usual_ways_checks(database, tmp_path, form):
    """Red if a reading step is left out: the byte-order mark kept, every file read as UTF-8, Windows
    line ends kept, the final line end not made exactly one, or the whole answer not read."""
    kept = keep(database, tmp_path, approved=form != "g-the-receipt-answer")
    kept.path.write_bytes(FORMS[form](kept.note, kept.answer))

    # Fails with the exit code and everything the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (0, matches(kept))


def tampered(kept):
    """The note and its whole answer with one character of the signed text changed: the time's last second."""
    line = f"time {kept.time}"
    changed = f"time {kept.time[:-2]}{(int(kept.time[-2]) + 1) % 10}Z"
    assert kept.answer.count(line.encode()) == 1, "the answer holds the time line once, in its receipt"
    return kept.note.replace(line, changed), kept.answer.replace(line.encode(), changed.encode())


@pytest.mark.parametrize("form", ["c-windows-line-ends", "d-utf-8-byte-order-mark", "f-the-approval-answer",
                                  "g-the-receipt-answer"])
def test_a_changed_receipt_is_refused_in_every_saved_form(database, tmp_path, form):
    """Red if the signature check is skipped for a receipt that a reading step changed."""
    kept = keep(database, tmp_path, approved=form != "g-the-receipt-answer")
    kept.path.write_bytes(FORMS[form](*tampered(kept)))

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (1, "The receipt's signature by art9.test does not verify.\n")


def test_a_carriage_return_inside_a_line_cannot_be_read(database, tmp_path):
    """Red if every carriage return is removed, not only those of a Windows line end."""
    kept = keep(database, tmp_path)
    kept.path.write_bytes(kept.note.replace("\nart9-history-receipt/1\n", "\nart9-history-\rreceipt/1\n").encode())

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (1, f"{kept.path} cannot be read as a receipt.\n")


# Check 4: what A5-13 simulates for Windows PowerShell 5.1's `>`: the answer read in code page 437,
# written as UTF-16 with a byte-order mark and a Windows line end. And UTF-8 with a byte-order mark.
SAVES = {
    "code-page-437-then-utf-16": lambda sent: codecs.BOM_UTF16_LE + (sent.decode("cp437") + "\r\n").encode("utf-16-le"),
    "utf-8-byte-order-mark": lambda sent: codecs.BOM_UTF8 + sent,
}


@pytest.mark.parametrize("save", SAVES)
def test_an_export_with_a_name_outside_ascii_checks_saved_the_usual_ways(database, tmp_path, save):
    """Red if the history file is read only as UTF-8, or if the export writes "é" as it is: read in
    another code page it then becomes other characters and the entry no longer matches its hash."""
    named("zoe", "Zoé", admin=True)
    system = one_entry_system("zoe")  # the entry carries the name
    kept = asked(database, tmp_path, system)
    history_file = tmp_path / "history.json"
    history_file.write_bytes(SAVES[save](send("GET", f"/systems/{system}/export", "alice").content))

    # Fails with the exit code and everything the checker printed.
    assert check(kept, history_file) == (0, f"{one_entry(kept)}\n{FOUND_NOTHING}\n")


# Check 5: counts.
def test_a_receipt_of_one_entry_says_1_entry_and_so_does_one_entry_after_it(database, tmp_path):
    """Red if a count is always written as "entries"."""
    system = one_entry_system()
    kept = asked(database, tmp_path, system)
    alone = check(kept, export(tmp_path, system))
    call("POST", f"/systems/{system}/roles", "admin", {"account_id": account_id("alice"), "role": "writer"})

    # Fails with the exit code and everything the checker printed, before and after the change.
    assert (alone, check(kept, export(tmp_path, system))) == (
        (0, f"{one_entry(kept)}\n{FOUND_NOTHING}\n"), (0, f"{one_entry(kept)}\n{ONE_LATER}\n{FOUND_NOTHING}\n"))


def test_a_receipt_of_one_entry_against_a_history_with_none(database, tmp_path):
    """Red if a count is always written as "entries"."""
    system = one_entry_system()
    kept = asked(database, tmp_path, system)
    history_file = export(tmp_path, system)
    history_file.write_text(json.dumps({**exported(history_file), "events": [], "versions": []}))

    # Fails with the exit code and what the checker printed.
    assert check(kept, history_file) == (1, "The receipt counts 1 entry; the history has only 0.\n")


def test_two_entries_still_say_entries(database, tmp_path):
    """Red if the singular reaches a count of two."""
    system, version = new_system()
    call("PATCH", f"/versions/{version}", "alice", {"misuse_note": "changed"})
    kept = asked(database, tmp_path, system)
    call("PATCH", f"/versions/{version}", "alice", {"misuse_note": "changed again"})
    call("PATCH", f"/versions/{version}", "alice", {"deployer_note": "changed"})

    # Fails with the exit code and everything the checker printed.
    assert check(kept, export(tmp_path, system)) == (0, matches(kept, later=2))


# Check 7: a key given as the name of the file that holds it.
def test_a_key_given_as_the_name_of_its_file_is_refused_with_what_to_give(database, tmp_path):
    """Red with today's line, which does not say to give the key itself."""
    kept = keep(database, tmp_path)
    saved = tmp_path / "public.key"
    saved.write_text(receipt.signer.verifier + "\n")

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system), key=saved) == (
        1, "Key 1 is not a public key made by the key command. "
           "Give the key itself, as the key command printed it, not the name of a file.\n")


# --- The rebase onto roles and monitoring: the shared check on their events ---------------------

FAIL = 0.5  # below the helpers' pass mark


def with_roles_and_a_monitoring_key():
    """An approved system whose history then holds a role given and removed, and a monitoring key's
    failing result with the version it opened."""
    draft = approved_system()
    assert give_role(draft.system, "nora", "writer")
    call("POST", f"/systems/{draft.system}/roles/{account_id('nora')}/remove", KEEPER)
    key = new_key(draft.system)
    sent = send_result(key, draft.test, value=FAIL)
    assert (sent.status_code, sent.json().get("outcome")) == (201, "opened_version"), sent.text
    return draft, key


def test_a_history_with_role_and_monitoring_key_events_checks_offline_as_by_the_service(database, tmp_path):
    """Red if the export leaves out which monitoring key acted: those entries cannot be recomputed."""
    draft, key = with_roles_and_a_monitoring_key()
    kept = asked(database, tmp_path, draft.system)
    history_file = export(tmp_path, draft.system)

    # Fails with what each said: the service's answer, with its count of entries, and the checker's.
    assert (verify(draft.system), check(kept, history_file)) == (
        {"ok": True, "events": kept.entries}, (0, matches(kept)))
    # Fails with every (action, key) the export holds: the role events and the key's own must be there.
    assert {("role_given", None), ("role_removed", None), ("version_opened", key["id"]),
            ("run_recorded", key["id"])} <= {(event["action"], event["actor_key"])
                                             for event in exported(history_file)["events"]}


def test_a_key_event_whose_data_is_no_object_is_found_offline_as_by_the_service(database, tmp_path):
    """Red if the shared check skips an action that changes no version state before reading its data."""
    draft, key = with_roles_and_a_monitoring_key()
    kept = asked(database, tmp_path, draft.system)
    event = forge(database, draft.version, "result_kept", ["not", "an", "object"], key=key)  # chained correctly
    problem = f"Event {event} could not have happened at that point."

    # Fails with what each said.
    assert (verify(draft.system), check(kept, export(tmp_path, draft.system))) == (broken(problem), (1, problem + "\n"))


def test_a_role_event_roles_rejects_is_found_offline_as_by_the_service(database, tmp_path):
    """Red if the shared check leaves out roles' verdict on role events."""
    draft, key = with_roles_and_a_monitoring_key()
    kept = asked(database, tmp_path, draft.system)
    event = forge_role(database, draft.system, "alice", "approver", previous_role="writer")  # alice wrote on it
    problem = f"Event {event} could not have happened at that point."

    # Fails with what each said.
    assert (verify(draft.system), check(kept, export(tmp_path, draft.system))) == (broken(problem), (1, problem + "\n"))
