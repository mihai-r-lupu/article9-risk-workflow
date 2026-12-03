"""Receipt checks 7 and 8: the checker, run on what a customer kept and an exported history.

Check 7 runs it as a person does, in a separate process with no DATABASE_URL. Check 8 runs it in
this process, so that an error escaping it fails the test with its traceback.
"""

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
from helpers import (account_id, add_risk, approve, broken, call, complete_draft, events, make_key, reopen, rows, send,
                     submit, verify)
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


def keep(database, tmp_path, draft=None, approved=True) -> Kept:
    """The receipt of an approval, or one asked for while the draft is in review."""
    draft = draft or complete_draft()
    submit(draft.version)
    note = (approve(draft.version)["receipt"] if approved
            else call("GET", f"/systems/{draft.system}/receipt", "alice")["receipt"])
    path = tmp_path / "kept.receipt"
    path.write_text(note)
    lines = signed_note.opened(note)[0].splitlines()
    signer = "bob" if approved else "alice"  # the company is the one of whoever asked
    company = rows(database, "SELECT company_id FROM accounts WHERE id = %s", account_id(signer))[0][0]
    return Kept(draft.system, draft.version, path, note, int(lines[4].split()[1]), lines[6].split()[1], company)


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
            "SELECT id, system_id, version_id, actor, actor_key, actor_name, action, data::text AS data, at, "
            "previous_hash, hash FROM events WHERE system_id = %s ORDER BY id", [system]).fetchall()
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
    """Red if the key named in the note is trusted: the key given has the same name."""
    kept = keep(database, tmp_path)
    other = make_key("art9.test", tmp_path / "other.key")

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system), key=other) == (
        1, "The receipt is not signed by any key you gave.\n")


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


def test_the_whole_answer_saved_as_the_receipt_cannot_be_read(database, tmp_path):
    """Red if a parse error escapes."""
    kept = keep(database, tmp_path)
    kept.path.write_text(json.dumps({"receipt": kept.note}))

    # Fails with the exit code and what the checker printed.
    assert check(kept, export(tmp_path, kept.system)) == (1, f"{kept.path} cannot be read as a receipt.\n")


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
