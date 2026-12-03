"""Receipt checks 1 to 6 and 9: the signed-note format, the receipts, the key list, start-up, the key
command, and one history check for the service and the checker.

The suite's start-up runs once with a key the command made (`conftest.started`, name "art9.test").
"""

import contextlib
import io
import stat
from datetime import datetime, timezone

import psycopg
import pytest
from fastapi.testclient import TestClient

from app import check_receipt, history, receipt, signed_note
from app.main import app
from helpers import (account_id, add_risk, approve, approved_system, broken, call, complete_draft, events, key_command,
                     make_key, reopen, rows, run_all_tests, send, submit, verify)
from test_concurrency import race

# Go's own test vector, golang.org/x/mod/sumdb/note/note_test.go lines 17, 50 and 189-206.
GO_VERIFIER = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"
GO_SIGNER = "PRIVATE+KEY+PeterNeumann+c74f20a3+AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz"  # its base64 holds "+"
GO_TEXT = "If you think cryptography is the answer to your problem,\nthen you don't know what your problem is.\n"
GO_NOTE = GO_TEXT + ("\n— PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpR"
                     "Zb6KE6RyyBwJnAM=\n")
KEY_NAME = "A key name must not be empty or hold spaces, '+' or control characters."


def text_lines(note):
    return signed_note.opened(note)[0].splitlines()


def receipt_of(system):
    return call("GET", f"/systems/{system}/receipt", "alice")["receipt"]


def public_of(path):
    return signed_note.signer(path.read_text().removesuffix("\n")).verifier


def signed_at(line):
    return datetime.strptime(line, "time %Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def company_of(database, name):
    return rows(database, "SELECT company_id FROM accounts WHERE id = %s", account_id(name))[0][0]


@contextlib.contextmanager
def started_with(monkeypatch, path):
    """The app's start-up with another key file, or none. The suite's key is back when the test ends."""
    monkeypatch.setattr(receipt, "signer", receipt.signer)
    if path is None:
        monkeypatch.delenv("RECEIPT_KEY_FILE")
    else:
        monkeypatch.setenv("RECEIPT_KEY_FILE", str(path))
    with TestClient(app) as started:
        yield started


# --- Check 1: the format, against Go's test vector ---------------------------------------

def test_the_service_signs_go_s_text_exactly_as_go_does():
    """Red if the key ID leaves out the newline or the type byte, if the text is signed without its final
    newline, or if a key is split on every "+"."""
    # Fails with both notes printed: what Go wrote and what we wrote.
    assert signed_note.sign(GO_TEXT, signed_note.signer(GO_SIGNER)) == GO_NOTE


def test_the_checker_accepts_go_s_note_and_refuses_one_changed_character():
    """Red if the checker's key ID or note reading differs from Go's, or if it accepts a changed text."""
    key = signed_note.verifier(GO_VERIFIER)
    text, signatures = signed_note.opened(GO_NOTE)
    changed, changed_signatures = signed_note.opened(GO_NOTE.replace("answer", "answeR"))

    # Each fails with the text, the key or the verdict that differed.
    assert (text, [(name, key_id) for name, key_id, _ in signatures]) == (GO_TEXT, [("PeterNeumann", key.id)])
    assert signed_note.verifies(key, text, signatures[0][2]) is True
    assert signed_note.verifies(key, changed, changed_signatures[0][2]) is False


# --- Check 2: the approval answer carries a receipt ------------------------------------------

def test_the_approval_answer_carries_a_receipt_ending_at_this_approval(database):
    """Red if the receipt is signed before the approval event is written, counts every system's events,
    or takes the first entry's hash."""
    approved_system()  # another system: its events must not be counted
    first = approved_system()
    second = reopen(first.system)["id"]
    run_all_tests(second)
    submit(second)
    began = datetime.now(timezone.utc).replace(microsecond=0)
    answer = approve(second, "carol")
    ended = datetime.now(timezone.utc)

    current = [key["key"] for key in call("GET", "/receipt-keys", "alice") if key["current"]]
    text, signatures = signed_note.opened(answer["receipt"])
    history_now = events(first.system)
    last = history_now[-1]
    lines = text.splitlines()
    # Fails with the actions of the last two entries.
    assert [e["action"] for e in history_now[-2:]] == ["version_superseded", "version_approved"]
    # Fails with the key list's current keys and the signatures' key names.
    assert len(current) == 1 and any(signed_note.verifies(signed_note.verifier(current[0]), text, signature)
                                     for _, _, signature in signatures), (current, [s[0] for s in signatures])
    # Fails with the receipt's six lines against what the history holds.
    assert lines[:6] == ["art9.test", "art9-history-receipt/1", f"company {company_of(database, 'carol')}",
                         f"system {first.system}", f"entries {len(history_now)}", f"last {last['hash']}"]
    # Fails with the time line and the request's start and end.
    assert began <= signed_at(lines[6]) <= ended, (lines[6], began, ended)


# --- Check 3: a receipt asked for later -----------------------------------------------------

def test_a_receipt_asked_later_counts_the_next_change_and_names_its_system(database):
    """Red if a later receipt does not count a new change or does not end at its hash, or names another system."""
    draft = complete_draft()
    other = complete_draft()
    before = text_lines(receipt_of(draft.system))
    add_risk(draft.version)
    after = text_lines(receipt_of(draft.system))

    entries = int(before[4].removeprefix("entries "))
    # Fails with both receipts' count and last lines and the stored last hash.
    assert after[4:6] == [f"entries {entries + 1}", f"last {events(draft.system)[-1]['hash']}"], (before, after)
    # Fails with the two system lines.
    assert (after[3], text_lines(receipt_of(other.system))[3]) == (f"system {draft.system}", f"system {other.system}")


def test_asking_for_a_receipt_writes_no_event(database):
    """Red if a receipt is recorded as an event."""
    draft = approved_system()
    listed, checked = events(draft.system), verify(draft.system)

    receipt_of(draft.system)

    # Fails with the history and the check's answer as they are now.
    assert (events(draft.system), verify(draft.system)) == (listed, checked)


@pytest.mark.parametrize("route", ["receipt", "export"])
def test_an_unknown_system_has_no_receipt_and_no_export(database, route):
    """Red if a receipt or an export is given for a system that does not exist."""
    response = send("GET", f"/systems/999999/{route}", "alice")

    # Fails with what came back.
    assert (response.status_code, response.json()) == (404, {"code": "not_found", "message": "Unknown system."})


# --- Check 4: the key list ------------------------------------------------------------------

def test_the_current_key_is_listed_before_it_has_signed(database, started):
    """Red if a key is listed only after a receipt it signed has left."""
    # Fails with the list.
    assert call("GET", "/receipt-keys", "alice") == [{"key": public_of(started), "current": True,
                                                      "first_signed_at": None}]


def test_a_key_that_signed_stays_listed_and_checkable_after_the_key_changes(database, started, tmp_path, monkeypatch):
    """Red if only the current key is listed."""
    draft = complete_draft()
    first_receipt = receipt_of(draft.system)  # the suite's key signs for the first time here
    second = make_key("art9.test", tmp_path / "second.key")  # a new key under the same name
    with started_with(monkeypatch, tmp_path / "second.key"):
        second_receipt = receipt_of(draft.system)
    history_file = tmp_path / "history.json"
    history_file.write_bytes(send("GET", f"/systems/{draft.system}/export", "alice").content)
    (tmp_path / "first.receipt").write_text(first_receipt)
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        code = check_receipt.main(["--key", public_of(started), "--receipt", str(tmp_path / "first.receipt"),
                                   "--history", str(history_file)])

    listed = call("GET", "/receipt-keys", "alice")
    # Fails with the list.
    assert [(key["key"], key["current"]) for key in listed] == [(public_of(started), False), (second, True)], listed
    # Fails with the times listed and the times on the two receipts.
    assert [datetime.fromisoformat(key["first_signed_at"]) for key in listed] == [
        signed_at(text_lines(first_receipt)[6]), signed_at(text_lines(second_receipt)[6])], listed
    # Fails with what the checker printed.
    assert code == 0, said.getvalue()


@pytest.mark.parametrize("statement", ["UPDATE receipt_keys SET key = 'x'", "DELETE FROM receipt_keys",
                                       "TRUNCATE receipt_keys"], ids=["update", "delete", "truncate"])
def test_the_database_refuses_to_change_or_remove_a_listed_key(database, statement):
    """Red without the refusal."""
    approved_system()  # its receipt lists the key

    with pytest.raises(psycopg.errors.RaiseException, match="receipt keys cannot be changed or removed"):
        with psycopg.connect(database) as connection:
            connection.execute(statement)
    # Fails with the rows left.
    assert len(rows(database, "SELECT key FROM receipt_keys")) == 1


def test_ten_first_receipts_by_a_new_key_at_the_same_moment_all_succeed(database, started):
    """Red if the key is listed inside the read's snapshot: the later ones fail to serialize."""
    draft = complete_draft()
    request = ("GET", f"/systems/{draft.system}/receipt", "alice")

    responses = race(database, *[request] * 10, lock="LOCK TABLE receipt_keys IN ACCESS EXCLUSIVE MODE")

    # Fails with each answer's status, and the list.
    assert [response.status_code for response in responses] == [200] * 10, [r.text for r in responses]
    assert [key["key"] for key in call("GET", "/receipt-keys", "alice")] == [public_of(started)]


# --- Check 5: no start without the signing key ---------------------------------------------

def test_the_service_does_not_start_without_the_variable(monkeypatch):
    """Red if the key is read only when the first receipt is signed."""
    with pytest.raises(RuntimeError) as refused:
        with started_with(monkeypatch, None):
            pass
    # Fails with the line it gave.
    assert str(refused.value) == ("Set RECEIPT_KEY_FILE to a signing key file made by: "
                                  "python -m app.receipt_key --name NAME --file PATH")


@pytest.mark.parametrize("holding", ["nothing", "a public key"], ids=["missing", "a-public-key"])
def test_the_service_does_not_start_without_a_signing_key_in_the_file(monkeypatch, tmp_path, holding):
    """Red if the key is read only when the first receipt is signed."""
    path = tmp_path / "service.key"
    if holding == "a public key":
        path.write_text(make_key("art9.test", tmp_path / "made.key") + "\n")

    with pytest.raises(RuntimeError) as refused:
        with started_with(monkeypatch, path):
            pass
    # Fails with the line it gave.
    assert str(refused.value) == f"RECEIPT_KEY_FILE does not hold a signing key made by app.receipt_key: {path}"


# --- Check 6: the key command -----------------------------------------------------------------

def test_the_key_command_writes_a_key_only_its_owner_can_read(tmp_path):
    """Red with default permissions, or if the command prints the signing key."""
    path = tmp_path / "service.key"
    code, said = key_command("--name", "art9.example.com", "--file", str(path))

    signing = path.read_text().removesuffix("\n")
    # Fails with the file's mode.
    assert stat.S_IMODE(path.stat().st_mode) == 0o600, oct(path.stat().st_mode)
    # Fails with the exit code and the lines printed, which hold only the public key.
    assert (code, said.splitlines()) == (0, [f"Signing key written to {path}. Keep it secret.",
                                             "Public key, to save and give to whoever checks receipts:",
                                             signed_note.signer(signing).verifier])
    # Fails with a label only: what printed is the secret.
    assert signing.split("+", 4)[4] not in said, "the key command printed the signing key's base64"


def test_the_key_command_never_writes_over_a_file(tmp_path):
    """Red if it overwrites."""
    path = tmp_path / "service.key"
    path.write_text("kept")

    # Fails with the exit code, what it printed and what the file holds.
    assert (*key_command("--name", "art9.example.com", "--file", str(path)), path.read_text()) == (
        1, f"{path} already exists. Nothing was written.\n", "kept")


@pytest.mark.parametrize("name", ["", "art9 example", "art9+example", "art9\x1bexample"],
                         ids=["empty", "a-space", "a-plus", "a-control-character"])
def test_the_key_command_refuses_a_name_a_key_cannot_carry(tmp_path, name):
    """Red if it accepts a "+" (or any of the others)."""
    path = tmp_path / "service.key"

    # Fails with the exit code, what it printed and whether a file was written.
    assert (*key_command("--name", name, "--file", str(path)), path.exists()) == (1, KEY_NAME + "\n", False)


@pytest.mark.parametrize("where", ["a-folder-that-does-not-exist", "under-a-file"])
def test_the_key_command_says_when_it_cannot_write_the_file(tmp_path, where):
    """Correction check 8. Red if it catches only "already exists": the error escapes, as a traceback."""
    (tmp_path / "a-file").write_text("kept")
    path = tmp_path / {"a-folder-that-does-not-exist": "missing", "under-a-file": "a-file"}[where] / "service.key"

    # Fails with the exit code, what it printed and whether a file was written. An escaping error
    # fails the test with its traceback.
    assert (*key_command("--name", "art9.example.com", "--file", str(path)), path.exists()) == (
        1, f"{path} cannot be written. Nothing was written.\n", False)


# --- Check 9: one history check, two sources ------------------------------------------------

def test_the_service_and_the_checker_give_the_same_problem_from_the_one_check(database, tmp_path, monkeypatch):
    """Red if the checker carries a copy of the check."""
    draft = complete_draft()
    submit(draft.version)
    (tmp_path / "receipt").write_text(approve(draft.version)["receipt"])
    (tmp_path / "history.json").write_bytes(send("GET", f"/systems/{draft.system}/export", "alice").content)
    monkeypatch.setattr(history, "check", lambda events, versions: broken("A set problem."))

    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        code = check_receipt.main(["--key", receipt.signer.verifier, "--receipt", str(tmp_path / "receipt"),
                                   "--history", str(tmp_path / "history.json")])

    # Fails with what each said.
    assert (verify(draft.system), code, said.getvalue()) == (broken("A set problem."), 1, "A set problem.\n")
