"""Signed receipts of a system's history, and the list of every key that has signed one."""

import os

from . import db, signed_note

FORMAT = "art9-history-receipt/1"
NO_VARIABLE = "Set RECEIPT_KEY_FILE to a signing key file made by: python -m app.receipt_key --name NAME --file PATH"
NO_KEY = "RECEIPT_KEY_FILE does not hold a signing key made by app.receipt_key: {path}"

# Read once at start-up. Held by the module, so every client of the app signs with it.
signer: signed_note.Signer | None = None


def start():
    """The service does not start without its signing key."""
    global signer
    path = os.environ.get("RECEIPT_KEY_FILE")
    if not path:
        raise RuntimeError(NO_VARIABLE)
    try:
        with open(path, encoding="utf-8") as file:
            key = signed_note.signer(file.read().removesuffix("\n"))
    except (OSError, ValueError):  # missing, unreadable, empty, or anything but one signer key
        raise RuntimeError(NO_KEY.format(path=path)) from None
    signer = key


def sign(cursor, company_id, system_id, head) -> str:
    """A receipt for the system's history as `head` gives it: its count of entries and last hash.

    `cursor` is READ COMMITTED: the key is listed before the receipt leaves, and two first
    receipts by one key at the same moment both find it listed. Inside a read's snapshot the
    second would fail.
    """
    at = db.now().replace(microsecond=0)
    cursor.execute("INSERT INTO receipt_keys (key, first_signed_at) VALUES (%s, %s) ON CONFLICT (key) DO NOTHING",
                   [signer.verifier, at])
    text = (f"{signer.name}\n{FORMAT}\ncompany {company_id}\nsystem {system_id}\n"
            f"entries {head['entries']}\nlast {head['last']}\ntime {at:%Y-%m-%dT%H:%M:%SZ}\n")
    return signed_note.sign(text, signer)


def keys(cursor) -> list[dict]:
    """Every key that has signed a receipt, oldest first, then the one in use if it has not signed yet."""
    listed = db.many(cursor, "SELECT key, first_signed_at FROM receipt_keys ORDER BY id")
    found = [{"key": row["key"], "current": row["key"] == signer.verifier, "first_signed_at": row["first_signed_at"]}
             for row in listed]
    if not any(key["current"] for key in found):
        found.append({"key": signer.verifier, "current": True, "first_signed_at": None})
    return found
