"""Check a kept receipt against an exported history, with no database and no network.

    python -m app.check_receipt --key KEY [--key KEY ...] --receipt FILE --history FILE

It stops at the first check that fails, prints its line and exits 1.
"""

import argparse
import codecs
import json
import re
import sys

from . import history, receipt, signed_note

TEXT = re.compile(
    rf"(?P<service>[^\n]+)\n{re.escape(receipt.FORMAT)}\ncompany (?P<company>[1-9][0-9]*)\n"
    r"system (?P<system>[1-9][0-9]*)\nentries (?P<entries>[1-9][0-9]*)\nlast (?P<last>[0-9a-f]{64})\n"
    r"time (?P<time>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)\n")
UNREADABLE = (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError)


class Failed(Exception):
    pass


def decoded(data: bytes) -> str:
    """UTF-8, with or without a byte-order mark, or UTF-16 with one."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def saved_note(text: str) -> str:
    """The note the service signed, from the usual ways of saving it: the whole answer it came in, or
    its text as a JSON string; Windows line ends; no final line end, or several. A genuine note has no
    carriage return and nothing after its last signature line, so its text comes back unchanged."""
    try:
        answer = json.loads(text)
    except ValueError:
        pass  # not JSON: a receipt's second line never is
    else:
        if isinstance(answer, dict) and isinstance(answer.get("receipt"), str):
            text = answer["receipt"]
        elif isinstance(answer, str):
            text = answer
        else:
            raise ValueError("JSON that holds no receipt")
    return text.replace("\r\n", "\n").rstrip("\n") + "\n"


def read_receipt(path):
    try:
        with open(path, "rb") as file:
            text, signatures = signed_note.opened(saved_note(decoded(file.read())))
        return TEXT.fullmatch(text).groupdict(), text, signatures
    except (OSError, ValueError, AttributeError, RecursionError):
        raise Failed(f"{path} cannot be read as a receipt.") from None


def read_history(path):
    """The export, and what the shared history check says of it. Data no export holds cannot be read."""
    try:
        with open(path, "rb") as file:
            exported = json.loads(decoded(file.read()))
        events, versions = exported["events"], exported["versions"]
        if (type(exported["system_id"]) is not int or type(exported["company_id"]) is not int
                or type(events) is not list or type(versions) is not list
                or not all(isinstance(event, dict) and set(history.FIELDS) <= event.keys() for event in events)):
            raise ValueError("not an export")
        return exported, history.check(events, versions)
    except (OSError, *UNREADABLE):
        raise Failed(f"{path} cannot be read as an exported history.") from None


def given_keys(texts):
    keys = {}
    for number, text in enumerate(texts, start=1):
        if text.strip().startswith("PRIVATE+KEY+"):  # never printed: its base64 can hold "+" itself
            raise Failed(f"Key {number} is a signing key, which must stay secret. "
                         "Give the public key the key command printed.")
        try:
            key = signed_note.verifier(text.strip())
        except ValueError:
            raise Failed(f"Key {number} is not a public key made by the key command. "
                         "Give the key itself, as the key command printed it, not the name of a file.") from None
        keys[key.name, key.id] = key
    return keys


def counted(number: int) -> str:
    return "1 entry" if number == 1 else f"{number} entries"


def check(asked) -> list[str]:
    said, text, signatures = read_receipt(asked.receipt)
    exported, found = read_history(asked.history)
    keys = given_keys(asked.key)

    verified = []
    for name, key_id, signature in signatures:
        if (name, key_id) in keys:  # a line by a key not given is ignored
            if not signed_note.verifies(keys[name, key_id], text, signature):
                raise Failed(f"The receipt's signature by {name} does not verify.")
            verified.append(name)
    if not verified:  # named as the note claims them: the start of the public key the key command printed
        claimed = ", ".join(f"{name}+{key_id.hex()}" for name, key_id, _ in signatures)
        raise Failed(f"The receipt says it was signed by {claimed}, not by any key you gave. "
                     "Give the public key you saved that begins with that name and key ID.")
    if said["service"] not in verified:
        raise Failed(f"The receipt names service {said['service']}, but it is signed by the key of {verified[0]}.")

    system, company, entries = (int(said[name]) for name in ("system", "company", "entries"))
    events = exported["events"]
    for event in events:
        if event["system_id"] != system:  # the system is in each entry's hash
            raise Failed(f"The receipt is for system {system}; the history is of system {event['system_id']}.")
    for event in events:  # and so is the company; the export's own field is covered by no hash
        if event["company_id"] != company:
            raise Failed(f"The receipt is for company {company}; the history is of company {event['company_id']}.")

    if len(events) < entries:
        raise Failed(f"The receipt counts {counted(entries)}; the history has only {len(events)}.")
    if events[entries - 1]["hash"] != said["last"]:
        raise Failed(f"Entry {entries} of the history differs from the receipt: the history up to it was changed.")

    if not found["ok"]:
        raise Failed(found["problem"])
    lines = [f"The history matches the receipt signed by {said['service']} at {said['time']}: "
             f"system {system}, company {company}, {counted(entries)}."]
    if after := len(events) - entries:
        lines.append(f"{counted(after)} came after this receipt. "
                     f"Only a later receipt can show {'it was' if after == 1 else 'they were'} not rewritten.")
    return [*lines, "The history check found no problem."]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.check_receipt",
        description="Check a receipt against an exported history. Reads no database and no network.")
    parser.add_argument("--key", action="append", required=True, help="a public key the key command printed")
    parser.add_argument("--receipt", required=True, help="the receipt, as text or the whole answer it came in")
    parser.add_argument("--history", required=True, help="the history, saved from GET /systems/{id}/export")
    try:
        lines = check(parser.parse_args(argv))
    except Failed as failure:
        print(failure)
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
