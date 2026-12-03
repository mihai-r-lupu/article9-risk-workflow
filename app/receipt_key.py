"""Make the key the service signs receipts with. It needs no database.

    python -m app.receipt_key --name NAME --file PATH
"""

import argparse
import contextlib
import os
import sys

from . import signed_note


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.receipt_key", description="Make the key the service signs receipts with.")
    parser.add_argument("--name", required=True, help="the service's name, such as its domain")
    parser.add_argument("--file", required=True, help="where to write the signing key; it must not exist yet")
    asked = parser.parse_args(argv)
    if not signed_note.good_name(asked.name):
        print("A key name must not be empty or hold spaces, '+' or control characters.")
        return 1
    signing, public = signed_note.generate(asked.name)
    try:
        # Created here, never opened if it exists, and only ever readable and writable by its owner.
        written = os.open(asked.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print(f"{asked.file} already exists. Nothing was written.")
        return 1
    except OSError:  # a folder that does not exist, that it may not write in, or a path under a file
        print(f"{asked.file} cannot be written. Nothing was written.")
        return 1
    try:
        with os.fdopen(written, "w") as file:
            file.write(signing + "\n")
    except OSError:  # created, but not finished: nothing is left behind
        with contextlib.suppress(OSError):
            os.unlink(asked.file)
        print(f"{asked.file} cannot be written. Nothing was written.")
        return 1
    print(f"Signing key written to {asked.file}. Keep it secret.")
    print("Public key, to save and give to whoever checks receipts:")
    print(public)
    return 0


if __name__ == "__main__":
    sys.exit(main())
