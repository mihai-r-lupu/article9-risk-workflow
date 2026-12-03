"""Create the company and its first admin. No password is ever given here.

    python -m app.first_admin --company NAME --email EMAIL --name NAME
"""

import argparse
import sys
from datetime import timezone

from pydantic import ValidationError

from . import accounts, db, models


class Asked(models.Body):  # trimmed and checked as in a request
    company: models.Required
    email: models.Email
    name: models.Required


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.first_admin", description="Create the company and its first admin.")
    for option in Asked.model_fields:
        parser.add_argument(f"--{option}", required=True)
    try:
        asked = Asked(**vars(parser.parse_args(argv)))
    except ValidationError as error:
        first = error.errors()[0]
        parser.error(f"--{first['loc'][0]}: {first['msg']}")

    with db.transaction() as cursor:
        # One run at a time: of two made at the same moment, the second finds the first one's admin.
        cursor.execute("LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE")
        admins = db.many(cursor, "SELECT * FROM accounts WHERE admin")
        if not admins:
            company = db.insert(cursor, "companies", name=asked.company)
            admin, code = accounts.create(cursor, company["id"], asked.email, asked.name, True, None)
            said = f"Created company {company['name']} and admin {admin['email']}."
        elif (len(admins) == 1 and admins[0]["password_hash"] is None
              and admins[0]["email_key"] == accounts.email_key(asked.email)):
            # The one way back in when the first code ran out before it was used.
            admin, code = accounts.give_setup_code(cursor, admins[0]["id"])
            said = f"Admin {admin['email']} has not chosen a password yet."
        else:
            print("An admin already exists. Nothing was created.")
            return 1

    until = admin["setup_code_expires_at"].astimezone(timezone.utc)
    print(said)
    print(f"Setup code, shown once, valid until {until:%Y-%m-%d %H:%M} UTC: {code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
