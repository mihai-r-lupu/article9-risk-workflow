"""Create a company and its first admin. No password is ever given here.

    OWNER_DATABASE_URL=... python -m app.first_admin --company NAME --email EMAIL --name NAME

The command connects as the owner of the tables, named by that variable: the service's own login
can neither create a company nor see more than one.
"""

import argparse
import os
import sys
from datetime import timezone

from pydantic import ValidationError

from . import accounts, db, models

OWNER = "OWNER_DATABASE_URL"


class Asked(models.Body):  # trimmed and checked as in a request
    company: models.Required
    email: models.Email
    name: models.Required


def same_company(name: str) -> str:
    """How company names are compared: ignoring case and spaces at either end."""
    return name.strip().casefold()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.first_admin", description="Create a company and its first admin.")
    for option in Asked.model_fields:
        parser.add_argument(f"--{option}", required=True)
    try:
        asked = Asked(**vars(parser.parse_args(argv)))
    except ValidationError as error:
        first = error.errors()[0]
        parser.error(f"--{first['loc'][0]}: {first['msg']}")
    if not os.environ.get(OWNER):
        parser.error(f"{OWNER} is not set. It names the database as the tables' owner.")

    email = accounts.email_key(asked.email)
    with db.transaction(url=os.environ[OWNER]) as cursor:
        # One run at a time: of two made at the same moment, the second finds what the first made.
        cursor.execute("LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE")
        company = next((found for found in db.many(cursor, "SELECT * FROM companies ORDER BY id")
                        if same_company(found["name"]) == same_company(asked.company)), None)
        if company:
            admins = db.many(cursor, "SELECT * FROM accounts WHERE admin AND company_id = %s", company["id"])
            if len(admins) != 1 or admins[0]["password_hash"] is not None or admins[0]["email_key"] != email:
                print("An admin already exists. Nothing was created.")
                return 1
            # The one way back in when the first code ran out before it was used.
            admin, code = accounts.give_setup_code(cursor, admins[0]["id"])
            said = f"Admin {admin['email']} has not chosen a password yet."
        elif db.one(cursor, "SELECT 1 FROM accounts WHERE email_key = %s", email):
            print("An account with this email already exists. Nothing was created.")
            return 1
        else:
            company = db.insert(cursor, "companies", name=asked.company)
            admin, code = accounts.create(cursor, company["id"], asked.email, asked.name, True, None)
            said = f"Created company {company['name']} and admin {admin['email']}."

    until = admin["setup_code_expires_at"].astimezone(timezone.utc)
    print(said)
    print(f"Setup code, shown once, valid until {until:%Y-%m-%d %H:%M} UTC: {code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
