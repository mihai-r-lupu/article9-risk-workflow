"""Who is asking: tokens, sign-in and its limit, passwords, and what an admin does with accounts."""

import hashlib
import math
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import accounts, content, db, models
from .models import Refused, not_found, refusals

IDLE = timedelta(hours=1)  # a token ends this long after its last use,
LIFE = timedelta(hours=10)  # and this long after sign-in whatever the use
WINDOW = timedelta(minutes=15)  # how long a failed sign-in counts
PER_EMAIL, PER_ADDRESS = 5, 20  # failures within the window before an address has to wait
OPEN = {("POST", "/sign-in"), ("POST", "/accounts/setup")}  # the routes that ask for no token
SENDING = {("POST", "/monitoring/results"), ("POST", "/monitoring/incidents")}  # a monitoring key's, not a token
SHOWN = ("id", "email", "name", "admin", "created_by", "created_at", "disabled_by", "disabled_at")
# What a setup code can still be used for. One definition, asked before and again while using it.
REDEEMABLE = ("email_key = %s AND setup_code_hash = %s AND setup_code_expires_at > %s "
              "AND password_hash IS NULL AND disabled_at IS NULL")

router = APIRouter()
bearer = HTTPBearer(auto_error=False)
Sent = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]


@dataclass(frozen=True)
class Account:
    """Whoever is asking."""

    id: int
    name: str
    email_key: str
    company_id: int
    admin: bool
    token: str  # the digest of the token this request came with


def unauthenticated():
    return Refused(401, "unauthenticated", "Sign in first.", headers={"WWW-Authenticate": "Bearer"})


def signed_in(request: Request, sent: Sent) -> Account | None:
    """The one place a person's token is read. Every route asks it, unless the route is in OPEN or
    SENDING (those take a monitoring key: `monitoring.sending_key`).

    Noting the token's use is a transaction of its own: inside a read's snapshot, two requests
    with one token at the same moment would fail.
    """
    if (request.method, request.scope["route"].path) in OPEN | SENDING:
        return None
    if sent:
        now = db.now()
        with db.transaction() as cursor:
            account = db.one(
                cursor,
                "UPDATE tokens t SET last_used_at = %s FROM accounts a "
                "WHERE t.digest = %s AND t.ended_at IS NULL AND t.last_used_at > %s AND t.created_at > %s "
                "AND a.id = t.account_id AND a.disabled_at IS NULL "
                "RETURNING a.id, a.name, a.email_key, a.company_id, a.admin, t.digest AS token",
                now, accounts.digest(sent.credentials), now - IDLE, now - LIFE,
            )
        if account:
            return Account(**account)
    raise unauthenticated()


Actor = Annotated[Account, Depends(signed_in)]


def admin_only(actor: Actor) -> Account:
    if not actor.admin:
        raise Refused(403, "admin_only", "Only an admin can do this.")
    return actor


Admin = Annotated[Account, Depends(admin_only)]


# --- Tokens ------------------------------------------------------------------------------

def issue_token(cursor, account_id) -> str:
    token, now = accounts.new_token(), db.now()
    db.insert(cursor, "tokens", digest=accounts.digest(token), account_id=account_id,
              created_at=now, last_used_at=now)
    return token


def end_tokens(cursor, column, value):
    """End the live tokens with this digest, or of this account."""
    cursor.execute(f"UPDATE tokens SET ended_at = %s WHERE {column} = %s AND ended_at IS NULL", [db.now(), value])


# --- The limit on failures ---------------------------------------------------------------

def address_of(request) -> str:
    """The connection's peer as the server sees it, never something a header says."""
    return request.client.host if request.client else ""


def refuse_if_limited(cursor, address, email):
    """Called before any password is checked.

    It first takes the address's turn, held until the transaction ends, so that tries made at
    the same moment are checked and counted one at a time.
    """
    turn = int.from_bytes(hashlib.sha256(address.encode()).digest()[:8], "big", signed=True)
    cursor.execute("SELECT pg_advisory_xact_lock(%s)", [turn])
    now = db.now()
    failed = db.many(cursor, "SELECT email, at FROM sign_in_failures WHERE address = %s AND at > %s ORDER BY at",
                     address, now - WINDOW)
    of_email = [failure["at"] for failure in failed if failure["email"] == email]
    of_all = [failure["at"] for failure in failed]
    # A rule blocks until fewer than its number of failures are younger than the window.
    waits = [times[-most] + WINDOW - now
             for times, most in ((of_email, PER_EMAIL), (of_all, PER_ADDRESS)) if len(times) >= most]
    if waits:
        seconds = max(1, math.ceil(max(waits).total_seconds()))
        raise Refused(429, "too_many_failures", "Too many failed sign-ins from here. Try again later.",
                      headers={"Retry-After": str(seconds)})


def count_failure(cursor, address, email):
    db.insert(cursor, "sign_in_failures", address=address, email=email, at=db.now())


def require_uncommon(password):
    if accounts.is_common(password):
        raise Refused(422, "common_password", "This password is on a list of common passwords. Choose another.")


# --- Signing in and out ------------------------------------------------------------------

@router.post("/sign-in", responses=refusals(400, 422, 429))
def sign_in(body: models.SignIn, request: Request, sent: Sent):
    email, address = accounts.email_key(body.email), address_of(request)
    with db.transaction() as cursor:
        refuse_if_limited(cursor, address, email)
        # FOR SHARE waits for a change of this password, so the old one cannot slip past it.
        account = db.one(
            cursor, "SELECT id, password_hash, disabled_at FROM accounts WHERE email_key = %s FOR SHARE", email)
        stored = account and account["password_hash"]
        # One check whoever it is, so that every failure takes the same time.
        right = accounts.password_matches(stored or accounts.NOBODY, body.password)
        if right and stored and account["disabled_at"] is None:
            if sent:
                end_tokens(cursor, "digest", accounts.digest(sent.credentials))
            return {"token": issue_token(cursor, account["id"])}
        count_failure(cursor, address, email)
    # Raised out here: inside the transaction it would undo the count.
    raise Refused(401, "sign_in_failed",
                  "Sign-in failed: the email or password is wrong, or this account cannot sign in.")


@router.post("/sign-out", status_code=204)
def sign_out(actor: Actor):
    with db.transaction() as cursor:
        end_tokens(cursor, "digest", actor.token)


@router.post("/accounts/setup", status_code=204, responses=refusals(400, 422))
def choose_first_password(body: models.Setup):
    wanted = (accounts.email_key(body.email), accounts.digest(body.setup_code), db.now())
    failed = Refused(401, "setup_failed",
                     "The email or setup code is wrong, or the code can no longer be used.")
    with db.transaction() as cursor:
        if not db.one(cursor, f"SELECT id FROM accounts WHERE {REDEEMABLE}", *wanted):
            raise failed  # before any hashing: an unknown code costs nothing
        require_uncommon(body.password)
        used = cursor.execute(
            "UPDATE accounts SET password_hash = %s, setup_code_hash = NULL, setup_code_expires_at = NULL "
            f"WHERE {REDEEMABLE}", [accounts.HASHER.hash(body.password), *wanted])
        if not used.rowcount:
            raise failed  # used or replaced since it was looked at


# --- Your own account --------------------------------------------------------------------

def shown(account) -> dict:
    """An account as an answer carries it: never its password, hash or code."""
    return content.plain({**{name: account[name] for name in SHOWN},
                          "password_chosen": account["password_hash"] is not None})


@router.get("/me")
def read_me(actor: Actor):
    with db.transaction(snapshot=True) as cursor:
        account = db.one(
            cursor,
            "SELECT a.*, c.name AS company FROM accounts a JOIN companies c ON c.id = a.company_id WHERE a.id = %s",
            actor.id,
        )
        return {**shown(account), "company": account["company"]}


@router.post("/me/password", responses=refusals(400, 403, 422, 429))
def change_password(body: models.PasswordChange, request: Request, actor: Actor):
    address = address_of(request)
    with db.transaction() as cursor:
        refuse_if_limited(cursor, address, actor.email_key)
        stored = db.one(cursor, "SELECT password_hash FROM accounts WHERE id = %s FOR NO KEY UPDATE", actor.id)
        if accounts.password_matches(stored["password_hash"], body.current_password):
            require_uncommon(body.new_password)
            db.update(cursor, "accounts", actor.id, password_hash=accounts.HASHER.hash(body.new_password))
            end_tokens(cursor, "account_id", actor.id)
            return {"token": issue_token(cursor, actor.id)}
        count_failure(cursor, address, actor.email_key)
    raise Refused(403, "wrong_password", "Your current password is wrong.")


# --- Accounts of the company -------------------------------------------------------------

def company_account(cursor, actor, account_id, lock=""):
    account = db.one(cursor, f"SELECT * FROM accounts WHERE id = %s AND company_id = %s {lock}",
                     account_id, actor.company_id)
    if not account:
        raise not_found("account")
    return account


def require_enabled(account):
    if account["disabled_at"]:
        raise Refused(409, "account_disabled", "This account is disabled.")


@router.get("/accounts")
def list_accounts(actor: Actor):
    with db.transaction(snapshot=True) as cursor:
        found = db.many(cursor, "SELECT * FROM accounts WHERE company_id = %s ORDER BY id", actor.company_id)
        return [shown(account) for account in found]


@router.post("/accounts", status_code=201, responses=refusals(400, 403, 409, 422))
def create_account(body: models.NewAccount, admin: Admin):
    with db.transaction() as cursor:
        created = accounts.create(cursor, admin.company_id, body.email, body.name, body.admin, admin.id)
        if not created:
            raise Refused(409, "email_taken", "An account with this email already exists.")
        account, code = created
        return {**shown(account), "setup_code": code}


@router.post("/accounts/{account_id}/setup-code", responses=refusals(403, 404, 409, 422))
def new_setup_code(account_id: int, admin: Admin):
    with db.transaction() as cursor:
        # Locked: a setup under way finishes first, or finds its code replaced.
        account = company_account(cursor, admin, account_id, "FOR NO KEY UPDATE")
        require_enabled(account)
        if account["password_hash"]:
            raise Refused(409, "password_already_set", "This account has already chosen a password.")
        account, code = accounts.give_setup_code(cursor, account_id)
        return {**shown(account), "setup_code": code}


@router.post("/accounts/{account_id}/disable", responses=refusals(403, 404, 409, 422))
def disable_account(account_id: int, admin: Admin):
    with db.transaction() as cursor:
        # One disable at a time in a company, and whoever waited reads both accounts again. So two
        # admins, or a ring of them, cannot leave the company without one.
        db.one(cursor, "SELECT id FROM companies WHERE id = %s FOR NO KEY UPDATE", admin.company_id)
        if company_account(cursor, admin, admin.id)["disabled_at"]:
            raise unauthenticated()
        account = company_account(cursor, admin, account_id)
        if account_id == admin.id:
            raise Refused(409, "own_account", "You cannot disable your own account.")
        require_enabled(account)
        account = db.update(cursor, "accounts", account_id, disabled_at=db.now(), disabled_by=admin.id)
        end_tokens(cursor, "account_id", account_id)
        return shown(account)
