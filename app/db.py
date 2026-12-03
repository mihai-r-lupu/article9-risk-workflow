"""Database access: one connection and one transaction per request."""

import os
from contextlib import contextmanager
from datetime import datetime, timezone

import psycopg
from psycopg import sql
from psycopg.rows import dict_row


def now() -> datetime:
    """The server's clock: every time the service stamps or compares comes from here."""
    return datetime.now(timezone.utc)


@contextmanager
def transaction(company: int | None = None, snapshot: bool = False, url: str | None = None):
    """Commits on success, rolls back on any exception.

    `company` is whose rows the transaction may see and write: the database refuses the rest, and
    without one it gives no company's rows. `url` is for the operator's command, which connects as
    the tables' owner.

    Writers run READ COMMITTED: after waiting for the system lock, each statement sees what
    the previous writer committed. Readers take one REPEATABLE READ snapshot, so a version
    is never assembled from two different moments.
    """
    with psycopg.connect(url or os.environ["DATABASE_URL"], row_factory=dict_row) as connection:
        connection.isolation_level = (
            psycopg.IsolationLevel.REPEATABLE_READ if snapshot else psycopg.IsolationLevel.READ_COMMITTED
        )
        with connection.cursor() as cursor:
            if company is not None:
                use_company(cursor, company)
            yield cursor


def use_company(cursor, company_id) -> None:
    """Until the transaction ends, the database shows and takes this company's rows only."""
    cursor.execute("SELECT set_config('app.company', %s, true)", [str(company_id)])


def one(cursor, query, *params):
    return cursor.execute(query, params).fetchone()


def many(cursor, query, *params):
    return cursor.execute(query, params).fetchall()


def insert(cursor, table, **values):
    query = sql.SQL("INSERT INTO {} ({}) VALUES ({}) RETURNING *").format(
        sql.Identifier(table),
        sql.SQL(", ").join(map(sql.Identifier, values)),
        sql.SQL(", ").join(sql.Placeholder() * len(values)),
    )
    return cursor.execute(query, list(values.values())).fetchone()


def update(cursor, table, row_id, **values):
    query = sql.SQL("UPDATE {} SET {} WHERE id = %s RETURNING *").format(
        sql.Identifier(table),
        sql.SQL(", ").join(sql.SQL("{} = %s").format(sql.Identifier(name)) for name in values),
    )
    return cursor.execute(query, [*values.values(), row_id]).fetchone()
