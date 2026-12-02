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
def transaction(snapshot: bool = False):
    """Commits on success, rolls back on any exception.

    Writers run READ COMMITTED: after waiting for the system lock, each statement sees what
    the previous writer committed. Readers take one REPEATABLE READ snapshot, so a version
    is never assembled from two different moments.
    """
    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row) as connection:
        connection.isolation_level = (
            psycopg.IsolationLevel.REPEATABLE_READ if snapshot else psycopg.IsolationLevel.READ_COMMITTED
        )
        with connection.cursor() as cursor:
            yield cursor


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
