"""Probe PostgreSQL transaction_timeout using only disposable model objects."""

import time
from secrets import token_hex
from typing import cast

from sqlalchemy import Connection, Engine, create_engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool
from veriq.database import create_database_engine, database_url

SCHEMA = "veriq_test_transaction_timeout"
OWNER = "veriq_test_timeout_owner"
CALLER = "veriq_test_timeout_caller"
TEST_LIMIT_MS = 1500  # Isolated probe value; no proposed operational default.


def setup(admin: Engine, secret: str) -> None:
    with admin.connect() as db:
        assert db.exec_driver_sql("SHOW server_version_num").scalar_one() == "170011"
        assert (
            db.exec_driver_sql(
                "SELECT version_num FROM public.alembic_version"
            ).scalar_one()
            == "0025"
        )
        assert not db.exec_driver_sql(
            "SELECT EXISTS (SELECT FROM public.organizations)"
        ).scalar_one()
    with admin.begin() as db:
        db.exec_driver_sql(f"CREATE SCHEMA {SCHEMA}")
        db.exec_driver_sql(
            f"CREATE ROLE {OWNER} NOLOGIN NOINHERIT NOSUPERUSER "
            "NOCREATEDB NOCREATEROLE NOBYPASSRLS"
        )
        # token_hex is restricted to hex; the password stays in memory.
        db.exec_driver_sql(
            f"CREATE ROLE {CALLER} LOGIN NOINHERIT NOSUPERUSER "
            f"NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '{secret}'"
        )
        db.exec_driver_sql(
            f"ALTER ROLE {CALLER} SET transaction_timeout = '{TEST_LIMIT_MS}ms'"
        )
        db.exec_driver_sql(f"GRANT USAGE ON SCHEMA {SCHEMA} TO {OWNER},{CALLER}")
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.resource (
                id integer PRIMARY KEY CHECK (id=1),
                lock_marker integer NOT NULL DEFAULT 0
            )
        """)
        db.exec_driver_sql(f"INSERT INTO {SCHEMA}.resource(id) VALUES (1)")
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.events (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                marker text NOT NULL
            )
        """)
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.synthetic_tenants (
                tenant text PRIMARY KEY, marker text NOT NULL
            )
        """)
        db.exec_driver_sql(
            f"INSERT INTO {SCHEMA}.synthetic_tenants VALUES "
            "('A','unchanged A'),('B','unchanged B')"
        )
        for table in ("resource", "events", "synthetic_tenants"):
            db.exec_driver_sql(f"REVOKE ALL ON TABLE {SCHEMA}.{table} FROM PUBLIC")
        db.exec_driver_sql(f"GRANT SELECT ON {SCHEMA}.resource TO {OWNER}")
        db.exec_driver_sql(f"GRANT UPDATE(lock_marker) ON {SCHEMA}.resource TO {OWNER}")
        db.exec_driver_sql(f"GRANT INSERT(marker) ON {SCHEMA}.events TO {OWNER}")
        db.exec_driver_sql(f"""
            CREATE FUNCTION {SCHEMA}.model_event() RETURNS void
            LANGUAGE plpgsql SECURITY DEFINER
            SET search_path TO pg_catalog, pg_temp AS $body$
            BEGIN
                PERFORM id FROM {SCHEMA}.resource WHERE id=1 FOR UPDATE NOWAIT;
                INSERT INTO {SCHEMA}.events(marker) VALUES ('A');
            END;
            $body$
        """)
        db.exec_driver_sql(f"ALTER FUNCTION {SCHEMA}.model_event() OWNER TO {OWNER}")
        db.exec_driver_sql(f"REVOKE ALL ON FUNCTION {SCHEMA}.model_event() FROM PUBLIC")
        db.exec_driver_sql(
            f"GRANT EXECUTE ON FUNCTION {SCHEMA}.model_event() TO {CALLER}"
        )


def model_event(db: Connection) -> None:
    db.exec_driver_sql(f"SELECT {SCHEMA}.model_event()")


def observed(admin: Engine) -> tuple[int, tuple[tuple[str, str], ...]]:
    with admin.connect() as db:
        count = cast(
            int,
            db.exec_driver_sql(f"SELECT count(*) FROM {SCHEMA}.events").scalar_one(),
        )
        tenants = cast(
            tuple[tuple[str, str], ...],
            tuple(
                tuple(row)
                for row in db.exec_driver_sql(
                    f"SELECT tenant,marker FROM {SCHEMA}.synthetic_tenants "
                    "ORDER BY tenant"
                )
            ),
        )
        return count, tenants


def no_wait_lock(admin: Engine, blocked: bool) -> None:
    with admin.connect() as db:
        try:
            with db.begin():
                db.exec_driver_sql(
                    f"SELECT id FROM {SCHEMA}.resource WHERE id=1 FOR UPDATE NOWAIT"
                )
        except DBAPIError as exc:
            assert blocked and getattr(exc.orig, "sqlstate", None) == "55P03"
        else:
            assert not blocked


def settings(db: Connection) -> dict[str, tuple[str, str, str]]:
    return {
        cast(str, row.name): (
            cast(str, row.setting),
            cast(str, row.source),
            cast(str, row.context),
        )
        for row in db.exec_driver_sql(
            "SELECT name,setting,source,context FROM pg_settings "
            "WHERE name IN ('transaction_timeout','statement_timeout',"
            "'idle_in_transaction_session_timeout')"
        )
    }


def wait_gone(admin: Engine, pid: int) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        with admin.connect() as db:
            exists = db.exec_driver_sql(
                "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pid=%s)", (pid,)
            ).scalar_one()
        if not exists:
            return
        time.sleep(0.05)
    raise AssertionError("Timed out waiting for test backend exit")


def main() -> None:
    secret = token_hex(32)
    admin = create_database_engine()
    caller: Engine | None = None
    client_override: Engine | None = None
    try:
        setup(admin, secret)
        caller = create_engine(
            database_url().set(username=CALLER, password=secret),
            poolclass=NullPool,
            hide_parameters=True,
            connect_args={"connect_timeout": 2},
        )
        baseline = (0, (("A", "unchanged A"), ("B", "unchanged B")))
        assert observed(admin) == baseline

        with caller.connect() as db:
            config = settings(db)
            assert config["transaction_timeout"][0] == str(TEST_LIMIT_MS)
            assert config["transaction_timeout"][1] == "user"
            assert config["transaction_timeout"][2] == "user"
            assert config["statement_timeout"][0] == "0"
            assert config["idle_in_transaction_session_timeout"][0] == "0"
            db.commit()
            with db.begin():
                model_event(db)
        assert observed(admin)[0] == 1

        # Long active statement: transaction timeout terminates the backend,
        # and the uncommitted event and row lock are rolled back.
        with caller.connect() as db:
            pid = cast(int, db.exec_driver_sql("SELECT pg_backend_pid()").scalar_one())
            model_event(db)
            assert observed(admin)[0] == 1
            no_wait_lock(admin, blocked=True)
            try:
                db.exec_driver_sql("SELECT pg_sleep(3)")
            except DBAPIError as exc:
                active_sqlstate = getattr(exc.orig, "sqlstate", None)
                assert active_sqlstate == "25P04"
                assert exc.connection_invalidated
            else:
                raise AssertionError("Active transaction was not terminated")
        wait_gone(admin, pid)
        assert observed(admin)[0] == 1
        no_wait_lock(admin, blocked=False)

        # Client-side idle time is independent from statement_timeout.
        with caller.connect() as db:
            pid = cast(int, db.exec_driver_sql("SELECT pg_backend_pid()").scalar_one())
            model_event(db)
            no_wait_lock(admin, blocked=True)
            wait_gone(admin, pid)
            try:
                db.exec_driver_sql("SELECT 1")
            except DBAPIError as exc:
                idle_sqlstate = getattr(exc.orig, "sqlstate", None)
                assert idle_sqlstate == "25P04"
                assert exc.connection_invalidated
            else:
                raise AssertionError("Idle transaction was not terminated")
        assert observed(admin)[0] == 1
        no_wait_lock(admin, blocked=False)

        # Probe all user-visible ways to change the role default on this login.
        with caller.connect() as db, db.begin():
            db.exec_driver_sql("SET LOCAL transaction_timeout = 0")
            assert settings(db)["transaction_timeout"][0] == "0"
            model_event(db)
            no_wait_lock(admin, blocked=True)
            db.exec_driver_sql("SELECT pg_sleep(2)")
            assert settings(db)["transaction_timeout"][0] == "0"
            assert observed(admin)[0] == 1
            db.rollback()
        assert observed(admin)[0] == 1
        no_wait_lock(admin, blocked=False)

        with caller.connect() as db:
            db.exec_driver_sql("SET transaction_timeout = 0")
            assert settings(db)["transaction_timeout"][0] == "0"
            db.commit()
            with db.begin():
                model_event(db)
                no_wait_lock(admin, blocked=True)
                db.exec_driver_sql("SELECT pg_sleep(2)")
                assert observed(admin)[0] == 1
                db.rollback()
        assert observed(admin)[0] == 1
        no_wait_lock(admin, blocked=False)

        # A fresh physical connection can override the role default at startup.
        client_override = create_engine(
            database_url().set(username=CALLER, password=secret),
            poolclass=NullPool,
            hide_parameters=True,
            connect_args={"connect_timeout": 2, "options": "-c transaction_timeout=0"},
        )
        with client_override.connect() as db:
            assert db.exec_driver_sql("SELECT current_user,session_user").one() == (
                CALLER,
                CALLER,
            )
            config = settings(db)
            assert config["transaction_timeout"] == ("0", "client", "user")
            assert config["statement_timeout"][0] == "0"
            assert config["idle_in_transaction_session_timeout"][0] == "0"
            model_event(db)
            no_wait_lock(admin, blocked=True)
            db.exec_driver_sql("SELECT pg_sleep(2)")
            assert db.exec_driver_sql("SELECT pg_backend_pid()").scalar_one() > 0
            no_wait_lock(admin, blocked=True)
            assert observed(admin)[0] == 1
            db.rollback()
        assert observed(admin) == (1, baseline[1])
        no_wait_lock(admin, blocked=False)

        with caller.connect() as db:
            assert settings(db)["transaction_timeout"][0] == str(TEST_LIMIT_MS)
            assert settings(db)["statement_timeout"][0] == "0"
            assert settings(db)["idle_in_transaction_session_timeout"][0] == "0"
        assert observed(admin)[1] == baseline[1]
        print(
            "transaction_timeout active/idle backend termination, rollback, "
            "lock release and caller SET bypass passed; "
            f"SQLSTATE active={active_sqlstate} idle={idle_sqlstate}"
        )
    finally:
        if client_override is not None:
            client_override.dispose()
        if caller is not None:
            caller.dispose()
        admin.dispose()


if __name__ == "__main__":
    main()
