"""Probe proposed admission lease timing in a disposable PostgreSQL model."""

from datetime import datetime
from secrets import token_hex
from typing import cast

from sqlalchemy import Connection, Engine
from veriq.database import create_database_engine, database_url

SCHEMA = "veriq_test_admission_lease"
OWNER = "veriq_test_lease_owner"
CALLER = "veriq_test_lease_caller"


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
        # token_hex contains only hexadecimal characters; never log the secret.
        db.exec_driver_sql(
            f"CREATE ROLE {CALLER} LOGIN NOINHERIT NOSUPERUSER "
            f"NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '{secret}'"
        )
        db.exec_driver_sql(f"GRANT USAGE ON SCHEMA {SCHEMA} TO {OWNER},{CALLER}")
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.gate (
                singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
                lease_until timestamptz,
                lock_marker integer NOT NULL DEFAULT 0
            )
        """)
        db.exec_driver_sql(f"INSERT INTO {SCHEMA}.gate(singleton) VALUES (true)")
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.admission_events (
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
        for table in ("gate", "admission_events", "synthetic_tenants"):
            db.exec_driver_sql(f"REVOKE ALL ON TABLE {SCHEMA}.{table} FROM PUBLIC")
        db.exec_driver_sql(f"GRANT SELECT ON {SCHEMA}.gate TO {OWNER}")
        # PostgreSQL requires column UPDATE privilege for SELECT FOR SHARE.
        db.exec_driver_sql(f"GRANT UPDATE(lock_marker) ON {SCHEMA}.gate TO {OWNER}")
        db.exec_driver_sql(
            f"GRANT INSERT(marker) ON {SCHEMA}.admission_events TO {OWNER}"
        )
        db.exec_driver_sql(f"""
            CREATE FUNCTION {SCHEMA}.model_first() RETURNS boolean
            LANGUAGE sql SECURITY DEFINER
            SET search_path TO pg_catalog, pg_temp AS $body$
                SELECT (clock_timestamp() < lease_until) IS TRUE
                FROM {SCHEMA}.gate WHERE singleton=true
            $body$
        """)
        db.exec_driver_sql(f"""
            CREATE FUNCTION {SCHEMA}.model_finish() RETURNS boolean
            LANGUAGE plpgsql SECURITY DEFINER
            SET search_path TO pg_catalog, pg_temp AS $body$
            DECLARE allowed_now boolean;
            BEGIN
                SELECT (clock_timestamp() < lease_until) IS TRUE
                  INTO allowed_now
                  FROM {SCHEMA}.gate WHERE singleton=true FOR SHARE NOWAIT;
                IF allowed_now IS NOT TRUE THEN
                    RETURN false;
                END IF;
                INSERT INTO {SCHEMA}.admission_events(marker) VALUES ('A');
                RETURN true;
            END;
            $body$
        """)
        for name in ("model_first", "model_finish"):
            db.exec_driver_sql(f"ALTER FUNCTION {SCHEMA}.{name}() OWNER TO {OWNER}")
            db.exec_driver_sql(f"REVOKE ALL ON FUNCTION {SCHEMA}.{name}() FROM PUBLIC")
            db.exec_driver_sql(
                f"GRANT EXECUTE ON FUNCTION {SCHEMA}.{name}() TO {CALLER}"
            )


def set_lease(admin: Engine, interval: str | None) -> None:
    with admin.begin() as db:
        db.exec_driver_sql(
            f"UPDATE {SCHEMA}.gate "
            "SET lease_until=CASE WHEN %s::text IS NULL THEN NULL "
            "ELSE clock_timestamp() + %s::interval END WHERE singleton=true",
            (interval, interval),
        )


def first(db: Connection) -> bool:
    return cast(
        bool,
        db.exec_driver_sql(f"SELECT {SCHEMA}.model_first()").scalar_one(),
    )


def finish(db: Connection) -> bool:
    return cast(
        bool,
        db.exec_driver_sql(f"SELECT {SCHEMA}.model_finish()").scalar_one(),
    )


def state(admin: Engine) -> tuple[datetime | None, int, tuple[tuple[str, str], ...]]:
    with admin.connect() as db:
        lease = cast(
            datetime | None,
            db.exec_driver_sql(f"SELECT lease_until FROM {SCHEMA}.gate").scalar_one(),
        )
        count = cast(
            int,
            db.exec_driver_sql(
                f"SELECT count(*) FROM {SCHEMA}.admission_events"
            ).scalar_one(),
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
        return lease, count, tenants


def pause_past_lease(db: Connection, lease: datetime) -> None:
    # Synchronize to the database timestamp; cap the pause and statement time.
    db.exec_driver_sql(
        "SELECT pg_sleep(LEAST(2.0, GREATEST(0.0, "
        "EXTRACT(EPOCH FROM (%s::timestamptz - clock_timestamp())) + 0.1)))",
        (lease,),
    )


def main() -> None:
    secret = token_hex(32)
    admin = create_database_engine()
    caller: Engine | None = None
    try:
        setup(admin, secret)
        caller = create_database_engine(
            database_url().set(username=CALLER, password=secret)
        )
        assert state(admin) == (
            None,
            0,
            (("A", "unchanged A"), ("B", "unchanged B")),
        )
        with admin.connect() as db:
            # Controlled timestamps prove the strict boundary, including equality.
            assert db.exec_driver_sql("""
                WITH sample AS MATERIALIZED (SELECT clock_timestamp() AS t)
                SELECT ((t - interval '1 microsecond') < t) IS TRUE,
                       (t < t) IS TRUE,
                       ((t + interval '1 microsecond') < t) IS TRUE
                  FROM sample
            """).one() == (True, False, False)

        with caller.connect() as reader:
            with reader.begin():
                reader.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                assert not first(reader)
                assert not finish(reader)
            assert state(admin)[1] == 0

            set_lease(admin, "3 seconds")
            before = state(admin)
            with reader.begin():
                assert first(reader)
                assert finish(reader)
            assert state(admin)[1] == 1
            assert state(admin)[0] == before[0]

            set_lease(admin, "-1 second")
            expired = state(admin)
            with reader.begin():
                assert not first(reader)
                assert not finish(reader)
            assert state(admin) == expired

            set_lease(admin, "1 second")
            with reader.begin():
                reader.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                started = cast(
                    datetime,
                    reader.exec_driver_sql(
                        "SELECT transaction_timestamp()"
                    ).scalar_one(),
                )
                assert first(reader)
                lease = state(admin)[0]
                assert lease is not None and started < lease
                pause_past_lease(reader, lease)
                assert reader.exec_driver_sql(
                    "SELECT clock_timestamp() >= %s::timestamptz", (lease,)
                ).scalar_one()
                assert not finish(reader)
            assert state(admin)[1] == 1

            set_lease(admin, "1 second")
            with reader.begin():
                reader.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                assert first(reader)
                assert finish(reader)
                accepted_lease = state(admin)[0]
                assert accepted_lease is not None
                pause_past_lease(reader, accepted_lease)
                assert reader.exec_driver_sql(
                    "SELECT clock_timestamp() >= %s::timestamptz",
                    (accepted_lease,),
                ).scalar_one()
            assert state(admin)[1] == 2
            with reader.begin():
                assert not first(reader)
                assert not finish(reader)
            assert state(admin)[1] == 2

            set_lease(admin, "1 second")
            transaction = reader.begin()
            try:
                reader.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                assert first(reader)
                assert finish(reader)
                rollback_lease = state(admin)[0]
                assert rollback_lease is not None
                pause_past_lease(reader, rollback_lease)
                assert state(admin)[1] == 2  # uncommitted event is invisible
            finally:
                # Forced test rollback; lease expiry does not commit the event.
                transaction.rollback()
            assert state(admin)[1] == 2

            # No controller renewal: the unchanged lease admits before its end
            # and rejects after its end, without any SQL invalidation signal.
            set_lease(admin, "1 second")
            unchanged_lease = state(admin)[0]
            assert unchanged_lease is not None
            with reader.begin():
                assert first(reader)
            with reader.begin():
                reader.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                pause_past_lease(reader, unchanged_lease)
                assert not first(reader)
                assert not finish(reader)
            assert state(admin)[0] == unchanged_lease
            assert state(admin)[1] == 2
            assert state(admin)[2] == (
                ("A", "unchanged A"),
                ("B", "unchanged B"),
            )
        print("Lease boundary, second read, post-lease commit and rollback passed")
    finally:
        if caller is not None:
            caller.dispose()
        admin.dispose()


if __name__ == "__main__":
    main()
