"""Probe proposed per-incarnation SQL identity in a disposable database.

All roles, secrets, tables and the narrow SECURITY DEFINER function are test-only.
"""

from secrets import token_hex
from typing import cast

from sqlalchemy import Connection, Engine
from sqlalchemy.exc import DBAPIError
from veriq.database import create_database_engine, database_url

SCHEMA = "veriq_test_instance_identity"
OWNER = "veriq_test_identity_owner"
OLD = "veriq_test_instance_old"
NEW = "veriq_test_instance_new"
CALL = f"SELECT * FROM {SCHEMA}.try_admit(%s::text,%s::bigint,%s::bigint)"


def expect_state(db: Connection, statement: str, expected: str) -> None:
    try:
        with db.begin_nested():
            db.exec_driver_sql(statement)
    except DBAPIError as exc:
        assert getattr(exc.orig, "sqlstate", None) == expected, statement
    else:
        raise AssertionError(f"Expected SQLSTATE {expected}: {statement}")


def call(
    db: Connection,
    claimed_login: str | None,
    generation: int | None,
    version: int | None,
) -> tuple[str, str, bool]:
    return cast(
        tuple[str, str, bool],
        tuple(db.exec_driver_sql(CALL, (claimed_login, generation, version)).one()),
    )


def state(owner: Engine) -> tuple[int, int, bool, int]:
    with owner.connect() as db:
        return cast(
            tuple[int, int, bool, int],
            tuple(
                db.exec_driver_sql(
                    f"SELECT generation,policy_version,admission_open, "
                    f"(SELECT count(*) FROM {SCHEMA}.admission_events) "
                    f"FROM {SCHEMA}.gate"
                ).one()
            ),
        )


def tenants(owner: Engine) -> tuple[tuple[str, str], ...]:
    with owner.connect() as db:
        return cast(
            tuple[tuple[str, str], ...],
            tuple(
                tuple(row)
                for row in db.exec_driver_sql(
                    f"SELECT tenant, marker FROM {SCHEMA}.synthetic_tenants ORDER BY tenant"
                )
            ),
        )


def setup(owner: Engine, old_secret: str, new_secret: str) -> None:
    with owner.connect() as db:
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
    with owner.begin() as db:
        db.exec_driver_sql(f"CREATE SCHEMA {SCHEMA}")
        db.exec_driver_sql(
            f"CREATE ROLE {OWNER} NOLOGIN NOINHERIT NOSUPERUSER "
            "NOCREATEDB NOCREATEROLE NOBYPASSRLS"
        )
        # token_hex yields only hex characters; secrets stay in memory and are never logged.
        for login, secret in ((OLD, old_secret), (NEW, new_secret)):
            db.exec_driver_sql(
                f"CREATE ROLE {login} LOGIN NOINHERIT NOSUPERUSER "
                f"NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '{secret}'"
            )
        db.exec_driver_sql(f"GRANT USAGE ON SCHEMA {SCHEMA} TO {OWNER}, {OLD}, {NEW}")
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.gate (
                singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
                generation bigint NOT NULL CHECK (generation > 0),
                policy_version bigint NOT NULL CHECK (policy_version > 0),
                admission_open boolean NOT NULL
            )
        """)
        db.exec_driver_sql(f"INSERT INTO {SCHEMA}.gate VALUES (true,1,1,true)")
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.roster (
                login_name name PRIMARY KEY,
                incarnation bigint NOT NULL CHECK (incarnation > 0),
                generation bigint NOT NULL CHECK (generation > 0),
                admitted boolean NOT NULL
            )
        """)
        db.exec_driver_sql(f"INSERT INTO {SCHEMA}.roster VALUES ('{OLD}',1,1,true)")
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.admission_events (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                login_name name NOT NULL
            )
        """)
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.synthetic_tenants (
                tenant text PRIMARY KEY, marker text NOT NULL
            )
        """)
        db.exec_driver_sql(f"""
            INSERT INTO {SCHEMA}.synthetic_tenants VALUES
                ('A','unchanged A'),('B','unchanged B')
        """)
        for table in ("gate", "roster", "admission_events", "synthetic_tenants"):
            db.exec_driver_sql(f"REVOKE ALL ON TABLE {SCHEMA}.{table} FROM PUBLIC")
        db.exec_driver_sql(f"GRANT SELECT ON {SCHEMA}.gate,{SCHEMA}.roster TO {OWNER}")
        db.exec_driver_sql(
            f"GRANT INSERT (login_name) ON {SCHEMA}.admission_events TO {OWNER}"
        )
        db.exec_driver_sql(f"""
            CREATE FUNCTION {SCHEMA}.try_admit(
                claimed_login text, claimed_generation bigint, claimed_version bigint
            ) RETURNS TABLE(definer text, authenticated_login text, admitted boolean)
            LANGUAGE plpgsql SECURITY DEFINER
            SET search_path TO pg_catalog, pg_temp AS $body$
            DECLARE allowed_now boolean;
            BEGIN
                SELECT g.admission_open AND r.admitted
                       AND r.generation=g.generation
                       AND r.incarnation=g.generation
                       AND g.generation=claimed_generation
                       AND g.policy_version=claimed_version
                       AND r.login_name=session_user
                       AND claimed_login=session_user
                  INTO allowed_now
                  FROM {SCHEMA}.gate AS g
                  JOIN {SCHEMA}.roster AS r ON r.login_name=session_user
                 WHERE g.singleton=true;
                IF allowed_now IS NOT TRUE THEN
                    RETURN QUERY SELECT current_user::text, session_user::text, false;
                    RETURN;
                END IF;
                INSERT INTO {SCHEMA}.admission_events(login_name)
                    VALUES (session_user);
                RETURN QUERY SELECT current_user::text, session_user::text, true;
            END;
            $body$
        """)
        db.exec_driver_sql(
            f"ALTER FUNCTION {SCHEMA}.try_admit(text,bigint,bigint) OWNER TO {OWNER}"
        )
        db.exec_driver_sql(
            f"REVOKE ALL ON FUNCTION {SCHEMA}.try_admit(text,bigint,bigint) FROM PUBLIC"
        )
        db.exec_driver_sql(
            f"GRANT EXECUTE ON FUNCTION {SCHEMA}.try_admit(text,bigint,bigint) "
            f"TO {OLD},{NEW}"
        )


def check_roles(owner: Engine) -> None:
    with owner.connect() as db:
        for login in (OLD, NEW):
            assert db.exec_driver_sql(
                "SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,"
                "rolcreaterole,rolbypassrls FROM pg_roles WHERE rolname=%s",
                (login,),
            ).one() == (True, False, False, False, False, False)
            assert (
                db.exec_driver_sql(
                    "SELECT count(*) FROM pg_auth_members "
                    "WHERE member=(SELECT oid FROM pg_roles WHERE rolname=%s)",
                    (login,),
                ).scalar_one()
                == 0
            )
        assert db.exec_driver_sql(
            "SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,"
            "rolcreaterole,rolbypassrls FROM pg_roles WHERE rolname=%s",
            (OWNER,),
        ).one() == (False, False, False, False, False, False)


def main() -> None:
    old_secret, new_secret = token_hex(32), token_hex(32)
    owner = create_database_engine()
    old: Engine | None = None
    new: Engine | None = None
    try:
        setup(owner, old_secret, new_secret)
        check_roles(owner)
        old = create_database_engine(
            database_url().set(username=OLD, password=old_secret)
        )
        new = create_database_engine(
            database_url().set(username=NEW, password=new_secret)
        )
        before_tenants = tenants(owner)
        assert before_tenants == (("A", "unchanged A"), ("B", "unchanged B"))

        # These are actual password-authenticated physical connections, not SET ROLE.
        with old.connect() as old_connection:
            with old_connection.begin():
                old_pid = old_connection.exec_driver_sql(
                    "SELECT pg_backend_pid()"
                ).scalar_one()
                assert old_connection.exec_driver_sql(
                    "SELECT current_user,session_user"
                ).one() == (OLD, OLD)
                assert call(old_connection, OLD, 1, 1) == (OWNER, OLD, True)
            assert state(owner) == (1, 1, True, 1)

            for claimed_login, generation, version in (
                (NEW, 1, 1),
                (OLD, 2, 1),
                (OLD, 1, 2),
                (None, 1, 1),
                (OLD, None, 1),
                (OLD, 1, None),
            ):
                with old_connection.begin():
                    assert call(old_connection, claimed_login, generation, version) == (
                        OWNER,
                        OLD,
                        False,
                    )
                assert state(owner) == (1, 1, True, 1)
            with old_connection.begin():
                old_connection.exec_driver_sql(
                    "SELECT set_config('veriq.test_login',%s,true)", (NEW,)
                )
                assert call(old_connection, NEW, 1, 1) == (OWNER, OLD, False)
                expect_state(
                    old_connection, f"SET SESSION AUTHORIZATION {NEW}", "42501"
                )
                expect_state(old_connection, f"SET ROLE {OWNER}", "42501")
                for statement in (
                    f"SELECT * FROM {SCHEMA}.roster",
                    f"UPDATE {SCHEMA}.roster SET admitted=true",
                    f"INSERT INTO {SCHEMA}.roster VALUES ('x',3,3,true)",
                    f"DELETE FROM {SCHEMA}.roster",
                    f"UPDATE {SCHEMA}.gate SET admission_open=false",
                ):
                    expect_state(old_connection, statement, "42501")
            assert state(owner) == (1, 1, True, 1)

            # Controller transaction excludes old incarnation without closing its socket.
            with owner.begin() as db:
                db.exec_driver_sql(
                    f"UPDATE {SCHEMA}.gate SET generation=2 WHERE singleton=true"
                )
                db.exec_driver_sql(
                    f"DELETE FROM {SCHEMA}.roster WHERE login_name='{OLD}'"
                )
                db.exec_driver_sql(
                    f"INSERT INTO {SCHEMA}.roster VALUES ('{NEW}',2,2,true)"
                )
            assert state(owner) == (2, 1, True, 1)
            with old_connection.begin():
                assert (
                    old_connection.exec_driver_sql(
                        "SELECT pg_backend_pid()"
                    ).scalar_one()
                    == old_pid
                )
                old_connection.exec_driver_sql(
                    "SELECT set_config('veriq.test_login',%s,true)", (NEW,)
                )
                assert call(old_connection, NEW, 2, 1) == (OWNER, OLD, False)
                assert call(old_connection, OLD, 1, 1) == (OWNER, OLD, False)
            assert state(owner) == (2, 1, True, 1)

            with new.connect() as replacement, replacement.begin():
                assert replacement.exec_driver_sql(
                    "SELECT current_user,session_user"
                ).one() == (NEW, NEW)
                assert (
                    replacement.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
                    != old_pid
                )
                assert call(replacement, NEW, 2, 1) == (OWNER, NEW, True)
                expect_state(replacement, f"SET SESSION AUTHORIZATION {OLD}", "42501")
                expect_state(
                    replacement,
                    f"UPDATE {SCHEMA}.roster SET admitted=false",
                    "42501",
                )
            assert state(owner) == (2, 1, True, 2)
            assert tenants(owner) == before_tenants
        print(
            "Per-incarnation LOGIN, SECURITY DEFINER session_user, spoof denial, "
            "old live connection fencing and synthetic A/B preservation passed"
        )
    finally:
        if old is not None:
            old.dispose()
        if new is not None:
            new.dispose()
        owner.dispose()


if __name__ == "__main__":
    main()
