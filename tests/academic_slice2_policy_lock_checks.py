"""Probe proposed policy-row ACL and locks in a disposable migrated PostgreSQL."""

from concurrent.futures import Future, ThreadPoolExecutor
from datetime import timedelta
from queue import Queue
from time import monotonic, sleep
from typing import cast

from academic_catalog_checks import role
from sqlalchemy import Connection, Engine
from sqlalchemy.exc import DBAPIError
from veriq.database import create_database_engine

SCHEMA = "veriq_test_policy_lock"
TABLE = f"{SCHEMA}.policy"
EXECUTOR = "veriq_test_policy_executor"
READER = "veriq_test_policy_reader"
API = "veriq_test_policy_api"
WORKER = "veriq_test_policy_worker"
POLICY_OWNER = "veriq_test_policy_owner"
ROLES = (EXECUTOR, READER, API, WORKER, POLICY_OWNER)
LOCK = f"SELECT version FROM {TABLE} WHERE policy_key='transfer' FOR SHARE NOWAIT"
MODEL_CALL = f"SELECT {SCHEMA}.model_admit(%s,%s)"
STATE = f"""
    SELECT policy_key,version,active,privileged_idle,privileged_absolute,
           ordinary_idle,ordinary_absolute,lock_marker,
           admission_open,admission_revision
    FROM {TABLE} WHERE policy_key='transfer'
"""


def expect_state(db: Connection, statement: str, expected: str) -> None:
    try:
        with db.begin_nested():
            db.exec_driver_sql(statement)
    except DBAPIError as exc:
        assert getattr(exc.orig, "sqlstate", None) == expected, statement
    else:
        raise AssertionError(f"Expected SQLSTATE {expected}: {statement}")


def policy_state(owner: Engine) -> tuple[object, ...]:
    with owner.connect() as db:
        return tuple(db.exec_driver_sql(STATE).one())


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


def wait_blocked(
    owner: Engine,
    blocker_pid: int,
    writer_pid: int,
    future: Future[int] | Future[int | None],
) -> None:
    deadline = monotonic() + 8
    with owner.connect() as db:
        while not db.exec_driver_sql(
            "SELECT %s = ANY(pg_blocking_pids(%s))", (blocker_pid, writer_pid)
        ).scalar_one():
            if future.done():
                future.result()
                raise AssertionError("Policy writer finished before expected lock")
            assert monotonic() < deadline, "Policy writer did not reach lock"
            sleep(0.02)


def write_policy(writer: Engine, pids: Queue[int], version: int) -> int:
    with writer.begin() as db:
        db.exec_driver_sql("SET LOCAL statement_timeout='12s'")
        pids.put(db.exec_driver_sql("SELECT pg_backend_pid()").scalar_one())
        db.exec_driver_sql(
            f"UPDATE {TABLE} SET version=%s, privileged_idle=interval '20 minutes' "
            "WHERE policy_key='transfer'",
            (version,),
        )
    return version


# Test-only compare-and-swap writer: no product policy table or function exists.
def change_version(
    writer: Engine,
    expected: int,
    limits: tuple[timedelta, timedelta, timedelta, timedelta],
    pids: Queue[int] | None = None,
) -> int | None:
    with writer.begin() as db:
        db.exec_driver_sql("SET LOCAL statement_timeout='12s'")
        if pids is not None:
            pids.put(db.exec_driver_sql("SELECT pg_backend_pid()").scalar_one())
        return cast(
            int | None,
            db.exec_driver_sql(
                f"UPDATE {TABLE} SET version=version+1, privileged_idle=%s, "
                "privileged_absolute=%s, ordinary_idle=%s, ordinary_absolute=%s "
                "WHERE policy_key='transfer' AND version=%s RETURNING version",
                (*limits, expected),
            ).scalar_one_or_none(),
        )


def limits_of(
    state: tuple[object, ...],
) -> tuple[timedelta, timedelta, timedelta, timedelta]:
    return cast(tuple[timedelta, timedelta, timedelta, timedelta], state[3:7])


def switch_admission(
    writer: Engine,
    version: int,
    expected_revision: int,
    opened: bool,
    pids: Queue[int] | None = None,
) -> int | None:
    """Test-only CAS writer, separate from the policy interval version."""
    with writer.begin() as db:
        db.exec_driver_sql("SET LOCAL statement_timeout='12s'")
        if pids is not None:
            pids.put(db.exec_driver_sql("SELECT pg_backend_pid()").scalar_one())
        return cast(
            int | None,
            db.exec_driver_sql(
                f"UPDATE {TABLE} SET admission_open=%s, "
                "admission_revision=admission_revision+1 "
                "WHERE policy_key='transfer' AND version=%s "
                "AND admission_revision=%s RETURNING admission_revision",
                (opened, version, expected_revision),
            ).scalar_one_or_none(),
        )


def event_count(owner: Engine) -> int:
    with owner.connect() as db:
        return cast(
            int,
            db.exec_driver_sql(
                f"SELECT count(*) FROM {SCHEMA}.admission_events"
            ).scalar_one(),
        )


def setup(owner: Engine) -> None:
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
        for actor in ROLES:
            db.exec_driver_sql(
                f"CREATE ROLE {actor} NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS"
            )
            db.exec_driver_sql(f"GRANT USAGE ON SCHEMA {SCHEMA} TO {actor}")
        db.exec_driver_sql(f"""
            CREATE TABLE {TABLE} (
                policy_key text PRIMARY KEY CHECK (policy_key='transfer'),
                version bigint NOT NULL CHECK (version > 0),
                active boolean NOT NULL,
                privileged_idle interval NOT NULL,
                privileged_absolute interval NOT NULL,
                ordinary_idle interval NOT NULL,
                ordinary_absolute interval NOT NULL,
                lock_marker smallint NOT NULL DEFAULT 0 CHECK (lock_marker=0),
                admission_open boolean NOT NULL DEFAULT false,
                admission_revision bigint NOT NULL DEFAULT 1
                    CHECK (admission_revision > 0)
            )
        """)
        db.exec_driver_sql(f"ALTER TABLE {TABLE} OWNER TO {POLICY_OWNER}")
        db.exec_driver_sql(f"REVOKE ALL ON TABLE {TABLE} FROM PUBLIC")
        db.exec_driver_sql(f"""
            GRANT SELECT (policy_key,version,active,privileged_idle,
                          privileged_absolute,ordinary_idle,ordinary_absolute,
                          lock_marker,admission_open,admission_revision)
            ON {TABLE} TO {EXECUTOR}, {READER}
        """)
        db.exec_driver_sql(f"GRANT UPDATE (lock_marker) ON {TABLE} TO {EXECUTOR}")
        db.exec_driver_sql(f"""
            INSERT INTO {TABLE} (
                policy_key,version,active,privileged_idle,privileged_absolute,
                ordinary_idle,ordinary_absolute
            ) VALUES (
                'transfer',1,true,interval '30 minutes',interval '8 hours',
                interval '2 hours',interval '12 hours'
            )
        """)
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.admission_events (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                marker text NOT NULL CHECK (marker='synthetic admission')
            )
        """)
        db.exec_driver_sql(f"REVOKE ALL ON TABLE {SCHEMA}.admission_events FROM PUBLIC")
        db.exec_driver_sql(
            f"GRANT INSERT (marker) ON {SCHEMA}.admission_events TO {EXECUTOR}"
        )
        db.exec_driver_sql(f"""
            CREATE FUNCTION {SCHEMA}.model_admit(
                expected_version bigint, expected_revision bigint
            ) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER
            SET search_path=pg_catalog AS $$
            DECLARE current_row record;
            BEGIN
                SELECT active,admission_open,version,admission_revision
                  INTO current_row FROM {TABLE}
                 WHERE policy_key='transfer' FOR SHARE NOWAIT;
                IF NOT FOUND OR (
                    current_row.active AND current_row.admission_open
                    AND current_row.version=expected_version
                    AND current_row.admission_revision=expected_revision
                ) IS NOT TRUE THEN
                    RETURN false;
                END IF;
                INSERT INTO {SCHEMA}.admission_events(marker)
                    VALUES ('synthetic admission');
                RETURN true;
            END $$
        """)
        db.exec_driver_sql(
            f"REVOKE ALL ON FUNCTION {SCHEMA}.model_admit(bigint,bigint) FROM PUBLIC"
        )
        db.exec_driver_sql(
            f"GRANT EXECUTE ON FUNCTION {SCHEMA}.model_admit(bigint,bigint) TO {EXECUTOR}"
        )
        db.exec_driver_sql(f"""
            CREATE TABLE {SCHEMA}.synthetic_tenants (
                tenant text PRIMARY KEY, marker text NOT NULL
            )
        """)
        db.exec_driver_sql(f"""
            INSERT INTO {SCHEMA}.synthetic_tenants VALUES
                ('A','unchanged A'),('B','unchanged B')
        """)


def check_acl(owner: Engine, engines: dict[str, Engine]) -> None:
    before = policy_state(owner)
    tenant_before = tenants(owner)
    assert tenant_before == (("A", "unchanged A"), ("B", "unchanged B"))
    with owner.connect() as db:
        for actor in ROLES:
            assert db.exec_driver_sql(
                "SELECT rolcanlogin,rolinherit,rolbypassrls FROM pg_roles WHERE rolname=%s",
                (actor,),
            ).one() == (False, False, False)
        assert (
            db.exec_driver_sql(
                "SELECT count(*) FROM pg_auth_members WHERE member = ANY(%s::regrole[])",
                (list(ROLES),),
            ).scalar_one()
            == 0
        )
    with engines[EXECUTOR].begin() as db:
        assert db.exec_driver_sql("SELECT current_user").scalar_one() == EXECUTOR
        assert db.exec_driver_sql(LOCK).scalar_one() == 1
        assert db.exec_driver_sql(
            f"SELECT has_column_privilege('{TABLE}','lock_marker','UPDATE')"
        ).scalar_one()
        for column in (
            "policy_key",
            "version",
            "active",
            "privileged_idle",
            "privileged_absolute",
            "ordinary_idle",
            "ordinary_absolute",
            "admission_open",
            "admission_revision",
        ):
            assert not db.exec_driver_sql(
                f"SELECT has_column_privilege('{TABLE}','{column}','UPDATE')"
            ).scalar_one()
            expect_state(db, f"UPDATE {TABLE} SET {column}={column}", "42501")
        expect_state(
            db,
            f"INSERT INTO {TABLE}(policy_key,version,active,privileged_idle,"
            "privileged_absolute,ordinary_idle,ordinary_absolute) "
            "VALUES ('other',1,true,interval '1 minute',interval '1 hour',"
            "interval '1 minute',interval '1 hour')",
            "42501",
        )
        expect_state(db, f"DELETE FROM {TABLE} WHERE policy_key='transfer'", "42501")
        expect_state(db, f"UPDATE {TABLE} SET lock_marker=1", "23514")
        expect_state(db, f"UPDATE {TABLE} SET lock_marker=NULL", "23502")
        db.exec_driver_sql(f"UPDATE {TABLE} SET lock_marker=0")
    with engines[READER].begin() as db:
        assert (
            db.exec_driver_sql(
                f"SELECT version FROM {TABLE} WHERE policy_key='transfer'"
            ).scalar_one()
            == 1
        )
        expect_state(db, LOCK, "42501")
        expect_state(db, f"UPDATE {TABLE} SET lock_marker=0", "42501")
    for actor in (API, WORKER):
        with engines[actor].begin() as db:
            assert db.exec_driver_sql("SELECT current_user").scalar_one() == actor
            for statement in (
                f"SELECT version FROM {TABLE}",
                LOCK,
                f"UPDATE {TABLE} SET lock_marker=0",
                f"INSERT INTO {TABLE}(policy_key,version,active) VALUES ('x',1,true)",
                f"DELETE FROM {TABLE}",
                f"UPDATE {TABLE} SET admission_open=true",
                f"UPDATE {TABLE} SET admission_revision=2",
                f"SELECT {SCHEMA}.model_admit(1,1)",
            ):
                expect_state(db, statement, "42501")
    assert policy_state(owner) == before
    assert tenants(owner) == tenant_before


def check_locks(owner: Engine, engines: dict[str, Engine]) -> None:
    executor = engines[EXECUTOR]
    writer = engines[POLICY_OWNER]
    pids: Queue[int] = Queue()
    before = policy_state(owner)
    tenant_before = tenants(owner)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with executor.begin() as reader:
            reader.exec_driver_sql("SET LOCAL statement_timeout='12s'")
            assert reader.exec_driver_sql(LOCK).scalar_one() == 1
            reader_pid = reader.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
            future = pool.submit(write_policy, writer, pids, 2)
            writer_pid = pids.get(timeout=5)
            wait_blocked(owner, reader_pid, writer_pid, future)
            assert policy_state(owner) == before
        assert future.result(timeout=12) == 2
    after_commit = policy_state(owner)
    assert after_commit[1] == 2 and after_commit[3] != before[3]

    with writer.connect() as db:
        transaction = db.begin()
        try:
            db.exec_driver_sql("SET LOCAL statement_timeout='12s'")
            db.exec_driver_sql(
                f"UPDATE {TABLE} SET version=3 WHERE policy_key='transfer'"
            )
            with executor.begin() as contender:
                contender.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                expect_state(contender, LOCK, "55P03")
        finally:
            transaction.rollback()
    assert policy_state(owner) == after_commit

    with executor.begin() as first:
        first.exec_driver_sql("SET LOCAL statement_timeout='5s'")
        assert first.exec_driver_sql(LOCK).scalar_one() == 2
        with executor.begin() as second:
            second.exec_driver_sql("SET LOCAL statement_timeout='5s'")
            assert second.exec_driver_sql(LOCK).scalar_one() == 2

    with executor.connect() as first:
        transaction = first.begin()
        try:
            first.exec_driver_sql("SET LOCAL statement_timeout='5s'")
            first.exec_driver_sql(f"UPDATE {TABLE} SET lock_marker=0")
            with executor.begin() as second:
                second.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                expect_state(second, LOCK, "55P03")
        finally:
            transaction.rollback()
    assert policy_state(owner) == after_commit
    assert tenants(owner) == tenant_before


def check_versions(owner: Engine, engines: dict[str, Engine]) -> None:
    executor = engines[EXECUTOR]
    writer = engines[POLICY_OWNER]
    tenant_before = tenants(owner)
    initial = policy_state(owner)
    assert initial[1] == 2
    original = limits_of(initial)
    changed = (
        timedelta(minutes=15),
        timedelta(hours=7),
        timedelta(hours=1),
        timedelta(hours=11),
    )

    # Positive control: an unchanged version survives both READ COMMITTED reads.
    with executor.begin() as reader:
        reader.exec_driver_sql("SET LOCAL statement_timeout='5s'")
        first = reader.exec_driver_sql(f"SELECT version FROM {TABLE}").scalar_one()
        assert first == reader.exec_driver_sql(LOCK).scalar_one() == 2

    # The first read does not lock the row. Both commits happen independently.
    with executor.begin() as reader:
        reader.exec_driver_sql("SET LOCAL statement_timeout='5s'")
        first = reader.exec_driver_sql(f"SELECT version FROM {TABLE}").scalar_one()
        assert first == 2
        assert change_version(writer, 2, changed) == 3
        assert limits_of(policy_state(owner)) == changed
        assert change_version(writer, 3, original) == 4
        final = reader.exec_driver_sql(LOCK).scalar_one()
        assert final == 4 and final != first
        assert limits_of(tuple(reader.exec_driver_sql(STATE).one())) == original
    assert policy_state(owner)[1] == 4
    assert change_version(writer, 2, changed) is None
    assert policy_state(owner)[1] == 4
    assert limits_of(policy_state(owner)) == original

    # A SQL rollback publishes neither the new version nor any of four limits.
    with writer.connect() as db:
        transaction = db.begin()
        try:
            db.exec_driver_sql("SET LOCAL statement_timeout='5s'")
            assert (
                db.exec_driver_sql(
                    f"UPDATE {TABLE} SET version=version+1, privileged_idle=%s, "
                    "privileged_absolute=%s, ordinary_idle=%s, ordinary_absolute=%s "
                    "WHERE policy_key='transfer' AND version=4 RETURNING version",
                    changed,
                ).scalar_one()
                == 5
            )
            assert policy_state(owner)[1] == 4
        finally:
            transaction.rollback()
    assert policy_state(owner)[1] == 4
    assert limits_of(policy_state(owner)) == original

    # Two writers start with version 4. The second waits, then its CAS fails.
    waiting: Queue[int] = Queue()
    with ThreadPoolExecutor(max_workers=1) as pool:
        with writer.connect() as first_writer:
            transaction = first_writer.begin()
            try:
                first_writer.exec_driver_sql("SET LOCAL statement_timeout='12s'")
                first_pid = first_writer.exec_driver_sql(
                    "SELECT pg_backend_pid()"
                ).scalar_one()
                assert (
                    first_writer.exec_driver_sql(
                        f"UPDATE {TABLE} SET version=version+1, privileged_idle=%s, "
                        "privileged_absolute=%s, ordinary_idle=%s, ordinary_absolute=%s "
                        "WHERE policy_key='transfer' AND version=4 RETURNING version",
                        changed,
                    ).scalar_one()
                    == 5
                )
                future = pool.submit(change_version, writer, 4, original, waiting)
                second_pid = waiting.get(timeout=5)
                wait_blocked(owner, first_pid, second_pid, future)
                assert policy_state(owner)[1] == 4
                transaction.commit()
            finally:
                if transaction.is_active:
                    transaction.rollback()
        assert future.result(timeout=12) is None
    committed = policy_state(owner)
    assert committed[1] == 5 and limits_of(committed) == changed

    # Returning the old values is a new committed version, not transaction rollback.
    assert change_version(writer, 5, original) == 6
    restored = policy_state(owner)
    assert restored[1] == 6 and limits_of(restored) == original
    assert restored[0] == initial[0] and restored[2] == initial[2]
    assert restored[7] == initial[7]
    assert tenants(owner) == tenant_before


def check_admission(owner: Engine, engines: dict[str, Engine]) -> None:
    executor = engines[EXECUTOR]
    writer = engines[POLICY_OWNER]
    tenant_before = tenants(owner)
    initial = policy_state(owner)
    assert initial[1] == 6 and initial[2] is True
    assert initial[8:] == (False, 1)
    assert event_count(owner) == 0

    # A direct model SQL call cannot treat active=true as admission.
    with executor.begin() as db:
        assert db.exec_driver_sql(MODEL_CALL, (6, 1)).scalar_one() is False
    assert event_count(owner) == 0
    assert switch_admission(writer, 6, 1, True) == 2
    with executor.begin() as db:
        assert db.exec_driver_sql(MODEL_CALL, (6, 2)).scalar_one() is True
    assert event_count(owner) == 1
    open_before = policy_state(owner)
    for incomplete_pair in ((None, 2), (6, None), (None, None)):
        with executor.begin() as db:
            assert db.exec_driver_sql(MODEL_CALL, incomplete_pair).scalar_one() is False
        assert event_count(owner) == 1
        assert policy_state(owner) == open_before

    # open -> closed -> open preserves limits/version but invalidates old proof.
    assert switch_admission(writer, 6, 2, False) == 3
    assert switch_admission(writer, 6, 3, True) == 4
    assert policy_state(owner)[1] == 6
    assert limits_of(policy_state(owner)) == limits_of(initial)
    with executor.begin() as db:
        assert db.exec_driver_sql(MODEL_CALL, (6, 2)).scalar_one() is False
        assert db.exec_driver_sql(MODEL_CALL, (6, 4)).scalar_one() is True
    assert event_count(owner) == 2
    assert switch_admission(writer, 6, 2, False) is None
    assert switch_admission(writer, 5, 4, False) is None
    assert policy_state(owner)[8:] == (True, 4)

    # A reader already holding FOR SHARE finishes before closure can commit.
    waiting: Queue[int] = Queue()
    with ThreadPoolExecutor(max_workers=1) as pool:
        with executor.begin() as reader:
            reader.exec_driver_sql("SET LOCAL statement_timeout='12s'")
            reader_pid = reader.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
            assert reader.exec_driver_sql(MODEL_CALL, (6, 4)).scalar_one() is True
            future = pool.submit(switch_admission, writer, 6, 4, False, waiting)
            writer_pid = waiting.get(timeout=5)
            wait_blocked(owner, reader_pid, writer_pid, future)
            assert policy_state(owner)[8:] == (True, 4)
            assert event_count(owner) == 2  # uncommitted useful effect is invisible
        assert future.result(timeout=12) == 5
    assert policy_state(owner)[8:] == (False, 5)
    assert event_count(owner) == 3
    with executor.begin() as db:
        assert db.exec_driver_sql(MODEL_CALL, (6, 4)).scalar_one() is False
    assert event_count(owner) == 3

    # A writer ahead of the final read yields NOWAIT, then a closed-state denial.
    assert switch_admission(writer, 6, 5, True) == 6
    with executor.begin() as contender:
        contender.exec_driver_sql("SET LOCAL statement_timeout='5s'")
        assert contender.exec_driver_sql(
            f"SELECT version,admission_revision,admission_open FROM {TABLE}"
        ).one() == (6, 6, True)
        with writer.connect() as closing:
            transaction = closing.begin()
            try:
                closing.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                assert (
                    closing.exec_driver_sql(
                        f"UPDATE {TABLE} SET admission_open=false, "
                        "admission_revision=admission_revision+1 "
                        "WHERE policy_key='transfer' AND version=6 "
                        "AND admission_revision=6 RETURNING admission_revision"
                    ).scalar_one()
                    == 7
                )
                expect_state(contender, f"SELECT {SCHEMA}.model_admit(6,6)", "55P03")
                assert policy_state(owner)[8:] == (True, 6)
                transaction.commit()
            finally:
                if transaction.is_active:
                    transaction.rollback()
        assert contender.exec_driver_sql(MODEL_CALL, (6, 6)).scalar_one() is False
    assert policy_state(owner)[8:] == (False, 7)
    assert event_count(owner) == 3

    # A rolled-back or timed-out close never publishes false or a new revision.
    assert switch_admission(writer, 6, 7, True) == 8
    with writer.connect() as closing:
        transaction = closing.begin()
        try:
            closing.exec_driver_sql(
                f"UPDATE {TABLE} SET admission_open=false, "
                "admission_revision=admission_revision+1 "
                "WHERE policy_key='transfer' AND admission_revision=8"
            )
            assert policy_state(owner)[8:] == (True, 8)
        finally:
            transaction.rollback()
    assert policy_state(owner)[8:] == (True, 8)
    with executor.begin() as reader:
        assert reader.exec_driver_sql(LOCK).scalar_one() == 6
        with writer.connect() as closing:
            transaction = closing.begin()
            try:
                closing.exec_driver_sql("SET LOCAL lock_timeout='250ms'")
                expect_state(
                    closing,
                    f"UPDATE {TABLE} SET admission_open=false, "
                    "admission_revision=admission_revision+1 "
                    "WHERE policy_key='transfer' AND admission_revision=8",
                    "55P03",
                )
            finally:
                transaction.rollback()
        assert policy_state(owner)[8:] == (True, 8)
    assert switch_admission(writer, 6, 8, False) == 9
    with executor.begin() as db:
        assert db.exec_driver_sql(MODEL_CALL, (6, 9)).scalar_one() is False
    final = policy_state(owner)
    assert final[8:] == (False, 9)
    assert final[1] == initial[1]
    assert limits_of(final) == limits_of(initial)
    assert event_count(owner) == 3
    assert tenants(owner) == tenant_before


def main() -> None:
    owner = create_database_engine()
    engines: dict[str, Engine] = {}
    try:
        setup(owner)
        engines = {actor: role(actor) for actor in ROLES}
        check_acl(owner, engines)
        check_locks(owner, engines)
        check_versions(owner, engines)
        check_admission(owner, engines)
        print(
            "Policy model: column ACL, share/NOWAIT, writer order, rollback, "
            "reader compatibility, no-op UPDATE, version A/B/A, admission gate, "
            "closure races, stale CAS "
            "and synthetic tenant isolation passed"
        )
    finally:
        for engine in engines.values():
            engine.dispose()
        owner.dispose()


if __name__ == "__main__":
    main()
