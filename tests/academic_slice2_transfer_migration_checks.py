"""Exercise the closed 0027 schema on a disposable populated 0026 database."""

from datetime import timedelta
from uuid import UUID, uuid4

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, Engine, event
from sqlalchemy.exc import DBAPIError
from veriq.database import create_database_engine

ORG_A, ORG_B = UUID(int=27001), UUID(int=27002)
EVENT = "public.academic_group_transfer_events"
POLICY = "public.academic_transfer_policy"


def reject(db: Connection, sql: str, params: tuple[object, ...], state: str) -> None:
    try:
        with db.begin_nested():
            db.exec_driver_sql(sql, params)
    except DBAPIError as exc:
        assert getattr(exc.orig, "sqlstate", None) == state, sql
    else:
        raise AssertionError(f"Expected {state}: {sql}")


def as_role(name: str) -> Engine:
    engine = create_database_engine()

    @event.listens_for(engine, "begin")
    def assume(db: Connection) -> None:
        db.exec_driver_sql(f"SET LOCAL ROLE {name}")

    return engine


def fixture(db: Connection) -> dict[str, UUID]:
    # Disposable 0026 upgrade fixture: avoid involving the unrelated catalog API.
    db.exec_driver_sql("ALTER TABLE public.study_groups DISABLE TRIGGER catalog_audit")
    ids = {
        key: uuid4()
        for key in (
            "actor_a",
            "student_a",
            "other_a",
            "actor_b",
            "student_b",
            "group_a1",
            "group_a2",
            "group_b1",
            "group_b2",
            "source_a",
            "target_a",
            "source_b",
            "target_b",
        )
    }
    for org, suffix in ((ORG_A, "a"), (ORG_B, "b")):
        db.exec_driver_sql(
            "INSERT INTO public.organizations(id,slug,display_name,timezone,status) "
            "VALUES (%s,%s,'Synthetic','UTC','active')",
            (org, f"transfer-{org.hex}"),
        )
        for kind in (
            ("actor", "student", "other") if suffix == "a" else ("actor", "student")
        ):
            key = f"{kind}_{suffix}"
            uid = ids[key]
            db.exec_driver_sql(
                "INSERT INTO public.users(id,email_normalized,password_hash) "
                "VALUES (%s,%s,'synthetic-only')",
                (uid, f"{uid.hex}@example.invalid"),
            )
            db.exec_driver_sql(
                "INSERT INTO public.organization_memberships"
                "(id,organization_id,user_id,status) VALUES (%s,%s,%s,'active')",
                (uid, org, uid),
            )
        for index in (1, 2):
            gid = ids[f"group_{suffix}{index}"]
            db.exec_driver_sql(
                "INSERT INTO public.study_groups"
                "(organization_id,id,title,create_digest) "
                "VALUES (%s,%s,'Synthetic',decode(repeat('00',32),'hex'))",
                (org, gid),
            )
        for kind, index in (("source", 1), ("target", 2)):
            db.exec_driver_sql(
                "INSERT INTO public.group_memberships"
                "(organization_id,id,group_id,membership_id) VALUES (%s,%s,%s,%s)",
                (
                    org,
                    ids[f"{kind}_{suffix}"],
                    ids[f"group_{suffix}{index}"],
                    ids[f"student_{suffix}"],
                ),
            )
    db.exec_driver_sql("ALTER TABLE public.study_groups ENABLE TRIGGER catalog_audit")
    return ids


def event_values(ids: dict[str, UUID]) -> tuple[object, ...]:
    return (
        uuid4(),
        ORG_A,
        uuid4(),
        ids["actor_a"],
        ids["actor_a"],
        ids["student_a"],
        ids["source_a"],
        ids["target_a"],
    )


def main() -> None:
    owner = create_database_engine()
    with owner.connect() as db:
        assert db.exec_driver_sql("SHOW server_version_num").scalar_one() == "170011"
        assert (
            db.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()
            == "0026"
        )
    with owner.begin() as db:
        ids = fixture(db)
        before = db.exec_driver_sql(
            "SELECT count(*) FROM public.group_memberships"
        ).scalar_one()
    command.upgrade(Config("alembic.ini"), "0027")
    with owner.begin() as db:
        assert (
            db.exec_driver_sql(
                "SELECT count(*) FROM public.group_memberships"
            ).scalar_one()
            == before
        )
        assert (
            db.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()
            == "0027"
        )
        assert (
            db.exec_driver_sql(
                "SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='academic_group_transfer_events'"
            ).scalar_one()
            == 11
        )
        assert (
            db.exec_driver_sql(
                "SELECT count(*) FROM pg_constraint WHERE conrelid=%s::regclass AND contype='f'",
                (EVENT,),
            ).scalar_one()
            == 4
        )
        assert db.exec_driver_sql(
            "SELECT admission_open,policy_version,admission_revision FROM " + POLICY
        ).one() == (False, 1, 1)
        assert db.exec_driver_sql(
            "SELECT privileged_idle,privileged_absolute,ordinary_idle,ordinary_absolute FROM "
            + POLICY
        ).one() == (
            timedelta(minutes=30),
            timedelta(hours=8),
            timedelta(hours=2),
            timedelta(hours=12),
        )
        for table in (EVENT, POLICY):
            assert db.exec_driver_sql(
                "SELECT relrowsecurity,relforcerowsecurity FROM pg_class WHERE oid=%s::regclass",
                (table,),
            ).one() == (True, True)
        for role in ("veriq_transfer_executor", "veriq_transfer_accounts_owner"):
            assert db.exec_driver_sql(
                "SELECT NOT rolcanlogin AND NOT rolbypassrls FROM pg_roles WHERE rolname=%s",
                (role,),
            ).scalar_one()
            for table in (EVENT, POLICY):
                assert db.exec_driver_sql(
                    "SELECT relowner<>(SELECT oid FROM pg_roles WHERE rolname=%s) "
                    "FROM pg_class WHERE oid=%s::regclass",
                    (role, table),
                ).scalar_one()
        values = event_values(ids)
        sql = (
            f"INSERT INTO {EVENT}(id,organization_id,request_id,actor_user_id,actor_membership_id,student_membership_id,source_interval_id,target_interval_id,occurred_at,action,outcome) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,clock_timestamp(),%s,%s)"
        )
        good = (*values, "roster_transfer", "succeeded")
        db.exec_driver_sql(sql, good)
        cases = (
            ({0: uuid4()}, "23505"),  # same tenant/request
            ({0: uuid4(), 1: ORG_B, 2: uuid4()}, "23503"),
            ({0: uuid4(), 2: uuid4(), 3: ids["student_a"]}, "23503"),
            ({0: uuid4(), 2: uuid4(), 5: ids["other_a"]}, "23503"),
            ({0: uuid4(), 2: uuid4(), 6: ids["source_b"]}, "23503"),
            ({0: uuid4(), 2: uuid4(), 7: ids["target_b"]}, "23503"),
            ({0: uuid4(), 2: uuid4(), 6: ids["target_a"]}, "23514"),
            ({0: uuid4(), 2: uuid4(), 8: "wrong"}, "23514"),
            ({0: uuid4(), 2: uuid4(), 9: "wrong"}, "23514"),
        )
        for changes, state in cases:
            bad = list(good)
            for index, value in changes.items():
                bad[index] = value
            reject(db, sql, tuple(bad), state)
        reject(
            db,
            sql.replace("clock_timestamp()", "'infinity'::timestamptz"),
            (uuid4(), ORG_A, uuid4(), *good[3:8], "roster_transfer", "succeeded"),
            "23514",
        )
        assert db.exec_driver_sql(f"SELECT count(*) FROM {EVENT}").scalar_one() == 1
        reject(db, f"UPDATE {POLICY} SET admission_open=true", (), "23514")
        db.exec_driver_sql(
            f"UPDATE {POLICY} SET admission_open=true,admission_revision=2"
        )
        db.exec_driver_sql(
            f"UPDATE {POLICY} SET admission_open=false,admission_revision=3"
        )
        reject(
            db,
            f"UPDATE {POLICY} SET admission_open=true,admission_revision=2",
            (),
            "23514",
        )
        reject(db, f"UPDATE {POLICY} SET policy_version=0", (), "23514")
        db.exec_driver_sql(f"UPDATE {POLICY} SET policy_version=2")
        reject(db, f"UPDATE {POLICY} SET policy_version=1", (), "23514")
        reject(
            db,
            f"UPDATE {POLICY} SET privileged_idle=interval '31 minutes'",
            (),
            "23514",
        )
        reject(db, f"DELETE FROM {POLICY}", (), "23514")
        reject(db, f"TRUNCATE {POLICY}", (), "23514")
    for role in (
        "veriq_api",
        "veriq_worker",
        "veriq_transfer_accounts_owner",
        "veriq_session_store",
    ):
        engine = as_role(role)
        with engine.begin() as db:
            for table in (EVENT, POLICY):
                assert not db.exec_driver_sql(
                    "SELECT has_table_privilege(current_user,%s,'UPDATE')", (table,)
                ).scalar_one()
                assert not db.exec_driver_sql(
                    "SELECT has_table_privilege(current_user,%s,'DELETE')", (table,)
                ).scalar_one()
            assert not db.exec_driver_sql(
                "SELECT has_table_privilege(current_user,%s,'INSERT')", (EVENT,)
            ).scalar_one()
            reject(db, sql, good, "42501")
        engine.dispose()
    executor = as_role("veriq_transfer_executor")
    with executor.begin() as db:
        assert db.exec_driver_sql(f"SELECT count(*) FROM {EVENT}").scalar_one() == 0
        reject(db, sql, (uuid4(), ORG_A, uuid4(), *good[3:]), "42501")
        db.exec_driver_sql(
            "SELECT set_config('veriq.organization_id',%s,true)", (str(ORG_A),)
        )
        assert db.exec_driver_sql(f"SELECT count(*) FROM {EVENT}").scalar_one() == 1
        reject(db, sql, (uuid4(), ORG_B, uuid4(), *good[3:]), "42501")
        with db.begin_nested() as savepoint:
            db.exec_driver_sql(sql, (uuid4(), ORG_A, uuid4(), *good[3:]))
            savepoint.rollback()
        reject(db, f"UPDATE {EVENT} SET outcome='succeeded'", (), "42501")
        reject(db, f"DELETE FROM {EVENT}", (), "42501")
        reject(db, f"TRUNCATE {EVENT}", (), "42501")
        assert not db.exec_driver_sql(
            "SELECT has_table_privilege(current_user,%s,'UPDATE')", (POLICY,)
        ).scalar_one()
    executor.dispose()
    owner.dispose()
    print("0027 populated upgrade, tenant FKs, closed policy and runtime ACL passed")


if __name__ == "__main__":
    main()
