"""Exercise 0026 Teacher authority guards on a disposable 0025 database."""

from uuid import UUID, uuid4

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, Engine, event
from sqlalchemy.exc import DBAPIError
from veriq.academic_catalog import AcademicCatalog, CatalogInput, CatalogKind
from veriq.auth_credentials import CredentialVerifier
from veriq.database import create_database_engine
from veriq.sessions import Sessions

ORG, OTHER, ADMIN, OUTSIDER = (UUID(int=22300 + i) for i in range(4))
TABLE = "public.academic_group_teacher_assignments"


def role(name: str) -> Engine:
    engine = create_database_engine()

    @event.listens_for(engine, "begin")
    def assume(db: Connection) -> None:
        db.exec_driver_sql(f"SET LOCAL ROLE {name}")

    return engine


def fixture(owner: Engine) -> tuple[UUID, UUID, UUID, UUID]:
    with owner.begin() as db:
        for org, user in ((ORG, ADMIN), (OTHER, OUTSIDER)):
            db.exec_driver_sql(
                "INSERT INTO public.organizations(id,slug,display_name,timezone,status) "
                "VALUES (%s,%s,'Writer fixture','UTC','active')",
                (org, org.hex),
            )
            db.exec_driver_sql(
                "INSERT INTO public.users(id,email_normalized,email_verified_at,password_hash) "
                "VALUES (%s,%s,clock_timestamp(),'fixture-only')",
                (user, f"{user.hex}@example.invalid"),
            )
            db.exec_driver_sql(
                "INSERT INTO public.organization_memberships"
                "(id,organization_id,user_id,status) VALUES (%s,%s,%s,'active')",
                (user, org, user),
            )
            db.exec_driver_sql(
                "INSERT INTO public.organization_roles(organization_id,id,code) "
                "VALUES (%s,%s,'org_admin')",
                (org, user),
            )
            db.exec_driver_sql(
                "INSERT INTO public.membership_roles"
                "(organization_id,membership_id,role_id) VALUES (%s,%s,%s)",
                (org, user, user),
            )
        db.exec_driver_sql("""
            INSERT INTO public.organization_role_permissions
                (organization_id,role_id,permission_code)
            SELECT r.organization_id,r.id,p.code
              FROM public.organization_roles AS r
              CROSS JOIN (VALUES ('academic.catalog.read'),
                                 ('academic.catalog.manage')) AS p(code)
             WHERE r.code='org_admin' ON CONFLICT DO NOTHING
        """)
    sessions = Sessions(role("veriq_api"), issuer=role("veriq_session_issuer"))
    verifier = CredentialVerifier(role("veriq_credential_verifier"))
    groups = (uuid4(), uuid4())
    second_a = uuid4()
    for org, user, group in zip((ORG, OTHER), (ADMIN, OUTSIDER), groups, strict=True):
        actor = sessions.issue(
            verifier.confirm(user, 1, mfa_level=1, organization_id=org)
        )
        AcademicCatalog(sessions).write(
            actor,
            org,
            CatalogKind.GROUPS,
            group,
            CatalogInput(title="Writer fixture"),
            uuid4(),
        )
        if org == ORG:
            AcademicCatalog(sessions).write(
                actor,
                ORG,
                CatalogKind.GROUPS,
                second_a,
                CatalogInput(title="Second group"),
                uuid4(),
            )
    teacher_role = uuid4()
    with owner.begin() as db:
        db.exec_driver_sql(
            "INSERT INTO public.organization_roles(organization_id,id,code) "
            "VALUES (%s,%s,'teacher')",
            (ORG, teacher_role),
        )
        db.exec_driver_sql(
            "INSERT INTO public.membership_roles"
            "(organization_id,membership_id,role_id) VALUES (%s,%s,%s)",
            (ORG, ADMIN, teacher_role),
        )
    return groups[0], second_a, groups[1], teacher_role


def insert(db: Connection, org: UUID, group: UUID, member: UUID) -> UUID:
    item = uuid4()
    db.exec_driver_sql(
        f"INSERT INTO {TABLE}(organization_id,id,group_id,membership_id,grant_epoch) "
        "SELECT %s,%s,%s,id,grant_epoch FROM public.organization_memberships "
        "WHERE organization_id=%s AND id=%s",
        (org, item, group, org, member),
    )
    return item


def expect_state(db: Connection, statement: str, expected: str) -> None:
    try:
        with db.begin_nested():
            db.exec_driver_sql(statement)
    except DBAPIError as exc:
        assert getattr(exc.orig, "sqlstate", None) == expected, statement
    else:
        raise AssertionError(f"Expected SQLSTATE {expected}: {statement}")


def revoked(db: Connection, item: UUID) -> bool:
    return bool(
        db.exec_driver_sql(
            f"SELECT revoked_at IS NOT NULL FROM {TABLE} WHERE id=%s", (item,)
        ).scalar_one()
    )


def main() -> None:
    owner = create_database_engine()
    with owner.connect() as db:
        assert db.exec_driver_sql("SHOW server_version_num").scalar_one() == "170011"
        assert (
            db.exec_driver_sql(
                "SELECT version_num FROM public.alembic_version"
            ).scalar_one()
            == "0025"
        )
    group_a, second_a, group_b, teacher_role = fixture(owner)
    with owner.begin() as db:
        valid = insert(db, ORG, group_a, ADMIN)
        stale = insert(db, OTHER, group_b, OUTSIDER)
    command.upgrade(Config("alembic.ini"), "0026")
    with owner.begin() as db:
        assert not revoked(db, valid)
        assert revoked(db, stale)  # Migration retires invalid 0025 data.
        assert db.exec_driver_sql(
            "SELECT relrowsecurity,relforcerowsecurity FROM pg_class "
            "WHERE oid=to_regclass('public.academic_group_teacher_assignments')"
        ).one() == (True, True)
        assert (
            db.exec_driver_sql(
                "SELECT count(*) FROM pg_trigger WHERE tgrelid=%s::regclass "
                "AND tgname='academic_teacher_authority_changed' AND NOT tgisinternal",
                (TABLE,),
            ).scalar_one()
            == 1
        )
        second = insert(db, ORG, second_a, ADMIN)
        db.exec_driver_sql(
            f"UPDATE {TABLE} SET revoked_at=clock_timestamp() WHERE id=%s", (second,)
        )
        assert revoked(db, second)
        expect_state(
            db, f"UPDATE {TABLE} SET revoked_at=NULL WHERE id='{second}'", "23514"
        )
        expect_state(db, f"DELETE FROM {TABLE} WHERE id='{second}'", "23514")
        expect_state(db, f"TRUNCATE {TABLE}", "23514")
        expect_state(
            db,
            f"UPDATE {TABLE} SET group_id='{group_b}' WHERE id='{second}'",
            "23514",
        )
        expect_state(
            db,
            f"INSERT INTO {TABLE}(organization_id,id,group_id,membership_id,grant_epoch) "
            f"VALUES ('{OTHER}','{uuid4()}','{group_b}','{OUTSIDER}',0)",
            "23514",
        )
        db.exec_driver_sql(
            "DELETE FROM public.membership_roles WHERE organization_id=%s "
            "AND membership_id=%s AND role_id=%s",
            (ORG, ADMIN, teacher_role),
        )
        assert revoked(db, valid)
        db.exec_driver_sql(
            "INSERT INTO public.membership_roles"
            "(organization_id,membership_id,role_id) VALUES (%s,%s,%s)",
            (ORG, ADMIN, teacher_role),
        )
        assert revoked(db, valid) and revoked(db, second)
        third = insert(db, ORG, group_a, ADMIN)
        db.exec_driver_sql(
            "UPDATE public.organization_roles SET code='proctor' "
            "WHERE organization_id=%s AND id=%s",
            (ORG, teacher_role),
        )
        assert revoked(db, third)
        db.exec_driver_sql(
            "UPDATE public.organization_roles SET code='teacher' "
            "WHERE organization_id=%s AND id=%s",
            (ORG, teacher_role),
        )
        assert revoked(db, third)
        fourth = insert(db, ORG, group_a, ADMIN)
        db.exec_driver_sql(
            "UPDATE public.organization_memberships SET status='revoked' "
            "WHERE organization_id=%s AND id=%s",
            (ORG, ADMIN),
        )
        assert revoked(db, fourth)
        db.exec_driver_sql(
            "UPDATE public.organization_memberships SET status='active' "
            "WHERE organization_id=%s AND id=%s",
            (ORG, ADMIN),
        )
        db.exec_driver_sql(
            "INSERT INTO public.membership_roles"
            "(organization_id,membership_id,role_id) VALUES (%s,%s,%s)",
            (ORG, ADMIN, teacher_role),
        )
        assert revoked(db, fourth)
        fifth = insert(db, ORG, group_a, ADMIN)
        assert not revoked(db, fifth)
        assert (
            db.exec_driver_sql(
                f"SELECT count(*) FROM {TABLE} WHERE organization_id=%s", (OTHER,)
            ).scalar_one()
            == 1
        )

    with owner.begin() as blocker:
        blocker.exec_driver_sql("SELECT pg_advisory_xact_lock_shared(670013)")
        with owner.begin() as contender:
            contender.exec_driver_sql("SET LOCAL lock_timeout='250ms'")
            expect_state(
                contender,
                f"INSERT INTO {TABLE}(organization_id,id,group_id,membership_id,grant_epoch) "
                f"SELECT organization_id, '{uuid4()}', '{second_a}', id, grant_epoch "
                "FROM public.organization_memberships "
                f"WHERE organization_id='{ORG}' AND id='{ADMIN}'",
                "55P03",
            )
    with owner.begin() as db:
        sixth = insert(db, ORG, second_a, ADMIN)
        assert not revoked(db, sixth)

    with owner.begin() as db:
        history_sql = (
            f"SELECT organization_id,id,group_id,membership_id,grant_epoch,"
            f"granted_at,revoked_at FROM {TABLE} ORDER BY organization_id,id"
        )
        roles_sql = (
            "SELECT organization_id,membership_id,grant_epoch,role_id "
            "FROM public.membership_roles ORDER BY organization_id,membership_id,role_id"
        )
        history_before = db.exec_driver_sql(history_sql).all()
        roles_before = db.exec_driver_sql(roles_sql).all()
        revision_sql = "SELECT revision FROM public.mfa_recovery_authority WHERE id"
        revision_before = db.exec_driver_sql(revision_sql).scalar_one()
        expect_state(db, "TRUNCATE public.membership_roles", "23514")
        assert db.exec_driver_sql(history_sql).all() == history_before
        assert db.exec_driver_sql(roles_sql).all() == roles_before
        assert db.exec_driver_sql(revision_sql).scalar_one() == revision_before
        assert not revoked(db, fifth) and not revoked(db, sixth)

        db.exec_driver_sql(
            "DELETE FROM public.membership_roles WHERE organization_id=%s "
            "AND membership_id=%s AND role_id=%s",
            (ORG, ADMIN, teacher_role),
        )
        assert revoked(db, fifth) and revoked(db, sixth)
        db.exec_driver_sql(
            "INSERT INTO public.membership_roles"
            "(organization_id,membership_id,role_id) VALUES (%s,%s,%s)",
            (ORG, ADMIN, teacher_role),
        )
        assert revoked(db, fifth) and revoked(db, sixth)
        history_after = db.exec_driver_sql(history_sql).all()
        assert [row[:6] for row in history_after] == [row[:6] for row in history_before]
        assert all(
            before.revoked_at == after.revoked_at
            for before, after in zip(history_before, history_after, strict=True)
            if before.revoked_at is not None
        )
        assert [row for row in history_after if row.organization_id == OTHER] == [
            row for row in history_before if row.organization_id == OTHER
        ]

    for name in ("veriq_api", "veriq_worker"):
        with role(name).begin() as db:
            expect_state(
                db, f"UPDATE {TABLE} SET revoked_at=clock_timestamp()", "42501"
            )
            expect_state(db, f"DELETE FROM {TABLE}", "42501")
            expect_state(
                db,
                f"INSERT INTO {TABLE}(organization_id,id,group_id,membership_id,grant_epoch) "
                f"VALUES ('{ORG}','{uuid4()}','{group_a}','{ADMIN}',0)",
                "42501",
            )
    print(
        "0026 Teacher guard, revocation history, regrant and runtime DML denials passed"
    )


if __name__ == "__main__":
    main()
