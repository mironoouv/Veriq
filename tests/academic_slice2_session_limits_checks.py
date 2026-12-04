"""Probe existing session SQL limits on a disposable migrated PostgreSQL 17.11."""

from datetime import datetime, timedelta
from typing import cast
from uuid import UUID, uuid4

from academic_catalog_checks import ADMIN, ORG, OTHER, OUTSIDER, role, seed
from sqlalchemy import Engine, text
from veriq.auth_credentials import CredentialVerifier
from veriq.database import create_database_engine
from veriq.permissions import SessionGate
from veriq.sessions import SessionPolicy, Sessions

ORDINARY = UUID(int=12304)
CURRENT = """
    SELECT public.veriq_session_current(
        :id,:digest,:user,:org,CAST(:limits AS interval[])
    )
"""
USE = """
    SELECT * FROM public.veriq_session_use(
        :id,:digest,CAST(:limits AS interval[]),NULL,NULL,NULL
    )
"""
SNAPSHOT = """
    SELECT last_seen_at,idle_expires_at,absolute_expires_at,revoked_at,revoke_reason
    FROM public.auth_sessions WHERE id=:id
"""


def params(
    gate: SessionGate, user: UUID, org: UUID, limits: list[object]
) -> dict[str, object]:
    return {
        "id": gate.session_id,
        "digest": gate.digest,
        "user": user,
        "org": org,
        "limits": limits,
    }


def snapshot(
    owner: Engine, gate: SessionGate
) -> tuple[datetime, datetime, datetime, datetime | None, str | None]:
    with owner.connect() as db:
        return cast(
            tuple[datetime, datetime, datetime, datetime | None, str | None],
            tuple(db.execute(text(SNAPSHOT), {"id": gate.session_id}).one()),
        )


def tenant_snapshot(owner: Engine, org: UUID) -> tuple[object, ...]:
    with owner.connect() as db:
        return tuple(
            db.execute(
                text("""
                    SELECT to_jsonb(s) FROM public.auth_sessions AS s
                    WHERE organization_id=:org ORDER BY id
                """),
                {"org": org},
            ).scalars()
        )


def issue(
    sessions: Sessions, verifier: CredentialVerifier, user: UUID, org: UUID, mfa: int
) -> SessionGate:
    token = sessions.issue(
        verifier.confirm(user, 1, mfa_level=mfa, organization_id=org)
    )
    return token._gate(sessions.policy)


def allowed(api: Engine, values: dict[str, object]) -> bool:
    with api.begin() as db:
        assert db.exec_driver_sql("SELECT current_user").scalar_one() == "veriq_api"
        return bool(db.execute(text(CURRENT), values).scalar_one())


def use(api: Engine, values: dict[str, object]) -> list[tuple[object, ...]]:
    with api.begin() as db:
        return [tuple(row) for row in db.execute(text(USE), values)]


def selected_limits(
    store: Engine, user: UUID, org: UUID, mfa: int, limits: list[object]
) -> tuple[object, object, object]:
    with store.begin() as db:
        assert (
            db.exec_driver_sql("SELECT current_user").scalar_one()
            == "veriq_session_store"
        )
        return cast(
            tuple[object, object, object],
            db.execute(
                text("""
                SELECT epoch,idle_limit,absolute_limit
                FROM public.veriq_session_limits(
                    :user,:org,:mfa,CAST(:limits AS interval[])
                )
            """),
                {"user": user, "org": org, "mfa": mfa, "limits": limits},
            )
            .one()
            ._tuple(),
        )


def main() -> None:
    owner = create_database_engine()
    with owner.connect() as db:
        assert db.exec_driver_sql("SHOW server_version_num").scalar_one() == "170011"
        assert (
            db.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()
            == "0025"
        )
        assert not db.exec_driver_sql(
            "SELECT EXISTS (SELECT FROM organizations)"
        ).scalar_one()
    seed(owner)
    with owner.begin() as db:
        db.execute(
            text("""
                INSERT INTO public.users(id,email_normalized,email_verified_at,password_hash)
                VALUES (:user,'ordinary-limits@example.invalid',clock_timestamp(),'fixture-only')
            """),
            {"user": ORDINARY},
        )
        db.execute(
            text("""
                INSERT INTO public.organization_memberships(id,organization_id,user_id,status)
                VALUES (:user,:org,:user,'active')
            """),
            {"user": ORDINARY, "org": ORG},
        )

    default = SessionPolicy()
    shorter = SessionPolicy(
        privileged_idle=timedelta(minutes=5),
        privileged_absolute=timedelta(hours=1),
        ordinary_idle=timedelta(minutes=10),
        ordinary_absolute=timedelta(hours=2),
    )
    longer = SessionPolicy(
        privileged_idle=timedelta(hours=4),
        privileged_absolute=timedelta(hours=24),
        ordinary_idle=timedelta(hours=6),
        ordinary_absolute=timedelta(hours=36),
    )
    assert default.limits == (
        timedelta(minutes=30),
        timedelta(hours=8),
        timedelta(hours=2),
        timedelta(hours=12),
    )
    issuer, store, api = (
        role("veriq_session_issuer"),
        role("veriq_session_store"),
        role("veriq_api"),
    )
    sessions = Sessions(api, issuer=issuer, policy=default)
    verifier = CredentialVerifier(role("veriq_credential_verifier"))
    admin = issue(sessions, verifier, ADMIN, ORG, 1)
    ordinary = issue(sessions, verifier, ORDINARY, ORG, 0)
    foreign = issue(sessions, verifier, OUTSIDER, OTHER, 1)
    foreign_before = tenant_snapshot(owner, OTHER)
    assert (
        selected_limits(store, ADMIN, ORG, 1, list(default.limits))[1:]
        == default.limits[:2]
    )
    assert (
        selected_limits(store, ORDINARY, ORG, 0, list(default.limits))[1:]
        == default.limits[2:]
    )
    assert (
        selected_limits(store, ADMIN, ORG, 1, list(shorter.limits))[1:]
        == shorter.limits[:2]
    )
    assert (
        selected_limits(store, ORDINARY, ORG, 0, list(shorter.limits))[1:]
        == shorter.limits[2:]
    )

    admin_default = params(admin, ADMIN, ORG, list(default.limits))
    ordinary_default = params(ordinary, ORDINARY, ORG, list(default.limits))
    assert allowed(api, admin_default) and allowed(api, ordinary_default)
    before = snapshot(owner, admin)
    assert use(api, params(admin, ADMIN, ORG, list(shorter.limits))) == [
        (ADMIN, ORG, 1)
    ]
    with owner.connect() as db:
        shortened = db.execute(
            text("""
                SELECT idle_expires_at-last_seen_at,
                       absolute_expires_at-authenticated_at
                FROM public.auth_sessions WHERE id=:id
            """),
            {"id": admin.session_id},
        ).one()
    assert shortened == (shorter.privileged_idle, shorter.privileged_absolute)
    assert snapshot(owner, admin)[2] < before[2]

    extended = issue(sessions, verifier, ADMIN, ORG, 1)
    initial = snapshot(owner, extended)
    assert allowed(api, params(extended, ADMIN, ORG, list(longer.limits)))
    assert snapshot(owner, extended) == initial  # current() is read-only
    assert use(api, params(extended, ADMIN, ORG, list(longer.limits))) == [
        (ADMIN, ORG, 1)
    ]
    later = snapshot(owner, extended)
    assert later[1] > initial[1]  # trusted SQL caller enlarged the idle deadline
    assert later[2] == initial[2]  # stored absolute deadline still caps the session

    privileged_partial: list[object] = list(default.limits[:2])
    assert (
        selected_limits(store, ADMIN, ORG, 1, privileged_partial)[1:]
        == default.limits[:2]
    )
    assert selected_limits(store, ORDINARY, ORG, 0, privileged_partial)[1:] == (
        None,
        None,
    )
    ordinary_before = snapshot(owner, ordinary)
    assert allowed(api, params(admin, ADMIN, ORG, privileged_partial))
    assert allowed(api, params(ordinary, ORDINARY, ORG, privileged_partial))
    assert snapshot(owner, ordinary) == ordinary_before
    assert use(api, params(ordinary, ORDINARY, ORG, privileged_partial)) == [
        (ORDINARY, ORG, 0)
    ]
    ordinary_after = snapshot(owner, ordinary)
    assert ordinary_after[1] == ordinary_before[2]
    assert ordinary_after[2] == ordinary_before[2]
    null_limits: list[object] = [None, *default.limits[1:]]
    assert selected_limits(store, ADMIN, ORG, 1, null_limits)[1:] == (
        None,
        default.privileged_absolute,
    )
    null_before = snapshot(owner, admin)
    assert allowed(api, params(admin, ADMIN, ORG, null_limits))
    assert snapshot(owner, admin) == null_before
    assert use(api, params(admin, ADMIN, ORG, null_limits)) == [(ADMIN, ORG, 1)]
    null_after = snapshot(owner, admin)
    assert null_after[1] == null_before[2]
    assert null_after[2] == null_before[2]

    wrong = admin_default | {"digest": foreign.digest}
    assert not allowed(api, wrong) and use(api, wrong) == []
    assert not allowed(api, admin_default | {"id": uuid4()})
    assert not allowed(api, admin_default | {"user": OUTSIDER, "org": OTHER})
    assert snapshot(owner, admin) == null_after
    assert tenant_snapshot(owner, OTHER) == foreign_before

    revoked = issue(sessions, verifier, ADMIN, ORG, 1)
    with owner.begin() as db:
        db.execute(
            text("""
                UPDATE public.auth_sessions
                SET revoked_at=clock_timestamp(),revoke_reason='logout'
                WHERE id=:id
            """),
            {"id": revoked.session_id},
        )
    revoked_before = snapshot(owner, revoked)
    revoked_params = params(revoked, ADMIN, ORG, list(default.limits))
    assert not allowed(api, revoked_params) and use(api, revoked_params) == []
    assert snapshot(owner, revoked) == revoked_before

    expired = issue(sessions, verifier, ADMIN, ORG, 1)
    with owner.begin() as db:
        db.execute(
            text("""
                UPDATE public.auth_sessions
                SET authenticated_at=clock_timestamp()-interval '3 hours',
                    created_at=clock_timestamp()-interval '3 hours',
                    last_seen_at=clock_timestamp()-interval '2 hours',
                    idle_expires_at=clock_timestamp()-interval '1 hour'
                WHERE id=:id
            """),
            {"id": expired.session_id},
        )
    expired_before = snapshot(owner, expired)
    expired_params = params(expired, ADMIN, ORG, list(default.limits))
    assert not allowed(api, expired_params) and use(api, expired_params) == []
    assert snapshot(owner, expired) == expired_before
    assert tenant_snapshot(owner, OTHER) == foreign_before
    print(
        "Session limits: default/short/long/partial/NULL, invalid/revoked/expired "
        "proof and unchanged tenant B passed"
    )


if __name__ == "__main__":
    main()
