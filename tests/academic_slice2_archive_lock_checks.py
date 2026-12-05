"""Check catalog archive/restore against proposed transfer row locks on disposable PG."""

from concurrent.futures import Future, ThreadPoolExecutor
from queue import Queue
from threading import current_thread, main_thread
from time import monotonic, sleep
from typing import cast
from uuid import UUID, uuid4

from academic_catalog_checks import ADMIN, ORG, OTHER, OUTSIDER, role
from academic_group_teacher_schema_checks import expect_state, fixture
from sqlalchemy import Connection, Engine, event, text
from sqlalchemy.exc import DBAPIError
from veriq.academic_catalog import (
    AcademicCatalog,
    CatalogArchive,
    CatalogInput,
    CatalogKind,
    CatalogRestore,
    CatalogRow,
)
from veriq.auth_credentials import CredentialVerifier
from veriq.database import create_database_engine
from veriq.sessions import Sessions, SessionToken

ROW_LOCK = """
    SELECT status FROM public.study_groups
    WHERE organization_id=:org AND id=:group FOR NO KEY UPDATE NOWAIT
"""
SESSION_LOCK = """
    SELECT id FROM public.auth_sessions
    WHERE id=:id AND token_hash=:digest FOR NO KEY UPDATE NOWAIT
"""
PAUSE_KEY = 772345


def roster(owner: Engine) -> tuple[object, ...]:
    with owner.connect() as db:
        return tuple(
            db.exec_driver_sql("""
                SELECT to_jsonb(m) FROM public.group_memberships AS m
                ORDER BY organization_id, id
            """).scalars()
        )


def group_state(owner: Engine, group: UUID) -> tuple[str, int]:
    with owner.connect() as db:
        row = db.execute(
            text("""
                SELECT status, version FROM public.study_groups
                WHERE organization_id=:org AND id=:group
            """),
            {"org": ORG, "group": group},
        ).one()
        return row[0], row[1]


def events(owner: Engine, org: UUID, group: UUID, action: str) -> int:
    with owner.connect() as db:
        return cast(
            int,
            db.execute(
                text("""
                SELECT count(*) FROM public.academic_catalog_events
                WHERE organization_id=:org AND group_id=:group AND action=:action
            """),
                {"org": org, "group": group, "action": action},
            ).scalar_one(),
        )


def session_state(owner: Engine, session_id: UUID, digest: bytes) -> tuple[object, ...]:
    with owner.connect() as db:
        return tuple(
            db.execute(
                text("""
                    SELECT last_seen_at,idle_expires_at,absolute_expires_at,revoked_at
                    FROM public.auth_sessions WHERE id=:id AND token_hash=:digest
                """),
                {"id": session_id, "digest": digest},
            ).one()
        )


def wait_for_blocker(
    owner: Engine, blocker_pid: int, writer_pid: int, future: Future[CatalogRow]
) -> None:
    with owner.connect() as observer:
        deadline = monotonic() + 8
        while not observer.exec_driver_sql(
            "SELECT %s = ANY(pg_blocking_pids(%s))", (blocker_pid, writer_pid)
        ).scalar_one():
            if future.done():
                future.result()
                raise AssertionError("Catalog writer finished before expected lock")
            assert monotonic() < deadline, "Catalog writer did not reach expected lock"
            sleep(0.02)


def check_order(
    owner: Engine,
    catalog: AcademicCatalog,
    actor: SessionToken,
    pids: Queue[int],
    group: UUID,
    action: str,
    *,
    catalog_first: bool,
    expected_roster: tuple[object, ...],
    other_group: UUID,
) -> None:
    before_status, before_version = group_state(owner, group)
    assert before_status == ("active" if action == "archive" else "archived")
    before_events = events(owner, ORG, group, action)
    other_events = events(owner, OTHER, other_group, action)
    data = (
        CatalogArchive(version=before_version)
        if action == "archive"
        else CatalogRestore(version=before_version)
    )
    request_id = uuid4()
    with ThreadPoolExecutor(max_workers=1) as pool:
        if catalog_first:
            # The disposable AFTER UPDATE trigger pauses a real catalog writer
            # after it has taken the group row lock and appended its audit event.
            with owner.begin() as blocker:
                blocker.exec_driver_sql("SET LOCAL statement_timeout='15s'")
                blocker.exec_driver_sql(
                    "SELECT pg_advisory_xact_lock(%s)", (PAUSE_KEY,)
                )
                blocker_pid = blocker.exec_driver_sql(
                    "SELECT pg_backend_pid()"
                ).scalar_one()
                future = pool.submit(
                    catalog.write,
                    actor,
                    ORG,
                    CatalogKind.GROUPS,
                    group,
                    data,
                    request_id,
                )
                writer_pid = pids.get(timeout=5)
                wait_for_blocker(owner, blocker_pid, writer_pid, future)
                with owner.begin() as contender:
                    contender.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                    expect_state(contender, ROW_LOCK, "55P03", org=ORG, group=group)
                assert group_state(owner, group) == (before_status, before_version)
                assert events(owner, ORG, group, action) == before_events
        else:
            with owner.begin() as transfer:
                transfer.exec_driver_sql("SET LOCAL statement_timeout='15s'")
                assert (
                    transfer.execute(
                        text(ROW_LOCK), {"org": ORG, "group": group}
                    ).scalar_one()
                    == before_status
                )
                blocker_pid = transfer.exec_driver_sql(
                    "SELECT pg_backend_pid()"
                ).scalar_one()
                future = pool.submit(
                    catalog.write,
                    actor,
                    ORG,
                    CatalogKind.GROUPS,
                    group,
                    data,
                    request_id,
                )
                writer_pid = pids.get(timeout=5)
                wait_for_blocker(owner, blocker_pid, writer_pid, future)
                assert group_state(owner, group) == (before_status, before_version)
                assert events(owner, ORG, group, action) == before_events
        changed = future.result(timeout=16)
    expected_status = "archived" if action == "archive" else "active"
    assert (changed.status, changed.version) == (expected_status, before_version + 1)
    with owner.begin() as fresh:
        assert (
            fresh.execute(text(ROW_LOCK), {"org": ORG, "group": group}).scalar_one()
            == expected_status
        )
    assert group_state(owner, group) == (expected_status, before_version + 1)
    assert events(owner, ORG, group, action) == before_events + 1
    assert events(owner, OTHER, other_group, action) == other_events
    assert roster(owner) == expected_roster


def check_stage(
    owner: Engine,
    catalog: AcademicCatalog,
    actor: SessionToken,
    sessions: Sessions,
    pids: Queue[int],
    rollback_marker: list[bool],
    group: UUID,
    other_group: UUID,
    expected_roster: tuple[object, ...],
    stage: str,
) -> None:
    assert stage in ("authority", "session", "paused_commit", "paused_rollback")
    gate = actor._gate(sessions.policy)
    before_session = session_state(owner, gate.session_id, gate.digest)
    before_status, before_version = group_state(owner, group)
    action = "archive" if before_status == "active" else "restore"
    before_events = events(owner, ORG, group, action)
    other_events = events(owner, OTHER, other_group, action)
    data = (
        CatalogArchive(version=before_version)
        if action == "archive"
        else CatalogRestore(version=before_version)
    )
    rollback_marker[0] = stage == "paused_rollback"
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            with owner.begin() as blocker:
                blocker.exec_driver_sql("SET LOCAL statement_timeout='15s'")
                if stage == "authority":
                    blocker.exec_driver_sql(
                        "SELECT pg_advisory_xact_lock(670013::bigint)"
                    )
                elif stage == "session":
                    assert (
                        blocker.execute(
                            text(SESSION_LOCK),
                            {"id": gate.session_id, "digest": gate.digest},
                        ).scalar_one()
                        == gate.session_id
                    )
                else:
                    blocker.exec_driver_sql(
                        "SELECT pg_advisory_xact_lock(%s)", (PAUSE_KEY,)
                    )
                blocker_pid = blocker.exec_driver_sql(
                    "SELECT pg_backend_pid()"
                ).scalar_one()
                future = pool.submit(
                    catalog.write,
                    actor,
                    ORG,
                    CatalogKind.GROUPS,
                    group,
                    data,
                    uuid4(),
                )
                writer_pid = pids.get(timeout=5)
                wait_for_blocker(owner, blocker_pid, writer_pid, future)
                assert (
                    session_state(owner, gate.session_id, gate.digest) == before_session
                )
                assert group_state(owner, group) == (before_status, before_version)
                assert events(owner, ORG, group, action) == before_events
                if stage != "authority":
                    with owner.begin() as probe:
                        probe.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                        assert not probe.exec_driver_sql(
                            "SELECT pg_try_advisory_xact_lock(670013::bigint)"
                        ).scalar_one()
                        if stage.startswith("paused"):
                            expect_state(
                                probe,
                                SESSION_LOCK,
                                "55P03",
                                id=gate.session_id,
                                digest=gate.digest,
                            )
                            expect_state(probe, ROW_LOCK, "55P03", org=ORG, group=group)
            if stage == "paused_rollback":
                try:
                    future.result(timeout=16)
                except DBAPIError as exc:
                    assert getattr(exc.orig, "sqlstate", None) == "P7501"
                else:
                    raise AssertionError("Synthetic catalog rollback was not raised")
            else:
                changed = future.result(timeout=16)
                assert changed.status == (
                    "archived" if action == "archive" else "active"
                )
                assert changed.version == before_version + 1
    finally:
        rollback_marker[0] = False
    if stage == "paused_rollback":
        assert group_state(owner, group) == (before_status, before_version)
        assert events(owner, ORG, group, action) == before_events
        assert session_state(owner, gate.session_id, gate.digest) == before_session
    else:
        assert group_state(owner, group) == (
            "archived" if action == "archive" else "active",
            before_version + 1,
        )
        assert events(owner, ORG, group, action) == before_events + 1
    with owner.begin() as released:
        released.exec_driver_sql("SET LOCAL statement_timeout='5s'")
        assert released.exec_driver_sql(
            "SELECT pg_try_advisory_xact_lock(670013::bigint)"
        ).scalar_one()
        assert (
            released.execute(
                text(SESSION_LOCK),
                {"id": gate.session_id, "digest": gate.digest},
            ).scalar_one()
            == gate.session_id
        )
        assert (
            released.execute(text(ROW_LOCK), {"org": ORG, "group": group}).scalar_one()
            == group_state(owner, group)[0]
        )
    assert events(owner, OTHER, other_group, action) == other_events
    assert roster(owner) == expected_roster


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
    source, other_group = fixture(owner)
    with owner.begin() as db:
        db.execute(
            text("""
                INSERT INTO public.organization_role_permissions
                    (organization_id,role_id,permission_code)
                SELECT organization_id,id,'academic.catalog.archive'
                FROM public.organization_roles
                WHERE organization_id=:org AND code='org_admin'
                ON CONFLICT DO NOTHING
            """),
            {"org": ORG},
        )
    api = role("veriq_api")
    sessions = Sessions(api, issuer=role("veriq_session_issuer"))
    actor = sessions.issue(
        CredentialVerifier(role("veriq_credential_verifier")).confirm(
            ADMIN, 1, mfa_level=1, organization_id=ORG
        )
    )
    target = uuid4()
    catalog = AcademicCatalog(sessions)
    catalog.write(
        actor,
        ORG,
        CatalogKind.GROUPS,
        target,
        CatalogInput(title="Synthetic target group"),
        uuid4(),
    )
    with owner.begin() as db:
        for org, group, membership in (
            (ORG, source, ADMIN),
            (ORG, target, ADMIN),
            (OTHER, other_group, OUTSIDER),
        ):
            db.execute(
                text("""
                    INSERT INTO public.group_memberships
                        (organization_id,id,group_id,membership_id,start_at)
                    VALUES (:org,:id,:group,:membership,clock_timestamp())
                """),
                {
                    "org": org,
                    "id": uuid4(),
                    "group": group,
                    "membership": membership,
                },
            )
        db.exec_driver_sql("""
            CREATE FUNCTION public.test_archive_pause() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN
                PERFORM pg_advisory_xact_lock(772345::bigint);
                IF current_setting('veriq.test_archive_rollback', true) = 'on' THEN
                    RAISE EXCEPTION 'synthetic catalog rollback' USING ERRCODE='P7501';
                END IF;
                RETURN NULL;
            END $$;
            CREATE TRIGGER zz_test_archive_pause AFTER UPDATE
                ON public.study_groups FOR EACH ROW
                EXECUTE FUNCTION public.test_archive_pause();
        """)
    expected_roster = roster(owner)
    assert len(expected_roster) == 3
    pids: Queue[int] = Queue()
    rollback_marker = [False]

    def trace_writer(db: Connection) -> None:
        if current_thread() is not main_thread():
            db.exec_driver_sql("SET LOCAL statement_timeout='15s'")
            if rollback_marker[0]:
                db.exec_driver_sql(
                    "SELECT set_config('veriq.test_archive_rollback','on',true)"
                )
            pids.put(db.exec_driver_sql("SELECT pg_backend_pid()").scalar_one())

    event.listen(api, "begin", trace_writer)

    for group in (source, target):
        for action, catalog_first in (
            ("archive", True),
            ("restore", False),
            ("archive", False),
            ("restore", True),
        ):
            check_order(
                owner,
                catalog,
                actor,
                pids,
                group,
                action,
                catalog_first=catalog_first,
                expected_roster=expected_roster,
                other_group=other_group,
            )
    for stage in ("authority", "session", "paused_commit", "paused_rollback"):
        check_stage(
            owner,
            catalog,
            actor,
            sessions,
            pids,
            rollback_marker,
            source,
            other_group,
            expected_roster,
            stage,
        )
    print(
        "Archive/restore: eight row-lock orders, authority/session/group stages, "
        "COMMIT/ROLLBACK release, audit and unchanged A/B roster passed"
    )


if __name__ == "__main__":
    main()
