"""Serialize Teacher assignments with authority writers and retire stale grants."""

from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        -- Reuse the existing exclusive 670013 authority guard before any Teacher DML.
        CREATE TRIGGER academic_teacher_authority_changed
            BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
            ON public.academic_group_teacher_assignments
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.veriq_recovery_authority_changed();

        GRANT SELECT (status) ON public.organization_memberships
            TO veriq_session_store;
        GRANT SELECT (organization_id,id,group_id,membership_id,grant_epoch,
                      granted_at,revoked_at)
            ON public.academic_group_teacher_assignments TO veriq_session_store;
        GRANT UPDATE (revoked_at)
            ON public.academic_group_teacher_assignments TO veriq_session_store;
        CREATE POLICY session_store_teacher_guard
            ON public.academic_group_teacher_assignments
            FOR ALL TO veriq_session_store USING (true) WITH CHECK (true);

        -- Preserve old rows while retiring already invalid open assignments.
        UPDATE public.academic_group_teacher_assignments AS a
           SET revoked_at=GREATEST(a.granted_at,clock_timestamp())
         WHERE a.revoked_at IS NULL AND NOT EXISTS (
            SELECT 1 FROM public.organization_memberships AS m
            JOIN public.membership_roles AS mr
              ON mr.organization_id=m.organization_id
             AND mr.membership_id=m.id AND mr.grant_epoch=m.grant_epoch
            JOIN public.organization_roles AS r
              ON r.organization_id=mr.organization_id AND r.id=mr.role_id
            WHERE m.organization_id=a.organization_id
              AND m.id=a.membership_id AND m.grant_epoch=a.grant_epoch
              AND m.status='active' AND r.code='teacher'
         );

        CREATE FUNCTION public.veriq_teacher_assignment_write() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path=pg_catalog,pg_temp AS $$
        BEGIN
            IF TG_OP IN ('DELETE','TRUNCATE') THEN
                RAISE EXCEPTION 'Teacher assignment history is immutable'
                    USING ERRCODE='23514';
            ELSIF TG_OP='UPDATE' THEN
                IF ROW(NEW.organization_id,NEW.id,NEW.group_id,NEW.membership_id,
                       NEW.grant_epoch,NEW.granted_at)
                   IS DISTINCT FROM
                   ROW(OLD.organization_id,OLD.id,OLD.group_id,OLD.membership_id,
                       OLD.grant_epoch,OLD.granted_at)
                   OR (OLD.revoked_at IS NOT NULL
                       AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
                    RAISE EXCEPTION 'Teacher assignment history is immutable'
                        USING ERRCODE='23514';
                END IF;
                RETURN NEW;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM public.organization_memberships AS m
                JOIN public.membership_roles AS mr
                  ON mr.organization_id=m.organization_id
                 AND mr.membership_id=m.id AND mr.grant_epoch=m.grant_epoch
                JOIN public.organization_roles AS r
                  ON r.organization_id=mr.organization_id AND r.id=mr.role_id
                WHERE m.organization_id=NEW.organization_id
                  AND m.id=NEW.membership_id
                  AND m.grant_epoch=NEW.grant_epoch
                  AND m.status='active' AND r.code='teacher'
            ) THEN
                RAISE EXCEPTION 'Current Teacher role required'
                    USING ERRCODE='23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        ALTER FUNCTION public.veriq_teacher_assignment_write()
            OWNER TO veriq_session_store;
        REVOKE ALL ON FUNCTION public.veriq_teacher_assignment_write()
            FROM PUBLIC;
        CREATE TRIGGER academic_teacher_assignment_write
            BEFORE INSERT OR UPDATE OR DELETE
            ON public.academic_group_teacher_assignments
            FOR EACH ROW EXECUTE FUNCTION public.veriq_teacher_assignment_write();
        CREATE TRIGGER academic_teacher_assignment_truncate
            BEFORE TRUNCATE ON public.academic_group_teacher_assignments
            FOR EACH STATEMENT EXECUTE FUNCTION public.veriq_teacher_assignment_write();

        CREATE FUNCTION public.veriq_teacher_authority_loss() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path=pg_catalog,pg_temp AS $$
        BEGIN
            IF TG_TABLE_NAME='membership_roles' AND TG_OP='TRUNCATE' THEN
                RAISE EXCEPTION 'Teacher role history cannot be truncated'
                    USING ERRCODE='23514';
            END IF;
            IF TG_TABLE_NAME='membership_roles' AND TG_OP='DELETE' THEN
                IF EXISTS (
                    SELECT 1 FROM public.organization_roles AS r
                    WHERE r.organization_id=OLD.organization_id
                      AND r.id=OLD.role_id AND r.code='teacher'
                ) THEN
                    UPDATE public.academic_group_teacher_assignments AS a
                       SET revoked_at=GREATEST(a.granted_at,clock_timestamp())
                     WHERE a.organization_id=OLD.organization_id
                       AND a.membership_id=OLD.membership_id
                       AND a.grant_epoch=OLD.grant_epoch
                       AND a.revoked_at IS NULL;
                END IF;
            ELSIF TG_TABLE_NAME='organization_memberships' AND TG_OP='UPDATE' THEN
                IF NEW.status<>'active' OR NEW.grant_epoch<>OLD.grant_epoch THEN
                    UPDATE public.academic_group_teacher_assignments AS a
                       SET revoked_at=GREATEST(a.granted_at,clock_timestamp())
                     WHERE a.organization_id=OLD.organization_id
                       AND a.membership_id=OLD.id AND a.revoked_at IS NULL;
                END IF;
            ELSIF TG_TABLE_NAME='organization_roles' AND TG_OP='UPDATE' THEN
                IF OLD.code='teacher' AND NEW.code<>'teacher' THEN
                    UPDATE public.academic_group_teacher_assignments AS a
                       SET revoked_at=GREATEST(a.granted_at,clock_timestamp())
                     WHERE a.organization_id=OLD.organization_id
                       AND a.revoked_at IS NULL
                       AND EXISTS (
                         SELECT 1 FROM public.membership_roles AS mr
                         WHERE mr.organization_id=a.organization_id
                           AND mr.membership_id=a.membership_id
                           AND mr.grant_epoch=a.grant_epoch
                           AND mr.role_id=OLD.id
                       );
                END IF;
            END IF;
            RETURN NULL;
        END;
        $$;
        ALTER FUNCTION public.veriq_teacher_authority_loss()
            OWNER TO veriq_session_store;
        REVOKE ALL ON FUNCTION public.veriq_teacher_authority_loss()
            FROM PUBLIC;
        CREATE TRIGGER academic_teacher_role_removed
            AFTER DELETE ON public.membership_roles
            FOR EACH ROW EXECUTE FUNCTION public.veriq_teacher_authority_loss();
        -- The existing authority guard runs first and takes exclusive 670013.
        -- TRUNCATE has no row events, so it must fail before removing grants.
        CREATE TRIGGER zz_teacher_roles_truncate_guard
            BEFORE TRUNCATE ON public.membership_roles
            FOR EACH STATEMENT EXECUTE FUNCTION public.veriq_teacher_authority_loss();
        CREATE TRIGGER academic_teacher_membership_changed
            AFTER UPDATE OF status,grant_epoch ON public.organization_memberships
            FOR EACH ROW EXECUTE FUNCTION public.veriq_teacher_authority_loss();
        CREATE TRIGGER academic_teacher_role_changed
            AFTER UPDATE OF code ON public.organization_roles
            FOR EACH ROW EXECUTE FUNCTION public.veriq_teacher_authority_loss();
    """)


def downgrade() -> None:
    raise RuntimeError("Downgrading 0026 would remove Teacher authority guards")
