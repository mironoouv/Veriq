"""Add the closed transfer policy and tenant-bound append-only event schema."""

from alembic import op

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='veriq_transfer_executor') THEN
                CREATE ROLE veriq_transfer_executor NOLOGIN NOINHERIT NOSUPERUSER
                    NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='veriq_transfer_accounts_owner') THEN
                CREATE ROLE veriq_transfer_accounts_owner NOLOGIN NOINHERIT NOSUPERUSER
                    NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            END IF;
        END $$;
        GRANT USAGE ON SCHEMA public TO veriq_transfer_executor,
            veriq_transfer_accounts_owner;

        ALTER TABLE public.group_memberships
            ADD CONSTRAINT uq_group_memberships_transfer_subject
            UNIQUE (organization_id,id,membership_id);

        CREATE TABLE public.academic_group_transfer_events (
            id uuid PRIMARY KEY,
            organization_id uuid NOT NULL,
            request_id uuid NOT NULL,
            actor_user_id uuid NOT NULL,
            actor_membership_id uuid NOT NULL,
            student_membership_id uuid NOT NULL,
            source_interval_id uuid NOT NULL,
            target_interval_id uuid NOT NULL,
            occurred_at timestamptz NOT NULL,
            action text NOT NULL,
            outcome text NOT NULL,
            CONSTRAINT uq_transfer_event_request UNIQUE (organization_id,request_id),
            CONSTRAINT ck_transfer_event_intervals CHECK (source_interval_id <> target_interval_id),
            CONSTRAINT ck_transfer_event_time CHECK (isfinite(occurred_at)),
            CONSTRAINT ck_transfer_event_action CHECK (action='roster_transfer'),
            CONSTRAINT ck_transfer_event_outcome CHECK (outcome='succeeded'),
            CONSTRAINT fk_transfer_actor FOREIGN KEY
                (organization_id,actor_membership_id,actor_user_id)
                REFERENCES public.organization_memberships(organization_id,id,user_id)
                ON UPDATE RESTRICT ON DELETE RESTRICT,
            CONSTRAINT fk_transfer_student FOREIGN KEY
                (organization_id,student_membership_id)
                REFERENCES public.organization_memberships(organization_id,id)
                ON UPDATE RESTRICT ON DELETE RESTRICT,
            CONSTRAINT fk_transfer_source FOREIGN KEY
                (organization_id,source_interval_id,student_membership_id)
                REFERENCES public.group_memberships(organization_id,id,membership_id)
                ON UPDATE RESTRICT ON DELETE RESTRICT,
            CONSTRAINT fk_transfer_target FOREIGN KEY
                (organization_id,target_interval_id,student_membership_id)
                REFERENCES public.group_memberships(organization_id,id,membership_id)
                ON UPDATE RESTRICT ON DELETE RESTRICT
        );
        ALTER TABLE public.academic_group_transfer_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.academic_group_transfer_events FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON public.academic_group_transfer_events FROM PUBLIC,veriq_api,veriq_worker;
        GRANT SELECT, INSERT ON public.academic_group_transfer_events
            TO veriq_transfer_executor;
        CREATE POLICY transfer_event_read ON public.academic_group_transfer_events
            FOR SELECT TO veriq_transfer_executor
            USING (organization_id = nullif(current_setting('veriq.organization_id',true),'')::uuid);
        CREATE POLICY transfer_event_insert ON public.academic_group_transfer_events
            FOR INSERT TO veriq_transfer_executor
            WITH CHECK (organization_id = nullif(current_setting('veriq.organization_id',true),'')::uuid);

        CREATE TABLE public.academic_transfer_policy (
            singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
            active boolean NOT NULL DEFAULT true CHECK (active),
            privileged_idle interval NOT NULL DEFAULT interval '30 minutes'
                CHECK (privileged_idle = interval '30 minutes'),
            privileged_absolute interval NOT NULL DEFAULT interval '8 hours'
                CHECK (privileged_absolute = interval '8 hours'),
            ordinary_idle interval NOT NULL DEFAULT interval '2 hours'
                CHECK (ordinary_idle = interval '2 hours'),
            ordinary_absolute interval NOT NULL DEFAULT interval '12 hours'
                CHECK (ordinary_absolute = interval '12 hours'),
            policy_version bigint NOT NULL DEFAULT 1 CHECK (policy_version > 0),
            admission_open boolean NOT NULL DEFAULT false,
            admission_revision bigint NOT NULL DEFAULT 1 CHECK (admission_revision > 0),
            lock_marker bigint NOT NULL DEFAULT 0
        );
        INSERT INTO public.academic_transfer_policy(singleton) VALUES (true);
        ALTER TABLE public.academic_transfer_policy ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.academic_transfer_policy FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON public.academic_transfer_policy FROM PUBLIC,veriq_api,veriq_worker;
        GRANT SELECT ON public.academic_transfer_policy
            TO veriq_transfer_executor,veriq_transfer_accounts_owner,veriq_session_store;
        CREATE POLICY transfer_policy_read ON public.academic_transfer_policy
            FOR SELECT TO veriq_transfer_executor,veriq_transfer_accounts_owner,
                veriq_session_store USING (true);

        CREATE FUNCTION public.veriq_transfer_policy_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' THEN
                RAISE EXCEPTION 'Transfer policy history is immutable' USING ERRCODE='23514';
            END IF;
            IF NEW.singleton IS DISTINCT FROM OLD.singleton
               OR NEW.active IS DISTINCT FROM OLD.active THEN
                RAISE EXCEPTION 'Transfer policy identity is immutable' USING ERRCODE='23514';
            END IF;
            IF ROW(NEW.privileged_idle,NEW.privileged_absolute,
                   NEW.ordinary_idle,NEW.ordinary_absolute)
               IS DISTINCT FROM ROW(OLD.privileged_idle,OLD.privileged_absolute,
                                    OLD.ordinary_idle,OLD.ordinary_absolute) THEN
                IF OLD.admission_open OR NEW.admission_open
                   OR NEW.policy_version <> OLD.policy_version + 1 THEN
                    RAISE EXCEPTION 'Invalid transfer policy version' USING ERRCODE='23514';
                END IF;
            ELSIF NEW.policy_version <> OLD.policy_version THEN
                IF OLD.admission_open OR NEW.admission_open
                   OR NEW.policy_version <> OLD.policy_version + 1 THEN
                    RAISE EXCEPTION 'Invalid transfer policy version' USING ERRCODE='23514';
                END IF;
            END IF;
            IF NEW.admission_open IS DISTINCT FROM OLD.admission_open THEN
                IF NEW.admission_revision <> OLD.admission_revision + 1 THEN
                    RAISE EXCEPTION 'Invalid transfer admission revision' USING ERRCODE='23514';
                END IF;
            ELSIF NEW.admission_revision <> OLD.admission_revision THEN
                RAISE EXCEPTION 'Invalid transfer admission revision' USING ERRCODE='23514';
            END IF;
            RETURN NEW;
        END $$;
        REVOKE ALL ON FUNCTION public.veriq_transfer_policy_guard() FROM PUBLIC;
        CREATE TRIGGER transfer_policy_write BEFORE UPDATE OR DELETE
            ON public.academic_transfer_policy FOR EACH ROW
            EXECUTE FUNCTION public.veriq_transfer_policy_guard();
        CREATE TRIGGER transfer_policy_truncate BEFORE TRUNCATE
            ON public.academic_transfer_policy FOR EACH STATEMENT
            EXECUTE FUNCTION public.veriq_transfer_policy_guard();
    """)


def downgrade() -> None:
    raise RuntimeError("Downgrading 0027 would discard transfer audit history")
