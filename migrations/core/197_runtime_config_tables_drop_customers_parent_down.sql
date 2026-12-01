-- Down migration 197: restore the foreign keys from the runtime configuration
-- tables to customers(tenant_id) (#4717).
--
-- For manual rollback only. The constraints are restored NOT VALID: rows
-- written while 197 was applied belong to organizations that have no
-- `customers` row, and a validating ADD CONSTRAINT would refuse them. NOT
-- VALID enforces the reference for rows written after the rollback, which is
-- the behaviour before 197 (including the defect it fixed: an organization
-- with no `customers` row cannot create a connector or an LLM provider).

DO $migration$
DECLARE
    t TEXT;
BEGIN
    IF to_regclass('public.customers') IS NULL THEN
        RAISE NOTICE 'Down 197: no customers table; nothing to restore';
        RETURN;
    END IF;

    FOREACH t IN ARRAY ARRAY['connector_configs', 'llm_provider_configs', 'connector_dangerous_operations']
    LOOP
        IF to_regclass('public.' || t) IS NULL THEN
            CONTINUE;
        END IF;
        IF EXISTS (
            SELECT 1 FROM pg_constraint con
             WHERE con.contype = 'f'
               AND con.conrelid = to_regclass('public.' || t)
               AND con.confrelid = to_regclass('public.customers')
        ) THEN
            CONTINUE;
        END IF;
        EXECUTE format(
            'ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY (tenant_id) REFERENCES public.customers(tenant_id) ON DELETE CASCADE NOT VALID',
            t, t || '_tenant_id_fkey');
        RAISE NOTICE 'Down 197: restored %.% (NOT VALID)', t, t || '_tenant_id_fkey';
    END LOOP;
END
$migration$;
