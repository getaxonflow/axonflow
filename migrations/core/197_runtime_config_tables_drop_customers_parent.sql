-- Migration 197: runtime configuration tables no longer require a `customers` row
-- Date: 2026-11-27 (#4717)
--
-- ============================================================================
-- What was wrong
-- ============================================================================
-- connector_configs, llm_provider_configs and connector_dangerous_operations
-- were created with
--
--     tenant_id VARCHAR(100) ... REFERENCES customers(tenant_id) ON DELETE CASCADE
--
-- (core/021:52, :101, :175 and the identical enterprise/120:35, :111, :179).
-- `customers` is the pre-v9 billing-contract table (enterprise/100): it needs a
-- billing e-mail, a contract start date, a deployment mode and a pricing tier,
-- and NOTHING in the product inserts into it - only migration seeds, demo data
-- and test fixtures do. Onboarding creates an `organizations` row. So for
-- every organization onboarded through the product, creating a connector or
-- an LLM provider in the portal failed with a foreign-key violation and the
-- portal answered HTTP 500, until someone inserted a `customers` row by SQL.
--
-- The parent was wrong, not the onboarding: since v9 the organization is what
-- these rows belong to (connector_configs carries org_id NOT NULL under FORCE
-- ROW LEVEL SECURITY, core/107 and core/138), and a billing contract is not a
-- precondition for configuring a connector.
--
-- ============================================================================
-- What this does
-- ============================================================================
-- Drops every foreign key from those three tables to `customers`. The
-- constraints are found in the catalogue rather than by name, so a deployment
-- whose constraint was named differently is covered too.
--
-- No replacement constraint is added here:
--   * llm_provider_configs and connector_dangerous_operations carry only
--     tenant_id, and no table that onboarding populates holds every legal
--     tenant_id (`tenants` is filled lazily by the agent, and a portal session
--     falls back to the org id when an organization has no tenant row);
--   * the orchestrator's connector-marketplace writer stores org_id =
--     tenant_id, so a foreign key from connector_configs.org_id to
--     organizations would refuse rows that are legal today.
-- The portal's connector create handler checks the organization exists inside
-- the insert's transaction and answers a 409 with a reason when it does not;
-- both create handlers answer a 409, not a 500, to a foreign-key violation.
--
-- ============================================================================
-- Ordering, existing deployments, idempotency
-- ============================================================================
-- The runner sorts every directory by version, so this runs at position 197,
-- after enterprise/120 has created the tables on a fresh deployment. On a
-- Community database none of the three tables (nor `customers`) exists and
-- every step is skipped.
--
-- An organization onboarded BEFORE this migration needs no backfill: the row
-- it lacked is no longer required. Existing `customers` rows and existing
-- configuration rows are not touched.
--
-- Re-running is a no-op: the second pass finds no such constraint.

DO $migration$
DECLARE
    fk RECORD;
    dropped INTEGER := 0;
BEGIN
    IF to_regclass('public.customers') IS NULL THEN
        RAISE NOTICE 'Migration 197: no customers table (Community database); nothing to drop';
        RETURN;
    END IF;

    FOR fk IN
        SELECT rel.relname AS table_name, con.conname AS constraint_name
          FROM pg_constraint con
          JOIN pg_class rel ON rel.oid = con.conrelid
          JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
         WHERE con.contype = 'f'
           AND nsp.nspname = 'public'
           AND rel.relname IN ('connector_configs', 'llm_provider_configs', 'connector_dangerous_operations')
           AND con.confrelid = to_regclass('public.customers')
         ORDER BY rel.relname, con.conname
    LOOP
        EXECUTE format('ALTER TABLE public.%I DROP CONSTRAINT %I', fk.table_name, fk.constraint_name);
        dropped := dropped + 1;
        RAISE NOTICE 'Migration 197: dropped %.% (referenced customers)', fk.table_name, fk.constraint_name;
    END LOOP;

    RAISE NOTICE 'Migration 197: % foreign key(s) to customers dropped from the runtime configuration tables', dropped;
END
$migration$;
