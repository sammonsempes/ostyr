CREATE OR REPLACE FUNCTION playbook_outbox_enqueue()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
SET enable_seqscan = off
SET enable_bitmapscan = off
SET jit = off
SET plan_cache_mode = force_generic_plan
AS $body$
BEGIN
    INSERT INTO playbook_outbox (tenant, id) VALUES (NEW.tenant, NEW.id) ON CONFLICT DO NOTHING;
    WITH head AS MATERIALIZED (
        SELECT ctid AS place, queued_at FROM playbook_outbox
            WHERE tenant = NEW.tenant ORDER BY seq LIMIT 2 FOR UPDATE SKIP LOCKED
    )
    DELETE FROM playbook_outbox AS o USING head
        WHERE o.ctid = head.place AND head.queued_at <= now() - interval '604800 seconds' - interval '1 second';
    RETURN NEW;
END
$body$;
