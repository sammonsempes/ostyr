CREATE TABLE alert_rule_budget (
    tenant text NOT NULL,
    rule_id text NOT NULL,
    window_start bigint NOT NULL,
    admitted bigint NOT NULL,
    refused bigint NOT NULL,
    PRIMARY KEY (tenant, rule_id)
);

CREATE FUNCTION alerts_alert_id(p_tenant text, p_rule text, p_events text[])
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, public, pg_temp
AS $body$
SELECT encode(sha256(
    int8send(octet_length(convert_to(p_tenant, 'UTF8'))::bigint) || convert_to(p_tenant, 'UTF8')
    || int8send(octet_length(convert_to(p_rule, 'UTF8'))::bigint) || convert_to(p_rule, 'UTF8')
    || int8send(cardinality(p_events)::bigint)
    || COALESCE((
        SELECT string_agg(int8send(octet_length(convert_to(e, 'UTF8'))::bigint) || convert_to(e, 'UTF8'), ''::bytea ORDER BY e COLLATE "C")
        FROM unnest(p_events) AS e
    ), ''::bytea)
), 'hex')
$body$;

CREATE FUNCTION alerts_cap_enforce()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
SET enable_seqscan = off
SET enable_bitmapscan = off
SET jit = off
AS $body$
DECLARE
    cap CONSTANT bigint := 1000;
    window_seconds CONSTANT bigint := 3600;
    cap_rule CONSTANT text := 'alerts.cap_reached';
    now_micros bigint;
    computed_start bigint;
    budget_start bigint;
    budget_admitted bigint;
    budget_refused bigint;
    cap_id text;
    cap_summary text;
BEGIN
    IF pg_trigger_depth() > 1 AND NEW.rule_id = cap_rule THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('alerts_insert/' || NEW.tenant, 0));
    IF EXISTS (SELECT 1 FROM alerts WHERE tenant = NEW.tenant AND id = NEW.id) THEN
        RETURN NEW;
    END IF;
    now_micros := (extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
    computed_start := now_micros / (window_seconds * 1000000) * (window_seconds * 1000000);
    SELECT window_start, admitted, refused INTO budget_start, budget_admitted, budget_refused
        FROM alert_rule_budget WHERE tenant = NEW.tenant AND rule_id = NEW.rule_id;
    IF budget_start IS NULL OR budget_start < computed_start THEN
        budget_start := computed_start;
        budget_admitted := 0;
        budget_refused := 0;
    END IF;
    IF budget_admitted < cap THEN
        INSERT INTO alert_rule_budget (tenant, rule_id, window_start, admitted, refused)
            VALUES (NEW.tenant, NEW.rule_id, budget_start, budget_admitted + 1, budget_refused)
            ON CONFLICT (tenant, rule_id) DO UPDATE
            SET window_start = EXCLUDED.window_start, admitted = EXCLUDED.admitted, refused = EXCLUDED.refused;
        RETURN NEW;
    END IF;
    INSERT INTO alert_rule_budget (tenant, rule_id, window_start, admitted, refused)
        VALUES (NEW.tenant, NEW.rule_id, budget_start, budget_admitted, budget_refused + 1)
        ON CONFLICT (tenant, rule_id) DO UPDATE
        SET window_start = EXCLUDED.window_start, admitted = EXCLUDED.admitted, refused = EXCLUDED.refused;
    cap_summary := jsonb_build_object('rule_id', NEW.rule_id, 'window_start', budget_start, 'cap', cap, 'window_seconds', window_seconds)::text;
    INSERT INTO alerts (
        tenant, id, rule_id, rule_title, severity, event_time, created,
        host_name, user_name, event_ids, summary, summary_truncated, summary_original_bytes
    ) VALUES (
        NEW.tenant,
        alerts_alert_id(NEW.tenant, cap_rule, ARRAY[NEW.rule_id, budget_start::text]),
        cap_rule,
        'Alert cap reached for rule ' || NEW.rule_id,
        'high',
        to_char(to_timestamp(now_micros / 1000000.0) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
        now_micros,
        NULL,
        NULL,
        jsonb_build_array(NEW.rule_id, budget_start::text),
        cap_summary,
        false,
        octet_length(convert_to(cap_summary, 'UTF8'))
    ) ON CONFLICT ON CONSTRAINT alerts_pkey DO NOTHING RETURNING id INTO cap_id;
    IF cap_id IS NOT NULL THEN
        INSERT INTO alert_outbox (tenant, id) VALUES (NEW.tenant, cap_id);
    END IF;
    RETURN NULL;
END
$body$;

CREATE TRIGGER alerts_cap BEFORE INSERT ON alerts
    FOR EACH ROW EXECUTE FUNCTION alerts_cap_enforce();
