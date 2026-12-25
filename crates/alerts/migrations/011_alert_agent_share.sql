CREATE TABLE alert_agent_budget (
    tenant text NOT NULL,
    agent_id text NOT NULL,
    rule_id text NOT NULL,
    window_start bigint NOT NULL,
    admitted bigint NOT NULL,
    refused bigint NOT NULL,
    PRIMARY KEY (tenant, agent_id, rule_id)
);

CREATE OR REPLACE FUNCTION alerts_cap_enforce()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
SET enable_seqscan = off
SET enable_bitmapscan = off
SET jit = off
SET plan_cache_mode = force_generic_plan
AS $body$
DECLARE
    cap CONSTANT bigint := 1000;
    window_seconds CONSTANT bigint := 3600;
    cap_rule CONSTANT text := 'alerts.cap_reached';
    agent_stored CONSTANT bigint := 1000;
    agent_sent CONSTANT bigint := 200;
    share_rule CONSTANT text := 'alerts.share_reached';
    now_micros bigint;
    computed_start bigint;
    budget_start bigint;
    budget_admitted bigint;
    budget_refused bigint;
    cap_id text;
    cap_summary text;
    kept boolean;
    reached bigint;
    share_severity text;
BEGIN
    IF pg_trigger_depth() > 1 AND NEW.rule_id IN (cap_rule, share_rule) THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('alerts_insert/' || NEW.tenant, 0));
    IF EXISTS (SELECT 1 FROM alerts WHERE tenant = NEW.tenant AND id = NEW.id) THEN
        RETURN NEW;
    END IF;
    now_micros := (extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
    computed_start := now_micros / (window_seconds * 1000000) * (window_seconds * 1000000);
    IF NEW.agent_id IS NOT NULL THEN
        SELECT window_start, admitted, refused INTO budget_start, budget_admitted, budget_refused
            FROM alert_agent_budget WHERE tenant = NEW.tenant AND agent_id = NEW.agent_id AND rule_id = NEW.rule_id;
        IF budget_start IS NULL OR budget_start < computed_start THEN
            budget_start := computed_start;
            budget_admitted := 0;
            budget_refused := 0;
        END IF;
        kept := budget_admitted < agent_stored;
        IF kept THEN
            budget_admitted := budget_admitted + 1;
            IF budget_admitted = agent_sent + 1 THEN
                reached := agent_sent;
            END IF;
        ELSE
            budget_refused := budget_refused + 1;
            IF budget_refused = 1 THEN
                reached := agent_stored;
            END IF;
        END IF;
        INSERT INTO alert_agent_budget (tenant, agent_id, rule_id, window_start, admitted, refused)
            VALUES (NEW.tenant, NEW.agent_id, NEW.rule_id, budget_start, budget_admitted, budget_refused)
            ON CONFLICT (tenant, agent_id, rule_id) DO UPDATE
            SET window_start = EXCLUDED.window_start, admitted = EXCLUDED.admitted, refused = EXCLUDED.refused;
        IF reached IS NOT NULL THEN
            share_severity := 'high';
            IF reached = agent_stored OR EXISTS (
                SELECT 1 FROM alert_agent_budget
                WHERE tenant = NEW.tenant AND agent_id = NEW.agent_id AND rule_id <> NEW.rule_id
                    AND window_start = budget_start AND admitted > agent_sent
            ) THEN
                share_severity := 'medium';
            END IF;
            cap_summary := jsonb_build_object(
                'agent_id', NEW.agent_id, 'rule_id', NEW.rule_id, 'window_start', budget_start, 'window_seconds', window_seconds, 'limit', reached,
                'next_alerts', CASE reached WHEN agent_sent THEN 'on the page only' ELSE 'not stored' END
            )::text;
            INSERT INTO alerts (
                tenant, id, rule_id, rule_title, severity, event_time, created,
                host_name, user_name, event_ids, summary, summary_truncated, summary_original_bytes, agent_id
            ) VALUES (
                NEW.tenant,
                alerts_alert_id(NEW.tenant, share_rule, ARRAY[NEW.rule_id, concat_ws(':', NEW.agent_id, budget_start, reached)]),
                share_rule,
                'Machine ' || NEW.agent_id || ' reached ' || reached || ' alerts of rule ' || NEW.rule_id
                    || CASE reached WHEN agent_sent THEN ': next ones on the page only' ELSE ': next ones not stored' END,
                share_severity,
                to_char(to_timestamp(now_micros / 1000000.0) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                now_micros,
                NULL,
                NULL,
                jsonb_build_array(NEW.rule_id, concat_ws(':', NEW.agent_id, budget_start, reached)),
                cap_summary,
                false,
                octet_length(convert_to(cap_summary, 'UTF8')),
                NEW.agent_id
            ) ON CONFLICT ON CONSTRAINT alerts_pkey DO NOTHING RETURNING id INTO cap_id;
            IF cap_id IS NOT NULL THEN
                INSERT INTO alert_outbox (tenant, id) VALUES (NEW.tenant, cap_id);
            END IF;
        END IF;
        IF kept THEN
            RETURN NEW;
        END IF;
        RETURN NULL;
    END IF;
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

CREATE OR REPLACE FUNCTION alerts_insert_deduped(
    p_tenant text, p_items jsonb, p_max_rows bigint,
    OUT inserted bigint, OUT folded bigint, OUT uncapped bigint
)
RETURNS record
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
SET enable_seqscan = off
SET enable_bitmapscan = off
SET jit = off
SET plan_cache_mode = force_generic_plan
AS $body$
DECLARE
    agent_sent CONSTANT bigint := 200;
    agent_admitted bigint;
    item record;
    existing record;
    now_micros bigint;
    live_rows bigint;
    item_id text;
    item_rule text;
    item_key text;
    had_row boolean;
    written_id text;
BEGIN
    inserted := 0;
    folded := 0;
    uncapped := 0;
    PERFORM pg_advisory_xact_lock(hashtextextended('alerts_insert/' || p_tenant, 0));
    now_micros := (extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
    DELETE FROM alert_dedupe
        WHERE tenant = p_tenant AND (opened_micros + window_micros <= now_micros OR opened_micros > now_micros);
    SELECT count(*) INTO live_rows FROM alert_dedupe WHERE tenant = p_tenant;
    FOR item IN SELECT e.value AS doc FROM jsonb_array_elements(p_items) WITH ORDINALITY AS e(value, ord) ORDER BY e.ord LOOP
        item_id := item.doc #>> '{alert,id}';
        item_rule := item.doc #>> '{alert,rule_id}';
        item_key := item.doc ->> 'dedupe_key';
        written_id := NULL;
        had_row := false;
        IF EXISTS (SELECT 1 FROM alerts WHERE tenant = p_tenant AND id = item_id) THEN
            CONTINUE;
        END IF;
        IF item_key IS NOT NULL THEN
            SELECT d.alert_id, d.opened_micros, d.window_micros INTO existing
                FROM alert_dedupe AS d WHERE d.tenant = p_tenant AND d.rule_id = item_rule AND d.key_digest = item_key;
            had_row := FOUND;
            IF had_row
                AND existing.opened_micros <= now_micros
                AND existing.opened_micros + existing.window_micros > now_micros
                AND EXISTS (SELECT 1 FROM alerts WHERE tenant = p_tenant AND id = existing.alert_id)
                AND NOT EXISTS (
                    SELECT 1 FROM alert_triage
                    WHERE tenant = p_tenant AND alert_id = existing.alert_id AND status IN ('closed', 'false_positive')
                ) THEN
                INSERT INTO alert_fold (tenant, alert_id, hit_count, last_seen_micros)
                    VALUES (p_tenant, existing.alert_id, 2, now_micros)
                    ON CONFLICT (tenant, alert_id) DO UPDATE
                    SET hit_count = alert_fold.hit_count + 1, last_seen_micros = EXCLUDED.last_seen_micros;
                folded := folded + 1;
                CONTINUE;
            END IF;
        END IF;
        INSERT INTO alerts (
            tenant, id, rule_id, rule_title, severity, event_time, created,
            host_name, user_name, event_ids, summary, summary_truncated, summary_original_bytes, agent_id
        )
        SELECT p_tenant, d.id, d.rule_id, d.rule_title, d.severity, d.event_time, d.created,
            d.host_name, d.user_name, d.event_ids, d.summary, d.summary_truncated, d.summary_original_bytes, item.doc ->> 'agent_id'
        FROM jsonb_to_record(item.doc -> 'alert') AS d(
            id text, rule_id text, rule_title text, severity text, event_time text, created bigint,
            host_name text, user_name text, event_ids jsonb, summary text, summary_truncated boolean, summary_original_bytes bigint
        )
        ON CONFLICT (tenant, id) DO NOTHING
        RETURNING id INTO written_id;
        IF written_id IS NOT NULL THEN
            SELECT b.admitted INTO agent_admitted FROM alert_agent_budget AS b
                WHERE b.tenant = p_tenant AND b.agent_id = item.doc ->> 'agent_id' AND b.rule_id = item_rule;
            IF agent_admitted IS NULL OR agent_admitted <= agent_sent THEN
                INSERT INTO alert_outbox (tenant, id) VALUES (p_tenant, written_id);
            END IF;
            inserted := inserted + 1;
            IF item_key IS NOT NULL THEN
                IF had_row OR live_rows < p_max_rows THEN
                    INSERT INTO alert_dedupe (tenant, rule_id, key_digest, alert_id, opened_micros, window_micros)
                        VALUES (p_tenant, item_rule, item_key, written_id, now_micros, (item.doc ->> 'window_micros')::bigint)
                        ON CONFLICT (tenant, rule_id, key_digest) DO UPDATE
                        SET alert_id = EXCLUDED.alert_id, opened_micros = EXCLUDED.opened_micros, window_micros = EXCLUDED.window_micros;
                    IF NOT had_row THEN
                        live_rows := live_rows + 1;
                    END IF;
                ELSE
                    uncapped := uncapped + 1;
                END IF;
            END IF;
        END IF;
    END LOOP;
END
$body$;
