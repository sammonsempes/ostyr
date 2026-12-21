CREATE TABLE alert_dedupe (
    tenant text NOT NULL,
    rule_id text NOT NULL,
    key_digest text NOT NULL,
    alert_id text NOT NULL,
    opened_micros bigint NOT NULL,
    window_micros bigint NOT NULL,
    PRIMARY KEY (tenant, rule_id, key_digest)
);

CREATE TABLE alert_fold (
    tenant text NOT NULL,
    alert_id text NOT NULL,
    hit_count bigint NOT NULL,
    last_seen_micros bigint NOT NULL,
    PRIMARY KEY (tenant, alert_id),
    FOREIGN KEY (tenant, alert_id) REFERENCES alerts (tenant, id) ON DELETE CASCADE
);

CREATE FUNCTION alerts_insert_deduped(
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
            host_name, user_name, event_ids, summary, summary_truncated, summary_original_bytes
        )
        SELECT p_tenant, d.id, d.rule_id, d.rule_title, d.severity, d.event_time, d.created,
            d.host_name, d.user_name, d.event_ids, d.summary, d.summary_truncated, d.summary_original_bytes
        FROM jsonb_to_record(item.doc -> 'alert') AS d(
            id text, rule_id text, rule_title text, severity text, event_time text, created bigint,
            host_name text, user_name text, event_ids jsonb, summary text, summary_truncated boolean, summary_original_bytes bigint
        )
        ON CONFLICT (tenant, id) DO NOTHING
        RETURNING id INTO written_id;
        IF written_id IS NOT NULL THEN
            INSERT INTO alert_outbox (tenant, id) VALUES (p_tenant, written_id);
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
