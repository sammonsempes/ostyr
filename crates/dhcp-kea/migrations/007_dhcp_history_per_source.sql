ALTER TABLE dhcp_lease_history ADD COLUMN source text NOT NULL DEFAULT '.local';
ALTER TABLE dhcp_lease_history ALTER COLUMN source DROP DEFAULT;
CREATE TABLE dhcp_history_migration_007 (refused_late bigint NOT NULL, trimmed bigint NOT NULL, kept bigint NOT NULL);
DO $migrate$
DECLARE
    horizon timestamptz := now() + interval '315360000 seconds';
    n_late bigint;
    n_trimmed bigint;
    n_kept bigint;
BEGIN
    DELETE FROM dhcp_lease_history WHERE starts > horizon;
    GET DIAGNOSTICS n_late = ROW_COUNT;
    WITH ranked AS (
        SELECT tenant, lease_key, row_number() OVER (PARTITION BY tenant ORDER BY least(ends, horizon) DESC, starts DESC, lease_key DESC) AS place
        FROM dhcp_lease_history
    )
    DELETE FROM dhcp_lease_history h USING ranked r WHERE h.tenant = r.tenant AND h.lease_key = r.lease_key AND r.place > 250000;
    GET DIAGNOSTICS n_trimmed = ROW_COUNT;
    UPDATE dhcp_lease_history SET ends = horizon WHERE ends > horizon;
    SELECT count(*) INTO n_kept FROM dhcp_lease_history;
    INSERT INTO dhcp_history_migration_007 VALUES (n_late, n_trimmed, n_kept);
    RAISE NOTICE 'dhcp_history 007: % rows refused for a late start, % rows trimmed to 250000 per tenant, % rows kept', n_late, n_trimmed, n_kept;
END
$migrate$;
ALTER TABLE dhcp_lease_history DROP CONSTRAINT dhcp_lease_history_pkey;
ALTER TABLE dhcp_lease_history ADD PRIMARY KEY (tenant, source, lease_key);
CREATE INDEX dhcp_lease_history_source_ends ON dhcp_lease_history (tenant, source, ends, starts, lease_key);
DROP INDEX dhcp_lease_history_ends;
CREATE TABLE dhcp_history_source_rows (
    tenant text NOT NULL,
    source text NOT NULL,
    total bigint NOT NULL,
    PRIMARY KEY (tenant, source)
);
INSERT INTO dhcp_history_source_rows (tenant, source, total) SELECT tenant, '.local', count(*) FROM dhcp_lease_history GROUP BY tenant;
DROP TABLE dhcp_history_rows;
DROP FUNCTION dhcp_history_store(text, jsonb, bigint, bigint, bigint);
CREATE FUNCTION dhcp_history_store(
    tenant_name text, source_name text, docs jsonb,
    max_source_rows bigint, max_tenant_rows bigint, max_sources bigint, max_lease_seconds bigint, retention_days bigint, now_seconds bigint,
    OUT n_expired bigint, OUT n_inserted bigint, OUT n_duplicate bigint, OUT n_refused_full bigint, OUT n_stale bigint,
    OUT n_evicted bigint, OUT n_pressure bigint, OUT n_clamped_end bigint, OUT n_refused_source bigint, OUT n_refused_late bigint
)
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    cutoff timestamptz := to_timestamp(now_seconds - retention_days * 86400);
    young_after timestamptz := to_timestamp(now_seconds - retention_days * 86400 / 2);
    horizon timestamptz := to_timestamp(now_seconds + max_lease_seconds);
    source_total bigint;
    tenant_total bigint;
    known_sources bigint;
    known_source text;
    n_gone bigint;
    n_fresh bigint;
    n_admitted bigint;
BEGIN
    IF source_name IS NULL OR source_name !~ '^(\.local|[A-Za-z0-9_][A-Za-z0-9_-]{0,63})$' THEN
        RAISE EXCEPTION 'dhcp_history_store: invalid source' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('dhcp_history_store/' || tenant_name, 0));
    n_expired := 0;
    FOR known_source IN SELECT c.source FROM dhcp_history_source_rows c WHERE c.tenant = tenant_name ORDER BY c.source LOOP
        DELETE FROM dhcp_lease_history WHERE tenant = tenant_name AND source = known_source AND ends < cutoff;
        GET DIAGNOSTICS n_gone = ROW_COUNT;
        n_expired := n_expired + n_gone;
        UPDATE dhcp_history_source_rows SET total = total - n_gone WHERE tenant = tenant_name AND source = known_source;
    END LOOP;
    DELETE FROM dhcp_history_source_rows WHERE tenant = tenant_name AND total <= 0;
    n_inserted := 0;
    n_duplicate := 0;
    n_refused_full := 0;
    n_stale := 0;
    n_evicted := 0;
    n_pressure := 0;
    n_clamped_end := 0;
    n_refused_source := 0;
    n_refused_late := 0;
    SELECT total INTO source_total FROM dhcp_history_source_rows WHERE tenant = tenant_name AND source = source_name;
    IF NOT FOUND THEN
        SELECT count(*) INTO known_sources FROM dhcp_history_source_rows WHERE tenant = tenant_name;
        IF known_sources >= max_sources THEN
            n_refused_source := jsonb_array_length(docs);
            RETURN;
        END IF;
        INSERT INTO dhcp_history_source_rows (tenant, source, total) VALUES (tenant_name, source_name, 0);
        source_total := 0;
    END IF;
    SELECT coalesce(sum(total), 0) INTO tenant_total FROM dhcp_history_source_rows WHERE tenant = tenant_name;
    WITH incoming AS (
        SELECT DISTINCT ON (identity) identity, address, mac, hostname, coalesce(hostname_refused, false) AS hostname_refused,
            to_timestamp(starts) AS starts, to_timestamp(ends) AS raw_ends, action, subnet_id,
            sha256(convert_to(identity, 'UTF8')) AS lease_key
        FROM jsonb_to_recordset(docs) AS d (identity text, address inet, mac text, hostname text, starts bigint, ends bigint, action text, subnet_id bigint, hostname_refused boolean)
    ),
    timed AS (SELECT *, least(raw_ends, horizon) AS ends, raw_ends > horizon AS clamped, starts > horizon AS late FROM incoming),
    valid AS (SELECT * FROM timed WHERE NOT late),
    current_rows AS (SELECT * FROM valid WHERE ends >= cutoff),
    fresh AS (
        SELECT * FROM current_rows c
        WHERE NOT EXISTS (SELECT 1 FROM dhcp_lease_history h WHERE h.tenant = tenant_name AND h.source = source_name AND h.lease_key = c.lease_key)
    ),
    need AS (SELECT greatest((SELECT count(*) FROM fresh) - (max_source_rows - source_total), 0) AS n_drop),
    dropped AS (
        SELECT lease_key, ends, starts, is_stored FROM (
            (SELECT lease_key, ends, starts, true AS is_stored FROM dhcp_lease_history WHERE tenant = tenant_name AND source = source_name
                ORDER BY ends, starts, lease_key LIMIT (SELECT n_drop FROM need))
            UNION ALL
            (SELECT lease_key, ends, starts, false AS is_stored FROM fresh)
        ) ranked
        ORDER BY ends, starts, lease_key LIMIT (SELECT n_drop FROM need)
    ),
    survivors AS (SELECT * FROM fresh WHERE lease_key NOT IN (SELECT lease_key FROM dropped WHERE NOT is_stored)),
    admitted AS (
        SELECT * FROM survivors ORDER BY ends DESC, starts DESC, lease_key DESC
        LIMIT greatest(max_tenant_rows - tenant_total + (SELECT count(*) FROM dropped WHERE is_stored), 0)
    ),
    evicted AS (
        DELETE FROM dhcp_lease_history h USING (SELECT lease_key FROM dropped WHERE is_stored) oldest
        WHERE h.tenant = tenant_name AND h.source = source_name AND h.lease_key = oldest.lease_key
        RETURNING h.ends
    ),
    stored AS (
        INSERT INTO dhcp_lease_history (tenant, source, lease_key, address, mac, hostname, hostname_refused, starts, ends, action, subnet_id)
        SELECT tenant_name, source_name, lease_key, address, mac, hostname, hostname_refused, starts, ends, action, subnet_id FROM admitted
        ON CONFLICT (tenant, source, lease_key) DO NOTHING
        RETURNING 1
    )
    SELECT (SELECT count(*) FROM stored), (SELECT count(*) FROM fresh), (SELECT count(*) FROM admitted),
        (SELECT count(*) FROM valid) - (SELECT count(*) FROM current_rows), (SELECT count(*) FROM evicted),
        (SELECT count(*) FROM evicted WHERE ends >= young_after), (SELECT count(*) FROM admitted WHERE clamped),
        (SELECT count(*) FROM timed WHERE late)
    INTO n_inserted, n_fresh, n_admitted, n_stale, n_evicted, n_pressure, n_clamped_end, n_refused_late;
    UPDATE dhcp_history_source_rows SET total = total + n_inserted - n_evicted WHERE tenant = tenant_name AND source = source_name;
    DELETE FROM dhcp_history_source_rows WHERE tenant = tenant_name AND total <= 0;
    n_duplicate := jsonb_array_length(docs) - n_stale - n_fresh - n_refused_late;
    n_refused_full := n_fresh - n_admitted;
END
$$;
ANALYZE dhcp_lease_history;
