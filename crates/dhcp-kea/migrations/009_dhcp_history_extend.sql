ALTER TABLE dhcp_lease_history ADD COLUMN mergeable boolean NOT NULL DEFAULT true;
CREATE INDEX dhcp_lease_history_stay ON dhcp_lease_history (tenant, source, address, starts, lease_key) WHERE action = 'lease-assigned';
UPDATE dhcp_lease_history SET mergeable = false WHERE ends - starts > interval '604800 seconds';
ALTER TABLE dhcp_lease_history ALTER COLUMN mergeable DROP DEFAULT;
DROP FUNCTION dhcp_history_store(text, text, jsonb, bigint, bigint, bigint, bigint, bigint, bigint);
CREATE FUNCTION dhcp_history_store(
    tenant_name text, source_name text, docs jsonb,
    max_source_rows bigint, max_tenant_rows bigint, max_sources bigint, max_lease_seconds bigint, retention_days bigint, now_seconds bigint,
    OUT n_expired bigint, OUT n_inserted bigint, OUT n_duplicate bigint, OUT n_refused_full bigint, OUT n_stale bigint,
    OUT n_evicted bigint, OUT n_pressure bigint, OUT n_clamped_end bigint, OUT n_refused_source bigint, OUT n_refused_late bigint, OUT n_expire_capped bigint,
    OUT n_extended bigint
)
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
SET enable_sort = off
SET enable_incremental_sort = off
SET jit = off AS $$
DECLARE
    cutoff timestamptz := to_timestamp(now_seconds - retention_days * 86400);
    young_after timestamptz := to_timestamp(now_seconds - retention_days * 86400 / 2);
    horizon timestamptz := to_timestamp(now_seconds + max_lease_seconds);
    source_total bigint;
    tenant_total bigint;
    known_sources bigint;
    known_source text;
    n_gone bigint;
    max_expire constant bigint := 10000;
    edge_ends timestamptz;
    edge_starts timestamptz;
    edge_key bytea;
    capped_source boolean;
    max_merged_seconds constant bigint := 604800;
    lease record;
    known_lease boolean;
    held record;
    row_key bytea;
    row_ends timestamptz;
    row_starts timestamptz;
    stored_keys bytea[] := '{}';
    stored_clamps boolean[] := '{}';
    opened_keys bytea[] := '{}';
    gone_keys bytea[] := '{}';
    left_keys bytea[] := '{}';
    left_ends timestamptz[] := '{}';
    left_starts timestamptz[] := '{}';
    n_excess bigint;
    n_gone_opened bigint;
    n_gone_stored bigint;
    n_gone_clamped bigint;
BEGIN
    IF source_name IS NULL OR source_name !~ '^(\.local|[A-Za-z0-9_][A-Za-z0-9_-]{0,63})$' THEN
        RAISE EXCEPTION 'dhcp_history_store: invalid source' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('dhcp_history_store/' || tenant_name, 0));
    n_expired := 0;
    n_expire_capped := 0;
    n_extended := 0;
    FOR known_source IN SELECT c.source FROM dhcp_history_source_rows c WHERE c.tenant = tenant_name ORDER BY c.source LOOP
        SELECT e.ends, e.starts, e.lease_key INTO edge_ends, edge_starts, edge_key FROM (
            SELECT ends, starts, lease_key FROM dhcp_lease_history WHERE tenant = tenant_name AND source = known_source AND ends < cutoff
            ORDER BY ends, starts, lease_key OFFSET max_expire - 1 LIMIT 1) e;
        IF FOUND THEN
            capped_source := true;
            DELETE FROM dhcp_lease_history WHERE tenant = tenant_name AND source = known_source AND (ends, starts, lease_key) <= (edge_ends, edge_starts, edge_key);
        ELSE
            capped_source := false;
            DELETE FROM dhcp_lease_history WHERE tenant = tenant_name AND source = known_source AND ends < cutoff;
        END IF;
        GET DIAGNOSTICS n_gone = ROW_COUNT;
        IF capped_source THEN
            n_expire_capped := n_expire_capped + 1;
        END IF;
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
    FOR lease IN
        SELECT d.*, least(d.raw_ends, horizon) AS ends, d.raw_ends > horizon AS clamped FROM (
            SELECT DISTINCT ON (identity) address, mac, hostname, coalesce(hostname_refused, false) AS hostname_refused,
                to_timestamp(starts) AS starts, to_timestamp(ends) AS raw_ends, action, subnet_id, ends - starts <= max_merged_seconds AS mergeable,
                sha256(convert_to(identity, 'UTF8')) AS lease_key
            FROM jsonb_to_recordset(docs) AS r (identity text, address inet, mac text, hostname text, starts bigint, ends bigint, action text, subnet_id bigint, hostname_refused boolean)
        ) d ORDER BY d.starts, d.raw_ends, d.lease_key
    LOOP
        SELECT h.lease_key INTO row_key FROM dhcp_lease_history h
        WHERE h.tenant = tenant_name AND h.source = source_name AND h.lease_key >= lease.lease_key ORDER BY h.lease_key LIMIT 1;
        known_lease := FOUND AND row_key = lease.lease_key;
        row_key := NULL;
        IF lease.starts > horizon THEN
            n_refused_late := n_refused_late + 1;
        ELSIF lease.ends < cutoff THEN
            n_stale := n_stale + 1;
        ELSIF NOT known_lease THEN
            IF lease.action = 'lease-assigned' AND lease.mac IS NOT NULL AND lease.mergeable THEN
                SELECT h.lease_key, h.mac, h.hostname, h.hostname_refused, h.subnet_id, h.ends, h.mergeable INTO held FROM dhcp_lease_history h
                WHERE h.tenant = tenant_name AND h.source = source_name AND h.address = lease.address AND h.action = 'lease-assigned' AND h.starts <= lease.starts
                ORDER BY h.starts DESC, h.lease_key DESC LIMIT 1;
                IF FOUND AND held.mergeable AND held.mac = lease.mac AND held.subnet_id = lease.subnet_id AND held.ends >= lease.starts
                    AND ((lease.hostname IS NULL AND NOT lease.hostname_refused)
                        OR (held.hostname IS NOT DISTINCT FROM lease.hostname AND held.hostname_refused = lease.hostname_refused)) THEN
                    row_key := held.lease_key;
                END IF;
            END IF;
            IF row_key IS NULL THEN
                INSERT INTO dhcp_lease_history (tenant, source, lease_key, address, mac, hostname, hostname_refused, starts, ends, action, subnet_id, mergeable)
                VALUES (tenant_name, source_name, lease.lease_key, lease.address, lease.mac, lease.hostname, lease.hostname_refused,
                    lease.starts, lease.ends, lease.action, lease.subnet_id, lease.mergeable);
                n_inserted := n_inserted + 1;
                stored_keys := stored_keys || lease.lease_key;
                stored_clamps := stored_clamps || lease.clamped;
                opened_keys := opened_keys || lease.lease_key;
            ELSIF lease.ends > held.ends THEN
                INSERT INTO dhcp_lease_history (tenant, source, lease_key, address, starts, ends, action, subnet_id, mergeable)
                VALUES (tenant_name, source_name, row_key, lease.address, lease.starts, lease.ends, lease.action, lease.subnet_id, lease.mergeable)
                ON CONFLICT (tenant, source, lease_key) DO UPDATE SET ends = EXCLUDED.ends;
                n_extended := n_extended + 1;
                stored_keys := stored_keys || row_key;
                stored_clamps := stored_clamps || lease.clamped;
            END IF;
        END IF;
    END LOOP;
    n_duplicate := jsonb_array_length(docs) - n_stale - n_refused_late - n_inserted - n_extended;
    n_excess := source_total + n_inserted - max_source_rows;
    IF n_excess > 0 THEN
        SELECT e.ends, e.starts, e.lease_key INTO edge_ends, edge_starts, edge_key FROM (
            SELECT ends, starts, lease_key FROM dhcp_lease_history WHERE tenant = tenant_name AND source = source_name
            ORDER BY ends, starts, lease_key OFFSET n_excess - 1 LIMIT 1) e;
        WITH gone AS (
            DELETE FROM dhcp_lease_history WHERE tenant = tenant_name AND source = source_name AND (ends, starts, lease_key) <= (edge_ends, edge_starts, edge_key)
            RETURNING lease_key, ends
        ),
        marked AS (SELECT lease_key, ends, lease_key = ANY (opened_keys) AS opened, lease_key = ANY (stored_keys) AS stored FROM gone)
        SELECT count(*) FILTER (WHERE NOT opened), count(*) FILTER (WHERE NOT opened AND ends >= young_after),
            coalesce(array_agg(lease_key) FILTER (WHERE stored), '{}')
        INTO n_evicted, n_pressure, gone_keys FROM marked;
    END IF;
    n_excess := tenant_total + n_inserted - greatest(source_total + n_inserted - max_source_rows, 0) - max_tenant_rows;
    IF n_excess > 0 THEN
        FOREACH row_key IN ARRAY opened_keys LOOP
            SELECT h.ends, h.starts INTO row_ends, row_starts FROM dhcp_lease_history h
            WHERE h.tenant = tenant_name AND h.source = source_name AND h.lease_key = row_key ORDER BY h.lease_key LIMIT 1;
            IF FOUND THEN
                left_keys := left_keys || row_key;
                left_ends := left_ends || row_ends;
                left_starts := left_starts || row_starts;
            END IF;
        END LOOP;
        FOR row_key IN
            SELECT o.lease_key FROM unnest(left_keys, left_ends, left_starts) AS o (lease_key, ends, starts) ORDER BY o.ends, o.starts, o.lease_key LIMIT n_excess
        LOOP
            DELETE FROM dhcp_lease_history h WHERE h.tenant = tenant_name AND h.source = source_name AND h.lease_key = row_key;
            gone_keys := gone_keys || row_key;
        END LOOP;
    END IF;
    SELECT count(*) FILTER (WHERE o.lease_key = ANY (opened_keys)) INTO n_gone_opened FROM unnest(gone_keys) AS o (lease_key);
    SELECT count(*), count(*) FILTER (WHERE o.clamped) INTO n_gone_stored, n_gone_clamped
    FROM unnest(stored_keys, stored_clamps) AS o (lease_key, clamped) WHERE o.lease_key = ANY (gone_keys);
    SELECT count(*) FILTER (WHERE o.clamped) - n_gone_clamped INTO n_clamped_end FROM unnest(stored_clamps) AS o (clamped);
    n_refused_full := n_gone_stored;
    n_inserted := n_inserted - n_gone_opened;
    n_extended := n_extended - (n_gone_stored - n_gone_opened);
    UPDATE dhcp_history_source_rows SET total = total + n_inserted - n_evicted WHERE tenant = tenant_name AND source = source_name;
    DELETE FROM dhcp_history_source_rows WHERE tenant = tenant_name AND total <= 0;
END
$$;
ANALYZE dhcp_lease_history;
