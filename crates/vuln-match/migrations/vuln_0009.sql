CREATE TABLE vuln_asset_systems (
    tenant text NOT NULL,
    asset text NOT NULL CHECK (asset ~ '^[!-~]{1,128}$' AND left(asset, 1) <> '-' AND octet_length(asset) = char_length(asset)),
    platform text NOT NULL CHECK (platform ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$' AND octet_length(platform) = char_length(platform)),
    version text NOT NULL CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$' AND octet_length(version) = char_length(version)),
    end_date date,
    seen_micros bigint NOT NULL CHECK (seen_micros >= 0),
    PRIMARY KEY (tenant, asset)
);
CREATE FUNCTION vuln_systems_store(tenant_name text, docs jsonb, max_systems bigint, OUT n_evicted bigint)
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp SET enable_seqscan = off SET enable_bitmapscan = off SET jit = off AS $$
DECLARE
    systems_over bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('vuln_systems_store/' || tenant_name, 0));
    n_evicted := 0;
    WITH incoming AS MATERIALIZED (
        SELECT DISTINCT ON (d.asset) d.asset, d.platform, d.version, d.end_date, d.seen_micros
        FROM jsonb_to_recordset(docs) AS d (asset text, platform text, version text, end_date date, seen_micros bigint)
        ORDER BY d.asset, d.seen_micros DESC, d.platform NULLS FIRST, d.version
    ),
    removed AS (
        DELETE FROM vuln_asset_systems WHERE ctid = ANY (ARRAY(
            SELECT held.row_id FROM incoming i CROSS JOIN LATERAL (
                SELECT s.ctid AS row_id, s.seen_micros FROM vuln_asset_systems s WHERE s.tenant = tenant_name AND s.asset = i.asset LIMIT 1
            ) held
            WHERE i.platform IS NULL AND held.seen_micros <= i.seen_micros
        ))
    )
    INSERT INTO vuln_asset_systems (tenant, asset, platform, version, end_date, seen_micros)
    SELECT tenant_name, i.asset, i.platform, i.version, i.end_date, i.seen_micros FROM incoming i WHERE i.platform IS NOT NULL
    ON CONFLICT (tenant, asset) DO UPDATE SET
        platform = EXCLUDED.platform, version = EXCLUDED.version, end_date = EXCLUDED.end_date, seen_micros = EXCLUDED.seen_micros
    WHERE vuln_asset_systems.seen_micros <= EXCLUDED.seen_micros
        AND (vuln_asset_systems.platform, vuln_asset_systems.version, vuln_asset_systems.end_date, vuln_asset_systems.seen_micros)
            IS DISTINCT FROM (EXCLUDED.platform, EXCLUDED.version, EXCLUDED.end_date, EXCLUDED.seen_micros);
    SELECT count(*) - max_systems INTO systems_over FROM vuln_asset_systems WHERE tenant = tenant_name;
    IF systems_over > 0 THEN
        DELETE FROM vuln_asset_systems WHERE ctid = ANY (ARRAY(
            SELECT ctid FROM vuln_asset_systems WHERE tenant = tenant_name ORDER BY seen_micros, asset LIMIT systems_over
        ));
        GET DIAGNOSTICS n_evicted = ROW_COUNT;
    END IF;
END
$$;
CREATE FUNCTION vuln_asset_system(tenant_name text, asset_name text, OUT platform text, OUT version text, OUT end_date date)
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp SET enable_seqscan = off SET enable_bitmapscan = off SET jit = off AS $$
SELECT s.platform, s.version, s.end_date FROM vuln_asset_systems s WHERE s.tenant = tenant_name AND s.asset = asset_name
$$;
