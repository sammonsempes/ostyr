CREATE FUNCTION vuln_machines(tenant_name text, max_rows bigint)
RETURNS TABLE (asset text, platform text, version text, end_date date, scanned_micros bigint)
LANGUAGE sql STABLE ROWS 501 SET search_path = pg_catalog, public, pg_temp SET enable_seqscan = off SET enable_bitmapscan = off SET jit = off AS $$
WITH k AS MATERIALIZED (
    SELECT u.asset FROM (
        (SELECT s.asset FROM vuln_asset_systems s WHERE s.tenant = tenant_name ORDER BY s.asset LIMIT max_rows)
        UNION
        (SELECT c.asset FROM vuln_asset_scans c WHERE c.tenant = tenant_name ORDER BY c.asset LIMIT max_rows)
    ) u
    ORDER BY u.asset LIMIT max_rows
)
SELECT k.asset, y.platform, y.version, y.end_date, z.scanned_micros
FROM k
LEFT JOIN LATERAL (
    SELECT s.platform, s.version, s.end_date FROM vuln_asset_systems s WHERE s.tenant = tenant_name AND s.asset = k.asset LIMIT 1
) y ON true
LEFT JOIN LATERAL (
    SELECT c.scanned_micros FROM vuln_asset_scans c WHERE c.tenant = tenant_name AND c.asset = k.asset LIMIT 1
) z ON true
ORDER BY k.asset
$$;
