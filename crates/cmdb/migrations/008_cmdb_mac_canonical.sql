WITH shaped AS (
    SELECT tenant, asset, value, upper(replace(value, ':', '-')) AS canonical
    FROM cmdb_identity_keys
    WHERE key = 'mac' AND value ~ '^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$'
),
eligible AS (
    SELECT tenant, asset, value, canonical
    FROM shaped
    WHERE canonical <> '00-00-00-00-00-00'
        AND substr(canonical, 2, 1) NOT IN ('1', '3', '5', '7', '9', 'B', 'D', 'F')
),
ranked AS (
    SELECT tenant, asset, value, canonical,
        row_number() OVER ordered AS position,
        first_value(asset) OVER ordered AS winner
    FROM eligible
    WINDOW ordered AS (
        PARTITION BY tenant, canonical
        ORDER BY (value = canonical) DESC, asset COLLATE "C", value COLLATE "C"
    )
),
rewritten AS (
    UPDATE cmdb_identity_keys AS stored
    SET value = ranked.canonical
    FROM ranked
    WHERE ranked.position = 1
        AND ranked.value <> ranked.canonical
        AND stored.tenant = ranked.tenant
        AND stored.key = 'mac'
        AND stored.value = ranked.value
    RETURNING stored.tenant
),
noted AS (
    INSERT INTO cmdb_conflicts (tenant, asset, attribute, current_value, current_source, observed_value, observed_source, resolution)
    SELECT ranked.tenant, ranked.asset, 'key:mac', ranked.winner, 'cmdb', ranked.value, 'cmdb', 'kept_current'
    FROM ranked
    WHERE ranked.position > 1
        AND NOT EXISTS (
            SELECT 1 FROM cmdb_conflicts AS known
            WHERE known.tenant = ranked.tenant
                AND known.asset = ranked.asset
                AND known.attribute = 'key:mac'
                AND known.current_value = ranked.winner
                AND known.observed_value = ranked.value
        )
    RETURNING tenant
)
SELECT (SELECT count(*) FROM rewritten) AS rewritten, (SELECT count(*) FROM noted) AS noted;

DO $legacy$
DECLARE
    legacy bigint;
BEGIN
    SELECT count(*) INTO legacy FROM cmdb_identity_keys
    WHERE key = 'mac'
        AND (value !~ '^[0-9A-F]{2}(-[0-9A-F]{2}){5}$'
            OR value = '00-00-00-00-00-00'
            OR substr(value, 2, 1) IN ('1', '3', '5', '7', '9', 'B', 'D', 'F'));
    RAISE WARNING 'cmdb.mac_legacy count=%', legacy;
END
$legacy$;

ALTER TABLE cmdb_identity_keys
    ADD CONSTRAINT cmdb_identity_keys_mac_canonical CHECK (key <> 'mac' OR value ~ '^[0-9A-F]{2}(-[0-9A-F]{2}){5}$') NOT VALID;
