WITH found_case AS (
    SELECT id FROM cases WHERE tenant = $1 AND open_key = $2::text FOR SHARE
), found_alert AS (
    SELECT 1 FROM alerts WHERE tenant = $1 AND id = $3::text
), linked AS (
    SELECT count(*) AS size, count(*) FILTER (WHERE alert_id = $3::text) AS same FROM case_alerts
    WHERE tenant = $1 AND case_id = (SELECT id FROM found_case)
), added AS (
    INSERT INTO case_alerts (tenant, case_id, alert_id, linked_by, linked_at)
    SELECT $1::text, (SELECT id FROM found_case), $3::text, $6::text, $5::text::bigint
    WHERE EXISTS (SELECT 1 FROM found_case) AND EXISTS (SELECT 1 FROM found_alert) AND (SELECT size FROM linked) < $4::text::bigint
    ON CONFLICT DO NOTHING
    RETURNING 1
)
SELECT (SELECT count(*) FROM found_case)::text, (SELECT count(*) FROM found_alert)::text, (SELECT count(*) FROM added)::text,
    (SELECT size FROM linked)::text, (SELECT same FROM linked)::text
