CREATE TABLE sla_report (
    tenant text NOT NULL,
    seq bigserial NOT NULL,
    report_id text NOT NULL CHECK (octet_length(report_id) BETWEEN 1 AND 81),
    definition_id text NOT NULL CHECK (octet_length(definition_id) BETWEEN 1 AND 64),
    period_start bigint NOT NULL,
    period_end bigint NOT NULL,
    stored_at timestamptz NOT NULL DEFAULT now(),
    body text NOT NULL CHECK (octet_length(body) <= 1048576),
    PRIMARY KEY (tenant, seq),
    UNIQUE (tenant, report_id)
);

CREATE FUNCTION sla_report_store(p_tenant text, p_report_id text, p_definition_id text, p_start bigint, p_end bigint, p_body text, p_cap bigint)
RETURNS TABLE (outcome text, evicted text)
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $body$
DECLARE
    existing_end bigint;
    removed bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('sla_report/' || p_tenant, 0));
    SELECT r.period_end INTO existing_end FROM sla_report r WHERE r.tenant = p_tenant AND r.report_id = p_report_id;
    IF FOUND THEN
        IF existing_end = p_end THEN
            RETURN QUERY SELECT 'already_stored'::text, '0'::text;
        ELSE
            RETURN QUERY SELECT 'conflict'::text, '0'::text;
        END IF;
        RETURN;
    END IF;
    INSERT INTO sla_report (tenant, report_id, definition_id, period_start, period_end, body)
    VALUES (p_tenant, p_report_id, p_definition_id, p_start, p_end, p_body);
    WITH gone AS (
        DELETE FROM sla_report d
        WHERE d.tenant = p_tenant AND d.seq IN (SELECT s.seq FROM sla_report s WHERE s.tenant = p_tenant ORDER BY s.seq DESC OFFSET p_cap)
        RETURNING 1
    )
    SELECT count(*) INTO removed FROM gone;
    RETURN QUERY SELECT 'stored'::text, removed::text;
END
$body$;
