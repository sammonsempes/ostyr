ALTER TABLE grc_report DROP CONSTRAINT grc_report_tenant_framework_generated_digest_key;

CREATE INDEX grc_report_tenant_framework_id ON grc_report (tenant, framework, id);

CREATE OR REPLACE FUNCTION grc_report_store(p_tenant text, p_framework text, p_version bigint, p_generated text, p_digest text, p_body text, p_cap bigint)
RETURNS TABLE (outcome text, report_id text)
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $body$
DECLARE
    newest_id bigint;
    newest_generated date;
    newest_digest text;
    stored bigint;
    held bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('grc_report/' || p_tenant, 0));
    SELECT r.id, r.generated, r.digest INTO newest_id, newest_generated, newest_digest FROM grc_report r
    WHERE r.tenant = p_tenant AND r.framework = p_framework ORDER BY r.id DESC LIMIT 1;
    IF FOUND AND newest_generated = p_generated::date AND newest_digest = p_digest THEN
        RETURN QUERY SELECT 'already_stored'::text, newest_id::text;
        RETURN;
    END IF;
    SELECT count(*) INTO held FROM grc_report r WHERE r.tenant = p_tenant;
    IF held >= p_cap THEN
        RETURN QUERY SELECT 'refused'::text, ''::text;
        RETURN;
    END IF;
    INSERT INTO grc_report (tenant, framework, framework_version, generated, digest, body)
    VALUES (p_tenant, p_framework, p_version, p_generated::date, p_digest, p_body)
    RETURNING id INTO stored;
    RETURN QUERY SELECT 'stored'::text, stored::text;
END
$body$;
