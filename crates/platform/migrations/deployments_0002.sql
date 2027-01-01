DROP FUNCTION deployment_run_start(text, text, text, text, bigint, bigint, bigint);
CREATE FUNCTION deployment_run_start(p_tenant text, p_deployment text, p_digest text, p_device text, p_now bigint, p_max_rows bigint, p_max_device bigint, p_allowed_failures bigint, p_stop_words text)
RETURNS TABLE(out_status text) LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('deployments/rows/' || p_tenant, 0::bigint));
    IF EXISTS (SELECT 1 FROM deployment_runs r WHERE r.tenant = p_tenant AND r.deployment = p_deployment AND r.digest = p_digest AND r.device = p_device) THEN
        out_status := 'taken';
    ELSIF (SELECT count(*) > p_allowed_failures OR coalesce(bool_or(r.reason = ANY (string_to_array(p_stop_words, ','))), false)
        FROM deployment_runs r WHERE r.tenant = p_tenant AND r.deployment = p_deployment AND r.digest = p_digest AND r.state = 'failed') THEN
        out_status := 'halted';
    ELSIF (SELECT count(*) FROM (SELECT 1 FROM deployment_runs r WHERE r.tenant = p_tenant LIMIT p_max_rows) held) >= p_max_rows THEN
        out_status := 'rows_full';
    ELSIF (SELECT count(*) FROM (
        SELECT 1 FROM deployment_runs r WHERE (r.tenant || '') = p_tenant AND r.device = p_device AND r.finished_at IS NULL
            AND (r.state <> 'failed' OR r.sequence IS NOT NULL OR r.reason = 'interrupted_issue') LIMIT p_max_device
    ) held) >= p_max_device THEN
        out_status := 'device_full';
    ELSE
        INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state)
            VALUES (p_tenant, p_deployment, p_digest, p_device, p_now, 'issuing')
            ON CONFLICT (tenant, deployment, digest, device) DO NOTHING;
        IF FOUND THEN
            out_status := 'started';
        ELSE
            out_status := 'taken';
        END IF;
    END IF;
    RETURN NEXT;
END
$$;
