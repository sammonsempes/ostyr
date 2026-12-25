CREATE TABLE deployment_runs (
    tenant text NOT NULL CHECK (octet_length(tenant) BETWEEN 1 AND 255),
    deployment text NOT NULL CHECK (deployment ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    device text NOT NULL CHECK (device ~ '^[A-Za-z0-9_-]{1,128}$'),
    started_at bigint NOT NULL,
    sequence bigint CHECK (sequence > 0),
    issued_at bigint,
    expires_at bigint,
    finished_at bigint,
    state text NOT NULL CHECK (state IN ('issuing', 'issued', 'succeeded', 'failed')),
    reason text CHECK (reason ~ '^[a-z][a-z0-9_]{0,63}$'),
    PRIMARY KEY (tenant, deployment, digest, device),
    CHECK ((sequence IS NULL) = (issued_at IS NULL) AND (sequence IS NULL) = (expires_at IS NULL)),
    CHECK ((state = 'failed') = (reason IS NOT NULL)),
    CHECK (state <> 'issuing' OR (sequence IS NULL AND finished_at IS NULL)),
    CHECK (state <> 'issued' OR (sequence IS NOT NULL AND finished_at IS NULL)),
    CHECK (state <> 'succeeded' OR (sequence IS NOT NULL AND finished_at IS NOT NULL))
);
CREATE INDEX deployment_runs_unconfirmed ON deployment_runs ((tenant || ''), device) WHERE finished_at IS NULL;
CREATE FUNCTION deployment_run_start(p_tenant text, p_deployment text, p_digest text, p_device text, p_now bigint, p_max_rows bigint, p_max_device bigint)
RETURNS TABLE(out_status text) LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('deployments/rows/' || p_tenant, 0::bigint));
    IF EXISTS (SELECT 1 FROM deployment_runs r WHERE r.tenant = p_tenant AND r.deployment = p_deployment AND r.digest = p_digest AND r.device = p_device) THEN
        out_status := 'taken';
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
