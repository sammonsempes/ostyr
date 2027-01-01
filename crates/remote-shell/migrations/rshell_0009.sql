CREATE INDEX remote_shell_requests_pending_kind ON remote_shell_requests (tenant, kind, created_at) WHERE state = 'pending';
CREATE OR REPLACE FUNCTION remote_shell_request_create(p_tenant text, p_id text, p_kind text, p_requester text, p_asset text, p_ticket text, p_now bigint,
    p_lifetime bigint, p_per_requester bigint, p_per_tenant bigint, p_per_day bigint, p_day bigint)
RETURNS TABLE(out_status text) LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('remote_shell_request/' || p_tenant, 0::bigint));
    IF (SELECT count(*) FROM (
        SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.requester = p_requester AND r.kind = 'shell' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
        UNION ALL SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.requester = p_requester AND r.kind = 'desktop' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
        UNION ALL SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.requester = p_requester AND r.kind = 'command' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
    ) live) >= p_per_requester THEN
        out_status := 'requester_full';
    ELSIF (SELECT count(*) FROM (
        SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.kind = 'shell' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
        UNION ALL SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.kind = 'desktop' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
        UNION ALL SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.kind = 'command' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
    ) live) >= p_per_tenant THEN
        out_status := 'tenant_full';
    ELSIF (SELECT count(*) FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.created_at > p_now - p_day) >= p_per_day THEN
        out_status := 'day_full';
    ELSE
        INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at)
            VALUES (p_tenant, p_id, p_kind, p_requester, p_asset, p_ticket, p_now)
            ON CONFLICT (tenant, request_id) DO NOTHING;
        IF FOUND THEN
            out_status := 'created';
        ELSE
            out_status := 'duplicate';
        END IF;
    END IF;
    RETURN NEXT;
END
$$;
CREATE OR REPLACE FUNCTION remote_shell_command_request_create(p_tenant text, p_id text, p_requester text, p_asset text, p_ticket text, p_action text,
    p_digest text, p_summary text, p_now bigint, p_lifetime bigint, p_per_requester bigint, p_per_tenant bigint, p_per_day bigint, p_day bigint)
RETURNS TABLE(out_status text) LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('remote_shell_request/' || p_tenant, 0::bigint));
    IF (SELECT count(*) FROM (
        SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.requester = p_requester AND r.kind = 'shell' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
        UNION ALL SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.requester = p_requester AND r.kind = 'desktop' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
        UNION ALL SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.requester = p_requester AND r.kind = 'command' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
    ) live) >= p_per_requester THEN
        out_status := 'requester_full';
    ELSIF (SELECT count(*) FROM (
        SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.kind = 'shell' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
        UNION ALL SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.kind = 'desktop' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
        UNION ALL SELECT 1 FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.kind = 'command' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime
    ) live) >= p_per_tenant THEN
        out_status := 'tenant_full';
    ELSIF (SELECT count(*) FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.created_at > p_now - p_day) >= p_per_day THEN
        out_status := 'day_full';
    ELSE
        INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, command_action, command_digest, command_summary)
            VALUES (p_tenant, p_id, 'command', p_requester, p_asset, p_ticket, p_now, p_action, p_digest, p_summary)
            ON CONFLICT (tenant, request_id) DO NOTHING;
        IF FOUND THEN
            out_status := 'created';
        ELSE
            out_status := 'duplicate';
        END IF;
    END IF;
    RETURN NEXT;
END
$$;
