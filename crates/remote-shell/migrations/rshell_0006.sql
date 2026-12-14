CREATE TABLE remote_shell_requests (
    tenant text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[0-9a-f]{32}$'),
    kind text NOT NULL CHECK (kind IN ('shell', 'desktop', 'command')),
    requester text NOT NULL
        CHECK (requester ~ '^[A-Za-z0-9_.@:+/=|][A-Za-z0-9_.@:+/=|-]{0,254}$' AND octet_length(requester) = char_length(requester)),
    asset text NOT NULL
        CHECK (asset ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND octet_length(asset) = char_length(asset)),
    ticket text NOT NULL
        CHECK (ticket ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND octet_length(ticket) = char_length(ticket)),
    created_at bigint NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'used')),
    PRIMARY KEY (tenant, request_id)
);
CREATE INDEX remote_shell_requests_recent ON remote_shell_requests (tenant, created_at);
CREATE INDEX remote_shell_requests_pending ON remote_shell_requests (tenant, requester, created_at) WHERE state = 'pending';
CREATE FUNCTION remote_shell_requests_use_once() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF OLD.state <> 'pending'
        OR NEW.state <> 'used'
        OR NEW.tenant IS DISTINCT FROM OLD.tenant
        OR NEW.request_id IS DISTINCT FROM OLD.request_id
        OR NEW.kind IS DISTINCT FROM OLD.kind
        OR NEW.requester IS DISTINCT FROM OLD.requester
        OR NEW.asset IS DISTINCT FROM OLD.asset
        OR NEW.ticket IS DISTINCT FROM OLD.ticket
        OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'remote_shell_requests: a row is written once and only its state moves from pending to used, once';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER remote_shell_requests_use_once BEFORE UPDATE ON remote_shell_requests
    FOR EACH ROW EXECUTE FUNCTION remote_shell_requests_use_once();
CREATE FUNCTION remote_shell_requests_no_delete() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'remote_shell_requests: a row is evidence and is never deleted or truncated';
END
$$;
CREATE TRIGGER remote_shell_requests_no_delete BEFORE DELETE ON remote_shell_requests
    FOR EACH ROW EXECUTE FUNCTION remote_shell_requests_no_delete();
CREATE TRIGGER remote_shell_requests_no_truncate BEFORE TRUNCATE ON remote_shell_requests
    FOR EACH STATEMENT EXECUTE FUNCTION remote_shell_requests_no_delete();
CREATE FUNCTION remote_shell_request_create(p_tenant text, p_id text, p_kind text, p_requester text, p_asset text, p_ticket text, p_now bigint,
    p_lifetime bigint, p_per_requester bigint, p_per_tenant bigint, p_per_day bigint, p_day bigint)
RETURNS TABLE(out_status text) LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('remote_shell_request/' || p_tenant, 0::bigint));
    IF (SELECT count(*) FROM remote_shell_requests r
        WHERE r.tenant = p_tenant AND r.requester = p_requester AND r.state = 'pending' AND r.created_at > p_now - p_lifetime) >= p_per_requester THEN
        out_status := 'requester_full';
    ELSIF (SELECT count(*) FROM remote_shell_requests r
        WHERE r.tenant = p_tenant AND r.state = 'pending' AND r.created_at > p_now - p_lifetime) >= p_per_tenant THEN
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
