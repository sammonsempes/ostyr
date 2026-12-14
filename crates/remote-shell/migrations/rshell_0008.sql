ALTER TABLE remote_shell_requests
    ADD COLUMN command_action text,
    ADD COLUMN command_digest text,
    ADD COLUMN command_summary text;
ALTER TABLE remote_shell_requests ADD CONSTRAINT remote_shell_requests_command_columns CHECK (
    CASE WHEN kind = 'command' THEN
        command_action IS NOT NULL AND command_action ~ '^[a-z][a-z0-9_]{0,31}$'
        AND command_digest IS NOT NULL AND command_digest ~ '^[0-9a-f]{64}$'
        AND command_summary IS NOT NULL AND command_summary ~ '^[ -~]{1,255}$' AND octet_length(command_summary) = char_length(command_summary)
    ELSE
        command_action IS NULL AND command_digest IS NULL AND command_summary IS NULL
    END
);
CREATE OR REPLACE FUNCTION remote_shell_requests_use_once() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF OLD.state <> 'pending'
        OR NEW.state <> 'used'
        OR NEW.tenant IS DISTINCT FROM OLD.tenant
        OR NEW.request_id IS DISTINCT FROM OLD.request_id
        OR NEW.kind IS DISTINCT FROM OLD.kind
        OR NEW.requester IS DISTINCT FROM OLD.requester
        OR NEW.asset IS DISTINCT FROM OLD.asset
        OR NEW.ticket IS DISTINCT FROM OLD.ticket
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
        OR NEW.command_action IS DISTINCT FROM OLD.command_action
        OR NEW.command_digest IS DISTINCT FROM OLD.command_digest
        OR NEW.command_summary IS DISTINCT FROM OLD.command_summary THEN
        RAISE EXCEPTION 'remote_shell_requests: a row is written once and only its state moves from pending to used, once';
    END IF;
    RETURN NEW;
END
$$;
CREATE FUNCTION remote_shell_command_request_create(p_tenant text, p_id text, p_requester text, p_asset text, p_ticket text, p_action text,
    p_digest text, p_summary text, p_now bigint, p_lifetime bigint, p_per_requester bigint, p_per_tenant bigint, p_per_day bigint, p_day bigint)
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
