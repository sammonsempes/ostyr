CREATE TABLE remote_shell_approvals (
    tenant text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^[0-9a-f]{32}$'),
    approver text NOT NULL
        CHECK (approver ~ '^[A-Za-z0-9_.@:+/=|][A-Za-z0-9_.@:+/=|-]{0,254}$' AND octet_length(approver) = char_length(approver)),
    approved_at bigint NOT NULL,
    request_created_at bigint NOT NULL,
    PRIMARY KEY (tenant, request_id, approver),
    FOREIGN KEY (tenant, request_id) REFERENCES remote_shell_requests (tenant, request_id)
);
CREATE INDEX remote_shell_approvals_created ON remote_shell_approvals (tenant, request_created_at);
CREATE FUNCTION remote_shell_approvals_write_once() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'remote_shell_approvals: a row is written once and never updated or truncated';
END
$$;
CREATE TRIGGER remote_shell_approvals_write_once BEFORE UPDATE ON remote_shell_approvals
    FOR EACH ROW EXECUTE FUNCTION remote_shell_approvals_write_once();
CREATE TRIGGER remote_shell_approvals_no_truncate BEFORE TRUNCATE ON remote_shell_approvals
    FOR EACH STATEMENT EXECUTE FUNCTION remote_shell_approvals_write_once();
CREATE FUNCTION remote_shell_approval_record(p_tenant text, p_request text, p_kind text, p_approver text, p_now bigint,
    p_lifetime bigint, p_skew bigint, p_cap bigint)
RETURNS TABLE(out_request text) LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_created bigint;
    v_state text;
    v_kind text;
    v_requester text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('remote_shell_approval/' || p_tenant, 0::bigint));
    IF (SELECT count(*) FROM remote_shell_approvals a WHERE a.tenant = p_tenant AND a.request_id = p_request) >= p_cap THEN
        RETURN;
    END IF;
    SELECT r.created_at, r.state, r.kind, r.requester INTO v_created, v_state, v_kind, v_requester
        FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.request_id = p_request;
    IF FOUND AND v_state = 'pending' AND v_kind = p_kind AND v_created > p_now - p_lifetime AND v_created <= p_now + p_skew
        AND v_requester <> p_approver THEN
        INSERT INTO remote_shell_approvals (tenant, request_id, approver, approved_at, request_created_at)
            VALUES (p_tenant, p_request, p_approver, p_now, v_created)
            ON CONFLICT (tenant, request_id, approver) DO NOTHING RETURNING remote_shell_approvals.request_id INTO out_request;
        IF FOUND THEN
            RETURN NEXT;
        END IF;
    END IF;
END
$$;
