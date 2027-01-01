CREATE TABLE remote_desktop_sessions (
    tenant text NOT NULL,
    session_id text NOT NULL,
    requester text NOT NULL,
    asset text NOT NULL,
    agent_id text NOT NULL,
    state text NOT NULL,
    consent_rule text NOT NULL,
    consent text,
    refusal_reason text,
    max_seconds bigint NOT NULL CHECK (max_seconds BETWEEN 1 AND 28800),
    opened_at bigint NOT NULL CHECK (opened_at >= 0),
    live_until bigint NOT NULL,
    issued_at bigint,
    closed_at bigint,
    PRIMARY KEY (tenant, session_id),
    CONSTRAINT remote_desktop_sessions_tenant_grammar
        CHECK (tenant ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$' AND octet_length(tenant) = char_length(tenant)),
    CONSTRAINT remote_desktop_sessions_session_id_grammar CHECK (session_id ~ '^[0-9a-f]{32}$' AND octet_length(session_id) = char_length(session_id)),
    CONSTRAINT remote_desktop_sessions_requester_grammar
        CHECK (requester ~ '^[A-Za-z0-9_.@:+/=|][A-Za-z0-9_.@:+/=|-]{0,254}$' AND octet_length(requester) = char_length(requester)),
    CONSTRAINT remote_desktop_sessions_asset_grammar
        CHECK (asset ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND octet_length(asset) = char_length(asset)),
    CONSTRAINT remote_desktop_sessions_agent_grammar
        CHECK (agent_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$' AND octet_length(agent_id) = char_length(agent_id)),
    CONSTRAINT remote_desktop_sessions_state_word CHECK (state IN ('requested', 'issued', 'closed', 'refused')),
    CONSTRAINT remote_desktop_sessions_consent_rule_word CHECK (consent_rule IN ('required', 'not_required')),
    CONSTRAINT remote_desktop_sessions_consent_word CHECK (consent IS NULL OR consent IN ('accepted', 'refused', 'missing')),
    CONSTRAINT remote_desktop_sessions_refusal_word CHECK (refusal_reason IS NULL OR refusal_reason IN ('consent_refused', 'consent_missing', 'rejected')),
    CONSTRAINT remote_desktop_sessions_requested_window CHECK (state <> 'requested' OR live_until - opened_at BETWEEN 0 AND 600),
    CONSTRAINT remote_desktop_sessions_issued_window CHECK (live_until - opened_at BETWEEN 0 AND 29405),
    CONSTRAINT remote_desktop_sessions_shape CHECK (
        (state = 'requested' AND issued_at IS NULL AND closed_at IS NULL AND consent IS NULL AND refusal_reason IS NULL)
        OR (state = 'refused' AND issued_at IS NULL AND closed_at IS NULL AND refusal_reason IS NOT NULL)
        OR (state = 'issued' AND issued_at IS NOT NULL AND closed_at IS NULL AND consent IS NOT NULL AND refusal_reason IS NULL)
        OR (state = 'closed' AND issued_at IS NOT NULL AND closed_at IS NOT NULL AND consent IS NOT NULL AND refusal_reason IS NULL)
    ),
    CONSTRAINT remote_desktop_sessions_closed_order CHECK (closed_at IS NULL OR closed_at >= issued_at),
    CONSTRAINT remote_desktop_sessions_consent_gate CHECK (state NOT IN ('issued', 'closed') OR consent_rule = 'not_required' OR consent = 'accepted')
);
CREATE INDEX remote_desktop_sessions_live ON remote_desktop_sessions (tenant, live_until) WHERE state IN ('requested', 'issued');
CREATE INDEX remote_desktop_sessions_list ON remote_desktop_sessions (tenant, opened_at DESC, session_id DESC);
CREATE FUNCTION remote_desktop_sessions_append_once() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NEW.tenant IS DISTINCT FROM OLD.tenant
        OR NEW.session_id IS DISTINCT FROM OLD.session_id
        OR NEW.requester IS DISTINCT FROM OLD.requester
        OR NEW.asset IS DISTINCT FROM OLD.asset
        OR NEW.agent_id IS DISTINCT FROM OLD.agent_id
        OR NEW.opened_at IS DISTINCT FROM OLD.opened_at
        OR NEW.max_seconds IS DISTINCT FROM OLD.max_seconds
        OR NEW.consent_rule IS DISTINCT FROM OLD.consent_rule THEN
        RAISE EXCEPTION 'remote_desktop_sessions: the open columns never change';
    END IF;
    IF NOT ((OLD.state = 'requested' AND NEW.state IN ('issued', 'refused')) OR (OLD.state = 'issued' AND NEW.state = 'closed')) THEN
        RAISE EXCEPTION 'remote_desktop_sessions: this state edge is not allowed';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER remote_desktop_sessions_append_once BEFORE UPDATE ON remote_desktop_sessions
    FOR EACH ROW EXECUTE FUNCTION remote_desktop_sessions_append_once();
CREATE FUNCTION remote_desktop_sessions_no_delete() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'remote_desktop_sessions: a row is evidence and is never deleted or truncated';
END
$$;
CREATE TRIGGER remote_desktop_sessions_no_delete BEFORE DELETE ON remote_desktop_sessions
    FOR EACH ROW EXECUTE FUNCTION remote_desktop_sessions_no_delete();
CREATE TRIGGER remote_desktop_sessions_no_truncate BEFORE TRUNCATE ON remote_desktop_sessions
    FOR EACH STATEMENT EXECUTE FUNCTION remote_desktop_sessions_no_delete();
CREATE FUNCTION remote_desktop_open(p_tenant text, p_session text, p_requester text, p_asset text, p_agent text, p_rule text, p_max bigint,
    p_opened bigint, p_live_until bigint, p_now bigint, p_skew bigint, p_cap_tenant bigint, p_cap_account bigint, p_cap_agent bigint)
RETURNS TABLE(out_status text) LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_floor bigint := p_now - p_skew;
    v_tenant bigint;
    v_account bigint;
    v_agent bigint;
    v_session text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('remote_desktop_open/' || p_tenant, 0::bigint));
    SELECT count(*), count(*) FILTER (WHERE s.requester = p_requester), count(*) FILTER (WHERE s.agent_id = p_agent)
        INTO v_tenant, v_account, v_agent
        FROM remote_desktop_sessions s
        WHERE s.tenant = p_tenant AND s.state IN ('requested', 'issued') AND s.live_until > v_floor;
    IF v_tenant >= p_cap_tenant THEN
        out_status := 'TenantCap';
    ELSIF v_account >= p_cap_account THEN
        out_status := 'AccountCap';
    ELSIF v_agent >= p_cap_agent THEN
        out_status := 'DeviceBusy';
    ELSE
        INSERT INTO remote_desktop_sessions (tenant, session_id, requester, asset, agent_id, state, consent_rule, max_seconds, opened_at, live_until)
            VALUES (p_tenant, p_session, p_requester, p_asset, p_agent, 'requested', p_rule, p_max, p_opened, p_live_until)
            ON CONFLICT (tenant, session_id) DO NOTHING RETURNING remote_desktop_sessions.session_id INTO v_session;
        out_status := CASE WHEN v_session IS NULL THEN 'Duplicate' ELSE 'Opened' END;
    END IF;
    RETURN NEXT;
END
$$;
