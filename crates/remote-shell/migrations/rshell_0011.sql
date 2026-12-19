ALTER TABLE remote_shell_sessions ADD COLUMN IF NOT EXISTS claimed_at bigint;
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_claimed_after_open;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_claimed_after_open CHECK (claimed_at IS NULL OR claimed_at >= opened_at);
ALTER TABLE remote_shell_sessions DROP CONSTRAINT remote_shell_sessions_close_reason_token;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_close_reason_token
    CHECK (close_reason IS NULL OR close_reason IN ('idle_timeout', 'max_duration', 'recording_failed', 'channel_dead', 'user_close', 'clock_skew', 'issue_failed', 'abandoned', 'claim_failed', 'secret_expired'));
CREATE OR REPLACE FUNCTION remote_shell_sessions_append_once() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF OLD.closed_at IS NOT NULL
        OR NEW.tenant IS DISTINCT FROM OLD.tenant
        OR NEW.session_id IS DISTINCT FROM OLD.session_id
        OR NEW.requester IS DISTINCT FROM OLD.requester
        OR NEW.asset IS DISTINCT FROM OLD.asset
        OR NEW.ticket IS DISTINCT FROM OLD.ticket
        OR NEW.opened_at IS DISTINCT FROM OLD.opened_at
        OR (OLD.claimed_at IS NOT NULL AND NEW.claimed_at IS DISTINCT FROM OLD.claimed_at) THEN
        RAISE EXCEPTION 'remote_shell_sessions: a row is closed once, its open columns never change and claimed_at is set once';
    END IF;
    RETURN NEW;
END
$$;
