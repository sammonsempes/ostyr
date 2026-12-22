ALTER TABLE remote_shell_sessions ADD COLUMN IF NOT EXISTS recording_partial_hash bytea;
ALTER TABLE remote_shell_sessions ADD COLUMN IF NOT EXISTS recording_partial_bytes bigint;
ALTER TABLE remote_shell_sessions ADD COLUMN IF NOT EXISTS recording_deleted_at bigint;
ALTER TABLE remote_shell_sessions ADD COLUMN IF NOT EXISTS recording_file_bytes bigint;
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_partial_hash_length;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_partial_hash_length CHECK (octet_length(recording_partial_hash) = 32);
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_partial_bytes_range;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_partial_bytes_range CHECK (recording_partial_bytes >= 0);
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_partial_pair;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_partial_pair
    CHECK ((recording_partial_hash IS NULL) = (recording_partial_bytes IS NULL));
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_partial_abandoned_only;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_partial_abandoned_only
    CHECK (recording_partial_hash IS NULL OR (close_reason IS NOT DISTINCT FROM 'abandoned' AND recording_hash IS NULL));
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_deleted_after_close;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_deleted_after_close
    CHECK (recording_deleted_at IS NULL OR (closed_at IS NOT NULL AND recording_deleted_at >= closed_at));
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_file_bytes_range;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_file_bytes_range CHECK (recording_file_bytes >= 0);
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_close_reason_token;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_close_reason_token
    CHECK (close_reason IS NULL OR close_reason IN ('idle_timeout', 'max_duration', 'recording_failed', 'channel_dead', 'user_close', 'clock_skew', 'issue_failed', 'abandoned', 'claim_failed', 'secret_expired', 'agent_exit', 'unauthenticated_end', 'frame_error', 'count_mismatch', 'oversized'));
CREATE INDEX IF NOT EXISTS remote_shell_sessions_recording_kept ON remote_shell_sessions (tenant, closed_at, session_id)
    WHERE recording_deleted_at IS NULL;
CREATE OR REPLACE FUNCTION remote_shell_sessions_append_once() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF OLD.closed_at IS NOT NULL THEN
        IF OLD.recording_deleted_at IS NOT NULL
            OR NEW.recording_deleted_at IS NULL
            OR (to_jsonb(NEW) - 'recording_deleted_at') IS DISTINCT FROM (to_jsonb(OLD) - 'recording_deleted_at') THEN
            RAISE EXCEPTION 'remote_shell_sessions: a row is closed once and only recording_deleted_at is set after that, once';
        END IF;
    ELSIF NEW.recording_deleted_at IS NOT NULL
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
