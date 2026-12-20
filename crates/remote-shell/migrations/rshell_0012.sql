ALTER TABLE remote_shell_sessions DROP CONSTRAINT remote_shell_sessions_close_reason_token;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_close_reason_token
    CHECK (close_reason IS NULL OR close_reason IN ('idle_timeout', 'max_duration', 'recording_failed', 'channel_dead', 'user_close', 'clock_skew', 'issue_failed', 'abandoned', 'claim_failed', 'secret_expired', 'agent_exit', 'unauthenticated_end', 'frame_error', 'count_mismatch'));
