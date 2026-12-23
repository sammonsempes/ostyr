CREATE INDEX IF NOT EXISTS remote_shell_sessions_open ON remote_shell_sessions ((tenant || ''), opened_at, session_id) WHERE closed_at IS NULL;
