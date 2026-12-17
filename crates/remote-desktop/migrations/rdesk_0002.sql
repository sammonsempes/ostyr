CREATE INDEX remote_desktop_sessions_requester_list ON remote_desktop_sessions (tenant, requester, opened_at DESC, session_id DESC);
