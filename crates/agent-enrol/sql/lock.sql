SELECT pg_advisory_xact_lock(hashtextextended('agent_enrol/issue/' || $1::text, 0::bigint))
