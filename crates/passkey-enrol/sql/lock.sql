SELECT pg_advisory_xact_lock(hashtextextended('passkey-enrol/' || $1::text, 0::bigint))
