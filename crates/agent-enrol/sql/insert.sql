INSERT INTO agent_enrolment_codes (tenant, code_digest, created_at, expires_at) VALUES ($1, $2::bytea, clock_timestamp(), clock_timestamp() + $3::int * interval '1 second')
