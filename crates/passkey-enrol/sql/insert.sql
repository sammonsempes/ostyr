INSERT INTO passkey_enrolment_codes (tenant, user_id, code_digest, created_at, expires_at) VALUES ($1, $2, $3::bytea, clock_timestamp(), clock_timestamp() + $4::int * interval '1 second')
