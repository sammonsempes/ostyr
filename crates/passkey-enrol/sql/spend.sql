UPDATE passkey_enrolment_codes SET spent_at = now() WHERE tenant = $1 AND code_digest = $2::bytea AND claims = $3::int AND spent_at IS NULL AND claimed_until >= now() RETURNING 1
