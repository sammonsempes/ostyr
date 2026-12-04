SELECT count(*) FROM agent_enrolment_codes WHERE tenant = $1 AND spent_at IS NULL
