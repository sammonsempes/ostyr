CREATE TABLE passkey_enrolment_codes (
    tenant text NOT NULL,
    user_id text NOT NULL,
    code_digest bytea NOT NULL CHECK (octet_length(code_digest) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    claimed_until timestamptz,
    spent_at timestamptz,
    claims int NOT NULL DEFAULT 0 CHECK (claims >= 0),
    PRIMARY KEY (tenant, code_digest)
);
CREATE INDEX passkey_enrolment_codes_user ON passkey_enrolment_codes (tenant, user_id);
