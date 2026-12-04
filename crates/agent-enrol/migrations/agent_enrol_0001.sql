CREATE TABLE agent_enrolment_codes (
    tenant text NOT NULL,
    code_digest bytea NOT NULL CHECK (octet_length(code_digest) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    claimed_until timestamptz,
    spent_at timestamptz,
    claims int NOT NULL DEFAULT 0 CHECK (claims >= 0),
    serial bytea CHECK (octet_length(serial) = 16),
    agent_id text,
    PRIMARY KEY (tenant, code_digest),
    CHECK ((spent_at IS NULL) = (serial IS NULL AND agent_id IS NULL))
);
