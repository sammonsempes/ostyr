CREATE TABLE hunt_intel_hunted (
    tenant text NOT NULL,
    ioc_type text NOT NULL CHECK (ioc_type IN ('ipv4', 'ipv6', 'cidr')),
    value text NOT NULL CHECK (octet_length(value) BETWEEN 1 AND 43),
    first_live_at bigint NOT NULL,
    hunted_at bigint,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    outcome text CHECK (outcome IN ('complete', 'truncated', 'gave_up')),
    PRIMARY KEY (tenant, ioc_type, value),
    CHECK ((hunted_at IS NULL) = (outcome IS NULL))
);
CREATE TABLE hunt_intel_alert_budget (
    tenant text NOT NULL,
    day bigint NOT NULL,
    used bigint NOT NULL CHECK (used >= 0),
    PRIMARY KEY (tenant, day)
);
