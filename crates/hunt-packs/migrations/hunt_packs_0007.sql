CREATE TABLE hunt_alert_budget (
    tenant text NOT NULL,
    finding_id text NOT NULL CHECK (octet_length(finding_id) BETWEEN 1 AND 128),
    day bigint NOT NULL,
    used bigint NOT NULL CHECK (used >= 0),
    PRIMARY KEY (tenant, finding_id, day)
);
