CREATE TABLE hunt_case_budget (
    tenant text NOT NULL,
    day bigint NOT NULL,
    opened bigint NOT NULL CHECK (opened >= 0),
    PRIMARY KEY (tenant, day)
);
