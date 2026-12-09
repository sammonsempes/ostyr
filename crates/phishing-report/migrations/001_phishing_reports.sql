CREATE TABLE phishing_reports (
    tenant text NOT NULL,
    id text NOT NULL,
    received_micros bigint NOT NULL CHECK (received_micros >= 0),
    reporter_key text NOT NULL CHECK (octet_length(reporter_key) BETWEEN 1 AND 320),
    record jsonb NOT NULL,
    PRIMARY KEY (tenant, id),
    CHECK (id ~ '^[0-9a-f]{64}$')
);

CREATE INDEX phishing_reports_by_reporter ON phishing_reports (tenant, reporter_key);

CREATE FUNCTION phishing_cap_enforce()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
SET enable_seqscan = off
SET enable_bitmapscan = off
SET jit = off
SET plan_cache_mode = force_generic_plan
AS $body$
DECLARE
    tenant_cap CONSTANT bigint := 2000;
    reporter_cap CONSTANT bigint := 200;
    held bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('phishing_insert/' || NEW.tenant, 0));
    IF EXISTS (SELECT 1 FROM phishing_reports WHERE tenant = NEW.tenant AND id = NEW.id) THEN
        RETURN NEW;
    END IF;
    SELECT count(*) INTO held FROM (SELECT 1 FROM phishing_reports WHERE tenant = NEW.tenant LIMIT tenant_cap) AS counted;
    IF held >= tenant_cap THEN
        RAISE EXCEPTION 'phishing tenant cap' USING ERRCODE = 'PH001';
    END IF;
    SELECT count(*) INTO held
        FROM (SELECT 1 FROM phishing_reports WHERE tenant = NEW.tenant AND reporter_key = NEW.reporter_key LIMIT reporter_cap) AS counted;
    IF held >= reporter_cap THEN
        RAISE EXCEPTION 'phishing reporter cap' USING ERRCODE = 'PH002';
    END IF;
    RETURN NEW;
END
$body$;

CREATE TRIGGER phishing_cap BEFORE INSERT ON phishing_reports
    FOR EACH ROW EXECUTE FUNCTION phishing_cap_enforce();
