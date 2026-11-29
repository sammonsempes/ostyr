ALTER TABLE cases
    ADD COLUMN origin_key text CHECK (origin_key IS NULL OR octet_length(origin_key) BETWEEN 1 AND 128),
    ADD COLUMN open_key text CHECK (open_key IS NULL OR octet_length(open_key) BETWEEN 1 AND 128),
    ADD CONSTRAINT cases_open_key_not_closed CHECK (open_key IS NULL OR status <> 'closed');
CREATE UNIQUE INDEX cases_open_key ON cases (tenant, open_key) WHERE open_key IS NOT NULL;
CREATE FUNCTION cases_clear_open_key() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NEW.status = 'closed' THEN
        NEW.open_key := NULL;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER cases_clear_open_key BEFORE UPDATE OF status ON cases FOR EACH ROW EXECUTE FUNCTION cases_clear_open_key();
