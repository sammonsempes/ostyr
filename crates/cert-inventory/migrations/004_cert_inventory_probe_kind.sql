ALTER TABLE cert_sightings DROP CONSTRAINT cert_sightings_source_kind_check;
ALTER TABLE cert_sightings ADD CONSTRAINT cert_sightings_source_kind_check CHECK (source_kind IN ('scan', 'ct', 'probe'));
