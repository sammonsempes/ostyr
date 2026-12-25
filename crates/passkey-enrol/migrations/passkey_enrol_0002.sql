ALTER TABLE passkey_enrolment_codes
    ADD COLUMN expires_epoch bigint,
    ADD COLUMN code_mac bytea CHECK (octet_length(code_mac) = 32);
