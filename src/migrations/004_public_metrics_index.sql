CREATE INDEX IF NOT EXISTS op_checks_public_time ON op_checks(ts,site_id) WHERE origin_id='@public';
