DROP INDEX IF EXISTS op_checks_public_time;
CREATE INDEX IF NOT EXISTS op_checks_public_metrics ON op_checks(site_id,ts,ok,latency) WHERE origin_id='@public';
