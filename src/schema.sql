CREATE TABLE IF NOT EXISTS op_sites (
    id TEXT PRIMARY KEY,
    resource_key TEXT NOT NULL UNIQUE,
    config TEXT NOT NULL,
    secret TEXT NOT NULL,
    runtime TEXT NOT NULL,
    updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS op_checks (
    site_id TEXT NOT NULL REFERENCES op_sites(id) ON DELETE CASCADE,
    origin_id TEXT NOT NULL,
    ts BIGINT NOT NULL,
    ok BIGINT NOT NULL CHECK (ok IN (0,1)),
    eligible BIGINT NOT NULL CHECK (eligible IN (0,1)),
    latency BIGINT NOT NULL,
    status_code BIGINT NOT NULL,
    detail TEXT NOT NULL,
    PRIMARY KEY(site_id, origin_id, ts)
);
CREATE INDEX IF NOT EXISTS op_checks_time ON op_checks(ts);
CREATE TABLE IF NOT EXISTS op_events (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES op_sites(id) ON DELETE CASCADE,
    ts BIGINT NOT NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    from_origin TEXT NOT NULL,
    to_origin TEXT NOT NULL,
    request_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS op_events_site_time ON op_events(site_id, ts);
CREATE INDEX IF NOT EXISTS op_events_time ON op_events(ts);
CREATE TABLE IF NOT EXISTS op_settings (
    id BIGINT PRIMARY KEY CHECK (id = 1),
    retention_days BIGINT NOT NULL
);
INSERT INTO op_settings (id,retention_days) VALUES (1,30) ON CONFLICT (id) DO NOTHING;
