CREATE TABLE IF NOT EXISTS op_notification_settings (
    id BIGINT PRIMARY KEY CHECK(id=1),
    config TEXT NOT NULL,
    secret TEXT NOT NULL,
    last_sent BIGINT NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    retry_at BIGINT NOT NULL DEFAULT 0,
    failures BIGINT NOT NULL DEFAULT 0
);
INSERT INTO op_notification_settings(id,config,secret) VALUES(1,'{}','') ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS op_notification_outbox (
    event_id TEXT PRIMARY KEY,
    queued_at BIGINT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS op_notification_outbox_time ON op_notification_outbox(queued_at,event_id);
