-- Store only a digest of the bearer token in the persistent installation DB,
-- including when monitoring data is stored in PostgreSQL.
CREATE TABLE IF NOT EXISTS auth_sessions (
  id INTEGER PRIMARY KEY,
  token_digest BLOB NOT NULL UNIQUE CHECK(typeof(token_digest) = 'blob' AND length(token_digest) = 32),
  username TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_sessions_expiry ON auth_sessions(expires_at);
CREATE INDEX IF NOT EXISTS auth_sessions_user ON auth_sessions(username, id);

-- Invalidation shares the transaction with every credential/state change.
CREATE TRIGGER IF NOT EXISTS auth_sessions_account_changed
AFTER UPDATE OF password_hash, enabled ON accounts
WHEN OLD.password_hash != NEW.password_hash OR OLD.enabled != NEW.enabled
BEGIN
  DELETE FROM auth_sessions WHERE username = OLD.username;
END;
CREATE TRIGGER IF NOT EXISTS auth_sessions_account_deleted
AFTER DELETE ON accounts
BEGIN
  DELETE FROM auth_sessions WHERE username = OLD.username;
END;
CREATE TRIGGER IF NOT EXISTS auth_sessions_admin_password_changed
AFTER UPDATE OF password_hash ON installation
WHEN OLD.password_hash != NEW.password_hash
BEGIN
  DELETE FROM auth_sessions WHERE username = 'admin';
END;
CREATE TRIGGER IF NOT EXISTS auth_sessions_installation_deleted
AFTER DELETE ON installation
BEGIN
  DELETE FROM auth_sessions;
END;
