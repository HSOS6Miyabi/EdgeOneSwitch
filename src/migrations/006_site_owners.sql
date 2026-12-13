CREATE TABLE IF NOT EXISTS op_site_owners (
    site_id TEXT PRIMARY KEY REFERENCES op_sites(id) ON DELETE CASCADE,
    username TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS op_site_owners_username ON op_site_owners(username,site_id);
INSERT INTO op_site_owners(site_id,username)
SELECT id,'admin' FROM op_sites WHERE 1=1 ON CONFLICT(site_id) DO NOTHING;
