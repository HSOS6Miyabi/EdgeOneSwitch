import pathlib, sqlite3, re, time
root=pathlib.Path(__file__).resolve().parents[1]
db=sqlite3.connect(':memory:');db.execute('PRAGMA foreign_keys=ON');db.executescript((root/'src/schema.sql').read_text());now=int(time.time());db.execute('INSERT INTO op_sites VALUES(?,?,?,?,?,?)',('test','eo:zone-test:www.example.com','{}','','{}',now))
for i,(ok,eligible) in enumerate([(1,0),(0,0),(0,1),(1,0)]):db.execute('INSERT INTO op_checks VALUES(?,?,?,?,?,?,?,?)',('test','@public',now-10+i,ok,eligible,10+i,200 if ok else 503,'test'))
source=(root/'src/db.rs').read_text();sql=re.search(r'"(SELECT origin_id, CAST\(ts / \$1.*?ORDER BY bucket,origin_id)"',source).group(1);rows=db.execute(sql,{'1':30,'2':'test','3':now-3600,'4':now}).fetchall();assert sum(r[2] for r in rows)==4;assert sum(r[3] for r in rows)==2;assert sum(r[4] for r in rows)==1;assert sum(r[2]-r[3]-r[4] for r in rows)==1
assert db.execute('SELECT retention_days FROM op_settings').fetchone()==(30,);db.execute('DELETE FROM op_sites WHERE id=?',('test',));assert db.execute('SELECT COUNT(*) FROM op_checks').fetchone()==(0,);print('SQLite schema, report query, availability classes and cascading deletion passed')
