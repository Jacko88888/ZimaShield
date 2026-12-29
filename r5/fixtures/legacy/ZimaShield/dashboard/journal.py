"""Separate incident records in the existing private dashboard SQLite database."""
import json,time,sqlite3
from contextlib import contextmanager,closing
class Journal:
    def __init__(self,db):
        self.db=db
        with self.connect() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS shield_events_v1(
            id INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL,
            folder TEXT NOT NULL, path TEXT NOT NULL, detail TEXT NOT NULL,
            resolved_at INTEGER, evidence TEXT)""")
            c.execute("""CREATE TABLE IF NOT EXISTS shield_detection_identity_v1(
              folder TEXT NOT NULL, path TEXT NOT NULL, signature TEXT NOT NULL, identity TEXT NOT NULL,
              PRIMARY KEY(folder,path,signature,identity)) WITHOUT ROWID""")
    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.db,timeout=3)) as conn, conn:
            yield conn
    def record(self,label,parts,kind,detail,*,file_identity=None):
        if kind not in ('detection','skip','error','retry','clean'):raise ValueError()
        if kind=='clean':return
        rel=json.dumps(parts,ensure_ascii=True)
        with self.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            if kind in ('retry','error') and c.execute('SELECT 1 FROM shield_events_v1 WHERE kind=? AND folder=? AND path=? AND resolved_at IS NULL LIMIT 1',(kind,label,rel)).fetchone():return
            if kind=='detection' and file_identity is not None:
                new=c.execute('INSERT OR IGNORE INTO shield_detection_identity_v1(folder,path,signature,identity) VALUES(?,?,?,?)',(label,rel,detail[:512],json.dumps(file_identity,separators=(',',':'))))
                if not new.rowcount:return
            c.execute('INSERT INTO shield_events_v1(at,kind,folder,path,detail) VALUES(?,?,?,?,?)',(int(time.time()),kind,label,rel,detail[:512]))
    def summary(self):
        with self.connect() as c:
            rows=dict(c.execute('SELECT kind,COUNT(*) FROM shield_events_v1 WHERE resolved_at IS NULL GROUP BY kind'))
        return rows.get('detection',0),sum(rows.get(k,0) for k in ('error','retry'))
    def feed_summary(self):
        """Counts and high-water mark from one snapshot. Includes reviewed detections."""
        with self.connect() as c:
            return c.execute("""SELECT
              count(CASE WHEN kind='detection' AND resolved_at IS NULL THEN 1 END),
              count(CASE WHEN kind IN ('error','retry') AND resolved_at IS NULL THEN 1 END),
              coalesce(max(CASE WHEN kind='detection' THEN id END),0)
              FROM shield_events_v1""").fetchone()
    def review(self,ident,evidence):
        if not evidence.strip():raise ValueError()
        with self.connect() as c:
            if c.execute('UPDATE shield_events_v1 SET resolved_at=?,evidence=? WHERE id=? AND resolved_at IS NULL',(int(time.time()),evidence,ident)).rowcount!=1:raise ValueError()
    def recent(self):
        with self.connect() as c:
            return [dict(id=i,ts=t,kind=k,folder=f,file='/'.join(json.loads(p)),detail=d,resolved=bool(r)) for i,t,k,f,p,d,r in c.execute('SELECT id,at,kind,folder,path,detail,resolved_at FROM shield_events_v1 ORDER BY id DESC LIMIT 100')]
def bind(app,log):
    @app.get('/api/shield/events')
    def shield_events():
        return {'events':log.recent()}
