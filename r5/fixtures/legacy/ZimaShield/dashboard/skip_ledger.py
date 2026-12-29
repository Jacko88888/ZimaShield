"""ZimaShield per-entry skip ledger. Application must mount its DB privately."""
import collections
import json
import os
import sqlite3
import tempfile

class Ledger:
    def __init__(self, directory=None):
        self.file=tempfile.SpooledTemporaryFile(max_size=1024*1024,mode='w+t',encoding='ascii',
                                                newline='\n',dir=directory)
        self.counts=collections.Counter()
        self.number=0
    def add(self, path, reason):
        if not isinstance(path,str) or not path or not isinstance(reason,str) or not reason or len(reason)>120:
            raise ValueError('Skip evidence needs a path and a bounded reason')
        self.file.write(json.dumps((path,reason),ensure_ascii=True)+'\n')
        self.counts[reason]+=1
        self.number+=1
    def totals(self,expected):
        if self.number!=expected:
            raise ValueError('Skip ledger and scan disagree')
        return dict(self.counts)
    def entries(self,scan_id):
        self.file.seek(0)
        for n,line in enumerate(self.file,1):
            path,reason=json.loads(line)
            yield scan_id,n,os.fsencode(path),reason
    def close(self):
        self.file.close()

def initialize(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS shield_skip_entries_v2(
        scan_id INTEGER NOT NULL, ordinal INTEGER NOT NULL,
        path BLOB NOT NULL, reason TEXT NOT NULL,
        PRIMARY KEY(scan_id,ordinal)) WITHOUT ROWID''')
    conn.execute('''CREATE TABLE IF NOT EXISTS shield_skip_totals_v2(
        scan_id INTEGER PRIMARY KEY, skipped INTEGER NOT NULL, totals TEXT NOT NULL)''')

def persist(conn,scan_id,expected,ledger):
    """Call from save_job's open transaction. No legacy columns are changed."""
    if not conn.in_transaction:raise RuntimeError('Scan row must be in a transaction')
    amounts=ledger.totals(expected)
    initialize(conn)
    conn.executemany('INSERT INTO shield_skip_entries_v2 VALUES(?,?,?,?)',ledger.entries(scan_id))
    count=conn.execute('SELECT count(*) FROM shield_skip_entries_v2 WHERE scan_id=?',(scan_id,)).fetchone()[0]
    if count!=expected:raise ValueError('Persisted skip ledger mismatch')
    conn.execute('INSERT INTO shield_skip_totals_v2 VALUES(?,?,?)',
                 (scan_id,expected,json.dumps(amounts,sort_keys=True)))

def summary(conn,scan_id,expected):
    try:
        row=conn.execute('SELECT skipped,totals FROM shield_skip_totals_v2 WHERE scan_id=?',(scan_id,)).fetchone()
    except sqlite3.OperationalError as e:
        if str(e)=='no such table: shield_skip_totals_v2':return None
        raise
    if row is None or row[0]!=expected:return None
    try:
        result=json.loads(row[1])
    except (TypeError,ValueError):return None
    if not isinstance(result,dict) or any(not k or type(v) is not int or v<1 for k,v in result.items()):
        return None
    if sum(result.values())!=expected:return None
    return result

def page(conn,scan_id,expected,after,limit=100):
    """Local operator use or a future authenticated API. Never enumerate legacy guesses."""
    if type(after) is not int or after<0 or type(limit) is not int or not 1<=limit<=100:
        raise ValueError('Invalid page bounds')
    if summary(conn,scan_id,expected) is None:return None
    rows=conn.execute('SELECT ordinal,path,reason FROM shield_skip_entries_v2 WHERE scan_id=? AND ordinal>? ORDER BY ordinal LIMIT ?',
                      (scan_id,after,limit)).fetchall()
    return [(n,os.fsdecode(path),reason) for n,path,reason in rows]

def observe(job,detail,cap):
    """Keep the old sample and record every entry separately in staging."""
    ledger=getattr(job,'_zs_skip',None)
    if ledger is None:
        ledger=job._zs_skip=Ledger()
    ledger.add(detail['file'],detail['reason'])
    cap(job.skipped_details,detail)

def commit_job(conn,job,expected):
    ledger=getattr(job,'_zs_skip',None)
    if ledger is None:
        if expected:raise ValueError('Missing all skip evidence')
        return
    try:persist(conn,job.scan_id,expected,ledger)
    finally:ledger.close()
