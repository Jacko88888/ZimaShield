"""Opt-in skip accounting for a future staged backend. No live DB opens or changes."""
from collections import Counter
import json
import stat

def file_reason(st, maximum):
    if stat.S_ISLNK(st.st_mode): return 'Symbolic link'
    if not stat.S_ISREG(st.st_mode): return 'Not a regular file'
    if st.st_nlink != 1: return 'Multiple hard links'
    if st.st_size > maximum: return 'Exceeds stream limit'
    return None

class SkipAudit:
    """Owned by one scan job. All skip decisions count, even if samples are capped."""
    def __init__(self):
        self._counts = Counter()

    def record(self, reason):
        # Only call with the backend's fixed reason codes, never user paths or raw errors.
        if not isinstance(reason,str) or not reason or len(reason)>120 or '\n' in reason:
            raise ValueError('Expected a bounded skip reason')
        self._counts[reason] += 1

    def snapshot(self, expected):
        if type(expected) is not int or expected < 0 or sum(self._counts.values()) != expected:
            raise ValueError('Skip totals do not reconcile')
        return dict(self._counts)

def initialize(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS shield_skip_counts_v1(
        scan_id INTEGER PRIMARY KEY,
        skipped INTEGER NOT NULL CHECK (skipped >= 0),
        counts_json TEXT NOT NULL)''')

def save_in_scan_transaction(conn, scan_id, expected, audit):
    """Use the same save transaction as the main scan row, after the stable snapshot."""
    if not conn.in_transaction:
        raise RuntimeError('Expected scan transaction')
    counts = audit.snapshot(expected)
    conn.execute('''INSERT INTO shield_skip_counts_v1 VALUES(?,?,?)
        ON CONFLICT(scan_id) DO UPDATE SET skipped=excluded.skipped,counts_json=excluded.counts_json''',
        (scan_id, expected, json.dumps(counts, sort_keys=True, separators=(',', ':'))))

def load_for_scan(conn, scan_id, expected):
    """Old scans have no breakdown. Unsupported or inconsistent data never becomes coverage."""
    row = conn.execute('SELECT skipped, counts_json FROM shield_skip_counts_v1 WHERE scan_id=?',
                       (scan_id,)).fetchone()
    if row is None or row[0] != expected:
        return None
    try:
        counts = json.loads(row[1])
    except (TypeError, ValueError):
        return None
    if (not isinstance(counts,dict) or any(not k or len(k)>120 or type(v) is not int or v<=0 for k,v in counts.items())
        or sum(counts.values())!=expected):
        return None
    return counts
