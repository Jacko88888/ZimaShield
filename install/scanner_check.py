"""Run in a disposable container sharing only the test scanner network."""
import os
import socket
import tempfile
from pathlib import Path
from types import SimpleNamespace

from adapter import scanner_ready, stream
from journal import Journal
from priority import checked, service


def connect():
    return socket.create_connection(("127.0.0.1", 3310), timeout=5)


def scan(src, size):
    return stream(src, size, connect)


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / "sample").write_bytes(b"Harmless sample" * 2048)
    log = Journal(str(root / "events.db"))
    fd = os.open(root, os.O_DIRECTORY)
    key = ("incoming", ("sample",))
    watcher = SimpleNamespace(poll=lambda: None, gap=False, pending={key: -10})
    args = (watcher, {"incoming": fd}, lambda name: False, 65536, scan, log.record)
    # A bound, non-listening socket models an unavailable endpoint.
    with socket.socket() as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        def offline():
            return scanner_ready(lambda: socket.create_connection(unavailable.getsockname(), timeout=1))
        assert service(*args, ready=offline, dedup=True) is False
        assert key in watcher.pending and not log.unresolved_retries()
    log.record(*key, "error", "Synthetic prior failure")
    assert service(*args, ready=lambda: scanner_ready(connect), dedup=True)
    assert not watcher.pending and not log.unresolved_retries()
    with log.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM shield_events_v1 WHERE resolved_at IS NOT NULL AND evidence IS NOT NULL").fetchone() == (1,)
    assert checked(fd, key[1], lambda name: False, 65536, lambda src, n: "stream: OK")[0] == "error"
    # Standard harmless EICAR antivirus test fixture, generated only in this container.
    fixture = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    assert len(fixture) == 68
    (root / "test.txt").write_bytes(fixture)
    kind, detail = checked(fd, ("test.txt",), lambda name: False, 65536, scan)
    assert kind == "detection" and "eicar" in detail.lower(), (kind, detail)
    os.close(fd)
    print("Passed unavailable endpoint, queue recovery, retained evidence, incomplete stream rejection and real ClamAV EICAR detection")
