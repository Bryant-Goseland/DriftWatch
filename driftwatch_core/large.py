"""Disk-backed analysis for uploads, including out-of-order recordings."""
import sqlite3
from contextlib import closing
from itertools import groupby, islice
from pathlib import Path
from tempfile import TemporaryDirectory

from .aggregation import validated_rows
from .detection import add_to_frame, fit_profile

BATCH = 4096
SCHEMA = """
CREATE TABLE totals (
    host TEXT, minute INTEGER, bytes INTEGER, flows INTEGER,
    PRIMARY KEY(host, minute)
) WITHOUT ROWID;
CREATE TABLE destinations (
    host TEXT, minute INTEGER, dst TEXT,
    PRIMARY KEY(host, minute, dst)
) WITHOUT ROWID;
CREATE TABLE ports (
    host TEXT, minute INTEGER, port INTEGER,
    PRIMARY KEY(host, minute, port)
) WITHOUT ROWID;
CREATE TABLE minutes (minute INTEGER PRIMARY KEY);
"""
FEATURE_ROWS = """
SELECT host, minute, bytes, flows,
       (SELECT count(*) FROM destinations d WHERE d.host=t.host AND d.minute=t.minute),
       (SELECT count(*) FROM ports p WHERE p.host=t.host AND p.minute=t.minute)
FROM totals t ORDER BY host, minute
"""


def _store_batch(db, batch):
    # Collapse duplicates within the batch before touching the disk indexes.
    totals, destinations, ports, minutes = {}, set(), set(), set()
    for (minute, host), dst, port, size in batch:
        bucket = totals.setdefault((host, minute), [0, 0])
        bucket[0] += size
        bucket[1] += 1
        destinations.add((host, minute, dst))
        ports.add((host, minute, port))
        minutes.add((minute,))
    db.executemany("""
        INSERT INTO totals VALUES (?, ?, ?, ?)
        ON CONFLICT(host, minute) DO UPDATE SET
            bytes=bytes+excluded.bytes, flows=flows+excluded.flows
    """, ((host, minute, *values) for (host, minute), values in totals.items()))
    db.executemany("INSERT OR IGNORE INTO destinations VALUES (?, ?, ?)", destinations)
    db.executemany("INSERT OR IGNORE INTO ports VALUES (?, ?, ?)", ports)
    db.executemany("INSERT OR IGNORE INTO minutes VALUES (?)", minutes)


def analyze_large(rows, warmup, progress):
    """Report phase, processed flow count and total flows (known after ingestion)."""
    if warmup < 10:
        raise ValueError('Use at least 10 baseline minutes')
    with TemporaryDirectory(prefix='driftwatch-') as folder, closing(
        sqlite3.connect(Path(folder) / 'flows.db')
    ) as db:
        db.executescript(SCHEMA)
        flows = validated_rows(rows)
        total = 0
        while batch := list(islice(flows, BATCH)):
            _store_batch(db, batch)
            total += len(batch)
            progress('Reading flows', total, None)
        cutoff = db.execute(
            'SELECT minute FROM minutes ORDER BY minute LIMIT 1 OFFSET ?', (warmup,)
        ).fetchone()
        if cutoff is None:
            raise ValueError('Need more active minutes than the baseline length')

        # Grouping by host keeps just one baseline in memory. Sorted hosts also
        # preserve the original alert ordering within each replay minute.
        frames = {}
        done = 0
        progress('Scoring', done, total)
        for host, records in groupby(db.execute(FEATURE_ROWS), key=lambda row: row[0]):
            sample = []
            profile = None
            for _, minute, *values in records:
                if minute < cutoff[0]:
                    sample.append(values)
                else:
                    if sample is not None:
                        profile = fit_profile(sample)
                        sample = None
                    add_to_frame(frames, minute, host, values, profile)
                done += values[1]
                if done // BATCH != (done - values[1]) // BATCH:
                    progress('Scoring', done, total)
        progress('Preparing report', total, total)
        return [frames[t] for t in sorted(frames)]
