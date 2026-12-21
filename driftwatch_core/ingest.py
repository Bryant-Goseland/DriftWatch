"""Read connection records from CSV and Zeek JSON Lines streams."""
import csv
import json

HEADER = ['timestamp', 'src', 'dst', 'port', 'bytes']
ZEEK_FIELDS = ('ts', 'id.orig_h', 'id.resp_h', 'id.resp_p', 'orig_bytes')


def csv_rows(stream):
    """Yield connection fields from a text stream with the DriftWatch header."""
    reader = csv.reader(stream)
    if next(reader, None) != HEADER:
        raise ValueError('Expected CSV header ' + ','.join(HEADER))
    yield from reader


def zeek_rows(stream):
    """Map Zeek connection fields to the same order as CSV input."""
    for n, line in enumerate(stream, 1):
        try:
            row = json.loads(line)
            yield [row[key] for key in ZEEK_FIELDS]
        except (KeyError, TypeError, ValueError) as err:
            raise ValueError(f'Invalid Zeek record at line {n}: {err}') from err


def read_rows(path):
    """Select the parser by filename and close the stream after iteration."""
    parser = zeek_rows if path.suffix.lower() in ('.jsonl', '.ndjson') else csv_rows
    with path.open(encoding='utf-8-sig', newline='') as stream:
        yield from parser(stream)
