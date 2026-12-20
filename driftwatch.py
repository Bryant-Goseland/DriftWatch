"""Offline, per-source flow analysis. Python 3.9+, standard library only."""
import argparse
import csv
import json
import random
from collections import defaultdict
from ipaddress import ip_address
from pathlib import Path
from statistics import median

HEADER = ['timestamp', 'src', 'dst', 'port', 'bytes']
# Feature, minimum estimated scale, independent rule threshold
FEATURES = [('Bytes sent', 16384, 10000000), ('Connections', 3, 100),
            ('Destinations', 2, 25), ('Destination ports', 1, 15)]
BASE = 1767600000


def demo():
    rng = random.Random(41)
    for m in range(90):
        for h in range(1, 6):
            size = rng.randint(6, 12)
            if (m, h) == (46, 2):
                size = 40
            if (m, h) == (60, 5):
                size = 120
            if (m, h) == (73, 4):
                size = 34
            for n in range(size):
                dst = rng.randint(1, 6)
                port = rng.choice([53, 443, 443, 443, 80])
                volume = rng.randint(1000, 9000)
                if (m, h) in [(36, 3), (84, 1)] and n == 0:
                    volume = 4400000 if h == 3 else 17500000
                if (m, h) == (46, 2):
                    dst, port, volume = n+1, 443, 350
                if (m, h) == (73, 4):
                    dst, port, volume = 2, 9000+n, 120
                if (m, h) == (60, 5):
                    volume = 240
                yield [BASE + 60*m + 60*n//size, f'10.0.0.{h}',
                       f'192.0.2.{dst}', port, volume]


def read_rows(path):
    with path.open(encoding='utf-8-sig', newline='') as stream:
        if path.suffix.lower() in ('.jsonl', '.ndjson'):
            for n, line in enumerate(stream, 1):
                try:
                    row = json.loads(line)
                    yield [row[key] for key in ('ts', 'id.orig_h', 'id.resp_h',
                                                'id.resp_p', 'orig_bytes')]
                except (KeyError, TypeError, ValueError) as err:
                    raise ValueError(f'Invalid Zeek record at line {n}: {err}') from err
        else:
            reader = csv.reader(stream)
            if next(reader, None) != HEADER:
                raise ValueError('Expected CSV header ' + ','.join(HEADER))
            yield from reader


def aggregate(rows):
    buckets = {}
    for n, row in enumerate(rows, 1):
        try:
            ts, src, dst, port, size = row
            minute = int(float(ts)//60)
            if not 0 <= minute < 70000000:
                raise ValueError('expected Unix seconds')
            key = minute, str(ip_address(str(src)))
            dst = str(ip_address(str(dst)))
            port, size = int(str(port)), int(str(size))
            if not (0 <= port <= 65535 and 0 <= size < 2**53):
                raise ValueError('invalid port or byte count')
        except (TypeError, ValueError, OverflowError) as err:
            raise ValueError(f'Invalid flow {n}: {err}') from err
        if key not in buckets:
            buckets[key] = [0, 0, set(), set()]
        b = buckets[key]
        b[0] += size
        b[1] += 1
        b[2].add(dst)
        b[3].add(port)
    return [(t, host, [v[0], v[1], len(v[2]), len(v[3])])
            for (t, host), v in sorted(buckets.items())]


def analyze(rows, warmup=30):
    if warmup < 10:
        raise ValueError('Use at least 10 baseline minutes')
    data = aggregate(rows)
    times = sorted({t for t, _, _ in data})
    if len(times) <= warmup:
        raise ValueError('Need more active minutes than the baseline length')
    cutoff = times[warmup]
    samples = defaultdict(list)
    for t, host, values in data:
        if t < cutoff:
            samples[host].append(values)
    profiles = {}
    for host, sample in samples.items():
        if len(sample) < 10:
            continue
        stats = []
        for xs, (_, floor, _) in zip(zip(*sample), FEATURES):
            center = median(xs)
            mad = median(abs(x-center) for x in xs)
            stats.append((center, max(floor, 1.4826*mad)))
        profiles[host] = stats
    frames = {}
    for t, host, values in data:
        if t < cutoff:
            continue
        frame = frames.setdefault(t, dict(t=t, size=0, count=0, alerts=[], uncovered=0))
        frame['size'] += values[0]
        frame['count'] += values[1]
        frame['uncovered'] += int(host not in profiles)
        reasons = []
        for i, (value, (name, _, limit)) in enumerate(zip(values, FEATURES)):
            center = z = None
            if host in profiles:
                center, scale = profiles[host][i]
                z = (value-center)/scale
            if value >= limit or (z is not None and z >= 6):
                reasons.append(dict(name=name, value=value, median=center,
                                    z=round(z, 2) if z is not None else None,
                                    limit=limit if value >= limit else None))
        if reasons:
            frame['alerts'].append(dict(host=host, reasons=reasons, t=t))
    return list(frames.values())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('input', nargs='?', type=Path, help='CSV or Zeek conn.jsonl')
    p.add_argument('--baseline', type=int, default=30)
    p.add_argument('--out', type=Path, default=Path('report.html'))
    args = p.parse_args()
    if args.out.suffix.lower() != '.html' or (args.input and args.input.resolve() == args.out.resolve()):
        p.error('Choose a separate .html output')
    try:
        frames = analyze(read_rows(args.input) if args.input else demo(), args.baseline)
        template = Path(__file__).with_name('template.html').read_text(encoding='utf-8')
        payload = dict(frames=frames, baseline=args.baseline, demo=args.input is None)
        args.out.write_text(template.replace('/*REPORT*/', json.dumps(payload)), encoding='utf-8')
    except (OSError, ValueError, csv.Error) as err:
        p.error(str(err))
    print(sum(len(x['alerts']) for x in frames), 'flagged source-minutes.', args.out.resolve())


if __name__ == '__main__':
    main()
