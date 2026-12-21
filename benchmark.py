"""Compare DriftWatch analysis paths on one million synthetic flows (macOS/Linux)."""
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from driftwatch_core.detection import analyze
from driftwatch_core.ingest import read_rows
from driftwatch_core.large import analyze_large


def generate(path):
    """100 sources, ten connections each minute, 1,000 minutes, one byte spike."""
    with path.open('w', encoding='utf-8', newline='') as out:
        out.write('timestamp,src,dst,port,bytes\n')
        for minute in range(1000):
            ts = 1767600000 + minute * 60
            for host in range(1, 101):
                for i in range(10):
                    size = 12000000 if (minute, host, i) == (500, 3, 0) else 200
                    out.write(f'{ts+i},10.0.0.{host},192.0.2.{i+1},443,{size}\n')


def measure(path, mode):
    import resource

    start = perf_counter()
    rows = read_rows(path)
    frames = analyze(rows) if mode == 'memory' else analyze_large(rows, 30, lambda *_: None)
    elapsed = perf_counter() - start
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    mib = peak / (1024**2 if sys.platform == 'darwin' else 1024)
    print(f'{mode}: {elapsed:.2f} s, {mib:.1f} MiB peak RSS', file=sys.stderr)
    print(json.dumps(frames))


def main():
    if sys.platform not in ('darwin', 'linux'):
        raise SystemExit('Peak RSS measurement requires macOS or Linux.')
    with TemporaryDirectory() as folder:
        path = Path(folder) / 'million.csv'
        generate(path)
        print(f'1,000,000 flows, {path.stat().st_size / 1024**2:.1f} MiB', flush=True)
        # Separate processes give independent peak resident memory measurements.
        results = []
        for mode in ('disk', 'memory'):
            output = subprocess.check_output([sys.executable, __file__, mode, str(path)])
            results.append(json.loads(output))
        if results[0] != results[1]:
            raise SystemExit('The two paths produced different reports.')
        frames = results[0]
        alerts = [a for frame in frames for a in frame['alerts']]
        if len(frames) != 970 or len(alerts) != 1 or alerts[0]['host'] != '10.0.0.3':
            raise SystemExit('Unexpected results for the synthetic recording.')
        print('Identical reports, 970 replay minutes and one expected alert.')


if __name__ == '__main__':
    if len(sys.argv) == 1:
        main()
    elif len(sys.argv) == 3 and sys.argv[1] in ('memory', 'disk'):
        measure(Path(sys.argv[2]), sys.argv[1])
    else:
        raise SystemExit('Usage: python3 benchmark.py')
