"""Offline, per-source flow analysis. Python 3.9+, standard library only."""
import argparse
import csv
from pathlib import Path

from driftwatch_core.aggregation import aggregate
from driftwatch_core.demo import BASE, demo
from driftwatch_core.detection import FEATURES, analyze
from driftwatch_core.ingest import HEADER, read_rows
from driftwatch_core.report import render_report

# Keep existing imports from the original single-file module working.
__all__ = ['BASE', 'FEATURES', 'HEADER', 'aggregate', 'analyze', 'demo', 'main', 'read_rows']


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
        html = render_report(frames, args.baseline, demo=args.input is None)
        args.out.write_text(html, encoding='utf-8')
    except (OSError, ValueError, csv.Error) as err:
        p.error(str(err))
    print(sum(len(x['alerts']) for x in frames), 'flagged source-minutes.', args.out.resolve())


if __name__ == '__main__':
    main()
