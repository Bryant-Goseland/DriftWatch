"""Regression tests for the reusable pipeline and command-line entry point."""
import json
import subprocess
import sys
import unittest
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from driftwatch_core.aggregation import aggregate
from driftwatch_core.detection import analyze
from driftwatch_core.ingest import csv_rows, read_rows, zeek_rows
from driftwatch_core.report import render_report

ROOT = Path(__file__).resolve().parent


class PipelineTests(unittest.TestCase):
    def test_equivalent_streams(self):
        csv_data = StringIO('timestamp,src,dst,port,bytes\n'
                            '60,10.0.0.1,192.0.2.1,443,150\n'
                            '90,10.0.0.1,192.0.2.1,80,25\n')
        zeek_data = StringIO(''.join(json.dumps({
            'ts': ts, 'id.orig_h': '10.0.0.1', 'id.resp_h': '192.0.2.1',
            'id.resp_p': port, 'orig_bytes': size,
        }) + '\n' for ts, port, size in [(60, 443, 150), (90, 80, 25)]))
        expected = [(1, '10.0.0.1', [175, 2, 1, 2])]
        self.assertEqual(aggregate(csv_rows(csv_data)), expected)
        self.assertEqual(aggregate(zeek_rows(zeek_data)), expected)

    def test_invalid_csv_header(self):
        with self.assertRaisesRegex(ValueError, 'Expected CSV header'):
            list(csv_rows(StringIO('src,dst\n')))

    def test_missing_zeek_fields(self):
        with self.assertRaisesRegex(ValueError, 'Invalid Zeek record at line 1'):
            list(zeek_rows(StringIO('{}')))

    def test_cli_from_another_directory(self):
        sample = ROOT / 'sample.csv'
        frames = analyze(read_rows(sample), warmup=20)
        self.assertEqual(len(frames), 70)
        with TemporaryDirectory() as folder:
            subprocess.run([sys.executable, str(ROOT / 'driftwatch.py'), str(sample),
                            '--baseline', '20'], cwd=folder, check=True, capture_output=True)
            html = (Path(folder) / 'report.html').read_text(encoding='utf-8')
        self.assertEqual(html, render_report(frames, 20))
        self.assertNotIn('/*REPORT*/', html)
        self.assertIn('"baseline": 20, "demo": false', html)


class DiskAnalysisTests(unittest.TestCase):
    def test_out_of_order_and_cross_batch_duplicates(self):
        from unittest.mock import patch
        from driftwatch_core.large import analyze_large

        rows = [[60*i, '10.0.0.1', '192.0.2.1', 80, 200] for i in range(13)]
        rows.extend([[720, '10.0.0.1', '192.0.2.1', 80, 1000000],
                     [660, '10.0.0.2', '192.0.2.2', 443, 15000000],
                     [720, '10.0.0.1', '192.0.2.3', 443, 10000000]])
        updates = []
        with patch('driftwatch_core.large.BATCH', 2):
            result = analyze_large(reversed(rows), 10, lambda *args: updates.append(args))
        self.assertEqual(result, analyze(rows, 10))
        self.assertEqual(updates[-1], ('Preparing report', len(rows), len(rows)))

    def test_distinct_counts_across_batches(self):
        from unittest.mock import patch
        from driftwatch_core.large import analyze_large

        rows = [[60*i, '10.0.0.1', '192.0.2.1', 80, 200] for i in range(10)]
        rows += [[600, '10.0.0.1', f'192.0.2.{i%30+1}', i%20, 10] for i in range(120)]
        with patch('driftwatch_core.large.BATCH', 7):
            result = analyze_large(rows, 10, lambda *_: None)
        self.assertEqual(result, analyze(rows, 10))
