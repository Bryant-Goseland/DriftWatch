import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import driftwatch as d


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.rows = [[60*i, '10.0.0.1', '192.0.2.1', 443, 200] for i in range(11)]

    def test_stable(self):
        self.assertFalse(d.analyze(self.rows, 10)[0]['alerts'])

    def test_demo(self):
        frames = d.analyze(reversed(list(d.demo())))
        self.assertEqual([x['t']-d.BASE//60 for x in frames for a in x['alerts']],
                         [36, 46, 60, 73, 84])

    def test_new_source(self):
        self.rows[-1][1] = '10.0.0.2'
        self.rows[-1][-1] = 10000000
        result = d.analyze(self.rows, 10)[0]
        self.assertEqual(result['uncovered'], 1)
        self.assertIsNone(result['alerts'][0]['reasons'][0]['median'])

    def test_statistical_only(self):
        self.rows[-1][-1] = 150000
        r = d.analyze(self.rows, 10)[0]['alerts'][0]['reasons'][0]
        self.assertIsNone(r['limit'])
        self.assertEqual(r['median'], 200)

    def test_invalid(self):
        for bad in ('<script>', '999.0.0.1'):
            self.rows[0][1] = bad
            with self.assertRaises(ValueError):
                d.aggregate(self.rows)

    def test_zeek(self):
        with TemporaryDirectory() as folder:
            p = Path(folder)/'conn.jsonl'
            p.write_text('{"ts":0.4,"id.orig_h":"10.0.0.1","id.resp_h":"192.0.2.1","id.resp_p":443,"orig_bytes":200}')
            self.assertEqual(d.aggregate(d.read_rows(p)), d.aggregate(self.rows[:1]))
