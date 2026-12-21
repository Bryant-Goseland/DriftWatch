"""Exercise the optional FastAPI app without opening a network socket."""
import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import patch

HAS_WEB = all(importlib.util.find_spec(name) for name in ('fastapi', 'httpx'))
if HAS_WEB:
    import httpx
    import server

from driftwatch_core.detection import analyze
from driftwatch_core.ingest import read_rows

SAMPLE = Path(__file__).with_name('sample.csv')


@unittest.skipUnless(HAS_WEB, 'Install requirements-dev.txt to test the web interface')
class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app),
                                        base_url='http://127.0.0.1')
        self.addAsyncCleanup(self.client.aclose)

    async def upload(self, body, fmt='csv', baseline=30):
        return await self.client.post('/api/analyze', content=body,
                                      params={'format': fmt, 'baseline': baseline},
                                      headers={'Content-Type': 'application/octet-stream'})

    async def test_preview(self):
        header, row = SAMPLE.read_bytes().splitlines()[:2]
        tail = row[row.index(b','):]
        sparse = b'\n'.join([header, b'3600'+tail, b'1'+tail, b'59'+tail])
        zeek = json.dumps({'ts': 0, 'id.orig_h': '10.0.0.1', 'id.resp_h': '192.0.2.1',
                           'id.resp_p': 443, 'orig_bytes': 100}).encode()
        for body, fmt, expected in [(SAMPLE.read_bytes(), 'csv', (4170, 90, 90)),
                                    (sparse, 'csv', (3, 61, 2)),
                                    (zeek, 'ndjson', (1, 1, 1)),
                                    (header, 'csv', None), (b'bad', 'jsonl', None)]:
            response = await self.client.post('/api/analyze', content=body,
                params={'format': fmt, 'preview': True},
                headers={'Content-Type': 'application/octet-stream'})
            if expected is None:
                self.assertEqual(response.status_code, 422)
            else:
                self.assertEqual(response.json(), dict(zip(
                    ('records', 'spanMinutes', 'activeMinutes'), expected)))

    async def test_dashboard(self):
        page = await self.client.get('/')
        self.assertEqual(page.status_code, 200)
        self.assertIn('"server": true', page.text)
        self.assertIn("connect-src 'self'", page.text)

    async def test_csv_matches_offline_analysis(self):
        response = await self.upload(SAMPLE.read_bytes(), baseline=20)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertEqual(response.json(), {'frames': analyze(read_rows(SAMPLE), 20),
                                           'baseline': 20, 'demo': False})

    async def test_zeek(self):
        lines = [json.dumps({'ts': i * 60, 'id.orig_h': '10.0.0.1',
                             'id.resp_h': '192.0.2.1', 'id.resp_p': 443,
                             'orig_bytes': 100 if i < 10 else 10000000})
                 for i in range(11)]
        for fmt in ['jsonl', 'ndjson']:
            response = await self.upload('\n'.join(lines).encode(), fmt, 10)
            self.assertEqual(response.status_code, 200)
            frames = response.json()['frames']
            self.assertEqual(len(frames), 1)
            self.assertEqual(frames[0]['alerts'][0]['host'], '10.0.0.1')

    async def test_invalid_input(self):
        for body, fmt, baseline in [(b'', 'csv', 10), (b'wrong', 'csv', 10),
                                    (b'{}', 'jsonl', 10), (b'bad', 'pcap', 10),
                                    (b'\xff', 'csv', 10), (b'data', 'csv', 9),
                                    (b'timestamp,src,dst,port,bytes\n', 'csv', 10)]:
            with self.subTest(body=body, fmt=fmt):
                response = await self.upload(body, fmt, baseline)
                self.assertEqual(response.status_code, 422)
                self.assertIn('detail', response.json())

    async def test_size_limit(self):
        with patch.object(server, 'MAX_BYTES', 8):
            response = await self.upload(b'123456789')
        self.assertEqual(response.status_code, 413)

    async def test_wrong_content_type(self):
        response = await self.client.post('/api/analyze?format=csv', json={})
        self.assertEqual(response.status_code, 415)

    async def test_chunked_limit_without_content_length(self):
        async def body():
            yield b'12345'
            yield b'6789'

        with patch.object(server, 'MAX_BYTES', 8):
            response = await self.upload(body())
        self.assertEqual(response.status_code, 413)
        self.assertFalse(server.jobs)

    async def test_progress_cancel_and_cleanup(self):
        import asyncio
        from threading import Event
        from uuid import uuid4

        job_id = uuid4()
        url = f'/api/jobs/{job_id}'
        reached, resume = Event(), Event()
        original = server.analyze_large

        def wait_for_cancel(rows, warmup, progress):
            def pause(phase, done, total):
                progress(phase, done, total)
                if not reached.is_set():
                    reached.set()
                    resume.wait(5)
            return original(rows, warmup, pause)

        with patch.object(server, 'analyze_large', wait_for_cancel):
            task = asyncio.create_task(self.client.post(
                f'/api/analyze?format=csv&job_id={job_id}', content=SAMPLE.read_bytes(),
                headers={'Content-Type': 'application/octet-stream'}))
            try:
                self.assertTrue(await asyncio.to_thread(reached.wait, 5))
                status = (await self.client.get(url)).json()
                self.assertEqual(status['phase'], 'Reading flows')
                self.assertGreater(status['flows'], 0)
                self.assertEqual((await self.client.delete(url)).status_code, 204)
            finally:
                resume.set()
            self.assertEqual((await task).status_code, 409)
        self.assertEqual((await self.client.get(url)).status_code, 404)
        self.assertFalse(server.jobs)
