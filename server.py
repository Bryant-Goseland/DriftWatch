"""Local web interface for DriftWatch. Run with python server.py."""
import asyncio
import csv
import io
import os
import sqlite3
from dataclasses import dataclass, field
from tempfile import TemporaryFile
from threading import Event
from typing import Literal, Optional
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from driftwatch_core.aggregation import validated_rows
from driftwatch_core.demo import demo
from driftwatch_core.detection import analyze
from driftwatch_core.ingest import csv_rows, zeek_rows
from driftwatch_core.large import analyze_large
from driftwatch_core.report import render_report

MIB = 1024 * 1024
MAX_BYTES = int(os.environ.get('DRIFTWATCH_MAX_UPLOAD_MIB', '500')) * MIB
if MAX_BYTES <= 0:
    raise ValueError('DRIFTWATCH_MAX_UPLOAD_MIB must be a positive integer')

app = FastAPI(title="DriftWatch", docs_url=None, redoc_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


@dataclass
class Job:
    cancelled: Event = field(default_factory=Event)
    status: dict = field(default_factory=lambda: {'phase': 'Uploading', 'percent': 0})

    def check(self):
        if self.cancelled.is_set():
            raise HTTPException(409, 'Analysis cancelled.')


# Jobs exist only while their POST is in flight. No logs or results are retained.
jobs: dict[UUID, Job] = {}


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return render_report(analyze(demo()), 30, demo=True, server=True, max_bytes=MAX_BYTES)


@app.get('/api/jobs/{job_id}')
async def progress(job_id: UUID):
    if job_id not in jobs:
        raise HTTPException(404, 'No active analysis.')
    return JSONResponse(jobs[job_id].status, headers={'Cache-Control': 'no-store'})


@app.delete('/api/jobs/{job_id}', status_code=204)
async def cancel(job_id: UUID):
    if job_id in jobs:
        jobs[job_id].cancelled.set()


def preview_recording(rows, update):
    """Count distinct UTC minutes without keeping the recording in memory."""
    # Allocate bits in blocks for sparse timestamps, at most 8.75 MB of bits.
    blocks = {}
    first, last, active, records = 70000000, 0, 0, 0
    for (minute, _), *_ in validated_rows(rows):
        records += 1
        block, offset = divmod(minute, 32768)
        if block not in blocks:
            blocks[block] = bytearray(4096)
        bits = blocks[block]
        index, bit = divmod(offset, 8)
        if not bits[index] & (1 << bit):
            bits[index] |= 1 << bit
            active += 1
            first = min(first, minute)
            last = max(last, minute)
        if records % 4096 == 0:
            update('Previewing', records, None)
    if not records:
        raise ValueError('No connection records found.')
    return dict(records=records, spanMinutes=last - first + 1, activeMinutes=active)


def analyze_upload(content, file_format, baseline, job, preview):
    parser = csv_rows if file_format == "csv" else zeek_rows
    size = content.tell()
    content.seek(0)

    def update(phase, done, total):
        job.check()
        percent = 100 * done / total if total else 100 * content.tell() / size
        job.status = dict(phase=phase, flows=done, percent=int(percent))

    def lines(stream):
        while line := stream.readline(MIB + 1):
            if len(line) > MIB:
                raise ValueError('A log line exceeds one million characters.')
            job.check()
            yield line

    try:
        with io.TextIOWrapper(content, encoding="utf-8-sig", newline="") as stream:
            rows = parser(lines(stream))
            if preview:
                result = preview_recording(rows, update)
            else:
                frames = analyze_large(rows, baseline, update)
                result = {"frames": frames, "baseline": baseline, "demo": False}
    except UnicodeDecodeError as exc:
        raise HTTPException(422, "Choose a UTF-8 CSV or Zeek JSON Lines file.") from exc
    except (ValueError, csv.Error, RecursionError) as exc:
        raise HTTPException(422, str(exc)) from exc
    job.check()
    return JSONResponse(
        result,
        headers={"Cache-Control": "no-store"},
    )


def check_size(size):
    if size > MAX_BYTES:
        raise HTTPException(413, f"Choose a file no larger than {MAX_BYTES // MIB} MiB.")


@app.post("/api/analyze")
async def analyze_recording(request: Request, format: Literal["csv", "jsonl", "ndjson"],
                            baseline: int = Query(30, ge=10, le=70000000),
                            job_id: Optional[UUID] = None, preview: bool = False):
    """Stream to temporary storage, then analyze off the event loop."""
    if request.headers.get("content-type") != "application/octet-stream":
        raise HTTPException(415, "Send the file as application/octet-stream.")
    check_size(int(request.headers.get('content-length', 0)))
    job_id = job_id or uuid4()
    if job_id in jobs:
        raise HTTPException(409, 'Analysis ID already in use.')
    job = jobs[job_id] = Job()
    try:
        with TemporaryFile() as content:
            received = 0
            async for chunk in request.stream():
                job.check()
                received += len(chunk)
                check_size(received)
                await run_in_threadpool(content.write, chunk)
            if not received:
                raise HTTPException(422, "The selected file is empty.")
            job.status = {'phase': 'Reading flows', 'percent': 0, 'flows': 0}
            worker = asyncio.create_task(run_in_threadpool(
                analyze_upload, content, format, baseline, job, preview
            ))
            while not worker.done():
                await asyncio.wait([worker], timeout=.3)
                if not worker.done() and await request.is_disconnected():
                    job.cancelled.set()
            return await worker
    except (OSError, sqlite3.Error) as exc:
        raise HTTPException(507, 'Check available temporary disk space and try again.') from exc
    finally:
        job.cancelled.set()
        jobs.pop(job_id, None)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
