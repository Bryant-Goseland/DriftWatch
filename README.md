# DriftWatch

A local Python tool that turns connection records into a replayable HTML report. Open DriftWatch.html, scroll down and select **Use demo** for the synthetic example. Try the 09:13 UTC alert. The host contacted 34 ports in one minute compared with a median of three.

## Local web app

Use Python 3.11 or newer for the optional FastAPI server. From the project folder on macOS or Linux, run the following commands.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python server.py
```

Open [DriftWatch](http://127.0.0.1:8000/) and select **Upload a file** on the homepage or in **Traffic Analysis**. Choose `sample.csv`, keep the 30-minute baseline and click **Analyze file**. Traffic Analysis should show 60 active minutes and five alerts. Select a source in IP Inspector to replay its alerts. Click × beside the filename to clear the report. The app opens empty. Select **Use demo** to explore synthetic traffic without uploading a file.

The server listens on the local loopback address. Stop it with Ctrl+C. For later launches, only the last command is needed.

### Large recordings

Selecting a file sends it to the local server for a preview. The recording span counts minutes from the first through the last timestamp, including gaps. Only minutes with traffic count toward the baseline and analysis. The suggested baseline is one-third of active minutes rounded to the nearest minute, with a minimum of 10 and no fixed upper cap. For 24 active hours, the suggestion is 8 hours. Adjust it to match a representative period. At least 11 active minutes are required. The server discards the preview copy, so **Analyze file** sends the file again for scoring.

Replay starts at a speed based on the analyzed length. Choose from 1, 4 or 15 active minutes per second or 1, 5 or 10 active hours per second. Pause to see the complete list of alerts up to the current minute.

The web app accepts UTF-8 CSV and Zeek JSON Lines (`.jsonl`, `.ndjson`) up to **500 MiB** by default. Use at least 10 baseline minutes and leave at least one active minute for analysis. To change the limit, restart the server with a positive whole number of MiB. For example, to allow 1 GiB on macOS or Linux, run

```sh
DRIFTWATCH_MAX_UPLOAD_MIB=1024 .venv/bin/python server.py
```

Progress is shown separately for upload, reading and scoring. Reading progress is an estimate based on bytes read. Scoring progress counts the flows represented by the source-minute groups processed so far. Cancel stops the current job and leaves your previous report in place. Reloading resets the report.

Uploads stream to a local temporary file. DriftWatch reads it in batches of 4,096 flows, stores exact counts and unique destinations and ports in a temporary SQLite database, and scores one source at a time. Unsorted recordings are supported. Both files are removed when the request completes, fails or is cancelled normally. Allow extra disk space for indexes, especially when many addresses are distinct. Reports with very many minutes or alerts can still require substantial memory on the server and in the browser.

### Reproduce the memory comparison

On macOS or Linux, run `python3 benchmark.py` to generate a temporary synthetic CSV with one million flows, 100 sources and a single byte spike. The benchmark runs the disk and memory paths in separate processes, prints elapsed analysis time and peak resident memory, and checks the replay frames for equality. It excludes file generation, HTTP transfer and browser rendering. Results depend on hardware, source diversity and recording length.

### Analysis API

`POST /api/analyze` accepts the raw file as `application/octet-stream`. Set `format` to `csv`, `jsonl` or `ndjson`. The optional `baseline` defaults to 30. The response contains `frames`, `baseline` and `demo`. Invalid records return HTTP 422, oversized bodies return 413 and unsupported media types return 415.

```sh
curl -H 'Content-Type: application/octet-stream' --data-binary @sample.csv \
  'http://127.0.0.1:8000/api/analyze?format=csv&baseline=30'
```

To track a job from another client request, pass a unique UUID as `job_id` on the POST. While the POST runs, `GET /api/jobs/{job_id}` returns progress and `DELETE /api/jobs/{job_id}` requests cancellation. A cancelled POST returns 409 if the client is still connected. Finished jobs are removed. Run the app with one server process because job state is in memory.

To run the full test suite, install the development dependencies in the same virtual environment.

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m unittest -v
```

## Offline reports

The standalone HTML reports work without a server. File uploads are available only in the local web app.


Unzip and open Terminal in this directory. Python 3.9 or newer is sufficient. No package installation or capture privileges are needed.

    python3 driftwatch.py
    open report.html
    python3 -m unittest -v

The open command is for macOS. On other systems open report.html in a browser. Each run replaces the selected output file.

## Analyze a recording

    python3 driftwatch.py sample.csv --out example.html
    python3 driftwatch.py conn.jsonl --baseline 60 --out local.html

The CSV header must be timestamp,src,dst,port,bytes in that order. Use Unix seconds, source IP, destination IP, destination port and bytes sent by the source. Each record counts once at its start time. Use one record per connection. Zeek JSON Lines input needs ts, id.orig_h, id.resp_h, id.resp_p and orig_bytes on every line. Missing or malformed fields stop the run. Use logs you have permission to analyze. Reports contain flagged IP addresses. Keep real data and reports out of public repositories.

## Python modules

The command-line entry point is `driftwatch.py`. The modules in `driftwatch_core/` handle the rest of the pipeline.

| Module | Responsibility |
|---|---|
| `ingest.py` | Read CSV or Zeek JSON Lines from paths or text streams |
| `aggregation.py` | Validate flows and count activity per source and UTC minute |
| `large.py` | Aggregate uploads in temporary SQLite tables and score one source at a time |
| `detection.py` | Fit source baselines, apply rules and return replay frames |
| `report.py` | Render frames into standalone HTML using `template.html` |
| `demo.py` | Generate reproducible synthetic traffic |

To analyze a recording in Python without writing a report, run this from the project directory.

```python
from pathlib import Path
from driftwatch_core.ingest import read_rows
from driftwatch_core.detection import analyze

frames = analyze(read_rows(Path("sample.csv")), warmup=30)
print(sum(len(frame["alerts"]) for frame in frames))
```

For an open text stream, use `csv_rows(stream)` or `zeek_rows(stream)` from `driftwatch_core.ingest`. Pass the resulting iterator to `analyze` while the stream is open.

## How scoring works

The first 30 distinct active UTC minutes form a fixed reference window. Choose a representative quiet period. For each source with at least 10 observed baseline minutes, compare subsequent active minutes to its medians. A signal fires when the upward difference reaches six times the larger of 1.4826 times the median absolute deviation and a feature-specific floor. Floors keep constant signals from triggering on tiny changes.

| Measurement per source per minute | Scale floor | Independent rule fires at |
|---|---:|---:|
| Bytes sent | 16,384 | 10,000,000 |
| Connections | 3 | 100 |
| Unique destination IPs | 2 | 25 |
| Unique destination ports | 1 | 15 |

Rules also run on sources with too little history. One alert can match both filters. The synthetic demo contains five planted spikes. The 08:36 byte spike only crosses the statistical threshold. Switch to Rule to see it disappear.

## Alert severity

DriftWatch assigns one review priority per flagged source per minute. Low (yellow) means only the baseline triggered, medium (orange) means one fixed rule triggered, and high (red) means two or more fixed rules triggered. The colored bars show counts by priority beneath the mint connection bars. Use the chart menu to filter by signal or priority. Multiple rules can measure related behavior, so a high priority alone does not establish malicious intent.

## Limits and a first experiment

These illustrative thresholds need calibration. Alerts can reflect backups and software updates. Quiet attacks may go unnoticed. The command-line tool holds aggregates in memory. Use the local web app for larger recordings. It does not collect traffic or classify attacks.

Try changing the rule for destination ports from 15 to 40 in `FEATURES` in `driftwatch_core/detection.py`. Rerun the demo. Explain why the 09:13 alert remains and which evidence changed. Then measure false alerts per hour on a separate benign recording before tuning any thresholds.
