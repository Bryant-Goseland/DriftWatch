# DriftWatch

A local Python tool that turns connection records into a replayable HTML report. Open DriftWatch.html for the synthetic example. Try the 09:13 UTC alert. The host contacted 34 ports in one minute compared with a median of three.

## Run

Unzip and open Terminal in this directory. Python 3.9 or newer is sufficient. No package installation or capture privileges are needed.

    python3 driftwatch.py
    open report.html
    python3 -m unittest -v

The open command is for macOS. On other systems open report.html in a browser. Each run replaces the selected output file.

## Analyze a recording

    python3 driftwatch.py sample.csv --out example.html
    python3 driftwatch.py conn.jsonl --baseline 60 --out local.html

The CSV header must be timestamp,src,dst,port,bytes in that order. Use Unix seconds, source IP, destination IP, destination port and bytes sent by the source. Each record counts once at its start time. Use one record per connection. Zeek JSON Lines input needs ts, id.orig_h, id.resp_h, id.resp_p and orig_bytes on every line. Missing or malformed fields stop the run. Use logs you have permission to analyze. Reports contain flagged IP addresses. Keep real data and reports out of public repositories.

## How scoring works

The first 30 distinct active UTC minutes form a fixed reference window. Choose a representative quiet period. For each source with at least 10 observed baseline minutes, compare subsequent active minutes to its medians. A signal fires when the upward difference reaches six times the larger of 1.4826 times the median absolute deviation and a feature-specific floor. Floors keep constant signals from triggering on tiny changes.

| Measurement per source per minute | Scale floor | Independent rule fires at |
|---|---:|---:|
| Bytes sent | 16,384 | 10,000,000 |
| Connections | 3 | 100 |
| Unique destination IPs | 2 | 25 |
| Unique destination ports | 1 | 15 |

Rules also run on sources with too little history. One alert can match both filters. The synthetic demo contains five planted spikes. The 08:36 byte spike only crosses the statistical threshold. Switch to Rule to see it disappear.

## Limits and a first experiment

These illustrative thresholds need calibration. Alerts can reflect backups and software updates. Quiet attacks may go unnoticed. The tool holds aggregates in memory and suits small recordings. It does not collect traffic or classify attacks.

Try changing the rule for destination ports from 15 to 40 in FEATURES. Rerun the demo. Explain why the 09:13 alert remains and which evidence changed. Then measure false alerts per hour on a separate benign recording before tuning any thresholds.
