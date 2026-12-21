"""Render analysis results as a standalone offline dashboard."""
import json
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parent.parent / 'template.html'


def render_report(frames, baseline, *, demo=False, server=False, max_bytes=None):
    """Return HTML without writing to disk."""
    payload = dict(frames=frames, baseline=baseline, demo=demo)
    template = TEMPLATE.read_text(encoding='utf-8')
    if server:
        payload['server'] = True
        payload['maxBytes'] = max_bytes
        template = template.replace("default-src 'none'", "default-src 'none'; connect-src 'self'")
    encoded = json.dumps(payload).replace('<', r'\u003c')
    return template.replace('/*REPORT*/', encoded)
