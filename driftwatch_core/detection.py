"""Learn fixed per-source baselines and flag unusual activity."""
from collections import defaultdict
from statistics import median

from .aggregation import aggregate

# Feature, minimum estimated scale, independent rule threshold
FEATURES = [('Bytes sent', 16384, 10000000), ('Connections', 3, 100),
            ('Destinations', 2, 25), ('Destination ports', 1, 15)]


def _fit_profiles(data, cutoff):
    """Estimate the median and robust scale of each feature before cutoff."""
    samples = defaultdict(list)
    for t, host, values in data:
        if t < cutoff:
            samples[host].append(values)
    return {host: fit_profile(sample) for host, sample in samples.items() if len(sample) >= 10}


def fit_profile(sample):
    """Fit one host at a time so large recordings can be scored from disk."""
    if len(sample) < 10:
        return None
    stats = []
    for xs, (_, floor, _) in zip(zip(*sample), FEATURES):
        center = median(xs)
        mad = median(abs(x-center) for x in xs)
        stats.append((center, max(floor, 1.4826*mad)))
    return stats


def _score(values, profile):
    """Check fixed limits even when the source lacks a baseline."""
    reasons = []
    for i, (value, (name, _, limit)) in enumerate(zip(values, FEATURES)):
        center = z = None
        if profile is not None:
            center, scale = profile[i]
            z = (value-center)/scale
        if value >= limit or (z is not None and z >= 6):
            reasons.append(dict(name=name, value=value, median=center,
                                z=round(z, 2) if z is not None else None,
                                limit=limit if value >= limit else None))
    return reasons


def analyze(rows, warmup=30):
    """Return one replay frame per active minute after the baseline window."""
    if warmup < 10:
        raise ValueError('Use at least 10 baseline minutes')
    data = aggregate(rows)
    times = sorted({t for t, _, _ in data})
    if len(times) <= warmup:
        raise ValueError('Need more active minutes than the baseline length')
    cutoff = times[warmup]
    profiles = _fit_profiles(data, cutoff)
    frames = {}
    for t, host, values in data:
        if t < cutoff:
            continue
        add_to_frame(frames, t, host, values, profiles.get(host))
    return list(frames.values())


def add_to_frame(frames, t, host, values, profile):
    """Combine one source-minute into the dashboard timeline."""
    frame = frames.setdefault(t, dict(t=t, size=0, count=0, alerts=[], uncovered=0))
    frame['size'] += values[0]
    frame['count'] += values[1]
    frame['uncovered'] += int(profile is None)
    reasons = _score(values, profile)
    if reasons:
        frame['alerts'].append(dict(host=host, reasons=reasons, t=t))
