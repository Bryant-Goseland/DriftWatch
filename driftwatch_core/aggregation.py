"""Validate flows and group them by source IP and active UTC minute."""
from ipaddress import ip_address


def validated_rows(rows):
    """Yield normalized flows lazily, preserving row numbers in errors."""
    for n, row in enumerate(rows, 1):
        try:
            ts, src, dst, port, size = row
            minute = int(float(ts)//60)
            if not 0 <= minute < 70000000:
                raise ValueError('expected Unix seconds')
            if '%' in str(src) or '%' in str(dst):
                raise ValueError('expected IP addresses without zone identifiers')
            key = minute, str(ip_address(str(src)))
            dst = str(ip_address(str(dst)))
            port, size = int(str(port)), int(str(size))
            if not (0 <= port <= 65535 and 0 <= size < 2**53):
                raise ValueError('invalid port or byte count')
        except (TypeError, ValueError, OverflowError) as err:
            raise ValueError(f'Invalid flow {n}: {err}') from err
        yield key, dst, port, size


def aggregate(rows):
    """Return sorted (minute, source, [bytes, count, destinations, ports]) records."""
    buckets = {}
    for key, dst, port, size in validated_rows(rows):
        if key not in buckets:
            buckets[key] = [0, 0, set(), set()]
        b = buckets[key]
        b[0] += size
        b[1] += 1
        b[2].add(dst)
        b[3].add(port)
    return [(t, host, [v[0], v[1], len(v[2]), len(v[3])])
            for (t, host), v in sorted(buckets.items())]
