"""Generate deterministic synthetic connections for the sample report."""
import random

BASE = 1767600000


def demo():
    rng = random.Random(41)
    for m in range(90):
        for h in range(1, 6):
            size = rng.randint(6, 12)
            if (m, h) == (46, 2):
                size = 40
            if (m, h) == (60, 5):
                size = 120
            if (m, h) == (73, 4):
                size = 34
            for n in range(size):
                dst = rng.randint(1, 6)
                port = rng.choice([53, 443, 443, 443, 80])
                volume = rng.randint(1000, 9000)
                if (m, h) in [(36, 3), (84, 1)] and n == 0:
                    volume = 4400000 if h == 3 else 17500000
                if (m, h) == (46, 2):
                    dst, port, volume = n+1, 443, 350
                if (m, h) == (73, 4):
                    dst, port, volume = 2, 9000+n, 120
                if (m, h) == (60, 5):
                    volume = 240
                yield [BASE + 60*m + 60*n//size, f'10.0.0.{h}',
                       f'192.0.2.{dst}', port, volume]
