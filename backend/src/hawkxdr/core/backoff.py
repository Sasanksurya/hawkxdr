"""Exponential backoff with jitter."""

from random import SystemRandom

_random = SystemRandom()


def backoff_delay(attempt: int, base: float, maximum: float) -> float:
    """Return the wait after failed attempt ``attempt`` (1-based).

    The ceiling doubles each time up to ``maximum``; the result lies in its upper
    half, so delays still grow while clients spread out.
    """
    ceiling = min(maximum, base * 2.0 ** min(attempt - 1, 60))
    return _random.uniform(ceiling / 2, ceiling)
