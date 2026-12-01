"""Backward-compatible facade for the v31 advanced correlation engine."""
import correlation_engine

WINDOW_SECONDS = 120


def correlate(force=False):
    return correlation_engine.correlate(force=force)


def reset():
    correlation_engine.reset()


def snapshot():
    return correlation_engine.snapshot()
