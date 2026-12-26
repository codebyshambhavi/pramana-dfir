"""Per-run memoisation for the correlation engine.

One event takes part in many candidate pairs, so the same field used to be parsed
thousands of times. Inside ``run_cache()`` each result is computed once. Outside
it nothing is cached, so direct callers behave exactly as before.

Keys use ``id()``, which is only safe because events, clocks and evidence context
are alive and unmodified for the whole run.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator

_ACTIVE: ContextVar[dict[Any, Any] | None] = ContextVar("correlation_run_cache", default=None)


def current() -> dict[Any, Any] | None:
    return _ACTIVE.get()


@contextmanager
def run_cache() -> Iterator[None]:
    token = _ACTIVE.set({})
    try:
        yield
    finally:
        _ACTIVE.reset(token)
