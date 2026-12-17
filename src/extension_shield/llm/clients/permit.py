"""Permission to call a language model.

Every way into a model client checks for a permit first. Without one the call
fails before a request is built, so a call made from the wrong place cannot
reach a provider. A permit belongs to the block that grants it, in the thread
that entered the block: a thread started inside it has none unless the caller
hands its context over.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_permitted: ContextVar[bool] = ContextVar("model_calls_permitted", default=False)


class ModelCallNotPermitted(RuntimeError):
    """A model client was used outside a permit."""

    def __init__(self) -> None:
        super().__init__("Model calls are not permitted here")


@contextmanager
def permit_model_calls() -> Iterator[None]:
    """Allow model calls inside this block."""
    token = _permitted.set(True)
    try:
        yield
    finally:
        _permitted.reset(token)


def require_permit() -> None:
    """Raise unless the caller holds a permit."""
    if not _permitted.get():
        raise ModelCallNotPermitted()
