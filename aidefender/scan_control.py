"""Share cooperative project-scan cancellation with archive readers and tool subprocesses."""
from contextlib import contextmanager
from contextvars import ContextVar

current_cancel = ContextVar("scan_cancel", default=None)


class ScanCancelled(Exception):
    """The user stopped the current project scan."""


@contextmanager
def scan_cancellation(event):
    token = current_cancel.set(event)
    try:
        yield
    finally:
        current_cancel.reset(token)


def checkpoint():
    event = current_cancel.get()
    if event is not None and event.is_set():
        raise ScanCancelled()
