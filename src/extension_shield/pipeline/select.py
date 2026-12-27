"""What a scan runs through: the typed coordinator (pipeline/coordinator.py).

The ``SCAN_PIPELINE`` setting chose between two coordinators until the older one
was removed. Nothing reads it now: every scan runs the typed coordinator,
whatever the setting says.
"""

from extension_shield.pipeline.coordinator import TypedPipeline


def startup_line() -> str:
    """The line the service logs when it starts: the path scans run through."""
    return "[SCAN_PIPELINE] path=typed"


def build_pipeline() -> TypedPipeline:
    """What a scan runs through. ``await built.ainvoke(initial_state)`` gives the final state."""
    return TypedPipeline()
