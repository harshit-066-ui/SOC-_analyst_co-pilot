"""Shared execution-time measurement utilities.

Used by both the Main Pipeline and the Evaluation Lab so that the
``PERFORMANCE AND EXECUTION TIME REPORT`` has one consistent structure.

All timings use ``time.perf_counter()`` (monotonic, high-resolution).
No timing value is ever estimated or fabricated — only measured.
"""

from performance.timings import (
    COMPONENT_ORDER,
    TimingCollector,
    add_component_to_report,
)

__all__ = ["TimingCollector", "COMPONENT_ORDER", "add_component_to_report"]
