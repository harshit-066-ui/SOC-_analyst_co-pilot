"""Batch formation from correlation groups.

Rules (fixed by the batch-processing requirement):
- Maximum 3 alerts per batch.
- Scenario groups larger than 3 are split into multiple batches;
  every split batch retains the correlation group ID.
- Unrelated scenarios are NEVER combined to fill a batch.
- Alerts without reliable correlation are processed independently
  (singleton batches).
- Every input alert is assigned exactly once, in deterministic order.

Expected batch counts for a single scenario of size N:
    1->1, 2->1, 3->1, 4->2, 5->2, 6->2, 7->3, 8->3, 9->3, 10->4
"""

from __future__ import annotations

from dataclasses import dataclass, field

from l3.batching.correlation import CorrelationResult

MAX_BATCH_SIZE = 3


@dataclass
class Batch:
    """One L3 processing batch of at most MAX_BATCH_SIZE related alerts."""

    batch_id: str
    group_id: str
    alert_ids: list[str] = field(default_factory=list)

    @property
    def size(self) -> int:
        return len(self.alert_ids)


def form_batches(
    correlation: CorrelationResult,
    max_batch_size: int = MAX_BATCH_SIZE,
) -> list[Batch]:
    """Split correlation groups into batches of at most ``max_batch_size``.

    Deterministic: groups are taken in the order produced by the
    correlation engine, members keep their original order, and batch IDs
    are assigned sequentially.
    """
    if max_batch_size < 1:
        raise ValueError("max_batch_size must be >= 1")

    batches: list[Batch] = []
    counter = 0

    for group in correlation.groups:
        members = list(group.alert_ids)
        for start in range(0, len(members), max_batch_size):
            chunk = members[start : start + max_batch_size]
            counter += 1
            batches.append(
                Batch(
                    batch_id=f"B-{counter:03d}",
                    group_id=group.group_id,
                    alert_ids=chunk,
                )
            )

    # Guarantee: every alert exactly once.
    assigned = [aid for b in batches for aid in b.alert_ids]
    if len(assigned) != len(set(assigned)):
        raise RuntimeError("Correlation/batching bug: an alert was assigned twice")
    expected = {aid for group in correlation.groups for aid in group.alert_ids}
    if set(assigned) != expected:
        missing = expected - set(assigned)
        raise RuntimeError(
            f"Correlation/batching bug: alerts missing from batches: {sorted(missing)}"
        )

    return batches
