"""Component-level, batch-level and wall-clock execution-time measurement.

Design rules
------------
- Every duration is measured with ``time.perf_counter()`` at real
  execution boundaries.  Nothing is estimated or fabricated.
- Total wall-clock time is measured independently and is NEVER derived by
  summing component durations (components may overlap).
- Components that were not executed are recorded with status
  ``not_executed``.  Components that ran but were not instrumented are
  recorded with status ``not_instrumented`` (honest reporting only).
- The report dict produced by :meth:`TimingCollector.build_report` is an
  append-only block: callers append it at the END of their existing
  output without touching any existing field.
"""

from __future__ import annotations

import time
from contextlib import contextmanager
from typing import Any

REPORT_HEADING = "PERFORMANCE AND EXECUTION TIME REPORT"

# Canonical component names, in report order.
COMPONENT_ORDER: list[str] = [
    "ingestion",
    "parsing",
    "normalization",
    "deduplication",
    "entity_extraction",
    "enrichment",
    "part2_rules_and_risk",
    "correlation",
    "rag_vector_retrieval",
    "xai_generation",
    "llm_processing",
    "judge_validation",
    "result_assembly",
    "serialization",
    "persistence",
]

_STATUS_COMPLETED = "completed"
_STATUS_FAILED = "failed"
_STATUS_NOT_EXECUTED = "not_executed"
_STATUS_NOT_INSTRUMENTED = "not_instrumented"


class TimingCollector:
    """Collects component timings, batch records and an overall summary."""

    def __init__(self) -> None:
        # component -> {"elapsed": float, "status": str, "error": str|None, "count": int}
        self._components: dict[str, dict[str, Any]] = {}
        self._batches: list[dict[str, Any]] = []
        self._overall: dict[str, Any] = {}
        self._wall_start = time.perf_counter()
        self._started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # ------------------------------------------------------------------
    # Component recording
    # ------------------------------------------------------------------

    def record(
        self,
        component: str,
        elapsed_seconds: float | None = None,
        status: str = _STATUS_COMPLETED,
        error: str | None = None,
    ) -> None:
        """Record one measurement of a component (replaces prior record)."""
        self._components[component] = {
            "elapsed_seconds": elapsed_seconds,
            "status": status,
            "error": error,
            "count": 1,
        }

    def accumulate(self, component: str, elapsed_seconds: float, status: str = _STATUS_COMPLETED) -> None:
        """Add ``elapsed_seconds`` to a component's running total.

        Used when a component (LLM, Judge, XAI) runs many times across
        batches and the component total is the sum of its executions.
        """
        entry = self._components.get(component)
        if entry is None or entry.get("status") in (_STATUS_NOT_EXECUTED, _STATUS_NOT_INSTRUMENTED):
            self._components[component] = {
                "elapsed_seconds": elapsed_seconds,
                "status": status,
                "error": None,
                "count": 1,
            }
            return
        entry["elapsed_seconds"] = (entry.get("elapsed_seconds") or 0.0) + elapsed_seconds
        entry["count"] = entry.get("count", 0) + 1
        if status == _STATUS_FAILED:
            entry["status"] = _STATUS_FAILED

    @contextmanager
    def measure(self, component: str):
        """Context manager measuring one component execution boundary.

        On success records status ``completed``; if the body raises, records
        the elapsed time with status ``failed`` and the error, then re-raises.
        """
        start = time.perf_counter()
        try:
            yield self
        except Exception as exc:  # noqa: BLE001
            self.record(
                component,
                time.perf_counter() - start,
                _STATUS_FAILED,
                str(exc),
            )
            raise
        self.record(component, time.perf_counter() - start, _STATUS_COMPLETED)

    def mark_not_executed(self, *components: str) -> None:
        for component in components:
            self.record(component, None, _STATUS_NOT_EXECUTED)

    def mark_not_instrumented(self, *components: str) -> None:
        for component in component_unique(components):
            self.record(component, None, _STATUS_NOT_INSTRUMENTED)

    def seed_components(self, records: dict[str, dict[str, Any]]) -> None:
        """Seed component records measured by an earlier stage (e.g. L1)."""
        for name, rec in records.items():
            self._components[name] = {
                "elapsed_seconds": rec.get("elapsed_seconds"),
                "status": rec.get("status", _STATUS_COMPLETED),
                "error": rec.get("error"),
                "count": rec.get("count", 1),
            }

    # ------------------------------------------------------------------
    # Batch records
    # ------------------------------------------------------------------

    def add_batch_record(self, record: dict[str, Any]) -> None:
        self._batches.append(record)

    # ------------------------------------------------------------------
    # Overall summary
    # ------------------------------------------------------------------

    def set_overall(self, key: str, value: Any) -> None:
        self._overall[key] = value

    def overall_wall_clock(self) -> float:
        """Measured independently — never a sum of components."""
        return time.perf_counter() - self._wall_start

    # ------------------------------------------------------------------
    # Report building
    # ------------------------------------------------------------------

    @property
    def batches(self) -> list[dict[str, Any]]:
        return self._batches

    def component_snapshot(self) -> dict[str, dict[str, Any]]:
        return {k: dict(v) for k, v in self._components.items()}

    def build_report(self, extra_overall: dict[str, Any] | None = None) -> dict[str, Any]:
        """Build the append-only performance report block."""
        overall: dict[str, Any] = dict(self._overall)
        if extra_overall:
            overall.update(extra_overall)

        components_out: list[dict[str, Any]] = []
        for name in COMPONENT_ORDER:
            entry = self._components.get(name)
            if entry is None:
                components_out.append(
                    {
                        "component": name,
                        "execution_time_seconds": None,
                        "status": _STATUS_NOT_EXECUTED,
                    }
                )
                continue
            row = {
                "component": name,
                "execution_time_seconds": _round(entry.get("elapsed_seconds")),
                "status": entry.get("status", _STATUS_COMPLETED),
            }
            if entry.get("error"):
                row["error"] = entry["error"]
            if entry.get("count") not in (None, 1):
                row["execution_count"] = entry["count"]
            components_out.append(row)

        observations = self._build_observations(components_out)

        return {
            "heading": REPORT_HEADING,
            "timing_unit": "seconds",
            "wall_clock_note": (
                "total_wall_clock_seconds is measured independently; it is not "
                "the sum of component durations, which may overlap."
            ),
            "overall": overall,
            "components": components_out,
            "batches": list(self._batches),
            "observations": observations,
        }

    # ------------------------------------------------------------------
    # Objective observations (computed from measured data only)
    # ------------------------------------------------------------------

    def _build_observations(self, components_out: list[dict[str, Any]]) -> list[str]:
        obs: list[str] = []
        measured = {
            c["component"]: c["execution_time_seconds"]
            for c in components_out
            if c["execution_time_seconds"] is not None
        }
        measured_total = sum(measured.values())
        if measured_total > 0 and "llm_processing" in measured:
            share = 100.0 * measured["llm_processing"] / measured_total
            obs.append(
                f"LLM processing accounts for {share:.1f}% of the total "
                f"measured component time ({measured_total:.4f}s)."
            )
        if self._batches:
            times = [b.get("elapsed_seconds") or 0.0 for b in self._batches]
            obs.append(
                f"{len(self._batches)} batch(es) executed; average batch "
                f"execution time {sum(times) / len(times):.4f}s."
            )
            llm_requests = sum(int(b.get("llm_request_count") or 0) for b in self._batches)
            obs.append(f"{llm_requests} LLM request(s) issued across all batches.")
        executed = [c for c in components_out if c["status"] == _STATUS_COMPLETED]
        failed = [c for c in components_out if c["status"] == _STATUS_FAILED]
        obs.append(f"{len(executed)} component(s) completed successfully.")
        if failed:
            obs.append(
                f"{len(failed)} component(s) failed: "
                + ", ".join(c["component"] for c in failed)
                + "."
            )
        return obs


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def component_unique(components) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for c in components:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _round(value: Any) -> float | None:
    if value is None:
        return None
    return round(float(value), 6)


def add_component_to_report(
    report: dict[str, Any],
    component: str,
    elapsed_seconds: float,
    status: str = _STATUS_COMPLETED,
    error: str | None = None,
) -> None:
    """Add or update a component row inside an already built report.

    Used by output writers (e.g. the pipeline route) to record
    serialization/persistence times after the report was embedded in the
    result — without reordering or rebuilding existing sections.
    """
    for row in report.get("components", []):
        if row.get("component") == component:
            row["execution_time_seconds"] = round(float(elapsed_seconds), 6)
            row["status"] = status
            if error:
                row["error"] = error
            return
    row = {
        "component": component,
        "execution_time_seconds": round(float(elapsed_seconds), 6),
        "status": status,
    }
    if error:
        row["error"] = error
    report.setdefault("components", []).append(row)
