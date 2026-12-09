"""FastAPI routes for the end-to-end pipeline (L1 session -> L2 -> Part 2 -> L3).

The upload/normalization step keeps living in ``/api/l1/upload``; these routes
continue from the L1 session it created, so nothing is normalized twice.

The performance report produced by ``run_pipeline`` is preserved as the
FINAL key of the result.  ``session_id`` is inserted before it (it was the
last key previously), so the report remains the absolute end of the
output.  Serialization and persistence times are measured here and added
into the already-embedded report without rebuilding it.
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, JSONResponse

from l1.api.ingestion_routes import pipeline as l1_pipeline
from pipeline.orchestrator import DEFAULT_MAX_LLM_ALERTS, run_pipeline
from performance.timings import add_component_to_report

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/pipeline", tags=["End-to-End Pipeline"])

RESULT_FILENAME = "final_analysis.json"

SESSION_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _load_normalized_events(session_id: str) -> list[dict]:
    if not SESSION_ID_PATTERN.match(session_id):
        raise HTTPException(status_code=400, detail="Invalid session id")

    path = l1_pipeline.get_session_output(session_id, "normalized_json")
    if not path:
        raise HTTPException(
            status_code=404,
            detail=f"No normalized events found for session {session_id}",
        )

    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _load_l1_timings(session_id: str) -> dict[str, dict] | None:
    """Component timings recorded by the L1 ingestion stage, if present."""

    path = l1_pipeline.get_session_output(session_id, "performance")
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            perf = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None

    if not isinstance(perf, dict):
        return None

    timings: dict[str, dict] = {}
    for row in perf.get("components", []):
        if row.get("status") in ("completed", "failed"):
            timings[row["component"]] = {
                "elapsed_seconds": row.get("execution_time_seconds"),
                "status": row["status"],
                "error": row.get("error"),
                "count": row.get("execution_count", 1),
            }
    return timings or None


def _result_path(session_id: str) -> Path:
    if not SESSION_ID_PATTERN.match(session_id):
        raise HTTPException(status_code=400, detail="Invalid session id")
    return l1_pipeline.output_dir / session_id / RESULT_FILENAME


@router.post("/analyze/{session_id}")
async def analyze_session(
    session_id: str,
    run_llm: bool = True,
    max_alerts: int = DEFAULT_MAX_LLM_ALERTS,
) -> JSONResponse:
    """Run L2 enrichment, Part 2 detection/risk and L3 reasoning for a session."""

    events = _load_normalized_events(session_id)

    try:
        result = run_pipeline(
            events,
            run_llm=run_llm,
            max_alerts=max_alerts,
            l1_timings=_load_l1_timings(session_id),
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("Pipeline failed for session %s: %s", session_id, exc)
        raise HTTPException(
            status_code=500,
            detail=f"Pipeline failed: {exc}",
        ) from exc

    # Keep the performance report as the ABSOLUTE LAST key: insert the
    # session id before it, then re-append the report.
    performance_report = result.pop("performance_report", None)
    result["session_id"] = session_id

    result_path = _result_path(session_id)
    result_path.parent.mkdir(parents=True, exist_ok=True)

    # Serialization (measured) -> persistence (measured) -> report patched
    # into place and the final file written.
    t0 = time.perf_counter()
    serialized = json.dumps(result, indent=2, ensure_ascii=False)
    serialization_s = time.perf_counter() - t0

    if isinstance(performance_report, dict):
        add_component_to_report(
            performance_report, "serialization", serialization_s, "completed"
        )
        result["performance_report"] = performance_report
        payload = json.dumps(result, indent=2, ensure_ascii=False)
    else:
        payload = serialized

    t0 = time.perf_counter()
    with open(result_path, "w", encoding="utf-8") as handle:
        handle.write(payload)
    persistence_s = time.perf_counter() - t0

    if isinstance(performance_report, dict):
        add_component_to_report(
            performance_report, "persistence", persistence_s, "completed"
        )
        result["performance_report"] = performance_report
        with open(result_path, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, ensure_ascii=False)

    return JSONResponse(result)


@router.get("/result/{session_id}")
async def get_result(session_id: str) -> JSONResponse:
    """Return the last pipeline result stored for a session."""

    path = _result_path(session_id)
    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"No pipeline result for session {session_id}. Run the analysis first.",
        )

    with open(path, encoding="utf-8") as handle:
        return JSONResponse(json.load(handle))


@router.get("/download/{session_id}")
async def download_result(session_id: str) -> FileResponse:
    """Download the stored pipeline result as a JSON file."""

    path = _result_path(session_id)
    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"No pipeline result for session {session_id}. Run the analysis first.",
        )

    return FileResponse(
        path,
        media_type="application/json",
        filename=f"final_analysis_{session_id}.json",
    )
