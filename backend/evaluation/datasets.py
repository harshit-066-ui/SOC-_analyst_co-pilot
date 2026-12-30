"""Unified evaluation dataset loader.

Provides one consistent workflow for the datasets shipped under
``test_data/`` (reduced, research synthetic, WitFoo precinct6 variants)
plus ad-hoc uploaded event files:

- ``discover_datasets()``  — list available dataset bundles with provenance
- ``load_dataset()``       — load raw events + ground truth + manifest
- ``normalize_events()``   — normalize raw events through the same L1
  adapter/normalizer path used by file uploads (1-based line numbering so
  generated ``event_id`` values match the ground-truth labels), then
  deduplicate with the production fingerprint deduplicator.

The loader never mutates source files and never fabricates labels: ground
truth is parsed into ``GroundTruthDataset`` preserving ``event_id``,
``label`` and every additional annotation field.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evaluation.models import GroundTruthDataset, GroundTruthLabel

logger = logging.getLogger(__name__)

TEST_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "test_data"

# Dataset id -> directory layout conventions observed in test_data/.
_DATASET_DIRS = {
    "reduced_eval_v1": "reduced_dataset",
    "research_synthetic_v1": "research_dataset",
    "witfoo_precinct6_all_v1": "witfoo_precinct6",
    "witfoo_precinct6_100m_v1": "witfoo_precinct6_100m_extracted",
}


@dataclass
class DatasetBundle:
    """A loaded evaluation dataset with full provenance."""

    dataset_id: str
    name: str
    description: str = ""
    is_synthetic: bool = False
    root: Path = field(default_factory=Path)
    manifest: dict[str, Any] = field(default_factory=dict)
    event_files: list[dict[str, Any]] = field(default_factory=list)
    """Each entry: {path, source_hint, events: list[dict]}."""
    ground_truth: GroundTruthDataset | None = None
    provenance: dict[str, Any] = field(default_factory=dict)

    @property
    def raw_event_count(self) -> int:
        return sum(len(f["events"]) for f in self.event_files)


def _read_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _events_from_payload(payload: Any) -> list[dict[str, Any]]:
    """Accept a JSON list or a dict wrapping an 'events' list."""
    if isinstance(payload, list):
        return [e for e in payload if isinstance(e, dict)]
    if isinstance(payload, dict):
        for key in ("events", "data", "records", "logs"):
            if isinstance(payload.get(key), list):
                return [e for e in payload[key] if isinstance(e, dict)]
    return []


def _labels_from_payload(payload: Any) -> list[GroundTruthLabel]:
    """Parse ground-truth payloads into labels, preserving annotations."""
    raw_labels: list[Any] = []
    if isinstance(payload, dict):
        raw_labels = payload.get("labels") or payload.get("ground_truth") or []
        meta = payload
    elif isinstance(payload, list):
        raw_labels = payload
        meta = {}
    else:
        return []

    labels: list[GroundTruthLabel] = []
    for item in raw_labels:
        if not isinstance(item, dict):
            continue
        eid = item.get("event_id") or item.get("id") or item.get("eventId")
        label = item.get("label") or item.get("ground_truth") or item.get("class")
        if eid is None or label is None:
            continue
        labels.append(
            GroundTruthLabel(
                event_id=str(eid),
                label=str(label).strip().lower(),
                expected_rule_ids=[
                    str(r) for r in (item.get("expected_rule_ids") or [])
                ],
                expected_risk_level=item.get("expected_risk_level"),
                notes=str(item.get("notes") or ""),
                is_synthetic=bool(
                    item.get("is_synthetic", meta.get("is_synthetic", False))
                ),
            )
        )
    return labels


def _ground_truth_from_payload(payload: Any) -> GroundTruthDataset | None:
    labels = _labels_from_payload(payload)
    if not labels:
        return None
    if isinstance(payload, dict):
        return GroundTruthDataset(
            dataset_id=str(payload.get("dataset_id") or "custom"),
            name=str(payload.get("name") or "Uploaded ground truth"),
            description=str(payload.get("description") or ""),
            labels=labels,
            is_synthetic=bool(payload.get("is_synthetic", False)),
        )
    return GroundTruthDataset(
        dataset_id="custom",
        name="Uploaded ground truth",
        labels=labels,
    )


def _source_hint_from_name(path: Path) -> str | None:
    """Infer an L1 platform hint from a dataset filename."""
    name = path.name.lower()
    for platform in ("wazuh", "suricata", "firewall", "windows", "linux"):
        if platform in name:
            return platform
    return None


def load_dataset(root: str | Path) -> DatasetBundle:
    """Load a dataset directory (events/, ground_truth/, manifests/)."""
    root = Path(root)
    manifest: dict[str, Any] = {}
    manifest_path = root / "manifests" / "dataset_manifest.json"
    if not manifest_path.exists():
        manifest_path = root / "manifest.json"
    if manifest_path.exists():
        try:
            manifest = _read_json(manifest_path)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not parse manifest %s: %s", manifest_path, exc)

    event_files: list[dict[str, Any]] = []
    for sub in ("events", "."):
        base = root / sub
        if not base.is_dir():
            continue
        for path in sorted(base.glob("*.json")):
            if "ground_truth" in path.parts or "manifest" in path.name.lower():
                continue
            try:
                payload = _read_json(path)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Skipping unreadable event file %s: %s", path, exc)
                continue
            events = _events_from_payload(payload)
            if events:
                event_files.append(
                    {
                        "path": str(path),
                        "source_hint": _source_hint_from_name(path),
                        "events": events,
                    }
                )
        if sub == "events":
            break  # prefer dedicated events/ dir; don't double-scan root

    # Ground truth: prefer a dedicated file, else any labels-shaped JSON.
    ground_truth: GroundTruthDataset | None = None
    gt_dir = root / "ground_truth"
    candidates: list[Path] = []
    if gt_dir.is_dir():
        candidates.extend(sorted(gt_dir.glob("*.json")))
    candidates.extend(
        p for p in sorted(root.glob("*.json")) if "ground" in p.name.lower()
    )
    for path in candidates:
        try:
            gt = _ground_truth_from_payload(_read_json(path))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Skipping unreadable ground truth %s: %s", path, exc)
            continue
        if gt is not None:
            # Merge multiple GT files (e.g. per-source + all_ground_truth).
            if ground_truth is None:
                ground_truth = gt
            else:
                existing = ground_truth.label_map()
                for lbl in gt.labels:
                    existing.setdefault(lbl.event_id, lbl)
                ground_truth.labels = list(existing.values())

    name = str(manifest.get("name") or manifest.get("dataset_name") or root.name)
    description = str(manifest.get("description") or "")
    is_synthetic = bool(manifest.get("is_synthetic", False))
    if ground_truth and ground_truth.is_synthetic and not is_synthetic:
        is_synthetic = True

    dataset_id = str(
        (ground_truth.dataset_id if ground_truth else "")
        or manifest.get("dataset_id")
        or root.name
    )

    return DatasetBundle(
        dataset_id=dataset_id,
        name=name,
        description=description,
        is_synthetic=is_synthetic,
        root=root,
        manifest=manifest,
        event_files=event_files,
        ground_truth=ground_truth,
        provenance={
            "root": str(root),
            "event_file_count": len(event_files),
            "ground_truth_source": "bundled" if ground_truth else "none",
            "manifest_present": bool(manifest),
        },
    )


def discover_datasets(base_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """List dataset bundles discoverable under ``test_data/``."""
    base = Path(base_dir) if base_dir else TEST_DATA_DIR
    found: list[dict[str, Any]] = []
    if not base.is_dir():
        return found
    for path in sorted(base.iterdir()):
        if not path.is_dir():
            continue
        bundle = load_dataset(path)
        if not bundle.event_files and not bundle.ground_truth:
            continue
        found.append(
            {
                "dataset_id": bundle.dataset_id,
                "name": bundle.name,
                "description": bundle.description,
                "is_synthetic": bundle.is_synthetic,
                "root": str(path),
                "event_file_count": len(bundle.event_files),
                "raw_event_count": bundle.raw_event_count,
                "labelled_case_count": (
                    len(bundle.ground_truth.labels) if bundle.ground_truth else 0
                ),
                "ground_truth_available": bundle.ground_truth is not None,
            }
        )
    return found


def normalize_events(
    bundle: DatasetBundle,
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    """Normalize all raw events in a bundle through the L1 path.

    Returns (normalized_events, errors, stats).  Line numbers are 1-based
    per file — identical to the production upload pipeline — so generated
    ``event_id`` values match bundled ground-truth labels.
    """
    from l1.deduplication.fingerprint import deduplicate_events
    from l1.normalization.normalizer import Normalizer

    all_normalized: list[dict[str, Any]] = []
    errors: list[str] = []
    stats = {"files": 0, "raw_events": 0, "normalized_events": 0,
             "duplicates_removed": 0, "failed_events": 0}

    for entry in bundle.event_files:
        stats["files"] += 1
        stats["raw_events"] += len(entry["events"])
        normalizer = Normalizer(platform_hint=entry.get("source_hint"))
        try:
            normalizer.detect_and_set_adapter(entry["events"])
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{entry['path']}: adapter detection failed: {exc}")
            stats["failed_events"] += len(entry["events"])
            continue
        for idx, raw in enumerate(entry["events"], start=1):
            try:
                normalized, perr = normalizer.normalize_event(raw, idx)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{entry['path']}:{idx}: {exc}")
                stats["failed_events"] += 1
                continue
            if normalized:
                all_normalized.append(normalized)
            else:
                stats["failed_events"] += 1
                errors.append(
                    f"{entry['path']}:{idx}: {'; '.join(perr) or 'normalization failed'}"
                )

    stats["normalized_events"] = len(all_normalized)
    unique, dup_count = deduplicate_events(all_normalized)
    stats["duplicates_removed"] = dup_count
    stats["deduplicated_events"] = len(unique)
    return unique, errors, stats
