"""Deterministic scenario-aware batching for L3 alert processing.

Public API:
    CorrelationEngine  — deterministic multi-signal alert correlation
    form_batches       — split correlation groups into batches of <= 3
    BatchLLMEngine     — batch-aware LLM analysis with per-alert fallback
"""

from l3.batching.batcher import Batch, form_batches
from l3.batching.batch_engine import BatchLLMEngine, BatchLLMResult
from l3.batching.correlation import (
    CorrelationConfig,
    CorrelationEngine,
    CorrelationGroup,
    CorrelationResult,
    AlertSignals,
    extract_signals,
)

__all__ = [
    "AlertSignals",
    "Batch",
    "BatchLLMEngine",
    "BatchLLMResult",
    "CorrelationConfig",
    "CorrelationEngine",
    "CorrelationGroup",
    "CorrelationResult",
    "extract_signals",
    "form_batches",
]
