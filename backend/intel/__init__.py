"""External cybersecurity intelligence (MITRE ATT&CK / NVD / CISA KEV).

Cache-first, additive-only integration: locally synchronised records are
looked up during L2 enrichment and attached as extra context, while all
existing hardcoded intelligence, deterministic rules, and LLM/RAG/Judge
behaviour remain exactly as they were.  See ``docs/external-intelligence.md``.
"""

# Intentionally light: callers import submodules directly
# (``from intel.service import ...``) to avoid import-cycle risk.
__all__: list[str] = []
