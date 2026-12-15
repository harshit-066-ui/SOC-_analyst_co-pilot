"""Lightweight Sigma detection layer (additive, deterministic).

Operates alongside the existing Part 2 rule engine in E1/E4/E5 and the
main pipeline only.  See ``docs/sigma-integration.md`` for supported
features, field mapping, and limitations.  Intentionally light package
init: callers import submodules directly.
"""

__all__: list[str] = []
