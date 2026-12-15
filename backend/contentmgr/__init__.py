"""Threat Intelligence & Detection Content Manager.

Orchestrates the existing intelligence (``intel/``) and Sigma
(``sigma_engine/``) subsystems and adds SigmaHQ synchronisation with a
validation/approval workflow for external detection content.  See
``docs/threat-intelligence-content-manager.md``.  Intentionally light
package init: callers import submodules directly.
"""

__all__: list[str] = []
