# External Sigma Rules (managed — do not hand-edit)

- `candidates/` — downloaded SigmaHQ rules that passed validation,
  staged by the content manager. **Not loaded by the Sigma engine.**
- `active/` — analyst-approved **and activated** rules only. This is the
  directory the Sigma engine loads (in addition to the project-authored
  rules in `backend/sigma_rules/`).

Both directories are managed exclusively through the content-manager API
(`POST /api/content/sync/sigmahq`, approve/activate/disable actions).
Manual edits here will be overwritten by the next synchronisation.
