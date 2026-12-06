# Changelog

## [Unreleased]

### Added

- Initial release of `@earendil-works/pi-threat-model`, the library behind the coding agent's architectural threat-model workbench:
  - TypeBox schemas and types for the S1-S7 workspace document, review records, and the coding agent's version 1 `FlowGraph`.
  - `WorkspaceStore`: compare-and-swap workspace persistence in SQLite (`node:sqlite`, schema v2) with stage snapshots stored as bounded patch chains, and a JSON fallback for runtimes without SQLite.
  - Static scope discovery: `scanWorkspaceManifests` (manifest and deployment inventory with nested `.gitignore` support), `adaptFlowGraph`, and `buildRepoMap`.
  - Survey reconciliation and freshness checks (`reconcileWorkspaceSurvey`, `checkWorkspaceFreshness`) that report fresh, stale, unavailable, and unverified evidence and plan stage regeneration.
  - Query engine, live record editing, mitigation prioritization and scope rollups.
  - Mermaid DFD compiler, terminal views, and Markdown and HTML exporters.
  - Security helpers: sensitive-path filtering and bounded source reads (`isWorkspaceSourcePath`, `isWorkspaceSourceDirectory`, `readSourceSlice`), tool result redaction and framing (`sanitizeToolResult`), environment scrubbing, and evidence verification.
