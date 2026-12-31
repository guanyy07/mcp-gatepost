# Changelog

All notable changes to this project will be documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-12-31

Renamed from the working title `mcp-guard` (taken on npm, crowded on
GitHub) to **mcp-gatepost** before first publish.

### Added

- `proxy` mode: stdio MCP proxy enforcing the policy on `tools/call`
  (allow forwards, deny returns JSON-RPC error `-32001` without
  forwarding, confirm refused with explanation `-32002`).
- `--dry-run`: forward everything, audit would-deny/confirm.
- `--confirm-mode deny|allow` for confirm tools in proxy mode.
- `--audit <file>` in proxy mode (redacted JSONL, dry-run/override tags).
- Policy validation with friendly, located errors (`validatePolicy`,
  `PolicyError`): unknown keys, wrong types, bad globs, invalid regexes.
- `check` reads the call from stdin with `-`; exit code `3` for confirm.
- `init [path] [--force]`; `--help` / `--version`.
- Examples: read-only and dev policy profiles, sample calls, fake MCP
  server. CI on Node 20/22.

### Changed

- Example policy now lists confirm tools in `allowTools` too, so they
  reach the confirm step instead of being denied by the allowlist.

## [0.1.0] - 2026-12-30

- Initial MVP (unpublished, as `mcp-guard`): policy engine
  (allow/deny/confirm + argument patterns), redacted audit log,
  `init`/`check` CLI, library API.
