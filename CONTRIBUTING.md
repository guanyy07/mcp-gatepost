# Contributing

Thanks for helping improve `mcp-gatepost`!

## Setup

- Node.js ≥ 20
- `npm ci`

## Development

- Run tests: `npm test` (builds with `tsc`, then `node:test`; no test framework)
- Typecheck only: `npm run typecheck`
- Keep it dependency-free at runtime and compatible with Node 20+.
- Prefer small, focused PRs with tests for behavior changes — especially
  anything touching the decision order, redaction, or the proxy's
  fail-closed behavior. A change that lets a denied call reach the server
  is a security bug; please include a regression test.

## Pull requests

- Describe the change and why it matters.
- Ensure `npm test` passes (CI runs Node 20 and 22).
- Follow the existing style; avoid adding runtime dependencies.
- Update `CHANGELOG.md` under "Unreleased" and the README if behavior or
  CLI surface changes.
