# Agent instructions

Write all code comments and documentation in English.

## Product boundary

- Reusable external-account expertise. The caller selects trusted providers,
  requested information and registration rules; cvld is one consumer.
- Maintain authenticated facts separately from rich upstream results. Raw result
  access is explicit, RAM-only and redacted by default; cvld requests minimal facts.
- No database connections, file caches, account registration or implicit I/O.
- Use caller-owned atomic state for general at-most-X registration; an account
  comparison identity does not establish one-human uniqueness.
- No own security primitives: a thin wrapper around the established best-practice library for the factor.
- This crate is LGPL-3.0-only WITH LGPL-3.0-linking-exception. Do not add implementation code available only under the full GPL or AGPL.
- Tests use fixtures only; no live calls to third-party providers.

## Quality boundary

- Owned code forbids unsafe Rust. Use current compatible upstream versions.
- Local checkouts edit and format; Crow builds, tests and checks source coverage.
  Commit candidates before remote validation; no registry publication or deployment.
- No provider calls or spending during development, including sandbox calls.
