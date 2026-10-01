# ctpp

**Third-party provider admission gate for cvld.**

`ctpp` will prove that a member holds an account at a large third-party identity provider, using an established OpenID Connect client library and a curated provider list with sensible defaults.

Status: name reserved, no implementation or qualified provider adapter yet.
Empty production coverage is a blocking failure. See
[the current contract](docs/CONTRACT.md).

One gate invocation performs one provider check; `cfbk` owns ordering and
fallback, with requirements supplied by `crbk`.

## Boundaries

What it does:

- Runs the OIDC flow against curated providers and returns an opaque gate proof bound to its configured provider.

What it never does:

- Never accepts arbitrary providers outside the curated list.
- Never forwards profile data or provider tokens to `cvld`.
- Raw factor data never reaches `cvld`: it receives only an opaque proof bound to its configured provider. No raw data in output, logs, errors or fixtures.
- No own security primitives: a thin wrapper around the established best-practice library for the factor.

## License

Copyright 2026 Julian Y. Richard Corbet. Licensed under
[LGPL-3.0-only](LICENSES/LGPL-3.0-only.txt)
[WITH LGPL-3.0-linking-exception](LICENSES/LGPL-3.0-linking-exception.txt).
See [LICENSE.md](LICENSE.md).

## Continuous verification

Dependency updates follow main and are tested against one CI-resolved lockfile.
Line and branch coverage target 100%; failures remain blocking. See
[the coverage contract](docs/COVERAGE.md) for measurement and exclusions.
