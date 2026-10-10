# ctpp

Reusable external-account verification with scoped opaque registration identities.
The first adapter validates OpenID Connect ID tokens through the maintained
`openidconnect` library. The caller selects trusted issuers, requested information,
registration limits and persistence; cvld is one consumer.

Minimal output contains an authenticated account fact and scoped identity.
Explicit callers can obtain complete signed claims in RAM. This crate performs
no provider I/O and opens no database connection. It does not implement login,
account recovery, discovery or an authorization-code flow.

See [the contract](docs/CONTRACT.md) and [provider, credential and cost notes](docs/PROVIDERS.md).
Remote validation and independent review are required before qualification.

## License

Copyright 2026 Julian Y. Richard Corbet. Licensed under
[LGPL-3.0-only](LICENSES/LGPL-3.0-only.txt)
[WITH LGPL-3.0-linking-exception](LICENSES/LGPL-3.0-linking-exception.txt).
See [LICENSE.md](LICENSE.md).

## Continuous verification

Dependency updates follow main and are tested against one CI-resolved lockfile.
Line and branch coverage target 100%; failures remain blocking. See
[the coverage contract](docs/COVERAGE.md) for measurement and exclusions.
