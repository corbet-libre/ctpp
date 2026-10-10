# Third-party account boundary

The caller selects an OIDC issuer, client, authenticated issuer keys and permitted
algorithms. `Oidc::verify` uses the maintained `openidconnect` implementation to
authenticate an ID token against a fresh caller-correlated nonce and trusted
time. Signature, issuer, audience and expiry checks are mandatory. It rejects
future issue times and empty subjects. Host policy owns provider enablement.

The default result carries only a scoped keyed comparison identity, opaque
request binding and bounded validity. It cannot be constructed by deserializing
client input. An explicit request also returns complete signed claims JSON in
RAM, including extensions; extension fields remain provider assertions rather
than automatically validated domain facts. No raw identity is persisted.

`RegistrationState` is the caller's atomic check-and-reserve interface for a
chosen nonzero limit, counting window and stable registration ID. It receives
only an opaque identity and caller-supplied registration terms. There is no
database connection or local counter. The caller binds idempotency identity to
its subject and rejects conflicting reuse across identities/windows/limits.
Release/reset semantics belong to that caller, not a fixed library policy.

Account uniqueness is issuer-specific; pairwise OIDC subjects cannot be joined
across clients/providers by guessing. Possession of an account is not personhood.
Use a stable identity key distinct from replaceable provider credentials.

This adapter performs local verification only. Discovery, authorization-code
exchange, UserInfo fetch and application login/recovery policies are not
implemented. No provider request or charge can occur through this API. See
[upstream integration notes](PROVIDERS.md) for capabilities, costs and credentials.

The host atomically consumes the fresh nonce/check context and binds it to the
intended subject/action before using an authenticated account. Signature
validation alone is repeatable and does not consume a nonce. Registration IDs
must stay bound to that context on retries; a different ID is a different
registration subject to the caller's general limit.


The synchronous `reserve` callback can block or queue, so it receives the proof's
exclusive expiry and must check its fresh trusted clock inside the atomic commit.
`reserve` also accepts an injected live clock and refuses expiry or rollback after
the callback returns. A valid commit remains reserved if its response becomes too
late; refusing a fresh success receipt does not undo or repeat that commit.
