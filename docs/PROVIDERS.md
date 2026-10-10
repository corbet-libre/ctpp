# External account integrations

| Integration | Implemented behavior | Not implemented |
|---|---|---|
| OpenID Connect ID tokens | Maintained `openidconnect` validation against explicit trusted issuer, client, keys, algorithms and nonce; account identity transformation; optional complete claims; caller atomic registration | Discovery, authorization redirect, code exchange, token refresh, UserInfo, provider signup or product login |

The adapter is issuer-configurable: implementing a protocol is separate from
enabling a provider. The host supplies its allowlist and authenticated JWKS;
never let a member supply issuer keys. Key refresh is explicit and must retain
the issuer/client binding. This crate does not discover credentials, read
environment variables or connect to a database.

The current upstream verifier supports RSA signing algorithms and EdDSA. This
adapter permits those asymmetric algorithms explicitly and refuses unsigned,
shared-secret and unsupported algorithm configurations. Maintained upstream
verification handles signature checking; this library creates no JWT primitive.

## Information and registration

OIDC issuer plus subject identify an account in its actual provider domain.
Length-framed HMAC-SHA-256 with a caller-supplied 32-byte key and comparison scope
produces an opaque comparison identity. The key is stable identity configuration,
not the provider's rotatable API secret. Never silently rotate it to bypass
existing registration counts. Caller atomic state enforces at most X, idempotent
registration and the explicitly selected counting window.

Default results omit raw claims. Explicit rich access returns complete
authenticated claims bytes in memory, including unknown extensions. Signature
authentication does not make every extension a checked eligibility fact.
Owned rich buffers are zeroized on drop; upstream token parsers may create
ordinary owned copies. Host swap/crash dumps are outside this crate's control.
No response/debug/error logging or hidden persistence is implemented.

## Cost, mode and credentials

Local token validation sends no requests and has no provider fee. CPU/memory
cost is ordinary caller execution, not a fabricated monetary quote. Issuer
subscription, authentication, discovery and token-endpoint costs are separate;
this adapter neither discovers them nor authorizes those operations. A future
network adapter must use caller-bound quotes and `cfbk` cost authorization.

Verification needs public trusted issuer keys and a client ID, not a client
secret. The implemented account API is for explicitly configured production trust.
Provider sandbox login/token acquisition is not implemented; do not configure
sandbox keys as production trust anchors.
Test-only signing keys are inert fixtures. Never configure fixture keys as
production trust anchors. Offline simulation is distinct from a verified account.

## Upstream references and evidence

- [openidconnect crate and security guidance](https://docs.rs/openidconnect/latest/openidconnect/).
- [ID-token verifier configuration](https://docs.rs/openidconnect/latest/openidconnect/core/type.CoreIdTokenVerifier.html).
- [Supported signing algorithms](https://docs.rs/openidconnect/latest/openidconnect/core/enum.CoreJwsSigningAlgorithm.html).
- [OIDC Core validation and subject identifiers](https://openid.net/specs/openid-connect-core-1_0.html).

Dependencies use compatible ranges; committed CI-tested locks identify the
actual tested graph. Tests sign inert ID tokens with the real upstream library
and verify authentication, transformations, privacy, refusal paths and atomic
caller-state behavior. Live identity-provider flows are not run or qualified.

`simulate` exercises the same framed identity transformation with dummy issuer,
subject and scope. It accepts no credentials or transport and returns a distinct
`SimulatedAccount` without an account conversion or registration operation. Its
public fixed key is exclusively for deterministic simulation, never privacy of
real identifiers. Rich simulation output is explicitly supplied dummy data.
