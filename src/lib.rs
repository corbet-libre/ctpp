//! Maintained OpenID Connect verification and private account registration.
//!
//! The host supplies authenticated issuer keys and a fresh, correlated nonce.
//! No discovery, token exchange, provider I/O or persistence happens implicitly.
#![forbid(unsafe_code)]

mod identity;
mod simulation;
pub use identity::{Identity, Registration, RegistrationState, Reservation, StateError};
pub use simulation::{SimulatedAccount, simulate};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use openidconnect::{
    ClientId, IssuerUrl, Nonce,
    core::{CoreIdToken, CoreIdTokenVerifier, CoreJsonWebKeySet, CoreJwsSigningAlgorithm},
};
use zeroize::Zeroizing;

/// Configuration or verification failure; never contains provider data.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Invalid trusted configuration or input bounds.
    #[error("invalid account verification configuration")]
    Configuration,
    /// Evidence failed authentication, context or validity checks.
    #[error("account verification refused")]
    Refused,
}

/// Complete authenticated token claims, returned only on explicit request.
/// Extensions remain provider assertions, not automatically verified domain facts.
pub struct Upstream(Zeroizing<Vec<u8>>);
impl Upstream {
    /// Borrow complete claims JSON, including provider extensions, in memory.
    pub fn json(&self) -> &[u8] {
        &self.0
    }
}
impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Upstream([redacted])")
    }
}

/// Caller-selected verification context. Values must come from trusted host state.
pub struct Check<'a> {
    /// Fresh nonce previously bound to this subject/action by the caller.
    pub nonce: &'a str,
    /// Opaque subject/action/check binding, copied into the verified result.
    pub binding: [u8; 32],
    /// Trusted current time, in Unix seconds.
    pub now: i64,
    /// Exclusive caller-requested validity cap, in Unix seconds.
    pub valid_until: i64,
    /// Stable identity key; separate from provider credentials.
    pub identity_key: &'a [u8; 32],
    /// Caller-defined comparison scope.
    pub scope: &'a [u8],
    /// Explicitly retain complete available claims in the returned RAM value.
    pub include_upstream: bool,
}

/// Authenticated account fact. Deserialization cannot construct this type.
#[derive(Debug)]
pub struct Account {
    identity: Identity,
    binding: [u8; 32],
    expires_at: i64,
    upstream: Option<Upstream>,
}
impl Account {
    /// Scoped account comparison identity; does not claim human uniqueness.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    /// Authenticated host context for this check.
    pub fn binding(&self) -> &[u8; 32] {
        &self.binding
    }
    /// Exclusive validity cap.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
    /// Complete upstream claims only when requested during verification.
    pub fn upstream(&self) -> Option<&Upstream> {
        self.upstream.as_ref()
    }
    /// Atomically enforce the caller's registration limit while this fact is valid.
    pub fn reserve(
        &self,
        state: &impl RegistrationState,
        registration: Registration<'_>,
        clock: &impl Fn() -> i64,
    ) -> Result<Reservation, StateError> {
        let now = clock();
        if now >= self.expires_at {
            return Err(StateError);
        }
        let reservation = state.reserve(&self.identity, registration, self.expires_at)?;
        let completed = clock();
        if completed < now || completed >= self.expires_at {
            return Err(StateError);
        }
        Ok(reservation)
    }
}

/// Offline OIDC adapter using the maintained `openidconnect` verifier.
/// Construct separately for each trusted issuer/client/mode; never accept member-supplied keys.
pub struct Oidc {
    issuer: IssuerUrl,
    client: ClientId,
    keys: CoreJsonWebKeySet,
    algorithms: Vec<CoreJwsSigningAlgorithm>,
    max_token_bytes: usize,
}
impl Oidc {
    /// Configure trusted issuer, client and JWKS with explicit asymmetric algorithms.
    /// Fetch/refresh keys through the host's authenticated, bounded transport.
    pub fn new(
        issuer: IssuerUrl,
        client: ClientId,
        keys: CoreJsonWebKeySet,
        algorithms: Vec<CoreJwsSigningAlgorithm>,
        max_token_bytes: usize,
    ) -> Result<Self, Error> {
        if issuer.url().scheme() != "https"
            || client.as_str().is_empty()
            || max_token_bytes == 0
            || algorithms.is_empty()
            || algorithms.iter().any(|algorithm| {
                !matches!(
                    algorithm,
                    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256
                        | CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384
                        | CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512
                        | CoreJwsSigningAlgorithm::RsaSsaPssSha256
                        | CoreJwsSigningAlgorithm::RsaSsaPssSha384
                        | CoreJwsSigningAlgorithm::RsaSsaPssSha512
                        | CoreJwsSigningAlgorithm::EdDsa
                )
            })
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            issuer,
            client,
            keys,
            algorithms,
            max_token_bytes,
        })
    }

    /// Authenticate an ID token and immediately transform its account identifier.
    /// This local operation makes no provider call and incurs no provider charge.
    pub fn verify(&self, encoded: &str, check: Check<'_>) -> Result<Account, Error> {
        if encoded.len() > self.max_token_bytes
            || check.nonce.is_empty()
            || check.scope.is_empty()
            || check.valid_until <= check.now
        {
            return Err(Error::Configuration);
        }
        let now = DateTime::<Utc>::from_timestamp(check.now, 0).ok_or(Error::Configuration)?;
        let rich_payload = if check.include_upstream {
            let payload = encoded.split('.').nth(1).ok_or(Error::Refused)?;
            Some(Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(payload)
                    .map_err(|_| Error::Refused)?,
            ))
        } else {
            None
        };
        let token: CoreIdToken = encoded.parse().map_err(|_| Error::Refused)?;
        let verifier = CoreIdTokenVerifier::new_public_client(
            self.client.clone(),
            self.issuer.clone(),
            self.keys.clone(),
        )
        .set_allowed_algs(self.algorithms.clone())
        .set_time_fn(move || now)
        .set_issue_time_verifier_fn(move |issued| {
            if issued <= now {
                Ok(())
            } else {
                Err("future issue time".into())
            }
        });
        let nonce = Nonce::new(check.nonce.to_owned());
        let claims = token
            .claims(&verifier, &nonce)
            .map_err(|_| Error::Refused)?;
        if claims.subject().as_str().is_empty() {
            return Err(Error::Refused);
        }
        let expires_at = claims.expiration().timestamp().min(check.valid_until);
        let identity = Identity::derive(
            check.identity_key,
            check.scope,
            self.issuer.as_str(),
            claims.subject().as_str(),
        );
        // Expose complete claims only after the maintained verifier authenticated this exact token.
        let upstream = rich_payload.map(Upstream);
        Ok(Account {
            identity,
            binding: check.binding,
            expires_at,
            upstream,
        })
    }
}

#[cfg(test)]
mod tests;
