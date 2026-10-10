//! Deterministic account transformations without credentials, provider I/O or verified evidence.
use super::*;

/// Local dummy result. It cannot be converted into `Account` or reserve a registration.
#[derive(Debug)]
pub struct SimulatedAccount {
    comparison: Identity,
    upstream: Option<Upstream>,
}
impl SimulatedAccount {
    /// Test-only comparison bytes, derived with a fixed public simulation key.
    pub fn comparison(&self) -> &[u8; 32] {
        self.comparison.as_bytes()
    }
    /// Explicitly requested dummy input, never authenticated provider information.
    pub fn upstream(&self) -> Option<&Upstream> {
        self.upstream.as_ref()
    }
}

/// Exercise the real issuer/subject identity transformation with explicitly dummy claims.
/// No credential or transport can be supplied. The output never establishes account control.
pub fn simulate(
    dummy_issuer: &str,
    dummy_subject: &str,
    scope: &[u8],
    dummy_claims: Option<&[u8]>,
) -> Result<SimulatedAccount, Error> {
    if dummy_issuer.is_empty() || dummy_subject.is_empty() || scope.is_empty() {
        return Err(Error::Configuration);
    }
    let issuer = format!("simulation:{dummy_issuer}");
    let comparison = Identity::derive(&[0; 32], scope, &issuer, dummy_subject);
    Ok(SimulatedAccount {
        comparison,
        upstream: dummy_claims.map(|claims| Upstream(Zeroizing::new(claims.to_vec()))),
    })
}
