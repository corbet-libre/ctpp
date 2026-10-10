use super::*;
use openidconnect::{
    PrivateSigningKey,
    core::{CoreIdTokenClaims, CoreRsaPrivateSigningKey},
};
use std::{collections::HashMap, num::NonZeroU32, sync::Mutex};

fn key() -> CoreRsaPrivateSigningKey {
    CoreRsaPrivateSigningKey::from_pem(include_str!("fixture-key.pem"), None).unwrap()
}
fn claims() -> serde_json::Value {
    serde_json::json!({"iss":"https://issuer.example", "aud":"client", "sub":"dummy-account", "nonce":"dummy-nonce", "iat":100, "exp":300, "name":"Dummy Result"})
}
fn token(value: serde_json::Value) -> String {
    let claims: CoreIdTokenClaims = serde_json::from_value(value).unwrap();
    CoreIdToken::new(
        claims,
        &key(),
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    )
    .unwrap()
    .to_string()
}
fn adapter() -> Oidc {
    Oidc::new(
        IssuerUrl::new("https://issuer.example".into()).unwrap(),
        ClientId::new("client".into()),
        CoreJsonWebKeySet::new(vec![key().as_verification_key()]),
        vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
        8192,
    )
    .unwrap()
}
fn check() -> Check<'static> {
    Check {
        nonce: "dummy-nonce",
        binding: [1; 32],
        now: 200,
        valid_until: 250,
        identity_key: &[2; 32],
        scope: b"scope",
        include_upstream: false,
    }
}

#[test]
fn maintained_verifier_authenticates_then_returns_only_requested_information() {
    let adapter = adapter();
    let encoded = token(claims());
    let result = adapter.verify(&encoded, check()).unwrap();
    assert_eq!(result.binding(), &[1; 32]);
    assert_eq!(result.expires_at(), 250);
    assert!(result.upstream().is_none());
    assert!(!format!("{result:?}").contains("dummy-account"));
    let mut rich = check();
    rich.include_upstream = true;
    rich.valid_until = 400;
    let rich = adapter.verify(&encoded, rich).unwrap();
    assert_eq!(rich.expires_at(), 300);
    let json: serde_json::Value = serde_json::from_slice(rich.upstream().unwrap().json()).unwrap();
    assert_eq!(json["name"], "Dummy Result");
    assert_eq!(rich.identity(), result.identity());
    assert!(!format!("{rich:?}").contains("Dummy Result"));
    assert_eq!(rich.identity().as_bytes().len(), 32);
}

#[test]
fn issuer_audience_nonce_signature_expiry_and_empty_identity_are_refused() {
    let adapter = adapter();
    for (field, value) in [
        ("iss", serde_json::json!("https://other.example")),
        ("aud", serde_json::json!("other")),
        ("nonce", serde_json::json!("other")),
        ("exp", serde_json::json!(200)),
        ("iat", serde_json::json!(201)),
        ("sub", serde_json::json!("")),
    ] {
        let mut changed = claims();
        changed[field] = value;
        assert_eq!(
            adapter.verify(&token(changed), check()).unwrap_err(),
            Error::Refused,
            "{field}"
        );
    }
    for invalid in ["invalid".to_owned(), format!("{}x", token(claims()))] {
        assert_eq!(
            adapter.verify(&invalid, check()).unwrap_err(),
            Error::Refused
        );
    }
    for invalid in ["invalid", "header.%.signature"] {
        let mut rich = check();
        rich.include_upstream = true;
        assert_eq!(adapter.verify(invalid, rich).unwrap_err(), Error::Refused);
    }
}

#[test]
fn input_configuration_and_crypto_algorithm_limits_are_explicit() {
    let a = adapter();
    for field in 0..5 {
        let mut c = check();
        match field {
            0 => c.nonce = "",
            1 => c.scope = b"",
            2 => c.valid_until = 200,
            3 => {
                c.now = i64::MAX - 1;
                c.valid_until = i64::MAX;
            }
            _ => {}
        }
        let encoded = if field == 4 {
            "x".repeat(8193)
        } else {
            token(claims())
        };
        assert_eq!(a.verify(&encoded, c).unwrap_err(), Error::Configuration);
    }
    let issuer = IssuerUrl::new("https://issuer.example".into()).unwrap();
    let client = ClientId::new("client".into());
    let keys = CoreJsonWebKeySet::new(vec![]);
    for bad in [
        CoreJwsSigningAlgorithm::None,
        CoreJwsSigningAlgorithm::HmacSha256,
        CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    ] {
        assert!(Oidc::new(issuer.clone(), client.clone(), keys.clone(), vec![bad], 10).is_err());
    }
    for valid in [
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
        CoreJwsSigningAlgorithm::RsaSsaPssSha256,
        CoreJwsSigningAlgorithm::RsaSsaPssSha384,
        CoreJwsSigningAlgorithm::RsaSsaPssSha512,
        CoreJwsSigningAlgorithm::EdDsa,
    ] {
        assert!(
            Oidc::new(
                issuer.clone(),
                client.clone(),
                keys.clone(),
                vec![valid],
                10
            )
            .is_ok()
        );
    }
    for case in 0..4 {
        let (mut i, mut c, mut algs, mut limit) = (
            issuer.clone(),
            client.clone(),
            vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
            10,
        );
        match case {
            0 => i = IssuerUrl::new("http://issuer.example".into()).unwrap(),
            1 => c = ClientId::new(String::new()),
            2 => algs.clear(),
            _ => limit = 0,
        }
        assert!(Oidc::new(i, c, keys.clone(), algs, limit).is_err());
    }
    assert!(!Error::Refused.to_string().is_empty());
    assert!(!Error::Configuration.to_string().is_empty());
}

#[test]
fn account_identity_respects_scope_key_and_authenticated_identity_domain() {
    let identity = Identity::derive(&[1; 32], b"a", "issuer", "subject");
    for other in [
        Identity::derive(&[2; 32], b"a", "issuer", "subject"),
        Identity::derive(&[1; 32], b"b", "issuer", "subject"),
        Identity::derive(&[1; 32], b"a", "other", "subject"),
        Identity::derive(&[1; 32], b"a", "issuer", "other"),
    ] {
        assert_ne!(identity, other);
    }
    assert_ne!(
        Identity::derive(&[1; 32], b"ab", "c", "d"),
        Identity::derive(&[1; 32], b"a", "bc", "d")
    );
}

type Registrations = HashMap<(Identity, Vec<u8>), Vec<Vec<u8>>>;
#[derive(Default)]
struct State(Mutex<Registrations>);
impl RegistrationState for State {
    fn reserve(
        &self,
        identity: &Identity,
        registration: Registration<'_>,
        valid_until: i64,
    ) -> Result<Reservation, StateError> {
        assert!(valid_until > 200);
        let mut state = self.0.lock().unwrap();
        let entries = state
            .entry((identity.clone(), registration.window.to_vec()))
            .or_default();
        if entries.iter().any(|id| id == registration.id) {
            return Ok(Reservation::AlreadyReserved);
        }
        if entries.len() >= registration.limit.get() as usize {
            return Ok(Reservation::LimitReached);
        }
        entries.push(registration.id.to_vec());
        Ok(Reservation::Reserved)
    }
}

#[test]
fn caller_atomic_registration_supports_general_limits_retries_windows_and_concurrency() {
    let account = adapter().verify(&token(claims()), check()).unwrap();
    let state = State::default();
    let r = Registration {
        id: b"one",
        window: b"window",
        limit: NonZeroU32::new(2).unwrap(),
    };
    assert_eq!(
        account.reserve(&state, r, &|| 200),
        Ok(Reservation::Reserved)
    );
    assert_eq!(
        account.reserve(&state, r, &|| 200),
        Ok(Reservation::AlreadyReserved)
    );
    std::thread::scope(|s| {
        let a = s.spawn(|| account.reserve(&state, Registration { id: b"two", ..r }, &|| 200));
        let b = s.spawn(|| account.reserve(&state, Registration { id: b"three", ..r }, &|| 200));
        let results = [a.join().unwrap().unwrap(), b.join().unwrap().unwrap()];
        assert!(results.contains(&Reservation::Reserved));
        assert!(results.contains(&Reservation::LimitReached));
    });
    assert_eq!(
        account.reserve(
            &state,
            Registration {
                window: b"new-window",
                ..r
            },
            &|| 200
        ),
        Ok(Reservation::Reserved)
    );
    assert_eq!(account.reserve(&state, r, &|| 250), Err(StateError));
    struct Unavailable;
    impl RegistrationState for Unavailable {
        fn reserve(
            &self,
            _: &Identity,
            _: Registration<'_>,
            _: i64,
        ) -> Result<Reservation, StateError> {
            Err(StateError)
        }
    }
    assert_eq!(account.reserve(&Unavailable, r, &|| 200), Err(StateError));
    assert!(!StateError.to_string().is_empty());
    assert!(format!("{r:?}").contains("Registration"));
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Extra {
    custom_extension: serde_json::Value,
}
impl openidconnect::AdditionalClaims for Extra {}
#[test]
fn unknown_signed_provider_extensions_remain_available_only_when_requested() {
    use openidconnect::core::{CoreGenderClaim, CoreJweContentEncryptionAlgorithm};
    type ExtendedToken = openidconnect::IdToken<
        Extra,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    >;
    let mut value = claims();
    value["custom_extension"] = serde_json::json!({"nested": [1, "opaque-provider-result"]});
    let claims: openidconnect::IdTokenClaims<Extra, CoreGenderClaim> =
        serde_json::from_value(value).unwrap();
    let encoded = ExtendedToken::new(
        claims,
        &key(),
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    )
    .unwrap()
    .to_string();
    let mut rich = check();
    rich.include_upstream = true;
    let result = adapter().verify(&encoded, rich).unwrap();
    let json: serde_json::Value =
        serde_json::from_slice(result.upstream().unwrap().json()).unwrap();
    assert_eq!(
        json["custom_extension"]["nested"][1],
        "opaque-provider-result"
    );
    assert!(
        adapter()
            .verify(&encoded, check())
            .unwrap()
            .upstream()
            .is_none()
    );
}
#[test]
fn simulation_has_distinct_comparison_and_explicit_dummy_results() {
    let plain = simulate("dummy-issuer", "dummy-subject", b"scope", None).unwrap();
    assert!(plain.upstream().is_none());
    assert_eq!(
        plain.comparison(),
        simulate("dummy-issuer", "dummy-subject", b"scope", None)
            .unwrap()
            .comparison()
    );
    assert_ne!(
        plain.comparison(),
        simulate("dummy-issuer", "dummy-subject", b"other", None)
            .unwrap()
            .comparison()
    );
    assert_ne!(
        plain.comparison(),
        Identity::derive(&[0; 32], b"scope", "dummy-issuer", "dummy-subject").as_bytes()
    );
    let rich = simulate(
        "dummy-issuer",
        "dummy-subject",
        b"scope",
        Some(b"dummy input"),
    )
    .unwrap();
    assert_eq!(rich.upstream().unwrap().json(), b"dummy input");
    assert!(!format!("{rich:?}").contains("dummy input"));
    for (issuer, subject, scope) in [
        ("", "subject", b"scope".as_slice()),
        ("issuer", "", b"scope"),
        ("issuer", "subject", b""),
    ] {
        assert_eq!(
            simulate(issuer, subject, scope, None).unwrap_err(),
            Error::Configuration
        );
    }
}

mod clock;
