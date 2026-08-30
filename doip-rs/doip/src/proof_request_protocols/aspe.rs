use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use data_encoding::BASE32_NOPAD;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use sha2::{Digest, Sha512};

use crate::{claim::Claim, service_provider::ServiceProvider};

use super::RequestProtocol;

const ASPE_PROFILE_TYPE: &str = "profile";
const ASPE_VERSION: u32 = 0;

pub struct AspeRequestProtocol;

#[derive(Debug, Deserialize)]
struct AspeProfile {
    #[serde(rename = "http://ariadne.id/version")]
    version: u32,
    #[serde(rename = "http://ariadne.id/type")]
    profile_type: String,
    #[serde(rename = "http://ariadne.id/claims")]
    claims: Vec<String>,
    #[serde(rename = "http://ariadne.id/exp")]
    expires_at: Option<i64>,
}

#[async_trait]
impl RequestProtocol for AspeRequestProtocol {
    async fn verify_claim(
        &self,
        claim: &Claim,
        service_provider: &ServiceProvider,
    ) -> Option<bool> {
        let profile_id = aspe_profile_id(&claim.service_uri)?;
        let request_uri = service_provider.proof.request.uri.as_ref()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .ok()?;
        let response = client
            .get(request_uri)
            .header(
                reqwest::header::USER_AGENT,
                format!("doiprs/{}", env!("CARGO_PKG_VERSION")),
            )
            .header(reqwest::header::ACCEPT, "application/jwt, text/plain")
            .send()
            .await
            .ok()?;

        if !response.status().is_success() {
            return Some(false);
        }

        let profile_jws = response.text().await.ok()?;
        Some(verify_profile_jws(
            &profile_jws,
            profile_id,
            &claim.proof_uri,
        ))
    }
}

fn aspe_profile_id(service_uri: &str) -> Option<&str> {
    let mut components = service_uri.split(':');
    let scheme = components.next()?;
    let domain = components.next()?;
    let profile_id = components.next()?;

    if scheme != "aspe" || domain.is_empty() || profile_id.is_empty() || components.next().is_some()
    {
        return None;
    }

    Some(profile_id)
}

fn verify_profile_jws(profile_jws: &str, expected_profile_id: &str, proof_uri: &str) -> bool {
    let profile_jws = profile_jws.trim();
    let header = match decode_header(profile_jws) {
        Ok(header) => header,
        Err(_) => return false,
    };

    if header.alg != Algorithm::EdDSA || header.kid.as_deref() != Some(expected_profile_id) {
        return false;
    }

    let jwk = match header.jwk.as_ref() {
        Some(jwk) => jwk,
        None => return false,
    };

    if aspe_key_id(jwk).as_deref() != Some(expected_profile_id) {
        return false;
    }

    let decoding_key = match DecodingKey::from_jwk(jwk) {
        Ok(key) => key,
        Err(_) => return false,
    };
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;

    let profile = match decode::<AspeProfile>(profile_jws, &decoding_key, &validation) {
        Ok(token) => token.claims,
        Err(_) => return false,
    };

    if profile.version != ASPE_VERSION || profile.profile_type != ASPE_PROFILE_TYPE {
        return false;
    }

    if let Some(expires_at) = profile.expires_at {
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration.as_secs() as i64,
            Err(_) => return false,
        };
        if expires_at != 0 && expires_at < now {
            return false;
        }
    }

    profile
        .claims
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(proof_uri))
}

fn aspe_key_id(jwk: &jsonwebtoken::jwk::Jwk) -> Option<String> {
    let jwk = serde_json::to_value(jwk).ok()?;
    let key_type = jwk.get("kty")?.as_str()?;
    let curve = jwk.get("crv")?.as_str()?;
    let public_key = jwk.get("x")?.as_str()?;

    if key_type != "OKP" || curve != "Ed25519" {
        return None;
    }

    let canonical_jwk = format!(r#"{{"crv":"{curve}","kty":"{key_type}","x":"{public_key}"}}"#);
    let digest = Sha512::digest(canonical_jwk.as_bytes());
    Some(BASE32_NOPAD.encode(&digest[..16]))
}

