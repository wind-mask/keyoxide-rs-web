use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature as Ed25519Signature, Verifier, VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as P256Verifier, Signature as P256Signature,
    VerifyingKey as P256VerifyingKey,
};
use serde::Deserialize;
use sha2::{Digest, Sha512};
use url::Url;

#[derive(Debug, Clone)]
pub(crate) struct AspeUri {
    pub(crate) domain: String,
    pub(crate) fingerprint: String,
}

impl AspeUri {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        let parts = raw.split(':').collect::<Vec<_>>();
        if parts.len() != 3 || !parts[0].eq_ignore_ascii_case("aspe") {
            return Err("ASPE URI 必须符合 aspe:域名:指纹格式".into());
        }

        let domain = parts[1].to_ascii_lowercase();
        let fingerprint = parts[2].to_ascii_uppercase();
        if !valid_domain(&domain) {
            return Err("ASPE URI 包含无效域名".into());
        }
        if fingerprint.len() != 26
            || !fingerprint.bytes().all(|byte| {
                byte.is_ascii_uppercase() && byte <= b'Z' || (b'2'..=b'7').contains(&byte)
            })
        {
            return Err("ASPE 指纹必须是 26 位 Base32（A-Z、2-7）字符串".into());
        }

        Ok(Self {
            domain,
            fingerprint,
        })
    }

    pub(crate) fn canonical(&self) -> String {
        format!("aspe:{}:{}", self.domain, self.fingerprint)
    }

    pub(crate) fn endpoint(&self) -> String {
        format!(
            "https://{}/.well-known/aspe/id/{}",
            self.domain, self.fingerprint
        )
    }
}

fn valid_domain(domain: &str) -> bool {
    if !(3..=253).contains(&domain.len()) || domain.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let labels = domain.split('.').collect::<Vec<_>>();
    labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

#[derive(Debug, Clone)]
pub(crate) struct KeyInfo {
    pub(crate) algorithm: String,
    pub(crate) curve: String,
    pub(crate) fingerprint: String,
}

#[derive(Debug, Clone)]
pub(crate) struct AspeProfile {
    pub(crate) uri: AspeUri,
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) avatar_url: String,
    pub(crate) email: String,
    pub(crate) color: String,
    pub(crate) claims: Vec<String>,
    pub(crate) key: KeyInfo,
}

#[derive(Debug, Deserialize)]
struct JwsHeader {
    typ: String,
    alg: String,
    kid: String,
    jwk: Jwk,
}

#[derive(Debug, Deserialize)]
struct Jwk {
    kty: String,
    crv: String,
    x: String,
    #[serde(default)]
    y: String,
}

#[derive(Debug, Deserialize)]
struct ProfilePayload {
    #[serde(rename = "http://ariadne.id/version")]
    version: i64,
    #[serde(rename = "http://ariadne.id/type")]
    profile_type: String,
    #[serde(rename = "http://ariadne.id/name")]
    name: String,
    #[serde(rename = "http://ariadne.id/claims")]
    claims: Vec<String>,
    #[serde(default, rename = "http://ariadne.id/description")]
    description: String,
    #[serde(default, rename = "http://ariadne.id/avatar_url")]
    avatar_url: String,
    #[serde(default, rename = "http://ariadne.id/email")]
    email: String,
    #[serde(default, rename = "http://ariadne.id/color")]
    color: String,
    #[serde(default)]
    exp: Option<i64>,
}

pub(crate) fn parse_and_verify(raw_jws: &str, uri: AspeUri) -> Result<AspeProfile, String> {
    let parts = raw_jws.trim().split('.').collect::<Vec<_>>();
    if parts.len() != 3 || parts.iter().any(|part| part.trim().is_empty()) {
        return Err("ASPE profile 不是有效的 Compact JWS".into());
    }

    let encoded_header = parts[0].trim();
    let encoded_payload = parts[1].trim();
    let header_bytes = decode_compact_part(encoded_header)?;
    let payload_bytes = decode_compact_part(encoded_payload)?;
    let signature = decode_compact_part(parts[2].trim())?;
    let header: JwsHeader = serde_json::from_slice(&header_bytes)
        .map_err(|error| format!("解析 JWS header 失败: {error}"))?;

    if header.typ != "JWT" {
        return Err("ASPE profile 的 typ 必须是 JWT".into());
    }
    if header.kid.is_empty() {
        return Err("ASPE profile 缺少 kid".into());
    }

    let fingerprint = jwk_fingerprint(&header.jwk)?;
    if !fingerprint.eq_ignore_ascii_case(&uri.fingerprint)
        || !fingerprint.eq_ignore_ascii_case(&header.kid)
    {
        return Err("ASPE profile 的公钥指纹与 URI 或 kid 不匹配".into());
    }

    let mut signing_input = String::with_capacity(encoded_header.len() + encoded_payload.len() + 1);
    signing_input.push_str(encoded_header);
    signing_input.push('.');
    signing_input.push_str(encoded_payload);
    verify_signature(&header, signing_input.as_bytes(), &signature)?;

    let payload: ProfilePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|error| format!("解析 profile payload 失败: {error}"))?;
    if payload.version != 0 {
        return Err("不支持的 Ariadne profile 版本".into());
    }
    if payload.profile_type != "profile" {
        return Err("Ariadne profile type 必须是 profile".into());
    }
    if payload.claims.is_empty() {
        return Err("Ariadne profile claims 必须是字符串数组".into());
    }

    let claims = payload
        .claims
        .into_iter()
        .map(|claim| claim.trim().to_string())
        .collect::<Vec<_>>();
    if claims.iter().any(String::is_empty) {
        return Err("Ariadne profile 不允许空 claim".into());
    }
    if !payload.avatar_url.is_empty() {
        validate_http_url(&payload.avatar_url, "avatar_url")?;
    }
    if !payload.color.is_empty()
        && (payload.color.len() != 7
            || !payload.color.starts_with('#')
            || !payload.color.as_bytes()[1..]
                .iter()
                .all(u8::is_ascii_hexdigit))
    {
        return Err("color 必须是六位十六进制颜色".into());
    }
    if let Some(exp) = payload.exp {
        if exp <= (worker::js_sys::Date::now() / 1000.0) as i64 {
            return Err("ASPE profile 已过期".into());
        }
    }

    Ok(AspeProfile {
        uri,
        name: payload.name,
        description: payload.description,
        avatar_url: payload.avatar_url,
        email: payload.email,
        color: payload.color,
        claims,
        key: KeyInfo {
            algorithm: header.alg,
            curve: header.jwk.crv,
            fingerprint,
        },
    })
}

fn decode_compact_part(value: &str) -> Result<Vec<u8>, String> {
    if value.is_empty() || value.contains('=') {
        return Err("JWS 使用了无效的 Base64URL 分段".into());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|error| format!("解码 JWS 分段失败: {error}"))?;
    if URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err("JWS 分段不是规范化的 Base64URL 编码".into());
    }
    Ok(decoded)
}

fn decode_canonical_base64(value: &str, label: &str) -> Result<Vec<u8>, String> {
    if value.is_empty() || value.contains('=') {
        return Err(format!("JWK {label} 参数无效"));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| format!("JWK {label} 参数无效"))?;
    if URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(format!("JWK {label} 参数不是规范化的 Base64URL 编码"));
    }
    Ok(decoded)
}

fn jwk_fingerprint(jwk: &Jwk) -> Result<String, String> {
    let canonical = match (jwk.kty.as_str(), jwk.crv.as_str()) {
        ("OKP", "Ed25519") if jwk.y.is_empty() => {
            let x = decode_canonical_base64(&jwk.x, "x")?;
            if x.len() != 32 {
                return Err("JWK x 参数无效".into());
            }
            format!(
                r#"{{"crv":"{}","kty":"{}","x":"{}"}}"#,
                jwk.crv, jwk.kty, jwk.x
            )
        }
        ("EC", "P-256") => {
            let x = decode_canonical_base64(&jwk.x, "x")?;
            let y = decode_canonical_base64(&jwk.y, "y")?;
            if x.len() != 32 || y.len() != 32 {
                return Err("JWK x 或 y 参数无效".into());
            }
            format!(
                r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
                jwk.crv, jwk.kty, jwk.x, jwk.y
            )
        }
        _ => return Err("ASPE 只支持 Ed25519 或 P-256 公钥".into()),
    };

    let digest = Sha512::digest(canonical.as_bytes());
    Ok(BASE32_NOPAD.encode(&digest[..16]))
}

fn verify_signature(
    header: &JwsHeader,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let x = decode_canonical_base64(&header.jwk.x, "x")?;
    match header.alg.as_str() {
        "EdDSA" => {
            if header.jwk.kty != "OKP"
                || header.jwk.crv != "Ed25519"
                || x.len() != 32
                || signature.len() != 64
            {
                return Err("EdDSA header 与 Ed25519 公钥不匹配".into());
            }
            let key = VerifyingKey::from_bytes(&x.try_into().map_err(|_| "Ed25519 公钥长度无效")?)
                .map_err(|_| "Ed25519 公钥无效")?;
            let signature =
                Ed25519Signature::from_slice(signature).map_err(|_| "Ed25519 签名无效")?;
            key.verify(signing_input, &signature)
                .map_err(|_| "ASPE profile 签名验证失败".into())
        }
        "ES256" => {
            if header.jwk.kty != "EC" || header.jwk.crv != "P-256" || x.len() != 32 {
                return Err("ES256 header 与 P-256 公钥不匹配".into());
            }
            let y = decode_canonical_base64(&header.jwk.y, "y")?;
            if y.len() != 32 || signature.len() != 64 {
                return Err("ES256 JWK 或签名无效".into());
            }
            let mut point = [0_u8; 65];
            point[0] = 4;
            point[1..33].copy_from_slice(&x);
            point[33..].copy_from_slice(&y);
            let key = P256VerifyingKey::from_sec1_bytes(&point).map_err(|_| "P-256 公钥无效")?;
            let signature = P256Signature::from_slice(signature).map_err(|_| "ES256 签名无效")?;
            P256Verifier::verify(&key, signing_input, &signature)
                .map_err(|_| "ASPE profile 签名验证失败".into())
        }
        _ => Err("ASPE profile 只支持 EdDSA 或 ES256".into()),
    }
}

pub(crate) fn validate_http_url(value: &str, field: &str) -> Result<Url, String> {
    let parsed = Url::parse(value).map_err(|_| format!("{field} 必须是 HTTP(S) URL"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(format!("{field} 必须是 HTTP(S) URL"));
    }
    Ok(parsed)
}

pub(crate) fn validate_outbound_url(value: &str) -> Result<Url, String> {
    let parsed = validate_http_url(value, "请求 URL")?;
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || parsed
            .host()
            .and_then(|host| match host {
                url::Host::Ipv4(ip) => {
                    Some(ip.is_private() || ip.is_loopback() || ip.is_unspecified())
                }
                url::Host::Ipv6(ip) => Some(ip.is_loopback() || ip.is_unspecified()),
                url::Host::Domain(_) => None,
            })
            .unwrap_or(false)
    {
        return Err("请求 URL 指向了不允许访问的地址".into());
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn parses_and_canonicalizes_aspe_uri() {
        let uri = AspeUri::parse("ASPE:Example.ORG:abcdefghijklmnopqrstuvwx23").unwrap();
        assert_eq!(
            uri.canonical(),
            "aspe:example.org:ABCDEFGHIJKLMNOPQRSTUVWX23"
        );
        assert!(AspeUri::parse("aspe:localhost:ABC").is_err());
    }

    #[test]
    fn verifies_signed_profile_and_rejects_tampering() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let jwk = Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: URL_SAFE_NO_PAD.encode(verifying_key.as_bytes()),
            y: String::new(),
        };
        let fingerprint = jwk_fingerprint(&jwk).unwrap();
        let uri = AspeUri::parse(&format!("aspe:example.org:{fingerprint}")).unwrap();
        let header = serde_json::json!({
            "typ": "JWT",
            "alg": "EdDSA",
            "kid": fingerprint,
            "jwk": { "kty": "OKP", "crv": "Ed25519", "x": jwk.x }
        });
        let payload = serde_json::json!({
            "http://ariadne.id/version": 0,
            "http://ariadne.id/type": "profile",
            "http://ariadne.id/name": "测试身份",
            "http://ariadne.id/claims": ["dns:example.org?type=TXT"]
        });
        let encoded_header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let encoded_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{encoded_header}.{encoded_payload}");
        let signature = signing_key.sign(signing_input.as_bytes());
        let raw_jws = format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );

        let profile = parse_and_verify(&raw_jws, uri.clone()).unwrap();
        assert_eq!(profile.name, "测试身份");
        assert_eq!(profile.claims.len(), 1);

        let tampered_payload = serde_json::json!({
            "http://ariadne.id/version": 0,
            "http://ariadne.id/type": "profile",
            "http://ariadne.id/name": "篡改",
            "http://ariadne.id/claims": ["dns:example.org?type=TXT"]
        });
        let tampered = format!(
            "{encoded_header}.{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&tampered_payload).unwrap()),
            URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        );
        assert!(parse_and_verify(&tampered, uri).is_err());
    }
}
