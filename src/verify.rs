use crate::aspe::{parse_and_verify, validate_outbound_url, AspeUri};
use doip::{
    claim::Claim,
    service_provider::{SPProofTarget, ServiceProvider},
};
use pgp::{
    composed::{Deserializable, SignedPublicKey},
    types::{KeyDetails, Tag},
};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::sync::LazyLock;
use url::Url;
use urlencoding::encode;
use wasm_bindgen::JsValue;
use worker::{Env, Fetch, Method, Request, RequestInit, RequestRedirect};

const MAX_REMOTE_BODY: usize = 2 * 1024 * 1024;
static ARGON2_HASH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$argon2(?:id|i|d)\$v=\d{1,3}\$m=(\d{1,8}),t=(\d{1,6}),p=(\d{1,3})\$[A-Za-z0-9+/]{8,128}={0,2}\$[A-Za-z0-9+/]{8,128}={0,2}")
        .expect("valid Argon2 regex")
});
static BCRYPT_HASH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$2[aby]\$(\d{2})\$[A-Za-z0-9./]{53}").expect("valid bcrypt regex")
});
const MAX_HASH_CANDIDATES: usize = 16;

pub(crate) struct ClaimView {
    pub(crate) index: usize,
    pub(crate) uri: String,
    pub(crate) claim: Option<Claim>,
    pub(crate) service_providers: Vec<ServiceProvider>,
    pub(crate) provider_name: String,
    pub(crate) provider_id: String,
    pub(crate) profile_link: String,
    pub(crate) proof_link: String,
    pub(crate) provider_icon_url: String,
    pub(crate) provider_favicon_url: String,
    pub(crate) match_error: String,
}

impl ClaimView {
    pub(crate) fn matched(&self) -> bool {
        !self.service_providers.is_empty() && self.claim.is_some()
    }

    fn apply_primary_provider(&mut self) {
        let Some(primary) = self.service_providers.first() else {
            return;
        };
        let provider_id = primary.about.shortname.clone();
        let profile_link = primary.profile.uri.clone().unwrap_or_default();
        self.provider_name = primary
            .profile
            .display
            .clone()
            .unwrap_or_else(|| primary.about.name.clone());
        self.provider_icon_url = provider_icon_url(&provider_id);
        self.provider_favicon_url = provider_favicon_url(&profile_link);
        self.profile_link = profile_link;
        self.proof_link = primary.proof.request.uri.clone().unwrap_or_default();
        self.provider_id = provider_id;
    }
}

pub(crate) fn make_claim_views(profile_uri: &str, claims: &[String]) -> Vec<ClaimView> {
    claims
        .iter()
        .enumerate()
        .map(|(index, uri)| make_claim_view(index, uri, profile_uri))
        .collect()
}

fn make_claim_view(index: usize, raw_uri: &str, profile_uri: &str) -> ClaimView {
    let uri = raw_uri.trim().to_string();
    let claim = Claim::new(uri.clone(), profile_uri.to_string());
    let mut view = ClaimView {
        index,
        uri: uri.clone(),
        claim: None,
        service_providers: Vec::new(),
        provider_name: String::new(),
        provider_id: String::new(),
        profile_link: String::new(),
        proof_link: String::new(),
        provider_icon_url: String::new(),
        provider_favicon_url: String::new(),
        match_error: String::new(),
    };

    let matches = match claim.find_matches() {
        Ok(matches) => matches,
        Err(error) => {
            view.match_error = error.to_string();
            return view;
        }
    };
    let mut service_providers = matches
        .into_iter()
        .filter_map(|candidate| candidate.adapt_to_claim(&claim).ok())
        .collect::<Vec<_>>();
    service_providers.sort_by_key(|provider| std::cmp::Reverse(provider_score(&uri, provider)));
    if service_providers.is_empty() {
        view.match_error = "没有找到可用的服务提供商".into();
        return view;
    }
    view.service_providers = service_providers;
    view.claim = Some(claim);
    view.apply_primary_provider();
    view
}

fn provider_score(uri: &str, provider: &ServiceProvider) -> u16 {
    let id = provider.about.shortname.as_str();
    let parsed = Url::parse(uri).ok();
    let host = parsed.as_ref().and_then(Url::host_str).unwrap_or_default();
    match id {
        "aspe" | "dns" | "matrix" | "openpgp" | "telegram" => 100,
        "github_gist" if host == "gist.github.com" => 100,
        "github_social" if host == "github.com" => 100,
        "hackernews" if host == "news.ycombinator.com" => 100,
        "liberapay" if host == "liberapay.com" => 100,
        "lichess" if host == "lichess.org" => 100,
        "lobsters" if host == "lobste.rs" => 100,
        "opencollective" if host == "opencollective.com" => 100,
        "orcid" if host == "orcid.org" => 100,
        "reddit" if host.ends_with("reddit.com") => 100,
        "sourcehut" if host == "git.sr.ht" => 100,
        "twitter" if host == "twitter.com" => 100,
        "forgejo" if host == "codeberg.org" => 95,
        "gitea" if uri.contains("/gitea_proof") => 90,
        "mastodon"
            if parsed
                .as_ref()
                .is_some_and(|url| url.path().starts_with("/@")) =>
        {
            85
        }
        "misskey" => 84,
        "pleroma" if uri.contains("/users/") => 80,
        "discourse" if uri.contains("/u/") => 75,
        "forgejo" => 60,
        "gitlab" => 40,
        "forem" => 20,
        "owncast" => 10,
        _ => 50,
    }
}

pub(crate) async fn refine_claim_views(views: &mut [ClaimView]) {
    for view in views {
        let misskey_index = view
            .service_providers
            .iter()
            .position(|provider| provider.about.shortname == "misskey");
        let has_mastodon = view
            .service_providers
            .iter()
            .any(|provider| provider.about.shortname == "mastodon");
        let Some(misskey_index) = misskey_index.filter(|_| has_mastodon) else {
            continue;
        };
        if is_misskey_instance(&view.uri).await {
            let provider = view.service_providers.remove(misskey_index);
            view.service_providers.insert(0, provider);
            view.apply_primary_provider();
        }
    }
}

async fn is_misskey_instance(claim_uri: &str) -> bool {
    let Ok(mut endpoint) = Url::parse(claim_uri) else {
        return false;
    };
    endpoint.set_path("/api/meta");
    endpoint.set_query(None);
    endpoint.set_fragment(None);
    let body = match fetch_text(
        endpoint.as_str(),
        Method::Post,
        "application/json",
        Some((r#"{"detail":false}"#, "application/json")),
    )
    .await
    {
        Ok(body) => body,
        Err(_) => return false,
    };
    let Ok(meta) = serde_json::from_str::<Value>(&body) else {
        return false;
    };
    meta.get("uri")
        .and_then(Value::as_str)
        .and_then(|value| Url::parse(value).ok())
        .and_then(|value| value.host_str().map(str::to_owned))
        .is_some_and(|host| endpoint.host_str() == Some(host.as_str()))
}

pub(crate) fn provider_icon_url(id: &str) -> String {
    let id = id.to_ascii_lowercase();
    match id.as_str() {
        "github" | "github_social" | "gitea" | "forgejo" | "misskey" | "dns" | "matrix" | "openpgp"
        | "telegram" => format!(
            "https://design.keyoxide.org/brands/service-providers/{}/icon.svg",
            encode(&id)
        ),
        _ => String::new(),
    }
}

fn provider_favicon_url(profile_link: &str) -> String {
    let parsed = match Url::parse(profile_link) {
        Ok(parsed) => parsed,
        Err(_) => return String::new(),
    };
    if (parsed.scheme() != "http" && parsed.scheme() != "https") || parsed.host_str().is_none() {
        return String::new();
    }
    format!(
        "{}://{}/favicon.ico",
        parsed.scheme(),
        parsed.host_str().unwrap_or_default()
    )
}

pub(crate) async fn verify_claim(view: &ClaimView, env: &Env) -> Result<bool, String> {
    let claim = view
        .claim
        .as_ref()
        .ok_or_else(|| "没有找到可用的服务提供商".to_string())?;
    let mut saw_negative_result = false;
    let mut errors = Vec::new();
    for service_provider in &view.service_providers {
        match verify_with_provider(claim, service_provider, env).await {
            Ok(true) => return Ok(true),
            Ok(false) => saw_negative_result = true,
            Err(error) => errors.push(error),
        }
    }
    if saw_negative_result {
        Ok(false)
    } else {
        Err(errors
            .into_iter()
            .next()
            .unwrap_or_else(|| "没有可用的 claim 验证器".into()))
    }
}

async fn verify_with_provider(
    claim: &Claim,
    service_provider: &ServiceProvider,
    env: &Env,
) -> Result<bool, String> {
    let request_uri = service_provider
        .proof
        .request
        .uri
        .as_deref()
        .ok_or_else(|| "服务提供商缺少 proof 请求地址".to_string())?;
    match service_provider.proof.request.protocol.as_str() {
        "aspe" => verify_aspe(claim, request_uri).await,
        "dns" => verify_dns(claim).await,
        "http" => verify_http(claim, service_provider, request_uri).await,
        "graphql" => verify_graphql(claim, service_provider, request_uri).await,
        "matrix" => verify_matrix(claim, service_provider, request_uri, env).await,
        "misskey" => verify_misskey(claim, service_provider, request_uri).await,
        "openpgp" => verify_openpgp(claim, request_uri).await,
        protocol => Err(format!("暂不支持 {protocol} proof 协议")),
    }
}

async fn verify_aspe(claim: &Claim, request_uri: &str) -> Result<bool, String> {
    let profile_id = claim
        .service_uri
        .split(':')
        .nth(2)
        .ok_or_else(|| "ASPE claim URI 无效".to_string())?;
    let profile_uri = AspeUri::parse(&claim.service_uri)?;
    if profile_uri.fingerprint != profile_id.to_ascii_uppercase() {
        return Err("ASPE claim 指纹无效".into());
    }
    let raw_profile = fetch_text(
        request_uri,
        Method::Get,
        "application/jwt, text/plain",
        None,
    )
    .await?;
    let profile = parse_and_verify(&raw_profile, profile_uri)?;
    Ok(profile
        .claims
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(&claim.proof_uri)))
}

async fn verify_http(
    claim: &Claim,
    service_provider: &ServiceProvider,
    request_uri: &str,
) -> Result<bool, String> {
    let accept = if service_provider.about.shortname == "mastodon" {
        "application/activity+json, application/ld+json, application/json"
    } else {
        "application/json, text/plain, text/html"
    };
    let body = fetch_text(request_uri, Method::Get, accept, None).await?;
    match service_provider.proof.response.format.as_str() {
        "json" => {
            let value: Value = serde_json::from_str(&body)
                .map_err(|error| format!("解析 proof JSON 失败: {error}"))?;
            Ok(search_target(
                &value,
                service_provider.proof.target.as_ref(),
                claim,
                0,
            ))
        }
        "plaintext" | "text" => Ok(contains_proof(&body, &claim.proof_uri)),
        format => Err(format!("暂不支持 {format} proof 格式")),
    }
}

async fn verify_graphql(
    claim: &Claim,
    service_provider: &ServiceProvider,
    request_uri: &str,
) -> Result<bool, String> {
    let query = service_provider
        .proof
        .request
        .graphql
        .as_ref()
        .ok_or_else(|| "GraphQL provider 缺少查询语句".to_string())?;
    let body = fetch_text(
        request_uri,
        Method::Post,
        "application/json",
        Some((&query.query, "application/json")),
    )
    .await?;
    let value: Value = serde_json::from_str(&body)
        .map_err(|error| format!("解析 GraphQL proof JSON 失败: {error}"))?;
    Ok(search_target(
        &value,
        service_provider.proof.target.as_ref(),
        claim,
        0,
    ))
}

async fn verify_matrix(
    claim: &Claim,
    service_provider: &ServiceProvider,
    request_uri: &str,
    env: &Env,
) -> Result<bool, String> {
    let access_token = env
        .secret("MATRIX_ACCESS_TOKEN")
        .map(|value| value.to_string())
        .or_else(|_| {
            env.var("MATRIX_ACCESS_TOKEN")
                .map(|value| value.to_string())
        })
        .map_err(|_| "MATRIX_ACCESS_TOKEN 未配置".to_string())?;
    let body = fetch_text_with_bearer(
        request_uri,
        Method::Get,
        "application/json",
        None,
        Some(&access_token),
    )
    .await?;
    let value: Value =
        serde_json::from_str(&body).map_err(|error| format!("解析 Matrix event 失败: {error}"))?;
    let expected_sender = claim
        .service_uri
        .strip_prefix("matrix:u/")
        .and_then(|value| value.split('?').next())
        .map(|value| format!("@{value}"))
        .ok_or_else(|| "Matrix claim URI 无效".to_string())?;
    if value.get("sender").and_then(Value::as_str) != Some(expected_sender.as_str())
        || value.get("type").and_then(Value::as_str) != Some("m.room.message")
        || value.pointer("/content/msgtype").and_then(Value::as_str) != Some("m.text")
    {
        return Ok(false);
    }
    Ok(search_target(
        &value,
        service_provider.proof.target.as_ref(),
        claim,
        0,
    ))
}

async fn verify_misskey(
    claim: &Claim,
    service_provider: &ServiceProvider,
    request_uri: &str,
) -> Result<bool, String> {
    let parsed =
        Url::parse(&claim.service_uri).map_err(|_| "Misskey claim URI 无效".to_string())?;
    let username = parsed
        .path()
        .trim_matches('/')
        .strip_prefix('@')
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "Misskey claim URI 缺少用户名".to_string())?;
    let request_body = serde_json::json!({ "username": username }).to_string();
    let body = fetch_text(
        request_uri,
        Method::Post,
        "application/json",
        Some((&request_body, "application/json")),
    )
    .await?;
    let value: Value = serde_json::from_str(&body)
        .map_err(|error| format!("解析 Misskey proof JSON 失败: {error}"))?;
    if value.get("username").and_then(Value::as_str) != Some(username) {
        return Ok(false);
    }
    Ok(search_target(
        &value,
        service_provider.proof.target.as_ref(),
        claim,
        0,
    ))
}

async fn verify_openpgp(claim: &Claim, request_uri: &str) -> Result<bool, String> {
    let fingerprint = claim
        .service_uri
        .strip_prefix("openpgp4fpr:")
        .ok_or_else(|| "OpenPGP claim URI 无效".to_string())?;
    let armored = fetch_text(
        request_uri,
        Method::Get,
        "application/pgp-keys, text/plain",
        None,
    )
    .await?;
    let (key, _) = SignedPublicKey::from_string(&armored)
        .map_err(|error| format!("解析 OpenPGP 公钥失败: {error}"))?;
    if !format!("{:X}", key.fingerprint()).eq_ignore_ascii_case(fingerprint) {
        return Ok(false);
    }

    for user in &key.details.users {
        let latest_valid = user
            .signatures
            .iter()
            .filter(|signature| {
                signature
                    .verify_certification(&key.primary_key, Tag::UserId, &user.id)
                    .is_ok()
            })
            .max_by_key(|signature| signature.created());
        let Some(signature) = latest_valid else {
            continue;
        };
        if signature.notations().iter().any(|notation| {
            notation.readable && notation.name.as_ref() == b"proof@ariadne.id" && {
                let value = String::from_utf8_lossy(notation.value.as_ref());
                contains_proof(&value, &claim.proof_uri)
            }
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn verify_dns(claim: &Claim) -> Result<bool, String> {
    let parsed = Url::parse(&claim.service_uri).map_err(|_| "DNS claim URI 无效".to_string())?;
    if parsed.scheme() != "dns"
        || parsed
            .query_pairs()
            .find(|(key, _)| key == "type")
            .map(|(_, value)| !value.eq_ignore_ascii_case("txt"))
            .unwrap_or(false)
    {
        return Ok(false);
    }
    let name = parsed.path().trim_start_matches('/');
    if name.is_empty() {
        return Ok(false);
    }
    let endpoint = format!(
        "https://cloudflare-dns.com/dns-query?name={}&type=TXT",
        encode(name)
    );
    let body = fetch_text(&endpoint, Method::Get, "application/dns-json", None).await?;
    let response: DnsResponse =
        serde_json::from_str(&body).map_err(|error| format!("解析 DNS JSON 失败: {error}"))?;
    Ok(response
        .answer
        .iter()
        .map(|answer| decode_dns_data(&answer.data))
        .any(|record| contains_proof(&record, &claim.proof_uri)))
}

fn decode_dns_data(data: &str) -> String {
    serde_json::from_str::<String>(data).unwrap_or_else(|_| data.to_string())
}

#[derive(Debug, Deserialize)]
struct DnsResponse {
    #[serde(default, rename = "Answer")]
    answer: Vec<DnsAnswer>,
}

#[derive(Debug, Deserialize)]
struct DnsAnswer {
    #[serde(rename = "data")]
    data: String,
}

fn search_target(
    value: &Value,
    target: Option<&SPProofTarget>,
    claim: &Claim,
    depth: usize,
) -> bool {
    let Some(target) = target else {
        return contains_value(value, &claim.proof_uri);
    };
    if depth == target.path.len() {
        return contains_value(value, &claim.proof_uri);
    }
    match value {
        Value::Array(items) => items
            .iter()
            .any(|item| search_target(item, Some(target), claim, depth)),
        Value::Object(object) => object
            .get(&target.path[depth])
            .map(|item| search_target(item, Some(target), claim, depth + 1))
            .unwrap_or(false),
        _ => false,
    }
}

fn contains_value(value: &Value, proof: &str) -> bool {
    match value {
        Value::String(value) => contains_proof(value, proof),
        Value::Array(items) => items.iter().any(|item| contains_value(item, proof)),
        Value::Object(object) => object.values().any(|item| contains_value(item, proof)),
        _ => false,
    }
}

fn contains_proof(value: &str, proof: &str) -> bool {
    let normalized = decode_proof_entities(value);
    let proof = proof.to_ascii_lowercase();
    if normalized.to_ascii_lowercase().contains(&proof) {
        return true;
    }
    for captures in ARGON2_HASH
        .captures_iter(&normalized)
        .take(MAX_HASH_CANDIDATES)
    {
        let memory = captures[1].parse::<u32>().unwrap_or(u32::MAX);
        let iterations = captures[2].parse::<u32>().unwrap_or(u32::MAX);
        let parallelism = captures[3].parse::<u32>().unwrap_or(u32::MAX);
        if memory <= 65_536
            && iterations <= 1_024
            && parallelism <= 16
            && argon2::verify_encoded(&captures[0], proof.as_bytes()).unwrap_or(false)
        {
            return true;
        }
    }
    BCRYPT_HASH
        .captures_iter(&normalized)
        .take(MAX_HASH_CANDIDATES)
        .any(|captures| {
            captures[1].parse::<u32>().unwrap_or(u32::MAX) <= 16
                && bcrypt::verify(proof.as_bytes(), &captures[0]).unwrap_or(false)
        })
}

fn decode_proof_entities(value: &str) -> String {
    value
        .replace("&#036;", "$")
        .replace("&#36;", "$")
        .replace("&dollar;", "$")
        .replace("&amp;", "&")
}

pub(crate) async fn fetch_text(
    request_uri: &str,
    method: Method,
    accept: &str,
    body: Option<(&str, &str)>,
) -> Result<String, String> {
    fetch_text_with_bearer(request_uri, method, accept, body, None).await
}

async fn fetch_text_with_bearer(
    request_uri: &str,
    method: Method,
    accept: &str,
    body: Option<(&str, &str)>,
    bearer: Option<&str>,
) -> Result<String, String> {
    let parsed = validate_outbound_url(request_uri)?;
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_redirect(RequestRedirect::Manual);
    init.headers
        .set("accept", accept)
        .map_err(|error| error.to_string())?;
    init.headers
        .set(
            "user-agent",
            concat!("keyoxide-worker/", env!("CARGO_PKG_VERSION")),
        )
        .map_err(|error| error.to_string())?;
    if let Some(token) = bearer {
        init.headers
            .set("authorization", &format!("Bearer {token}"))
            .map_err(|error| error.to_string())?;
    }
    if let Some((body, content_type)) = body {
        init.with_body(Some(JsValue::from_str(body)));
        init.headers
            .set("content-type", content_type)
            .map_err(|error| error.to_string())?;
    }

    let request =
        Request::new_with_init(parsed.as_str(), &init).map_err(|error| error.to_string())?;
    let mut response = Fetch::Request(request)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if response.status_code() != 200 {
        return Err(format!("远端服务器返回 HTTP {}", response.status_code()));
    }
    let bytes = response.bytes().await.map_err(|error| error.to_string())?;
    if bytes.len() > MAX_REMOTE_BODY {
        return Err("远端 proof 超过 2 MiB 大小限制".into());
    }
    String::from_utf8(bytes).map_err(|_| "远端 proof 不是有效的 UTF-8 文本".into())
}

#[cfg(test)]
mod tests {
    use super::make_claim_views;

    #[test]
    fn adapts_claims_using_doip_service_provider_configs() {
        let views = make_claim_views(
            "aspe:example.org:ABCDEFGHIJKLMNOPQRSTUVWX23",
            &["dns:example.org?type=TXT".to_string()],
        );
        assert_eq!(views.len(), 1);
        assert!(views[0].matched());
        assert_eq!(views[0].provider_id, "dns");
        assert_eq!(views[0].profile_link, "https://example.org");
    }

    #[test]
    fn prioritizes_specific_service_providers() {
        let views = make_claim_views(
            "aspe:example.org:ABCDEFGHIJKLMNOPQRSTUVWX23",
            &[
                "https://codeberg.org/alice/proof".to_string(),
                "https://gist.github.com/alice/0123456789abcdef".to_string(),
                "https://t.me/alice?proof=alice_keyoxide_proof".to_string(),
            ],
        );
        assert_eq!(
            views
                .iter()
                .map(|view| view.provider_id.as_str())
                .collect::<Vec<_>>(),
            ["forgejo", "github_gist", "telegram"]
        );
    }

    #[test]
    fn verifies_hashed_proofs() {
        const PROOF: &str = "openpgp4fpr:EB85BB5FA33A75E15E944E63F231550C4F47E38E";
        const ARGON2: &str =
            "$argon2id$v=19$m=64,t=512,p=2$pmQ2AWK09WBALqpQVFYXrg$sGPPklVhMAGsVwSUejqF1Q";
        const BCRYPT: &str = "$2a$11$nkO0.UIy7U/.JonOTDWVpe17xV2xdnpos1lMm.i.GiDtf8uD3hDK2";
        assert!(super::contains_proof(ARGON2, PROOF));
        assert!(super::contains_proof(BCRYPT, PROOF));
        assert!(!super::contains_proof(ARGON2, "openpgp4fpr:invalid"));
    }
}
