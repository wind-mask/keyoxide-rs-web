mod aspe;
mod html;
mod verify;

use aspe::{parse_and_verify, AspeUri};
use html::ProfileEntry;
use urlencoding::decode;
use worker::{event, Headers, Method, Request, Response, Result};

const APP_CSS: &str = include_str!("../static/app.css");

#[event(fetch)]
pub async fn main(req: Request, env: worker::Env, _ctx: worker::Context) -> Result<Response> {
    if !matches!(req.method(), Method::Get) {
        return html_response("方法不允许", 405, false);
    }

    let path = req.path();
    if path == "/static/app.css" {
        return text_response(APP_CSS, "text/css; charset=utf-8", 200, true);
    }
    if path == "/" {
        return html_response(&html::home(""), 200, true);
    }
    if path == "/profile" {
        let url = req.url()?;
        let raw_uri = url
            .query_pairs()
            .find(|(key, _)| key == "uri")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
        if raw_uri.trim().is_empty() {
            return html_response(&html::home(""), 400, false);
        }
        return profile_response(&raw_uri).await;
    }
    if path == "/claims/verify" {
        let url = req.url()?;
        let raw_uri = url
            .query_pairs()
            .find(|(key, _)| key == "uri")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
        let index = url
            .query_pairs()
            .find(|(key, _)| key == "index")
            .and_then(|(_, value)| value.parse::<usize>().ok());
        return claim_response(&raw_uri, index, &env).await;
    }

    let decoded = decode(path.trim_start_matches('/'))
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if decoded.to_ascii_lowercase().starts_with("aspe:") {
        return profile_response(&decoded).await;
    }
    html_response("Not Found", 404, false)
}

async fn profile_response(raw_uri: &str) -> Result<Response> {
    let uri = match AspeUri::parse(raw_uri) {
        Ok(uri) => uri,
        Err(error) => return html_response(&html::error(&error), 400, false),
    };
    let profile = match fetch_profile(&uri).await {
        Ok(profile) => profile,
        Err(error) => return html_response(&html::error(&error), 502, false),
    };
    let canonical_uri = profile.uri.canonical();
    let mut claims = verify::make_claim_views(&canonical_uri, &profile.claims);
    verify::refine_claim_views(&mut claims).await;
    let entry = ProfileEntry { claims, profile };
    html_response(&html::profile(&entry), 200, true)
}

async fn claim_response(
    raw_uri: &str,
    index: Option<usize>,
    env: &worker::Env,
) -> Result<Response> {
    let index = match index {
        Some(index) if !raw_uri.trim().is_empty() => index,
        _ => {
            return html_response(
                &html::error("验证请求缺少有效的 profile URI 或 claim 索引"),
                400,
                false,
            )
        }
    };
    let uri = match AspeUri::parse(raw_uri) {
        Ok(uri) => uri,
        Err(error) => return html_response(&html::error(&error), 400, false),
    };
    let profile = match fetch_profile(&uri).await {
        Ok(profile) => profile,
        Err(error) => return html_response(&html::error(&error), 502, false),
    };
    let canonical_uri = profile.uri.canonical();
    let mut claims = verify::make_claim_views(&canonical_uri, &profile.claims);
    verify::refine_claim_views(&mut claims).await;
    let entry = ProfileEntry { claims, profile };
    let claim = match entry.claims.get(index) {
        Some(claim) => claim,
        None => return html_response(&html::error("claim 索引超出范围"), 400, false),
    };
    if !claim.matched() {
        return html_response(
            &html::claim_result(claim, false, Some("没有找到可用的服务提供商")),
            200,
            false,
        );
    }
    match verify::verify_claim(claim, env).await {
        Ok(verified) => html_response(&html::claim_result(claim, verified, None), 200, false),
        Err(error) => html_response(&html::claim_result(claim, false, Some(&error)), 200, false),
    }
}

async fn fetch_profile(uri: &AspeUri) -> std::result::Result<aspe::AspeProfile, String> {
    let body = verify::fetch_text(
        &uri.endpoint(),
        Method::Get,
        "application/asp+jwt, text/plain;q=0.9",
        None,
    )
    .await?;
    parse_and_verify(&body, uri.clone())
}

fn html_response(body: &str, status: u16, cacheable: bool) -> Result<Response> {
    text_response(body, "text/html; charset=utf-8", status, cacheable)
}

fn text_response(body: &str, content_type: &str, status: u16, cacheable: bool) -> Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", content_type)?;
    headers.set(
        "cache-control",
        if cacheable {
            "public, max-age=300"
        } else {
            "no-store"
        },
    )?;
    Ok(Response::builder()
        .with_status(status)
        .with_headers(headers)
        .fixed(body.as_bytes().to_vec()))
}
