use crate::{aspe::AspeProfile, verify::ClaimView};
use std::fmt::Write;
use urlencoding::encode;

pub(crate) struct ProfileEntry {
    pub(crate) profile: AspeProfile,
    pub(crate) claims: Vec<ClaimView>,
}

pub(crate) fn home(query: &str) -> String {
    let mut html = String::new();
    write!(&mut html, r#"<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="使用 Ariadne Signature Profile 验证在线身份">
<title>Keyoxide · ASPE 身份验证</title><link rel="stylesheet" href="/static/app.css">
<script src="https://unpkg.com/htmx.org@2.0.4"></script></head><body>
<header class="site-header"><div class="container header-inner">
<a class="brand" href="/" aria-label="Keyoxide 首页"><span class="brand-mark">K</span> Keyoxide</a>
<span class="header-note">ASPE identity verification</span></div></header>
<main class="container home"><section class="hero">
<p class="eyebrow">ARIADNE SIGNATURE PROFILE</p><h1>验证一个在线身份</h1>
<p class="lead">输入 ASPE URI，获取经过签名验证的 profile，并检查它声明的在线身份。</p>
<form class="search-card" action="/profile" method="get"><label for="profile-uri">ASPE profile URI</label>
<div class="search-row"><input id="profile-uri" name="uri" type="text" value="{}" placeholder="aspe:example.org:ABCDEFGHIJKLMNOPQRSTUVWXYZ23" autocomplete="off" spellcheck="false" required><button type="submit">验证 profile</button></div>
<p class="hint">格式：<code>aspe:域名:26 位 Base32 指纹</code></p></form></section>
<section class="info-grid"><article class="info-card"><span class="card-icon">✓</span><div><h2>签名优先</h2><p>服务端先验证 JWS 签名、公钥指纹和 profile 内容，再展示结果。</p></div></article>
<article class="info-card"><span class="card-icon">↗</span><div><h2>渐进增强</h2><p>页面使用 htmx 异步验证 claim；即使没有脚本，也能阅读 profile 基本信息。</p></div></article></section></main>
<footer class="site-footer"><div class="container">ASPE v0 · Powered by Ariadne Identity</div></footer></body></html>"#, esc(query))
        .expect("write to String cannot fail");
    html
}

pub(crate) fn error(message: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>无法验证 · Keyoxide</title><link rel="stylesheet" href="/static/app.css"></head><body>
<header class="site-header"><div class="container header-inner"><a class="brand" href="/"><span class="brand-mark">K</span> Keyoxide</a></div></header>
<main class="container narrow"><section class="error-card"><div class="status-symbol status-failure">!</div>
<p class="eyebrow">VERIFICATION ERROR</p><h1>无法验证这个 profile</h1><p>{}</p><a class="button secondary" href="/">返回首页</a></section></main>
<footer class="site-footer"><div class="container">ASPE v0 · Powered by Ariadne Identity</div></footer></body></html>"#,
        esc(message)
    )
}

pub(crate) fn profile(entry: &ProfileEntry) -> String {
    let profile = &entry.profile;
    let mut html = String::new();
    write!(&mut html, r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="{} 的 ASPE identity profile"><title>{} · Keyoxide</title>
<link rel="stylesheet" href="/static/app.css"><script src="https://unpkg.com/htmx.org@2.0.4"></script></head>
<body style="--profile-color: {}"><header class="site-header"><div class="container header-inner">
<a class="brand" href="/" aria-label="Keyoxide 首页"><span class="brand-mark">K</span> Keyoxide</a><a class="header-link" href="/">验证另一个 profile</a>
</div></header><main class="container profile-page"><section class="profile-hero"><div class="avatar-wrap">"#,
        esc(&profile.name),
        esc(&profile.name),
        esc(&profile.color),
    )
    .expect("write to String cannot fail");

    if profile.avatar_url.is_empty() {
        let initial = profile.name.chars().next().unwrap_or('?');
        write!(
            &mut html,
            r#"<div class="avatar avatar-placeholder" aria-hidden="true">{}</div>"#,
            esc(&initial.to_string())
        )
        .expect("write to String cannot fail");
    } else {
        write!(
            &mut html,
            r#"<img class="avatar" src="{}" alt="{} 的头像">"#,
            esc(&profile.avatar_url),
            esc(&profile.name)
        )
        .expect("write to String cannot fail");
    }

    write!(&mut html, r#"</div><div class="profile-heading"><p class="eyebrow">VERIFIED ASPE PROFILE</p><h1>{}</h1>"#, esc(&profile.name))
        .expect("write to String cannot fail");
    if !profile.description.is_empty() {
        write!(
            &mut html,
            r#"<p class="description">{}</p>"#,
            esc(&profile.description)
        )
        .expect("write to String cannot fail");
    }
    if !profile.email.is_empty() {
        write!(&mut html, r#"<p class="email">{}</p>"#, esc(&profile.email))
            .expect("write to String cannot fail");
    }
    let profile_uri = profile.uri.canonical();
    write!(
        &mut html,
        r#"<a class="profile-uri" href="/profile?uri={}"><code>{}</code></a></div>
<div class="signature-badge"><span>✓</span><strong>签名有效</strong><small>{}</small></div></section>
<section class="claims-section"><div class="section-heading"><div><p class="eyebrow">IDENTITY CLAIMS</p><h2>身份声明</h2></div><span class="count">{} 条</span></div><div class="claims-list">"#,
        esc(&encode(&profile_uri)),
        esc(&profile_uri),
        esc(&profile.key.algorithm),
        entry.claims.len()
    )
    .expect("write to String cannot fail");

    for claim in &entry.claims {
        let status_class = if claim.matched() {
            "claim-matched"
        } else {
            "claim-unsupported"
        };
        let verify_url = format!(
            "/claims/verify?uri={}&index={}",
            encode(&profile_uri),
            claim.index
        );
        write!(
            &mut html,
            r#"<details class="claim-card {}" id="claim-{}"><summary class="claim-summary"><div class="claim-icon">"#,
            status_class,
            claim.index
        )
        .expect("write to String cannot fail");
        if claim.matched() {
            if !claim.provider_icon_url.is_empty() {
                write!(
                    &mut html,
                    r#"<img class="provider-icon" src="{}" data-fallback-url="{}" alt="" aria-hidden="true" loading="lazy" onerror="if (this.dataset.fallbackUrl) {{ const fallback = this.dataset.fallbackUrl; this.dataset.fallbackUrl = ''; this.src = fallback; }} else {{ this.hidden = true; this.nextElementSibling.hidden = false; }}"><span class="claim-icon-fallback" hidden>↗</span>"#,
                    esc(&claim.provider_icon_url),
                    esc(&claim.provider_favicon_url)
                )
                .expect("write to String cannot fail");
            } else if !claim.provider_favicon_url.is_empty() {
                write!(
                    &mut html,
                    r#"<img class="provider-icon" src="{}" alt="" aria-hidden="true" loading="lazy" onerror="this.hidden=true;this.nextElementSibling.hidden=false;"><span class="claim-icon-fallback" hidden>↗</span>"#,
                    esc(&claim.provider_favicon_url)
                )
                .expect("write to String cannot fail");
            } else {
                html.push_str(r#"<span class="claim-icon-fallback">↗</span>"#);
            }
        } else {
            html.push_str(r#"<span class="claim-icon-fallback">?</span>"#);
        }
        write!(&mut html, r#"</div><div class="claim-main">"#)
            .expect("write to String cannot fail");
        if claim.matched() {
            write!(
                &mut html,
                r#"<h3>{}</h3><span class="provider">{}</span>"#,
                esc(&claim.provider_name),
                esc(&claim.provider_id)
            )
            .expect("write to String cannot fail");
        } else {
            html.push_str(r#"<h3>未识别的 claim</h3><span class="provider">暂不支持</span>"#);
        }
        write!(
            &mut html,
            r#"<span class="claim-uri">{}</span></div><div id="claim-status-{}" class="claim-status status-pending"><span class="spinner"></span><span>验证中</span></div></summary><div class="claim-details" hx-get="{}" hx-trigger="load" hx-swap="innerHTML"><p class="loading-text">正在获取 proof 并验证…</p><noscript><p class="loading-text">启用 JavaScript 后可加载验证结果。</p></noscript></div></details>"#,
            esc(&claim.uri),
            claim.index,
            esc(&verify_url)
        )
        .expect("write to String cannot fail");
    }

    write!(
        &mut html,
        r#"</div></section><section class="key-section"><div class="section-heading"><div><p class="eyebrow">PUBLIC KEY</p><h2>签名公钥</h2></div></div><dl class="key-details"><div><dt>算法</dt><dd>{}</dd></div><div><dt>曲线</dt><dd>{}</dd></div><div><dt>指纹</dt><dd><code>{}</code></dd></div></dl></section></main><footer class="site-footer"><div class="container">ASPE v0 · Powered by Ariadne Identity</div></footer></body></html>"#,
        esc(&profile.key.algorithm),
        esc(&profile.key.curve),
        esc(&profile.key.fingerprint)
    )
    .expect("write to String cannot fail");
    html
}

pub(crate) fn claim_result(
    claim: &ClaimView,
    verified: bool,
    verification_error: Option<&str>,
) -> String {
    let status = if verified {
        r#"<span class="status-check">✓</span><span>已验证</span>"#
    } else {
        r#"<span class="status-cross">×</span><span>验证失败</span>"#
    };
    let result_icon = if verified { "✓" } else { "×" };
    let result_title = if verified {
        "claim 已通过验证"
    } else {
        "claim 未通过验证"
    };
    let result_class = if verified {
        "result-success"
    } else {
        "result-failure"
    };
    let mut html = format!(
        r#"<div id="claim-status-{}" class="claim-status {}" hx-swap-oob="true">{}</div><div class="claim-result {}"><div class="result-line"><span class="result-icon">{}</span><strong>{}</strong></div>"#,
        claim.index,
        if verified {
            "status-success"
        } else {
            "status-failure"
        },
        status,
        result_class,
        result_icon,
        result_title
    );
    if claim.matched() {
        html.push_str(r#"<div class="result-links">"#);
        if !claim.profile_link.is_empty() {
            write!(
                &mut html,
                r#"<a href="{}" target="_blank" rel="noopener">查看 profile ↗</a>"#,
                esc(&claim.profile_link)
            )
            .expect("write to String cannot fail");
        }
        if !claim.proof_link.is_empty() {
            write!(
                &mut html,
                r#"<a href="{}" target="_blank" rel="noopener">查看 proof ↗</a>"#,
                esc(&claim.proof_link)
            )
            .expect("write to String cannot fail");
        }
        html.push_str("</div>");
    }
    if let Some(error) = verification_error {
        write!(&mut html, r#"<p class="result-error">{}</p>"#, esc(error))
            .expect("write to String cannot fail");
    }
    html.push_str("</div>");
    html
}

fn esc(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
