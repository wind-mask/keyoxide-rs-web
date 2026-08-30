use crate::{claim::Claim, default_service_configs::DEFAULT_CONFIG, error::DoipError};
use regex::Regex;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
pub struct ServiceProviderIndex {
    pub service_providers: Vec<ServiceProviderIndexItem>,
}

#[derive(Debug, Deserialize)]
pub struct ServiceProviderIndexItem {
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServiceProvider {
    pub about: SPAbout,
    pub profile: SPProfile,
    pub claim: SPClaim,
    pub proof: SPProof,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SPAbout {
    pub name: String,
    pub shortname: String,
    pub homepage: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SPProfile {
    pub display: Option<String>,
    pub uri: Option<String>,
    pub qr: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SPClaim {
    pub uri_is_ambiguous: bool,
    pub uri: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SPProof {
    pub request: SPProofRequest,
    pub response: SPProofResponse,
    pub target: Option<SPProofTarget>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SPProofRequest {
    pub uri: Option<String>,
    pub protocol: String,
    pub access_restrictions: Option<String>,
    pub graphql: Option<SPProofRequestGraphQL>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SPProofRequestGraphQL {
    pub query: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SPProofResponse {
    pub format: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SPProofTarget {
    pub relation: String,
    pub path: Vec<String>,
}

impl ServiceProvider {
    pub fn load(name: &str) -> Result<Self, DoipError> {
        Self::load_from_str(DEFAULT_CONFIG.get_config(name)?)
    }

    /// Load a service provider from a TOML-formatted string.
    pub fn load_from_str(config_str: &str) -> Result<Self, DoipError> {
        toml::from_str(config_str).map_err(|_| DoipError::FailedToLoadServiceProviderConfigs)
    }

    pub fn test(&self, claim: &Claim) -> bool {
        Regex::new(&self.claim.uri)
            .map(|regex| regex.is_match(&claim.service_uri))
            .unwrap_or(false)
    }

    pub fn adapt_to_claim(&self, claim: &Claim) -> Result<ServiceProvider, DoipError> {
        let mut service_provider = ServiceProvider::load(&self.about.shortname)?;
        let regex =
            Regex::new(&self.claim.uri).map_err(|_| DoipError::FailedToAdaptServiceProvider)?;
        let captures = regex
            .captures(&claim.service_uri)
            .ok_or(DoipError::FailedToAdaptServiceProvider)?;

        let full = captures
            .get(0)
            .ok_or(DoipError::FailedToAdaptServiceProvider)?
            .as_str()
            .to_string();
        let parts = captures
            .iter()
            .skip(1)
            .filter_map(|capture| {
                capture.map(|value| upon::Value::String(value.as_str().to_string()))
            })
            .collect::<Vec<_>>();

        let mut claim_uri = BTreeMap::new();
        claim_uri.insert("full".to_string(), upon::Value::String(full));
        claim_uri.insert("parts".to_string(), upon::Value::List(parts));
        let mut variables = BTreeMap::new();
        variables.insert("claim_uri".to_string(), upon::Value::Map(claim_uri));
        let context = upon::Value::Map(variables);

        let mut engine = upon::Engine::new();
        engine.add_filter("lower", str::to_lowercase);
        engine.add_filter("upper", str::to_uppercase);
        engine.add_filter("url_encode", |value: String| {
            urlencoding::encode(&value).to_string()
        });
        engine.add_filter(
            "default",
            |value: String, default: String| {
                if value.is_empty() {
                    default
                } else {
                    value
                }
            },
        );

        service_provider.profile.display = render_optional(
            &engine,
            &context,
            service_provider.profile.display.as_deref(),
        )?;
        service_provider.profile.uri =
            render_optional(&engine, &context, service_provider.profile.uri.as_deref())?;
        service_provider.proof.request.uri = render_optional(
            &engine,
            &context,
            service_provider.proof.request.uri.as_deref(),
        )?;
        if let Some(graphql) = service_provider.proof.request.graphql.as_mut() {
            graphql.query = render(&engine, &context, &graphql.query)?;
        }

        Ok(service_provider)
    }
}

fn render_optional(
    engine: &upon::Engine,
    context: &upon::Value,
    value: Option<&str>,
) -> Result<Option<String>, DoipError> {
    value
        .map(|value| render(engine, context, value))
        .transpose()
}

fn render(engine: &upon::Engine, context: &upon::Value, value: &str) -> Result<String, DoipError> {
    let template = engine
        .compile(value)
        .map_err(|_| DoipError::FailedToAdaptServiceProvider)?;
    template
        .render(context)
        .map_err(|_| DoipError::FailedToAdaptServiceProvider)
}

/// Get all known service providers enabled for this build.
pub fn get_all() -> Result<Vec<ServiceProvider>, DoipError> {
    DEFAULT_CONFIG
        .names()
        .iter()
        .map(|name| ServiceProvider::load(name))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::get_all;

    #[test]
    fn load_all_known_service_providers() {
        let all_service_providers = get_all();
        assert!(all_service_providers.is_ok());
        assert!(!all_service_providers.unwrap_or_default().is_empty());
    }
}
