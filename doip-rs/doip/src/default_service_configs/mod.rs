use crate::error::DoipError;

pub struct DefaultServiceConfigs;

impl DefaultServiceConfigs {
    pub fn names(&self) -> &'static [&'static str] {
        &[
            #[cfg(feature = "aspe")]
            "aspe",
            #[cfg(feature = "discourse")]
            "discourse",
            #[cfg(feature = "dns")]
            "dns",
            #[cfg(feature = "forem")]
            "forem",
            #[cfg(feature = "forgejo")]
            "forgejo",
            #[cfg(feature = "gitea")]
            "gitea",
            #[cfg(feature = "github_gist")]
            "github_gist",
            #[cfg(feature = "github_social")]
            "github_social",
            #[cfg(feature = "gitlab")]
            "gitlab",
            #[cfg(feature = "hackernews")]
            "hackernews",
            #[cfg(feature = "liberapay")]
            "liberapay",
            #[cfg(feature = "lichess")]
            "lichess",
            #[cfg(feature = "lobsters")]
            "lobsters",
            #[cfg(feature = "mastodon")]
            "mastodon",
            #[cfg(feature = "misskey")]
            "misskey",
            #[cfg(feature = "matrix")]
            "matrix",
            #[cfg(feature = "opencollective")]
            "opencollective",
            #[cfg(feature = "openpgp")]
            "openpgp",
            #[cfg(feature = "orcid")]
            "orcid",
            #[cfg(feature = "owncast")]
            "owncast",
            #[cfg(feature = "pleroma")]
            "pleroma",
            #[cfg(feature = "reddit")]
            "reddit",
            #[cfg(feature = "sourcehut")]
            "sourcehut",
            #[cfg(feature = "telegram")]
            "telegram",
            #[cfg(feature = "twitter")]
            "twitter",
        ]
    }

    pub fn get_config(&self, name: &str) -> Result<&'static str, DoipError> {
        match name {
            #[cfg(feature = "aspe")]
            "aspe" => Ok(include_str!("aspe.toml")),
            #[cfg(feature = "discourse")]
            "discourse" => Ok(include_str!("discourse.toml")),
            #[cfg(feature = "dns")]
            "dns" => Ok(include_str!("dns.toml")),
            #[cfg(feature = "forem")]
            "forem" => Ok(include_str!("forem.toml")),
            #[cfg(feature = "forgejo")]
            "forgejo" => Ok(include_str!("forgejo.toml")),
            #[cfg(feature = "gitea")]
            "gitea" => Ok(include_str!("gitea.toml")),
            #[cfg(feature = "github_gist")]
            "github_gist" => Ok(include_str!("github_gist.toml")),
            #[cfg(feature = "github_social")]
            "github_social" => Ok(include_str!("github_social.toml")),
            #[cfg(feature = "gitlab")]
            "gitlab" => Ok(include_str!("gitlab.toml")),
            #[cfg(feature = "hackernews")]
            "hackernews" => Ok(include_str!("hackernews.toml")),
            #[cfg(feature = "liberapay")]
            "liberapay" => Ok(include_str!("liberapay.toml")),
            #[cfg(feature = "lichess")]
            "lichess" => Ok(include_str!("lichess.toml")),
            #[cfg(feature = "lobsters")]
            "lobsters" => Ok(include_str!("lobsters.toml")),
            #[cfg(feature = "mastodon")]
            "mastodon" => Ok(include_str!("mastodon.toml")),
            #[cfg(feature = "misskey")]
            "misskey" => Ok(include_str!("misskey.toml")),
            #[cfg(feature = "matrix")]
            "matrix" => Ok(include_str!("matrix.toml")),
            #[cfg(feature = "opencollective")]
            "opencollective" => Ok(include_str!("opencollective.toml")),
            #[cfg(feature = "openpgp")]
            "openpgp" => Ok(include_str!("openpgp.toml")),
            #[cfg(feature = "orcid")]
            "orcid" => Ok(include_str!("orcid.toml")),
            #[cfg(feature = "owncast")]
            "owncast" => Ok(include_str!("owncast.toml")),
            #[cfg(feature = "pleroma")]
            "pleroma" => Ok(include_str!("pleroma.toml")),
            #[cfg(feature = "reddit")]
            "reddit" => Ok(include_str!("reddit.toml")),
            #[cfg(feature = "sourcehut")]
            "sourcehut" => Ok(include_str!("sourcehut.toml")),
            #[cfg(feature = "telegram")]
            "telegram" => Ok(include_str!("telegram.toml")),
            #[cfg(feature = "twitter")]
            "twitter" => Ok(include_str!("twitter.toml")),
            _ => Err(DoipError::NoMatchedServiceProviders),
        }
    }
}

pub static DEFAULT_CONFIG: DefaultServiceConfigs = DefaultServiceConfigs;
