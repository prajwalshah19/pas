//! Configuration from environment variables. Startup fails if anything required is missing.

use base64::Engine;
use std::env;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendKind {
    /// The admin's private GitHub repo, through the PAS GitHub App.
    GitHub,
    /// An in-memory repo, for local development and tests. Data is lost on restart.
    Memory,
}

#[derive(Clone)]
pub struct GitHubConfig {
    pub app_id: String,
    pub app_slug: String,
    pub private_key_pem: String,
    pub client_id: String,
    pub client_secret: String,
    pub webhook_secret: String,
    pub api_url: String,
    pub web_url: String,
    pub template_repo: String,
}

#[derive(Clone)]
pub struct Config {
    pub base_url: String,
    pub bind: String,
    pub db_url: String,
    pub secret_key: [u8; 32],
    pub backend: BackendKind,
    pub github: Option<GitHubConfig>,
    pub writes_per_hour: i64,
    /// Enables `/auth/dev`, an admin sign-in without GitHub. Only allowed with the memory backend.
    pub dev_login: bool,
}

impl Config {
    pub fn secure_cookies(&self) -> bool {
        self.base_url.starts_with("https://")
    }

    /// Host part of the base URL, used for agents' commit emails.
    pub fn host(&self) -> String {
        self.base_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split(['/', ':'])
            .next()
            .unwrap_or("localhost")
            .to_owned()
    }

    pub fn from_env() -> Result<Self, String> {
        let get = |k: &str| env::var(k).ok().filter(|v| !v.is_empty());
        let need = |k: &str| get(k).ok_or_else(|| format!("{k} must be set"));

        let backend = match get("PAS_BACKEND").as_deref().unwrap_or("github") {
            "github" => BackendKind::GitHub,
            "memory" => BackendKind::Memory,
            other => {
                return Err(format!(
                    "PAS_BACKEND must be 'github' or 'memory', got '{other}'"
                ));
            }
        };

        let key_b64 = need("PAS_SECRET_KEY")?;
        let key = base64::engine::general_purpose::STANDARD
            .decode(key_b64.trim())
            .map_err(|_| "PAS_SECRET_KEY must be base64".to_string())?;
        let secret_key: [u8; 32] = key
            .try_into()
            .map_err(|_| "PAS_SECRET_KEY must decode to 32 bytes".to_string())?;

        let github = if backend == BackendKind::GitHub {
            let private_key_pem = match get("GITHUB_APP_PRIVATE_KEY_FILE") {
                Some(path) => std::fs::read_to_string(&path)
                    .map_err(|e| format!("reading GITHUB_APP_PRIVATE_KEY_FILE {path}: {e}"))?,
                None => need("GITHUB_APP_PRIVATE_KEY")?.replace("\\n", "\n"),
            };
            Some(GitHubConfig {
                app_id: need("GITHUB_APP_ID")?,
                app_slug: need("GITHUB_APP_SLUG")?,
                private_key_pem,
                client_id: need("GITHUB_CLIENT_ID")?,
                client_secret: need("GITHUB_CLIENT_SECRET")?,
                webhook_secret: need("GITHUB_WEBHOOK_SECRET")?,
                api_url: get("GITHUB_API_URL").unwrap_or_else(|| "https://api.github.com".into()),
                web_url: get("GITHUB_WEB_URL").unwrap_or_else(|| "https://github.com".into()),
                template_repo: get("PAS_TEMPLATE_REPO")
                    .unwrap_or_else(|| "prajwalshah19/pas-memory-template".into()),
            })
        } else {
            None
        };

        let dev_login = get("PAS_DEV_LOGIN").as_deref() == Some("1");
        if dev_login && backend != BackendKind::Memory {
            return Err("PAS_DEV_LOGIN=1 is only allowed with PAS_BACKEND=memory".into());
        }

        let db_path = get("PAS_DB_PATH").unwrap_or_else(|| "pas.db".into());
        Ok(Config {
            base_url: need("PAS_BASE_URL")?.trim_end_matches('/').to_owned(),
            bind: get("PAS_BIND").unwrap_or_else(|| "0.0.0.0:8080".into()),
            db_url: format!("sqlite://{db_path}?mode=rwc"),
            secret_key,
            backend,
            github,
            writes_per_hour: get("PAS_WRITES_PER_HOUR")
                .map(|v| {
                    v.parse()
                        .map_err(|_| "PAS_WRITES_PER_HOUR must be a number".to_string())
                })
                .transpose()?
                .unwrap_or(60),
            dev_login,
        })
    }
}
