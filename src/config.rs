//! Configuration from environment variables (and files they point to). Startup fails if
//! anything required is missing. Secrets come only from the environment or from files:
//! nothing secret is ever accepted through a web form or written to logs.

use base64::Engine;
use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};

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
    /// Classic GitHub OAuth App (`scope=repo`) for true 1-click sign-in + auto-creating the
    /// user's private `pas-memory` repo. When set, sign-in uses this OAuth App while any
    /// existing GitHub App installation tokens continue to work alongside it.
    pub oauth_client_id: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub api_url: String,
    pub web_url: String,
    /// `owner/name` of a template repo for the "create repo" link. Empty: link to a new
    /// empty private repo instead; PAS seeds it from the embedded template on connect.
    pub template_repo: String,
}

impl GitHubConfig {
    pub fn is_oauth_one_click(&self) -> bool {
        self.oauth_client_id.is_some() && self.oauth_client_secret.is_some()
    }

    pub fn has_app(&self) -> bool {
        !self.app_id.is_empty() && !self.private_key_pem.is_empty()
    }
}

/// A GitHub App's credentials as saved by the first-run setup (the fields of GitHub's
/// manifest conversion response that PAS needs).
#[derive(Clone, Serialize, Deserialize)]
pub struct AppCredentials {
    pub id: i64,
    pub slug: String,
    pub pem: String,
    pub client_id: String,
    pub client_secret: String,
    pub webhook_secret: String,
}

/// Who may sign in as an admin (and so create an org on this instance).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Allowed {
    /// `PAS_ALLOWED_USERS` unset: any GitHub user. Fine for a shared instance; a personal
    /// instance should set the list.
    Anyone,
    /// `PAS_ALLOWED_USERS=*`: explicitly open.
    Open,
    /// Lowercased GitHub logins.
    Users(Vec<String>),
}

impl Allowed {
    pub fn parse(v: Option<&str>) -> Self {
        match v.map(str::trim) {
            None | Some("") => Allowed::Anyone,
            Some("*") => Allowed::Open,
            Some(list) => Allowed::Users(
                list.split([',', ' '])
                    .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect(),
            ),
        }
    }

    pub fn permits(&self, login: &str) -> bool {
        match self {
            Allowed::Anyone | Allowed::Open => true,
            Allowed::Users(u) => u.iter().any(|x| x.eq_ignore_ascii_case(login)),
        }
    }

    /// A named list, which the first-run App setup requires (so whoever reaches a fresh
    /// instance first can't bind it to an App they own).
    pub fn is_list(&self) -> bool {
        matches!(self, Allowed::Users(u) if !u.is_empty())
    }
}

#[derive(Clone)]
pub struct Config {
    pub base_url: String,
    pub bind: String,
    pub db_url: String,
    /// Where PAS keeps its database, generated secret key, and first-run App credentials.
    pub data_dir: PathBuf,
    pub secret_key: [u8; 32],
    pub backend: BackendKind,
    /// GitHub App credentials known at startup (from env or the saved credentials file).
    /// `None` with the GitHub backend means first-run setup hasn't created the App yet.
    pub github: Option<GitHubConfig>,
    pub github_api_url: String,
    pub github_web_url: String,
    pub template_repo: String,
    pub allowed: Allowed,
    pub writes_per_hour: i64,
    /// Enables `/auth/dev`, an admin sign-in without GitHub. Only allowed with the memory backend.
    pub dev_login: bool,
}

/// `PAS_BIND`, else `0.0.0.0:$PORT` (Railway, Render, and others set `PORT`), else `0.0.0.0:8080`.
pub fn bind_from_env() -> String {
    bind_from_lookup(&|k: &str| env::var(k).ok().filter(|v| !v.is_empty()))
}

/// `PAS_BASE_URL`, else the public URL the host platform announces.
fn base_url_from(get: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    get("PAS_BASE_URL")
        .or_else(|| get("RAILWAY_PUBLIC_DOMAIN").map(|d| format!("https://{d}")))
        .or_else(|| get("RENDER_EXTERNAL_URL"))
        .or_else(|| get("FLY_APP_NAME").map(|a| format!("https://{a}.fly.dev")))
        .map(|u| u.trim_end_matches('/').to_owned())
}

pub fn app_credentials_path(data_dir: &Path) -> PathBuf {
    data_dir.join("github-app.json")
}

/// Writes `bytes` to `path` readable only by this user, atomically (temp file + rename).
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn decode_key(b64: &str, what: &str) -> Result<[u8; 32], String> {
    let key = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| format!("{what} must be base64"))?;
    key.try_into()
        .map_err(|_| format!("{what} must decode to 32 bytes"))
}

/// `PAS_SECRET_KEY`, else `PAS_SECRET_KEY_FILE`, else `<data dir>/secret.key`, generated on
/// first start. Keep it with the database: it encrypts stored TOTP secrets.
fn secret_key(get: &dyn Fn(&str) -> Option<String>, data_dir: &Path) -> Result<[u8; 32], String> {
    if let Some(v) = get("PAS_SECRET_KEY") {
        return decode_key(&v, "PAS_SECRET_KEY");
    }
    let explicit = get("PAS_SECRET_KEY_FILE");
    let path = explicit
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.join("secret.key"));
    match std::fs::read_to_string(&path) {
        Ok(v) => decode_key(&v, &format!("secret key file {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && explicit.is_none() => {
            let mut key = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
            let b64 = base64::engine::general_purpose::STANDARD.encode(key);
            std::fs::create_dir_all(data_dir)
                .and_then(|_| write_private(&path, format!("{b64}\n").as_bytes()))
                .map_err(|e| format!("writing {}: {e}", path.display()))?;
            tracing::info!(path = %path.display(), "generated PAS secret key; keep it with the database");
            Ok(key)
        }
        Err(e) => Err(format!("reading {}: {e}", path.display())),
    }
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

    /// The GitHub App config for credentials saved by first-run setup.
    pub fn github_from_credentials(&self, c: &AppCredentials) -> GitHubConfig {
        GitHubConfig {
            app_id: c.id.to_string(),
            app_slug: c.slug.clone(),
            private_key_pem: c.pem.clone(),
            client_id: c.client_id.clone(),
            client_secret: c.client_secret.clone(),
            webhook_secret: c.webhook_secret.clone(),
            oauth_client_id: None,
            oauth_client_secret: None,
            api_url: self.github_api_url.clone(),
            web_url: self.github_web_url.clone(),
            template_repo: self.template_repo.clone(),
        }
    }

    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(&|k: &str| env::var(k).ok().filter(|v| !v.is_empty()))
    }

    pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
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

        let db_path = get("PAS_DB_PATH").unwrap_or_else(|| "pas.db".into());
        let data_dir = get("PAS_DATA_DIR").map(PathBuf::from).unwrap_or_else(|| {
            Path::new(&db_path)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        });
        let secret_key = secret_key(get, &data_dir)?;

        let github_api_url =
            get("GITHUB_API_URL").unwrap_or_else(|| "https://api.github.com".into());
        let github_web_url = get("GITHUB_WEB_URL").unwrap_or_else(|| "https://github.com".into());
        let template_repo = get("PAS_TEMPLATE_REPO").unwrap_or_default();

        let base_url = base_url_from(get).ok_or(
            "PAS_BASE_URL must be set (the public https URL of this instance)".to_string(),
        )?;

        let mut cfg = Config {
            base_url,
            bind: bind_from_lookup(get),
            db_url: format!("sqlite://{db_path}?mode=rwc"),
            data_dir,
            secret_key,
            backend: backend.clone(),
            github: None,
            github_api_url,
            github_web_url,
            template_repo,
            allowed: Allowed::parse(get("PAS_ALLOWED_USERS").as_deref()),
            writes_per_hour: get("PAS_WRITES_PER_HOUR")
                .map(|v| {
                    v.parse()
                        .map_err(|_| "PAS_WRITES_PER_HOUR must be a number".to_string())
                })
                .transpose()?
                .unwrap_or(60),
            dev_login: get("PAS_DEV_LOGIN").as_deref() == Some("1"),
        };
        if cfg.dev_login && backend != BackendKind::Memory {
            return Err("PAS_DEV_LOGIN=1 is only allowed with PAS_BACKEND=memory".into());
        }

        if backend == BackendKind::GitHub {
            let oauth_client_id = get("GITHUB_OAUTH_CLIENT_ID");
            let oauth_client_secret = get("GITHUB_OAUTH_CLIENT_SECRET");
            if oauth_client_id.is_some() != oauth_client_secret.is_some() {
                return Err(
                    "GITHUB_OAUTH_CLIENT_ID and GITHUB_OAUTH_CLIENT_SECRET must both be set".into(),
                );
            }

            cfg.github = if get("GITHUB_APP_ID").is_some() {
                // An App registered by hand (optionally paired with a classic OAuth App for 1-click setup).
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
                    oauth_client_id,
                    oauth_client_secret,
                    api_url: cfg.github_api_url.clone(),
                    web_url: cfg.github_web_url.clone(),
                    template_repo: cfg.template_repo.clone(),
                })
            } else if oauth_client_id.is_some() {
                // Pure 1-click OAuth App mode: no GitHub App or PEM key required.
                Some(GitHubConfig {
                    app_id: String::new(),
                    app_slug: String::new(),
                    private_key_pem: String::new(),
                    client_id: String::new(),
                    client_secret: String::new(),
                    webhook_secret: get("GITHUB_WEBHOOK_SECRET").unwrap_or_default(),
                    oauth_client_id,
                    oauth_client_secret,
                    api_url: cfg.github_api_url.clone(),
                    web_url: cfg.github_web_url.clone(),
                    template_repo: cfg.template_repo.clone(),
                })
            } else {
                // An App created by first-run setup, saved in the data dir.
                let path = app_credentials_path(&cfg.data_dir);
                match std::fs::read(&path) {
                    Ok(bytes) => {
                        let c: AppCredentials = serde_json::from_slice(&bytes)
                            .map_err(|e| format!("reading {}: {e}", path.display()))?;
                        Some(cfg.github_from_credentials(&c))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(format!("reading {}: {e}", path.display())),
                }
            };
        }
        Ok(cfg)
    }
}

fn bind_from_lookup(get: &dyn Fn(&str) -> Option<String>) -> String {
    get("PAS_BIND")
        .or_else(|| get("PORT").map(|p| format!("0.0.0.0:{p}")))
        .unwrap_or_else(|| "0.0.0.0:8080".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pas-cfg-{name}-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn cfg(vars: &[(&str, &str)]) -> Result<Config, String> {
        let m: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(&|k: &str| m.get(k).cloned())
    }

    #[test]
    fn allowed_users() {
        assert_eq!(Allowed::parse(None), Allowed::Anyone);
        assert_eq!(Allowed::parse(Some("*")), Allowed::Open);
        let a = Allowed::parse(Some("Alice, @bob"));
        assert!(a.permits("alice") && a.permits("BOB") && !a.permits("eve"));
        assert!(a.is_list());
        assert!(!Allowed::Open.is_list() && !Allowed::Anyone.is_list());
    }

    #[test]
    fn platform_urls_and_port() {
        let d = tmpdir("urls");
        let db = d.join("pas.db");
        let db = db.to_str().unwrap();
        let c = cfg(&[
            ("PAS_DB_PATH", db),
            ("RAILWAY_PUBLIC_DOMAIN", "pas-x.up.railway.app"),
            ("PORT", "9000"),
        ])
        .unwrap();
        assert_eq!(c.base_url, "https://pas-x.up.railway.app");
        assert_eq!(c.bind, "0.0.0.0:9000");
        let c = cfg(&[("PAS_DB_PATH", db), ("FLY_APP_NAME", "my-pas")]).unwrap();
        assert_eq!(c.base_url, "https://my-pas.fly.dev");
        assert_eq!(c.bind, "0.0.0.0:8080");
        let c = cfg(&[
            ("PAS_DB_PATH", db),
            ("PAS_BASE_URL", "https://m.example/"),
            ("RENDER_EXTERNAL_URL", "https://x.onrender.com"),
        ])
        .unwrap();
        assert_eq!(c.base_url, "https://m.example");
        assert!(cfg(&[("PAS_DB_PATH", db)]).is_err(), "no base URL");
    }

    #[test]
    fn secret_key_generated_once_and_private() {
        let d = tmpdir("key");
        let db = d.join("pas.db");
        let vars = [
            ("PAS_DB_PATH", db.to_str().unwrap()),
            ("PAS_BASE_URL", "https://p.example"),
        ];
        let a = cfg(&vars).unwrap();
        let b = cfg(&vars).unwrap();
        assert_eq!(a.secret_key, b.secret_key, "reused from the data dir");
        assert_eq!(a.data_dir, d);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join("secret.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // With the GitHub backend and no credentials, first-run setup is pending.
        assert!(a.github.is_none());
        assert_eq!(a.backend, BackendKind::GitHub);
    }

    #[test]
    fn saved_app_credentials_load() {
        let d = tmpdir("app");
        let creds = AppCredentials {
            id: 42,
            slug: "pas-test".into(),
            pem: "pem".into(),
            client_id: "cid".into(),
            client_secret: "cs".into(),
            webhook_secret: "wh".into(),
        };
        write_private(
            &app_credentials_path(&d),
            &serde_json::to_vec(&creds).unwrap(),
        )
        .unwrap();
        let db = d.join("pas.db");
        let c = cfg(&[
            ("PAS_DB_PATH", db.to_str().unwrap()),
            ("PAS_BASE_URL", "https://p.example"),
        ])
        .unwrap();
        let gh = c.github.expect("loaded from file");
        assert_eq!(
            (gh.app_id.as_str(), gh.app_slug.as_str()),
            ("42", "pas-test")
        );
    }
}
