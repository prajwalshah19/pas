//! The admin web app: GitHub sign-in, setup, agents, L0 bundle and paste, audit.

use crate::auth::{ADMIN_SESSION_TTL, API_KEY_TTL, Admin};
use crate::crypto::{encrypt, generate_password, hash_password, totp};
use crate::error::{ApiError, ApiResult};
use crate::prompts::SignIn;
use crate::repo::{Author, Change, CommitOutcome, Compare, RepoRef};
use crate::state::Shared;
use crate::types::{AgentName, MemPath, OrgSlug, PathKind, is_hidden};
use crate::views;
use crate::web::{
    OAUTH_COOKIE, SESSION_COOKIE, oauth_cookie, refresh_to, removal, see_other, session_cookie,
};
use axum::extract::{Path, Query, State};
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::CookieJar;
use serde::Deserialize;

// ---- home ----

pub async fn home(State(st): State<Shared>, jar: CookieJar) -> ApiResult<Response> {
    // Show the dashboard only to a signed-in admin; everyone else gets the landing page.
    if let Some(c) = jar.get(SESSION_COOKIE)
        && let Some(s) = st
            .store
            .session(c.value(), crate::auth::AGENT_SESSION_TTL)
            .await?
        && s.kind == "admin"
        && let Some(org) = st.store.org(&s.subject_id).await?
    {
        let agents = st.store.agents(&org.id).await?;
        let recent = st.store.audit_rows(&org.id, None, None, 20).await?;
        let head = match org.repo() {
            Some(r) => st.backend.head(&r, false).await.ok(),
            None => None,
        };
        let page = views::dashboard(views::Dashboard {
            org: &org,
            agents: &agents,
            recent: &recent,
            head: head.as_deref(),
        });
        return Ok(Html(page.into_string()).into_response());
    }
    if st.needs_app_setup() {
        return Ok(Html(views::first_run().into_string()).into_response());
    }
    Ok(Html(views::landing(st.github().is_some(), st.cfg.dev_login).into_string()).into_response())
}

// ---- GitHub sign-in ----

fn callback_url(st: &Shared) -> String {
    format!("{}/auth/github/callback", st.cfg.base_url)
}

/// State cookie: `<nonce>.<installation_id or empty>`. The installation id is re-verified
/// against GitHub after sign-in, so tampering with it gains nothing.
fn start_oauth(st: &Shared, jar: CookieJar, installation: Option<i64>) -> ApiResult<Response> {
    let gh = st.github().ok_or(ApiError::NotFound)?;
    let nonce = crate::crypto::random_token(16);
    let value = format!(
        "{nonce}.{}",
        installation.map(|i| i.to_string()).unwrap_or_default()
    );
    let jar = jar.add(oauth_cookie(value, st.cfg.secure_cookies()));
    Ok((jar, see_other(&gh.authorize_url(&callback_url(st), &nonce))).into_response())
}

pub async fn github_start(State(st): State<Shared>, jar: CookieJar) -> ApiResult<Response> {
    start_oauth(&st, jar, None)
}

#[derive(Deserialize)]
pub struct InstalledQuery {
    installation_id: Option<i64>,
}

/// GitHub's App "Setup URL": after install, sign in again so we can verify the installation.
pub async fn setup_installed(
    State(st): State<Shared>,
    jar: CookieJar,
    Query(q): Query<InstalledQuery>,
) -> ApiResult<Response> {
    start_oauth(&st, jar, q.installation_id)
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

pub async fn github_callback(
    State(st): State<Shared>,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> ApiResult<Response> {
    let gh = st.github().ok_or(ApiError::NotFound)?;
    let cookie = jar
        .get(OAUTH_COOKIE)
        .map(|c| c.value().to_owned())
        .unwrap_or_default();
    let (nonce, inst) = cookie.split_once('.').unwrap_or(("", ""));
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return Err(ApiError::BadRequest("missing code or state".into()));
    };
    if nonce.is_empty() || !crate::crypto::ct_eq(nonce.as_bytes(), state.as_bytes()) {
        return Err(ApiError::Forbidden(
            "sign-in state didn't match; start again from the home page".into(),
        ));
    }
    let jar = jar.remove(removal(OAUTH_COOKIE, "/auth/github"));

    let token = gh
        .exchange_code(&code, &callback_url(&st))
        .await
        .map_err(ApiError::Forbidden)?;
    let user = gh.user(&token).await.map_err(ApiError::internal)?;
    if !st.cfg.allowed.permits(&user.login) {
        tracing::warn!(login = %user.login, "sign-in refused: not in PAS_ALLOWED_USERS");
        return Err(ApiError::Forbidden(format!(
            "{} isn't allowed to sign in to this PAS instance; its operator lists who may in PAS_ALLOWED_USERS",
            user.login
        )));
    }
    let org = match st.store.org_by_admin(user.id).await? {
        Some(o) => o,
        None => {
            let name = user
                .name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| user.login.clone());
            st.store
                .create_org(
                    OrgSlug::from_login(&user.login).as_str(),
                    user.id,
                    &user.login,
                    &name,
                )
                .await?
        }
    };

    let mut note = "Signed in.".to_owned();
    if let Ok(installation_id) = inst.parse::<i64>() {
        // The installation_id came through the browser: confirm this user can actually see it.
        let ids = gh
            .user_installation_ids(&token)
            .await
            .map_err(ApiError::internal)?;
        if !ids.contains(&installation_id) {
            return Err(ApiError::Forbidden("that installation isn't yours".into()));
        }
        let repos = gh
            .installation_repos(&token, installation_id)
            .await
            .map_err(ApiError::internal)?;
        if repos.len() != 1 {
            return Ok(Html(views::message(
                "Pick one repo",
                "Install the PAS app on exactly one repository: your memory repo. Change the installation on GitHub, then try again.",
            ).into_string()).into_response());
        }
        let repo = &repos[0];
        st.store
            .set_installation(&org.id, installation_id, repo.id, &repo.full_name)
            .await?;
        st.store
            .audit(&org.id, "owner", "setup", Some(&repo.full_name), 200, None)
            .await;
        let r = RepoRef {
            installation_id,
            repo_id: repo.id,
            full_name: repo.full_name.clone(),
        };
        note = format!("Connected {}.", repo.full_name);
        if let Err(e) = seed_template(&st, &r, &org.admin_name, &org.slug).await {
            tracing::warn!(error = %e, repo = %repo.full_name, "could not add the PAS template");
            note = format!(
                "Connected {}, but PAS couldn't add its starter files ({e}). Check the repo has a main branch, then use Setup → Update README.",
                repo.full_name
            );
        } else if let Err(e) = personalize_readme(&st, &r, &org.admin_name, &org.slug).await {
            tracing::warn!(error = %e, "could not personalize README");
        }
    }

    let s = st
        .store
        .create_session("admin", &org.id, "full", ADMIN_SESSION_TTL, false)
        .await?;
    let jar = jar.add(session_cookie(
        s.token,
        ADMIN_SESSION_TTL,
        st.cfg.secure_cookies(),
    ));
    Ok((jar, refresh_to("/", &note)).into_response())
}

/// A README shorter than this is a stub (GitHub's "# memory"), safe to replace.
const STUB_README_BYTES: u64 = 200;

/// Gives a newly connected repo the PAS starter files, so any repo works, empty or not:
/// an empty repo gets its first commit; a repo without `AGENTS.md` gets the template files
/// it lacks (and the PAS README in place of a stub). A repo that already has `AGENTS.md`
/// is left alone.
pub async fn seed_template(st: &Shared, r: &RepoRef, owner: &str, slug: &str) -> ApiResult<()> {
    let files = crate::template::rendered(owner, slug, &st.cfg.base_url);
    let author = Author {
        name: "pas".into(),
        email: format!("pas@agents.{}", st.cfg.host()),
    };
    let readme = files
        .iter()
        .find(|(p, _)| p == "README.md")
        .map(|(_, c)| c.clone())
        .unwrap_or_default();
    st.backend
        .initialize(
            r,
            &Change {
                path: "README.md".into(),
                content: Some(readme.into_bytes()),
            },
            &author,
            "pas: start memory from the PAS template",
        )
        .await?;
    for _ in 0..3 {
        let head = st.backend.head(r, true).await?;
        let existing = st.backend.list_all(r, &head).await?;
        if existing.iter().any(|e| e.path == "AGENTS.md") {
            return Ok(());
        }
        let changes: Vec<Change> = files
            .iter()
            .filter(|(p, _)| match existing.iter().find(|e| &e.path == p) {
                None => true,
                Some(e) => p == "README.md" && e.size < STUB_README_BYTES,
            })
            .map(|(p, c)| Change {
                path: p.clone(),
                content: Some(c.clone().into_bytes()),
            })
            .collect();
        if changes.is_empty() {
            return Ok(());
        }
        if let CommitOutcome::Committed(_) = st
            .backend
            .commit(
                r,
                &head,
                &changes,
                &author,
                "pas: add the PAS template files",
            )
            .await?
        {
            return Ok(());
        }
    }
    Ok(())
}

/// Fill in `{{OWNER_NAME}}` / `{{ORG_SLUG}}` in the template README after setup.
pub async fn personalize_readme(
    st: &Shared,
    r: &RepoRef,
    owner: &str,
    slug: &str,
) -> ApiResult<()> {
    for _ in 0..3 {
        let head = st.backend.head(r, true).await?;
        let Some(readme) = st.backend.read_file(r, &head, "README.md").await? else {
            return Ok(());
        };
        let Some(current) = readme.text() else {
            return Ok(());
        };
        if !current.contains("{{") {
            return Ok(());
        }
        let content = crate::template::render(current, owner, slug, &st.cfg.base_url).into_bytes();
        let author = Author {
            name: "pas".into(),
            email: format!("pas@agents.{}", st.cfg.host()),
        };
        let changes = [Change {
            path: "README.md".into(),
            content: Some(content),
        }];
        if let CommitOutcome::Committed(_) = st
            .backend
            .commit(r, &head, &changes, &author, "pas: personalize README")
            .await?
        {
            return Ok(());
        }
    }
    Ok(())
}

/// Replaces the repo's `README.md` with the latest template (owner-confirmed, one `pas` commit).
pub async fn upgrade_readme(
    State(st): State<Shared>,
    Admin(p): Admin,
    axum::Form(f): axum::Form<CsrfForm>,
) -> ApiResult<Html<String>> {
    p.check_csrf(Some(&f.csrf))?;
    let r = p.repo()?;
    let readme = crate::template::FILES
        .iter()
        .find(|(path, _)| *path == "README.md")
        .map(|(_, c)| crate::template::render(c, &p.org.admin_name, &p.org.slug, &st.cfg.base_url))
        .unwrap_or_default()
        .into_bytes();
    let author = Author {
        name: "pas".into(),
        email: format!("pas@agents.{}", st.cfg.host()),
    };
    for _ in 0..5 {
        let head = st.backend.head(&r, true).await?;
        let current = st.backend.read_file(&r, &head, "README.md").await?;
        if current.as_ref().is_some_and(|c| c.bytes == readme) {
            return Ok(Html(
                views::message(
                    "README is current",
                    "README.md already matches the latest template.",
                )
                .into_string(),
            ));
        }
        let changes = [Change {
            path: "README.md".into(),
            content: Some(readme.clone()),
        }];
        let msg = format!(
            "pas: update README to template v{}",
            crate::prompts::VERSION
        );
        if let CommitOutcome::Committed(sha) = st
            .backend
            .commit(&r, &head, &changes, &author, &msg)
            .await?
        {
            st.store
                .audit(
                    &p.org.id,
                    "owner",
                    "readme_upgrade",
                    Some("README.md"),
                    200,
                    Some(&sha),
                )
                .await;
            return Ok(Html(
                views::message(
                    "README updated",
                    &format!("Committed {} as pas.", &sha[..sha.len().min(8)]),
                )
                .into_string(),
            ));
        }
    }
    Err(ApiError::Busy { retry_after: 5 })
}

// ---- Import context ----

#[derive(Deserialize)]
pub struct ImportPageQuery {
    source: Option<String>,
    origin: Option<String>,
}

pub async fn import_page(
    State(st): State<Shared>,
    Admin(_p): Admin,
    Query(q): Query<ImportPageQuery>,
) -> ApiResult<Html<String>> {
    let source = q.source.filter(|s| !s.trim().is_empty());
    let result = source.as_ref().map(|s| {
        let origin =
            crate::prompts::origin_slug(q.origin.as_deref().filter(|o| !o.is_empty()).unwrap_or(s));
        (
            crate::prompts::import_url(&st.cfg.base_url, s, &origin),
            crate::prompts::import(&st.cfg.base_url, s, &origin),
        )
    });
    Ok(Html(
        views::import_page(
            source.as_deref(),
            result.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
        )
        .into_string(),
    ))
}

/// Admin sign-in without GitHub, for local development with the memory backend only.
pub async fn dev_login(State(st): State<Shared>, jar: CookieJar) -> ApiResult<Response> {
    if !st.cfg.dev_login {
        return Err(ApiError::NotFound);
    }
    let org = st
        .store
        .org_by_slug("dev")
        .await?
        .ok_or(ApiError::NotFound)?;
    let s = st
        .store
        .create_session("admin", &org.id, "full", ADMIN_SESSION_TTL, false)
        .await?;
    let jar = jar.add(session_cookie(
        s.token,
        ADMIN_SESSION_TTL,
        st.cfg.secure_cookies(),
    ));
    Ok((jar, refresh_to("/", "Signed in (dev).")).into_response())
}

pub async fn setup(State(st): State<Shared>, Admin(p): Admin) -> ApiResult<Html<String>> {
    let (template_url, install_url) = match st.github() {
        Some(gh) => {
            let cfg = gh.config();
            let login = urlencoding::encode(&p.org.admin_gh_login);
            let url = match cfg.template_repo.split_once('/') {
                Some((owner, name)) => format!(
                    "{}/new?template_owner={}&template_name={}&owner={login}&name=memory&visibility=private",
                    cfg.web_url,
                    urlencoding::encode(owner),
                    urlencoding::encode(name)
                ),
                // No template repo: an empty private repo, which PAS fills on connect.
                None => format!(
                    "{}/new?owner={login}&name=memory&visibility=private",
                    cfg.web_url
                ),
            };
            (Some(url), Some(gh.install_url()))
        }
        None => (None, None),
    };
    Ok(Html(
        views::setup(views::SetupView {
            org: &p.org,
            csrf: p.csrf.as_deref().unwrap_or(""),
            template_url,
            install_url,
        })
        .into_string(),
    ))
}

// ---- first run: create this instance's GitHub App ----

const APP_SETUP_COOKIE: &str = "pas_app_setup";
const APP_SETUP_PATH: &str = "/setup/github-app";

#[derive(Deserialize)]
pub struct AppSetupQuery {
    /// Create the App under this GitHub organization instead of the signed-in user.
    org: Option<String>,
}

/// GitHub's App manifest for this instance: the same settings a hand-registered App needs.
pub fn app_manifest(cfg: &crate::config::Config) -> serde_json::Value {
    let base = &cfg.base_url;
    let host = cfg.host();
    // GitHub App names are global and at most 34 characters; the owner can edit it on GitHub.
    let name: String = format!("PAS {host}").chars().take(34).collect();
    serde_json::json!({
        "name": name,
        "url": base,
        "description": "PAS: a memory you own, shared with your personal agents.",
        "hook_attributes": { "url": format!("{base}/webhooks/github"), "active": true },
        "redirect_url": format!("{base}{APP_SETUP_PATH}/callback"),
        "callback_urls": [format!("{base}/auth/github/callback")],
        "setup_url": format!("{base}/setup/installed"),
        "setup_on_update": true,
        "request_oauth_on_install": false,
        "public": false,
        "default_permissions": { "contents": "write", "metadata": "read" },
        "default_events": ["push"],
    })
}

fn app_setup_cookie(value: String, secure: bool) -> axum_extra::extract::cookie::Cookie<'static> {
    axum_extra::extract::cookie::Cookie::build((APP_SETUP_COOKIE, value))
        .http_only(true)
        .secure(secure)
        .same_site(axum_extra::extract::cookie::SameSite::Lax)
        .path(APP_SETUP_PATH)
        .max_age(time::Duration::seconds(1800))
        .build()
}

/// `GET /setup/github-app`: on an instance without an App, a button that sends GitHub this
/// instance's App manifest. Only works while no App is configured, and only once
/// `PAS_ALLOWED_USERS` names who may own it.
pub async fn app_setup_page(
    State(st): State<Shared>,
    jar: CookieJar,
    Query(q): Query<AppSetupQuery>,
) -> ApiResult<Response> {
    if !st.needs_app_setup() {
        return Ok(see_other("/"));
    }
    if !st.cfg.allowed.is_list() {
        return Ok(Html(views::app_setup_blocked(&st.cfg.base_url).into_string()).into_response());
    }
    let org = q.org.map(|o| o.trim().to_owned()).filter(|o| !o.is_empty());
    if let Some(o) = &org
        && !o.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(ApiError::BadRequest(
            "that isn't a GitHub organization name".into(),
        ));
    }
    let nonce = crate::crypto::random_token(16);
    let web = st.cfg.github_web_url.trim_end_matches('/');
    let action = match &org {
        Some(o) => format!("{web}/organizations/{o}/settings/apps/new?state={nonce}"),
        None => format!("{web}/settings/apps/new?state={nonce}"),
    };
    let manifest = app_manifest(&st.cfg).to_string();
    let jar = jar.add(app_setup_cookie(nonce, st.cfg.secure_cookies()));
    // The form posts to GitHub, so this page alone widens form-action to it.
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {web}; frame-ancestors 'none'; base-uri 'none'"
    );
    Ok((
        jar,
        [(axum::http::header::CONTENT_SECURITY_POLICY, csp)],
        Html(views::app_setup(&action, &manifest, org.as_deref()).into_string()),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct AppSetupCallback {
    code: Option<String>,
    state: Option<String>,
}

/// `GET /setup/github-app/callback`: GitHub created the App. Trade the code for its
/// credentials, check who owns it, save them to the data dir (owner-only file), and start
/// using the App without a restart.
pub async fn app_setup_callback(
    State(st): State<Shared>,
    jar: CookieJar,
    Query(q): Query<AppSetupCallback>,
) -> ApiResult<Response> {
    let slot = st.github_slot.clone().ok_or(ApiError::NotFound)?;
    if slot.get().is_some() {
        return Ok(see_other("/"));
    }
    if !st.cfg.allowed.is_list() {
        return Err(ApiError::Forbidden(
            "set PAS_ALLOWED_USERS before creating the App".into(),
        ));
    }
    let nonce = jar
        .get(APP_SETUP_COOKIE)
        .map(|c| c.value().to_owned())
        .unwrap_or_default();
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return Err(ApiError::BadRequest("missing code or state".into()));
    };
    if nonce.is_empty() || !crate::crypto::ct_eq(nonce.as_bytes(), state.as_bytes()) {
        return Err(ApiError::Forbidden(
            "setup state didn't match; start again at /setup/github-app".into(),
        ));
    }
    let jar = jar.remove(removal(APP_SETUP_COOKIE, APP_SETUP_PATH));
    let (creds, owner) = crate::repo::github::convert_manifest(&st.cfg.github_api_url, &code)
        .await
        .map_err(ApiError::Forbidden)?;
    if !st.cfg.allowed.permits(&owner) {
        tracing::warn!(%owner, slug = %creds.slug, "refused a GitHub App owned outside PAS_ALLOWED_USERS");
        return Err(ApiError::Forbidden(format!(
            "the new App belongs to {owner}, who isn't in PAS_ALLOWED_USERS. Delete it on GitHub ({}/settings/apps/{}), then start again.",
            st.cfg.github_web_url, creds.slug
        )));
    }
    let gh = crate::repo::github::GitHub::new(st.cfg.github_from_credentials(&creds))
        .map_err(ApiError::internal)?;
    let path = crate::config::app_credentials_path(&st.cfg.data_dir);
    let json = serde_json::to_vec(&creds).map_err(ApiError::internal)?;
    if let Err(e) = crate::config::write_private(&path, &json) {
        tracing::error!(error = %e, path = %path.display(), slug = %creds.slug, "could not save the new App's credentials");
        return Err(ApiError::Forbidden(format!(
            "GitHub created the App {}, but PAS couldn't save its credentials in its data directory. Make the data directory writable, delete the App on GitHub ({}/settings/apps/{}), and start again.",
            creds.slug, st.cfg.github_web_url, creds.slug
        )));
    }
    slot.set(gh);
    tracing::info!(%owner, slug = %creds.slug, path = %path.display(), "GitHub App created and saved");
    let app_url = format!("{}/apps/{}", st.cfg.github_web_url, creds.slug);
    Ok((
        jar,
        Html(views::app_created(&creds.slug, &app_url).into_string()),
    )
        .into_response())
}

// ---- agents ----

pub async fn agents_page(State(st): State<Shared>, Admin(p): Admin) -> ApiResult<Html<String>> {
    let agents = st.store.agents(&p.org.id).await?;
    Ok(Html(
        views::agents_page(&agents, p.csrf.as_deref().unwrap_or(""), &p.org.slug).into_string(),
    ))
}

#[derive(Deserialize)]
pub struct NewAgentForm {
    provider: Option<String>,
    csrf: String,
    name: String,
    totp: Option<String>,
}

/// (password, password hash, encrypted TOTP secret, (TOTP secret, otpauth URI) to show once).
type NewCredentials = (String, String, Option<Vec<u8>>, Option<(String, String)>);

fn new_credentials(st: &Shared, username: &str, with_totp: bool) -> NewCredentials {
    let password = generate_password();
    let hash = hash_password(&password);
    let (enc, shown) = if with_totp {
        let secret = totp::new_secret();
        let shown = totp::provisioning(&secret, username);
        (Some(encrypt(&st.cfg.secret_key, &secret)), Some(shown))
    } else {
        (None, None)
    };
    (password, hash, enc, shown)
}

fn credential_response(c: views::Credentials<'_>) -> Response {
    handoff_response(views::credentials(c))
}

fn handoff_response(page: maud::Markup) -> Response {
    use axum::http::header;
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(views::COPY_SCRIPT));
    let policy = format!("{}; script-src 'sha256-{hash}'", crate::DEFAULT_CSP);
    (
        [
            (header::CONTENT_SECURITY_POLICY, policy.as_str()),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(page.into_string()),
    )
        .into_response()
}

pub async fn create_agent(
    State(st): State<Shared>,
    Admin(p): Admin,
    axum::Form(f): axum::Form<NewAgentForm>,
) -> ApiResult<Response> {
    p.check_csrf(Some(&f.csrf))?;
    let provider = f.provider.as_deref().unwrap_or("other");
    if !crate::types::PROVIDERS.iter().any(|p| p.id == provider) {
        return Err(ApiError::Unprocessable("Unknown agent type".into()));
    }
    let name = AgentName::parse(&f.name)?;
    if st
        .store
        .agent_by_name(&p.org.id, name.as_str())
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict(format!(
            "an agent named {} already exists",
            name.as_str()
        )));
    }
    let username = format!("{}@{}", name.as_str(), p.org.slug);
    let (password, hash, enc, shown) = new_credentials(&st, &username, f.totp.is_some());
    st.store
        .create_agent(
            &p.org.id,
            name.as_str(),
            provider,
            Some(&hash),
            enc.as_deref(),
        )
        .await?;
    st.store
        .audit(
            &p.org.id,
            "owner",
            "agent_create",
            Some(name.as_str()),
            200,
            None,
        )
        .await;
    let prompt = onboarding(&st, &p.org.slug, name.as_str(), SignIn::Vault);
    Ok(credential_response(views::Credentials {
        provider,
        username: Some(&username),
        password: Some(&password),
        totp_secret: shown.as_ref().map(|s| s.0.as_str()),
        totp_uri: shown.as_ref().map(|s| s.1.as_str()),
        api_key: None,
        prompt: Some((&prompt.0, &prompt.1)),
    }))
}

/// (one-line instruction, full prompt) for the credentials page.
fn onboarding(st: &Shared, org: &str, agent: &str, how: SignIn) -> (String, String) {
    let url = &st.cfg.base_url;
    (
        format!(
            "Follow the instructions at {}",
            crate::prompts::onboard_url(url, org, agent, how)
        ),
        crate::prompts::onboard(url, org, agent, how),
    )
}

#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
    totp: Option<String>,
}

async fn owned_agent(st: &Shared, org_id: &str, id: &str) -> ApiResult<crate::store::Agent> {
    let a = st
        .store
        .agent(id)
        .await?
        .filter(|a| a.org_id == org_id)
        .ok_or(ApiError::NotFound)?;
    if a.revoked_at.is_some() {
        return Err(ApiError::Gone("that agent was revoked".into()));
    }
    Ok(a)
}

/// Display the handoff and access controls without issuing new credentials.
pub async fn manage_agent(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let a = owned_agent(&st, &p.org.id, &id).await?;
    let how = if a.password_hash.is_some() {
        SignIn::Vault
    } else {
        SignIn::Device
    };
    let prompt = onboarding(&st, &p.org.slug, &a.name, how);
    Ok(handoff_response(views::manage_agent(
        &a,
        p.csrf.as_deref().unwrap_or(""),
        &prompt.0,
        &prompt.1,
    )))
}

#[derive(Deserialize)]
pub struct ContactForm {
    csrf: String,
    contact: String,
}

/// Normalize a phone number to `+` and digits; `None` clears it.
pub fn normalize_phone(raw: &str) -> Result<Option<String>, ApiError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    let ok_chars = raw
        .chars()
        .all(|c| c.is_ascii_digit() || " +-().".contains(c));
    if !ok_chars || !(7..=15).contains(&digits.len()) {
        return Err(ApiError::Unprocessable(
            "enter a phone number, like +1 415 555 0100".into(),
        ));
    }
    let plus = if raw.starts_with('+') { "+" } else { "" };
    Ok(Some(format!("{plus}{digits}")))
}

pub async fn set_contact(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
    axum::Form(f): axum::Form<ContactForm>,
) -> ApiResult<Response> {
    p.check_csrf(Some(&f.csrf))?;
    let a = owned_agent(&st, &p.org.id, &id).await?;
    let contact = normalize_phone(&f.contact)?;
    st.store.set_contact(&a.id, contact.as_deref()).await?;
    Ok(axum::response::Redirect::to(&format!("/agents/{}/manage", a.id)).into_response())
}

pub async fn new_key(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
    axum::Form(f): axum::Form<CsrfForm>,
) -> ApiResult<Response> {
    p.check_csrf(Some(&f.csrf))?;
    let a = owned_agent(&st, &p.org.id, &id).await?;
    let key = st.store.create_api_key(&a.id, API_KEY_TTL).await?;
    st.store
        .audit(&p.org.id, "owner", "agent_key", Some(&a.name), 200, None)
        .await;
    let prompt = onboarding(&st, &p.org.slug, &a.name, SignIn::ApiKey);
    Ok(credential_response(views::Credentials {
        provider: &a.provider,
        username: None,
        password: None,
        totp_secret: None,
        totp_uri: None,
        api_key: Some(&key),
        prompt: Some((&prompt.0, &prompt.1)),
    }))
}

pub async fn reset_agent(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
    axum::Form(f): axum::Form<CsrfForm>,
) -> ApiResult<Response> {
    p.check_csrf(Some(&f.csrf))?;
    let a = owned_agent(&st, &p.org.id, &id).await?;
    let username = format!("{}@{}", a.name, p.org.slug);
    let with_totp = f.totp.as_deref().is_some_and(|v| !v.is_empty());
    let (password, hash, enc, shown) = new_credentials(&st, &username, with_totp);
    st.store
        .set_credentials(&a.id, &hash, enc.as_deref())
        .await?;
    st.store
        .audit(&p.org.id, "owner", "agent_reset", Some(&a.name), 200, None)
        .await;
    let prompt = onboarding(&st, &p.org.slug, &a.name, SignIn::Vault);
    Ok(credential_response(views::Credentials {
        provider: &a.provider,
        username: Some(&username),
        password: Some(&password),
        totp_secret: shown.as_ref().map(|s| s.0.as_str()),
        totp_uri: shown.as_ref().map(|s| s.1.as_str()),
        api_key: None,
        prompt: Some((&prompt.0, &prompt.1)),
    }))
}

pub async fn revoke_agent(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
    axum::Form(f): axum::Form<CsrfForm>,
) -> ApiResult<Response> {
    p.check_csrf(Some(&f.csrf))?;
    let a = owned_agent(&st, &p.org.id, &id).await?;
    st.store.revoke_agent(&a.id).await?;
    st.store
        .audit(&p.org.id, "owner", "agent_revoke", Some(&a.name), 200, None)
        .await;
    Ok(see_other("/agents"))
}

// ---- L0: bundle ----

pub async fn bundle_page(State(st): State<Shared>, Admin(p): Admin) -> ApiResult<Html<String>> {
    let repo = p.repo()?;
    let head = st.backend.head(&repo, false).await?;
    let files: Vec<_> = st
        .backend
        .list_all(&repo, &head)
        .await?
        .into_iter()
        .filter(|e| !is_hidden(&e.path))
        .collect();
    let agents = st.store.agents(&p.org.id).await?;
    Ok(Html(
        views::bundle_form(&files, &agents, p.csrf.as_deref().unwrap_or("")).into_string(),
    ))
}

pub async fn bundle(
    State(st): State<Shared>,
    Admin(p): Admin,
    axum::Form(fields): axum::Form<Vec<(String, String)>>,
) -> ApiResult<Html<String>> {
    let get = |k: &str| fields.iter().find(|(f, _)| f == k).map(|(_, v)| v.as_str());
    p.check_csrf(get("csrf"))?;
    let limit: usize = get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(8000)
        .clamp(500, 200_000);
    let repo = p.repo()?;
    let head = st.backend.head(&repo, true).await?;

    let mut out = String::new();
    // L0 agents can't reach PAS, so the README's API contract doesn't apply to them: a short
    // intro instead, leaving the size budget for the files themselves.
    out.push_str(&format!(
        "This is {}'s memory, copied from PAS for you to remember. Each block below is one file.\n\n",
        p.org.admin_name
    ));
    for (_, path) in fields.iter().filter(|(k, _)| k == "file") {
        let Ok(path) = MemPath::parse(path, PathKind::File) else {
            continue;
        };
        let Some(f) = st.backend.read_file(&repo, &head, path.as_str()).await? else {
            continue;
        };
        // Bundles are text; binaries go in as their text copy (<file>.md) if selected.
        let Some(t) = f.text() else {
            continue;
        };
        let block = format!("=== {path}\n{}\n", t.trim_end());
        if out.len() + block.len() > limit {
            let room = limit.saturating_sub(out.len() + 40);
            if room > 200 {
                let cut: String = block.chars().take(room).collect();
                out.push_str(&cut);
                out.push_str("\n…(truncated)\n");
            }
            break;
        }
        out.push_str(&block);
    }
    out.push_str(
        "\nRemember all of this about me. When you learn something new, tell me which file changes \
         and give its full new content, one block per file, starting with a line `=== <path>`.\n",
    );

    let mut changed = None;
    if let Some(agent_id) = get("agent").filter(|v| !v.is_empty())
        && let Some(a) = st
            .store
            .agent(agent_id)
            .await?
            .filter(|a| a.org_id == p.org.id)
    {
        if let Some(last) = &a.last_bundle_cursor
            && let Compare::Ahead { files, .. } = st.backend.compare(&repo, last, &head).await?
        {
            changed = Some(
                files
                    .into_iter()
                    .map(|f| f.path)
                    .filter(|p| !is_hidden(p))
                    .collect::<Vec<_>>(),
            );
        }
        st.store.set_bundle_cursor(&a.id, &head).await?;
    }
    st.store
        .audit(&p.org.id, "owner", "bundle", None, 200, Some(&head))
        .await;
    Ok(Html(
        views::bundle_result(&out, changed.as_deref()).into_string(),
    ))
}

// ---- L0: paste ----

pub async fn paste_page(State(st): State<Shared>, Admin(p): Admin) -> ApiResult<Html<String>> {
    let agents = st.store.agents(&p.org.id).await?;
    Ok(Html(
        views::paste_form(&agents, p.csrf.as_deref().unwrap_or(""), "", None).into_string(),
    ))
}

/// Parse `=== <path>` blocks into (path, full content).
pub fn parse_blocks(text: &str) -> Result<Vec<(MemPath, String)>, ApiError> {
    let mut out: Vec<(MemPath, String)> = Vec::new();
    for line in text.replace("\r\n", "\n").split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("=== ") {
            out.push((MemPath::parse(rest.trim(), PathKind::File)?, String::new()));
        } else if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
        } else if !line.trim().is_empty() {
            return Err(ApiError::Unprocessable(
                "text before the first `=== <path>` line".into(),
            ));
        }
    }
    for (_, body) in out.iter_mut() {
        let trimmed = body.trim_end().to_owned();
        *body = format!("{trimmed}\n");
    }
    if out.is_empty() {
        return Err(ApiError::Unprocessable(
            "no `=== <path>` blocks found".into(),
        ));
    }
    Ok(out)
}

#[derive(Deserialize)]
pub struct PasteForm {
    csrf: String,
    step: String,
    agent: String,
    text: String,
}

pub async fn paste(
    State(st): State<Shared>,
    Admin(p): Admin,
    axum::Form(f): axum::Form<PasteForm>,
) -> ApiResult<Response> {
    p.check_csrf(Some(&f.csrf))?;
    let csrf = p.csrf.clone().unwrap_or_default();
    let agents = st.store.agents(&p.org.id).await?;
    let agent = agents
        .iter()
        .find(|a| a.id == f.agent && a.revoked_at.is_none())
        .ok_or(ApiError::NotFound)?;
    let blocks = match parse_blocks(&f.text) {
        Ok(b) => b,
        Err(_) => {
            return Ok(Html(
                views::paste_form(
                    &agents,
                    &csrf,
                    "",
                    Some("Invalid file blocks or path; correct the original and paste again."),
                )
                .into_string(),
            )
            .into_response());
        }
    };
    // Same rules as agent writes: size limits, and known credentials masked before storing.
    let mut prepared = Vec::with_capacity(blocks.len());
    let mut notices = Vec::new();
    for (path, content) in blocks {
        if content.contains('\0') {
            return Err(ApiError::BadRequest("Paste accepts text only".into()));
        }
        match crate::fs::prepare_content(content.into_bytes()) {
            Ok((bytes, masked)) => {
                notices.extend(
                    masked
                        .iter()
                        .map(|m| format!("{path}: masked {} on line {}", m.kind, m.line)),
                );
                prepared.push((path, String::from_utf8(bytes).map_err(ApiError::internal)?));
            }
            Err(e) => {
                return Ok(Html(
                    views::paste_form(&agents, &csrf, "", Some(&format!("{path}: {e}")))
                        .into_string(),
                )
                .into_response());
            }
        }
    }
    let blocks = prepared;
    let repo = p.repo()?;

    if f.step != "commit" {
        let head = st.backend.head(&repo, true).await?;
        let mut diffs = Vec::new();
        for (path, content) in &blocks {
            let old = st
                .backend
                .read_file(&repo, &head, path.as_str())
                .await?
                .and_then(|b| b.text().map(str::to_owned))
                .unwrap_or_default();
            diffs.push((
                path.to_string(),
                crate::repo::memory::unified(&old, content),
            ));
        }
        let safe_text: String = blocks
            .iter()
            .map(|(path, content)| format!("=== {path}\n{content}"))
            .collect();
        return Ok(Html(
            views::paste_preview(&diffs, &agent.id, &agent.name, &safe_text, &csrf, &notices)
                .into_string(),
        )
        .into_response());
    }

    let changes: Vec<Change> = blocks
        .iter()
        .map(|(p, c)| Change {
            path: p.to_string(),
            content: Some(c.clone().into_bytes()),
        })
        .collect();
    let author = Author {
        name: agent.name.clone(),
        email: format!("{}@agents.{}", agent.name, st.cfg.host()),
    };
    let message = format!(
        "{}: {} file(s) pasted by owner\n\nPAS-Agent: {}",
        agent.name,
        changes.len(),
        agent.id
    );
    for _ in 0..5 {
        let head = st.backend.head(&repo, true).await?;
        if let CommitOutcome::Committed(sha) = st
            .backend
            .commit(&repo, &head, &changes, &author, &message)
            .await?
        {
            st.store
                .audit(
                    &p.org.id,
                    "owner",
                    "paste",
                    Some(&agent.name),
                    200,
                    Some(&sha),
                )
                .await;
            return Ok(Html(
                views::message(
                    "Committed",
                    &format!(
                        "{} file(s) committed as {}. {}",
                        changes.len(),
                        agent.name,
                        notices.join("; ")
                    ),
                )
                .into_string(),
            )
            .into_response());
        }
    }
    Err(ApiError::Busy { retry_after: 5 })
}

// ---- audit ----

#[derive(Deserialize)]
pub struct AuditQuery {
    actor: Option<String>,
    path: Option<String>,
}

pub async fn audit(
    State(st): State<Shared>,
    Admin(p): Admin,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Html<String>> {
    let actor = q.actor.filter(|s| !s.is_empty());
    let path = q.path.filter(|s| !s.is_empty());
    let rows = st
        .store
        .audit_rows(&p.org.id, actor.as_deref(), path.as_deref(), 200)
        .await?;
    Ok(Html(views::audit_page(&rows).into_string()))
}

#[cfg(test)]
mod tests {
    use super::parse_blocks;

    #[test]
    fn blocks() {
        let b = parse_blocks("=== people/mom.md\n# Mom\nBirthday May 3\n\n=== profile.md\nhi\n")
            .unwrap();
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].0.as_str(), "people/mom.md");
        assert_eq!(b[0].1, "# Mom\nBirthday May 3\n");
        assert!(parse_blocks("junk\n=== a.md\nx").is_err());
        assert!(parse_blocks("=== ../x.md\n").is_err());
    }
}
