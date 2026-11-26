//! The admin web app: GitHub sign-in, setup, agents, audit.

use crate::auth::{ADMIN_SESSION_TTL, API_KEY_TTL, Admin};
use crate::crypto::{generate_password, hash_password};
use crate::error::{ApiError, ApiResult};
use crate::prompts::SignIn;
use crate::repo::{Author, Change, CommitOutcome, RepoRef};
use crate::state::Shared;
use crate::types::{AgentName, OrgSlug};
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
        let timed_out_reviews = st.store.timed_out_review_count(&org.id).await.unwrap_or(0);
        let head = match org.repo_with_key(&st.cfg.secret_key) {
            Some(r) => st.backend.head(&r, false).await.ok(),
            None => None,
        };
        let page = views::dashboard(views::Dashboard {
            org: &org,
            agents: &agents,
            recent: &recent,
            head: head.as_deref(),
            timed_out_reviews,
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
    if gh.config().is_oauth_one_click() {
        let enc_tok = crate::crypto::encrypt(&st.cfg.secret_key, token.as_bytes());
        if org.repo_id.is_none() {
            let repo = gh
                .ensure_memory_repo(&token, &user.login)
                .await
                .map_err(ApiError::internal)?;
            st.store
                .set_oauth_repo(&org.id, repo.id, &repo.full_name, &enc_tok)
                .await?;
            st.store
                .audit(&org.id, "owner", "setup", Some(&repo.full_name), 200, None)
                .await;
            let r = RepoRef {
                installation_id: 0,
                repo_id: repo.id,
                full_name: repo.full_name.clone(),
                oauth_token: Some(token.clone()),
            };
            note = format!("Connected {}.", repo.full_name);
            if let Err(e) = seed_template(&st, &r, &org.admin_name, &org.slug).await {
                tracing::warn!(error = %e, repo = %repo.full_name, "could not add the PAS template");
                note = format!(
                    "Connected {}, but PAS couldn't add its starter files ({e}).",
                    repo.full_name
                );
            } else if let Err(e) = personalize_readme(&st, &r, &org.admin_name, &org.slug).await {
                tracing::warn!(error = %e, "could not personalize README");
            }
        } else {
            st.store.set_oauth_token(&org.id, &enc_tok).await?;
        }
    } else if let Ok(installation_id) = inst.parse::<i64>() {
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
            oauth_token: None,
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
                .record_commit(&p.org.id, r.repo_id, &sha, None, "owner", "owner", None)
                .await;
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
        Some(gh) if gh.config().has_app() && !gh.config().is_oauth_one_click() => {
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
        _ => (None, None),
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
        views::agents_page(
            &agents,
            &st.store.sync_times(&p.org.id).await?,
            crate::now(),
            p.csrf.as_deref().unwrap_or(""),
            &p.org.slug,
        )
        .into_string(),
    ))
}

#[derive(Deserialize)]
pub struct NewAgentForm {
    provider: Option<String>,
    csrf: String,
    name: String,
}

fn new_credentials() -> (String, String) {
    let password = generate_password();
    let hash = hash_password(&password);
    (password, hash)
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
    let (password, hash) = new_credentials();
    st.store
        .create_agent(&p.org.id, name.as_str(), provider, Some(&hash))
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
}

async fn owned_agent_any(st: &Shared, org_id: &str, id: &str) -> ApiResult<crate::store::Agent> {
    st.store
        .agent(id)
        .await?
        .filter(|a| a.org_id == org_id)
        .ok_or(ApiError::NotFound)
}

async fn owned_agent(st: &Shared, org_id: &str, id: &str) -> ApiResult<crate::store::Agent> {
    let a = owned_agent_any(st, org_id, id).await?;
    if a.revoked_at.is_some() {
        return Err(ApiError::Gone("that agent was revoked".into()));
    }
    Ok(a)
}

/// Display the handoff, access controls, and undo sub-section (works for revoked agents too).
pub async fn manage_agent(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let a = owned_agent_any(&st, &p.org.id, &id).await?;
    let prompt = onboarding(&st, &p.org.slug, &a.name, SignIn::Vault);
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
    let (password, hash) = new_credentials();
    st.store.set_credentials(&a.id, &hash).await?;
    st.store
        .audit(&p.org.id, "owner", "agent_reset", Some(&a.name), 200, None)
        .await;
    let prompt = onboarding(&st, &p.org.slug, &a.name, SignIn::Vault);
    Ok(credential_response(views::Credentials {
        provider: &a.provider,
        username: Some(&username),
        password: Some(&password),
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
