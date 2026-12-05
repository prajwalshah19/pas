//! Server-rendered pages. Plain HTML, no JavaScript: browser agents must be able to read
//! and submit every page.

use crate::repo::{Entry, EntryKind};
use crate::review::{PeerReviewEntry, ReviewItemPreview};
use crate::store::{Agent, AuditRow, Org, Review, ReviewVote};
use crate::undo::UndoPlan;
use maud::{DOCTYPE, Markup, PreEscaped, html};

const STYLE: &str = ":root{--bg:#fcfbfa;--fg:#3d2b27;--muted:#8a7c78;--line:#e4dedb;--soft:#f4f1ef}*{box-sizing:border-box}html{background:var(--bg);-webkit-text-size-adjust:100%}body{font-family:ui-sans-serif,system-ui,-apple-system,\"Segoe UI\",sans-serif;color:var(--fg);background:var(--bg);max-width:52rem;margin:3rem auto;padding:0 1.25rem;line-height:1.55;font-size:16px;-webkit-font-smoothing:antialiased}h1,h2,h3{font-weight:600;letter-spacing:-.01em;line-height:1.25}h1{font-size:1.6rem;margin:0 0 1.25rem}h2{font-size:1.2rem;margin:2.5rem 0 .75rem}a,a:visited{color:var(--fg);text-decoration:underline;text-decoration-color:var(--line);text-underline-offset:3px}a:hover{text-decoration-color:var(--fg)}hr{border:0;border-top:1px dotted var(--line);margin:1.5rem 0}nav{color:var(--muted);font-size:.95rem}nav button{font-size:.85rem;padding:.15rem .7rem;border-radius:8px}pre{white-space:pre-wrap;background:var(--soft);padding:1rem 1.25rem;border-radius:12px;font-size:.9rem;line-height:1.7}code,pre,textarea{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}code{background:var(--soft);padding:.1rem .35rem;border-radius:6px;font-size:.9em}pre code{background:none;padding:0}table{border-collapse:collapse;width:100%}td,th{padding:.6rem .75rem .6rem 0;border-bottom:1px dotted var(--line);text-align:left;vertical-align:top}th{font-weight:500;color:var(--muted);font-size:.9rem}button,input[type=submit]{font:inherit;font-weight:500;color:var(--fg);background:#fff;border:1px solid var(--line);border-radius:10px;padding:.4rem 1rem;cursor:pointer}button:hover,input[type=submit]:hover{border-color:var(--muted)}button:disabled{opacity:.45;cursor:default}input:not([type=submit]):not([type=checkbox]):not([type=radio]),select,textarea{font:inherit;color:var(--fg);background:#fff;border:1px solid var(--line);border-radius:10px;padding:.45rem .7rem;max-width:100%}textarea{width:100%;font-size:.9rem}input:focus,select:focus,textarea:focus,button:focus-visible{outline:2px solid var(--line);outline-offset:1px;border-color:var(--muted)}label{color:var(--fg)}a[data-copy]{display:inline-block;font-weight:500;text-decoration:none;color:var(--fg);background:#fff;border:1px solid var(--line);border-radius:10px;padding:.4rem 1rem}a[data-copy]:hover{border-color:var(--muted)}details summary{cursor:pointer;color:var(--muted);font-size:.95rem}details[open] summary{margin-bottom:.4rem}details form{display:inline-block;margin:0 .35rem .35rem 0}details button{font-size:.85rem;padding:.2rem .7rem;border-radius:8px}#copy-status:empty{display:none}#copy-status{color:var(--muted);font-size:.9rem}@media(max-width:640px){body{margin:1.25rem auto;font-size:15px}h1{font-size:1.35rem}nav{display:flex;align-items:center;gap:.35rem;white-space:nowrap;overflow-x:auto;scrollbar-width:none;margin:0 -1.25rem;padding:.25rem 1.25rem;-webkit-mask-image:linear-gradient(90deg,#000 85%,transparent)}nav::-webkit-scrollbar{display:none}nav form{flex:none}hr{margin:.75rem 0 1.25rem}pre{padding:.85rem 1rem;font-size:.82rem}table{display:block;overflow-x:auto}td,th{padding:.5rem .6rem .5rem 0;font-size:.9rem}input:not([type=submit]):not([type=checkbox]):not([type=radio]),select{width:100%}}details{margin:1.25rem 0}nav[aria-label=Breadcrumb]{margin-bottom:1.25rem}nav [aria-current]{color:var(--fg)}form[action$=\"/key\"],form[action$=\"/reset\"],form[action$=\"/revoke\"]{display:inline-block;margin:0 .5rem .5rem 0}[data-copy]{position:relative;padding-left:2.2rem!important}[data-copy]::before,[data-copy]::after{content:\"\";position:absolute;width:.6rem;height:.6rem;border:1.5px solid currentColor;border-radius:3px;top:50%;left:.85rem}[data-copy]::before{margin-top:-.45rem}[data-copy]::after{margin:-.25rem 0 0 .22rem;background:#fff}[data-copied]::before{display:none}[data-copied]::after{width:.35rem;height:.65rem;margin:-.42rem 0 0 .2rem;border-width:0 2px 2px 0;border-radius:0;transform:rotate(45deg);background:none}#copy-status:not([data-kind=error]){position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}.note,.ok{padding:.85rem 1.1rem;border-radius:12px;border:1px solid var(--line)}.note{background:#fbf6ec}.ok{background:#f1f6ef}";

fn page(title: &str, back: Option<&str>, nav: Option<Markup>, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · PAS" }
                style { (PreEscaped(STYLE)) (".page-back{display:flex;align-items:center;width:max-content;min-width:1.5rem;min-height:1.5rem;margin:-1rem 0 .25rem -.2rem;color:var(--muted);text-decoration:none}.page-back:hover,.page-back:focus-visible{color:var(--fg)}.copy-box{position:relative}.copy-box pre,.copy-box textarea{padding-inline-end:3.8rem;overflow-wrap:anywhere}.copy-box textarea{display:block;resize:vertical}.copy-box.taper pre{max-height:8.5rem;overflow:hidden;-webkit-mask-image:linear-gradient(180deg,#000 50%,transparent);mask-image:linear-gradient(180deg,#000 50%,transparent)}.copy-box button[data-copy]{position:absolute;inset-block-start:.45rem;inset-inline-end:.9rem;width:2.4rem;height:2.2rem;margin:0}") }
            }
            body {
                @if let Some(nav) = nav { (nav) }
                @if let Some(href) = back { a.page-back href=(href) aria-label="Back" title="Back" { "←" } }
                (body)
            }
        }
    }
}

fn admin_nav() -> Markup {
    html! {
        nav { a href="/" { "Home" } " · " a href="/agents" { "Agents" } " · " a href="/reviews" { "Reviews" } " · "
              a href="/audit" { "Audit" } " · " a href="/fs/" { "Files" } " · "
              form method="post" action="/logout" style="display:inline" { button { "Sign out" } } }
        hr;
    }
}

/// Breadcrumb trail for /fs/ pages: Home · Files / a / b / c. Each part links to its folder.
fn crumbs(path: &str) -> Markup {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    html! {
        nav aria-label="Breadcrumb" {
            a href="/" { "Home" } " · " a href="/fs/" { "Files" }
            @for (i, part) in parts.iter().enumerate() {
                " / "
                @if i + 1 == parts.len() { span aria-current="page" { (part) } }
                @else { a href={ "/fs/" (parts[..=i].join("/")) "/" } { (part) } }
            }
        }
    }
}

pub fn listing(path: &str, entries: &[Entry], cursor: &str) -> Markup {
    let shown = if path.is_empty() {
        "/".to_owned()
    } else {
        format!("/{path}/")
    };
    page(
        &format!("Index of {shown}"),
        Some(
            &(if path.is_empty() {
                "/".to_owned()
            } else {
                format!("/fs/{}", parent_dir(path.trim_end_matches('/')))
            }),
        ),
        Some(crumbs(path)),
        html! {
            h1 { "Index of " (shown) }
            pre {
                @if !path.is_empty() { a href={ "/fs/" (parent_dir(path)) } { "../" } "\n" }
                @for e in entries {
                    @match e.kind {
                        EntryKind::Dir => { a href={ "/fs/" (e.path) "/" } { (e.name) "/" } "\n" }
                        EntryKind::File => { a href={ "/fs/" (e.path) } { (e.name) } "  " (e.size) " bytes  " (short(&e.sha)) "\n" }
                    }
                }
            }
            p { "cursor: " code { (cursor) } " · " a href={ "/changes?since=" (cursor) } { "changes since now" } " · " a href="/changes" { "all files" } }
            p { "New file: open " code { "/edit/<path>" } ", for example " a href={ "/edit/" (if path.is_empty() { String::new() } else { format!("{path}/") }) "new-note.md" } { "/edit/" (if path.is_empty() { String::new() } else { format!("{path}/") }) "new-note.md" } }
        },
    )
}

fn parent_dir(path: &str) -> String {
    match path.rfind('/') {
        Some(i) => format!("{}/", &path[..i]),
        None => String::new(),
    }
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(8)]
}

pub fn file_view(path: &str, content: &str, sha: &str, cursor: &str) -> Markup {
    page(
        path,
        Some(&(format!("/fs/{}", parent_dir(path)))),
        Some(crumbs(path)),
        html! {
            p { a href={ "/edit/" (path) } { "Edit" } }
            h1 { (path) }
            pre { (content) }
            p { "sha: " code { (sha) } " · cursor: " code { (cursor) } }
        },
    )
}

/// A binary file: never shown inline. Only metadata and a download link.
pub fn binary_view(path: &str, size: usize, sha: &str, cursor: &str) -> Markup {
    page(
        path,
        Some(&(format!("/fs/{}", parent_dir(path)))),
        Some(crumbs(path)),
        html! {
            h1 { (path) }
            p { "Binary file, " (size) " bytes. PAS stores it untouched and never opens or displays it." }
            p { a href={ "/fs/" (path) "?raw=1" } { "Download the original" } " · "
                a href={ "/fs/" (path) ".md" } { "Text copy (" (path) ".md)" } }
            p { "sha: " code { (sha) } " · cursor: " code { (cursor) } }
        },
    )
}

pub struct EditView<'a> {
    pub path: &'a str,
    pub content: &'a str,
    pub if_match: Option<&'a str>,
    pub csrf: &'a str,
    pub notice: Option<&'a str>,
    pub attempted: Option<&'a str>,
}

pub fn edit_form(v: EditView) -> Markup {
    let idem = crate::crypto::random_token(12);
    page(
        &format!("Edit {}", v.path),
        Some(
            &(if v.if_match.is_some() {
                format!("/fs/{}", v.path)
            } else {
                format!("/fs/{}", parent_dir(v.path))
            }),
        ),
        Some(crumbs(v.path)),
        html! {
            h1 { "Edit " (v.path) }
            @if let Some(n) = v.notice { p class="note" { (n) } }
            form method="post" action={ "/fs/" (v.path) } {
                input type="hidden" name="_method" value="PUT";
                input type="hidden" name="if_match" value=(v.if_match.unwrap_or(""));
                input type="hidden" name="csrf" value=(v.csrf);
                input type="hidden" name="idempotency_key" value=(idem);
                p { label for="content" { "Full file content" } }
                textarea id="content" name="content" rows="24" { (v.content) }
                p { button type="submit" { "Save" } }
            }
            @if v.if_match.is_some() {
                form method="post" action={ "/fs/" (v.path) } {
                    input type="hidden" name="_method" value="DELETE";
                    input type="hidden" name="if_match" value=(v.if_match.unwrap_or(""));
                    input type="hidden" name="csrf" value=(v.csrf);
                    button type="submit" { "Delete this file" }
                }
            }
            @if let Some(a) = v.attempted {
                h2 { "Your edit (not saved)" }
                pre { (a) }
            }
        },
    )
}

pub fn login(error: Option<&str>) -> Markup {
    page(
        "Sign in",
        Some("/"),
        None,
        html! {
            h1 { "Agent sign-in" }
            p { "Sign in with the PAS login saved in your vault. Your username looks like " code { "agent@org" } "." }
            @if let Some(e) = error { p class="note" { (e) } }
            form method="post" action="/login" {
                p { label { "Username " input name="username" autocomplete="username" required; } }
                p { label { "Password " input type="password" name="password" autocomplete="current-password" required; } }
                p { button type="submit" { "Sign in" } }
            }
            p { "Admins: " a href="/" { "sign in with GitHub" } "." }
        },
    )
}

pub fn landing(github: bool, dev: bool) -> Markup {
    page(
        "PAS",
        None,
        None,
        html! {
            h1 { "PAS" }
            p { "Personal Agent Substrate — a user-owned, Git-backed memory layer shared across your personal AI agents." }
            p { "Your context lives as plain Markdown and originals in your own private GitHub repository. Agents keep their native memory and sync through this relay using revocable vault logins, without ever touching your GitHub credentials." }
            p {
                a href="https://www.prajwalshah.me/projects/personal-agent-substrate" target="_blank" rel="noopener noreferrer" { "Read the writeup ↗" }
                " · "
                a href="https://github.com/prajwalshah19/pas" target="_blank" rel="noopener noreferrer" { "GitHub & self-hosting ↗" }
            }
            hr;
            @if github { p { a href="/auth/github" { "Sign in with GitHub" } " (admins)" } }
            @if dev { p { a href="/auth/dev" { "Dev sign-in" } " (memory backend only)" } }
            p { "Agents: " a href="/login" { "sign in here" } ", then read " a href="/fs/README.md" { "/fs/README.md" } "." }
        },
    )
}

/// A GitHub-backed instance that has no GitHub App yet.
pub fn first_run() -> Markup {
    page(
        "Set up PAS",
        None,
        None,
        html! {
            h1 { "Set up this PAS instance" }
            p { "PAS runs as a GitHub App that you own. It reads and writes only the one repo you install it on." }
            p { a href="/setup/github-app" { "Create the GitHub App" } " (one click on GitHub, then you're back here)." }
            p class="note" { "Registered an App by hand instead? Set " code { "GITHUB_APP_ID" } " and the other " code { "GITHUB_*" } " variables and restart." }
        },
    )
}

pub fn app_setup_blocked(base_url: &str) -> Markup {
    page(
        "Set up PAS",
        Some("/"),
        None,
        html! {
            h1 { "One setting first" }
            p { "Before this instance creates its GitHub App, tell it who owns it: set "
                code { "PAS_ALLOWED_USERS" } " to your GitHub login (comma-separate several; list the organization instead if it will own the App), then restart PAS and open "
                code { (base_url) "/setup/github-app" } " again." }
            p class="note" { "This stops whoever reaches a new instance first from binding it to an App they own. The same list decides who may sign in as an admin." }
        },
    )
}

pub fn app_setup(action: &str, manifest: &str, org: Option<&str>) -> Markup {
    page(
        "Create the GitHub App",
        Some("/"),
        None,
        html! {
            h1 { "Create the GitHub App" }
            p { "GitHub will show the App's settings: access to " strong { "Contents (read and write)" } " and " strong { "Metadata (read)" } " on only the repos you install it on, and push events. You can rename it there. "
                @match org { Some(o) => { "It will belong to the organization " code { (o) } "." }, None => "It will belong to your GitHub account." } }
            form method="post" action=(action) {
                input type="hidden" name="manifest" value=(manifest);
                button { "Create the App on GitHub" }
            }
            details {
                summary { "Create it under a GitHub organization instead" }
                form method="get" action="/setup/github-app" {
                    p { label { "Organization " input name="org" pattern="[A-Za-z0-9-]+" required; } " " button { "Use this organization" } }
                }
            }
        },
    )
}

pub fn app_created(slug: &str, app_url: &str) -> Markup {
    page(
        "App created",
        None,
        None,
        html! {
            h1 { "GitHub App created" }
            p class="ok" { "PAS now runs as " a href=(app_url) { code { (slug) } } ". Its credentials are saved in the data directory, readable only by PAS." }
            p { a href="/auth/github" { "Sign in with GitHub" } " to connect your memory repo." }
        },
    )
}

pub struct Dashboard<'a> {
    pub org: &'a Org,
    pub agents: &'a [Agent],
    pub recent: &'a [AuditRow],
    pub head: Option<&'a str>,
    pub timed_out_reviews: i64,
}

pub fn dashboard(d: Dashboard) -> Markup {
    page(
        "Home",
        None,
        Some(admin_nav()),
        html! {
            h1 { "Memory of " (d.org.admin_name) }
            p { "Org: " code { (d.org.slug) } ". Agents sign in at " code { "/login" } " as " code { "<agent>@" (d.org.slug) } "." }
            @match &d.org.repo_full_name {
                Some(repo) => p class="ok" { "Repo: " code { (repo) } @if let Some(h) = d.head { " · head " code { (short(h)) } } }
                None => p class="note" { "Memory isn't connected to a repo yet. " a href="/setup" { "Finish setup" } "." }
            }
            @if d.timed_out_reviews > 0 {
                p class="note" { (d.timed_out_reviews) " review(s) timed out waiting for peer agents (24h+). " a href="/reviews" { "Inspect" } "." }
            }
            h2 { "Agents" }
            @if d.agents.is_empty() { p { "None yet. " a href="/agents" { "Add one" } "." } }
            ul { @for a in d.agents { li { (a.name) @if a.revoked_at.is_some() { " (revoked)" } } } }
            h2 { "Recent activity" }
            (audit_table(d.recent))
        },
    )
}

pub fn audit_table(rows: &[AuditRow]) -> Markup {
    html! {
        table {
            tr { th { "When (UTC)" } th { "Who" } th { "Action" } th { "Path" } th { "Status" } }
            @for r in rows {
                tr { td { (fmt_time(r.at)) } td { (r.actor) } td { (r.action) } td { (r.path.as_deref().unwrap_or("")) } td { (r.status.unwrap_or(0)) } }
            }
        }
    }
}

pub fn audit_page(rows: &[AuditRow]) -> Markup {
    page(
        "Audit",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Audit log" }
            form method="get" action="/audit" {
                label { "Who " input name="actor" placeholder="agent:grok"; } " "
                label { "Path starts with " input name="path"; } " "
                button { "Filter" }
            }
            (audit_table(rows))
        },
    )
}

pub fn fmt_time(t: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(t)
        .map(|d| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                d.year(),
                d.month() as u8,
                d.day(),
                d.hour(),
                d.minute()
            )
        })
        .unwrap_or_default()
}

pub struct SetupView<'a> {
    pub org: &'a Org,
    pub csrf: &'a str,
    pub template_url: Option<String>,
    pub install_url: Option<String>,
}

pub fn setup(v: SetupView) -> Markup {
    page(
        "Setup",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Set up your memory" }
            @if v.template_url.is_some() || v.install_url.is_some() {
                ol {
                    li { "Create a private repo for your memory (or use one you have): "
                         @match &v.template_url { Some(u) => a href=(u) target="_blank" rel="noopener noreferrer" { "create repo" }, None => "(GitHub not configured)" } }
                    li { "Install the PAS GitHub App on " strong { "only that repo" } ": "
                         @match &v.install_url { Some(u) => a href=(u) { "install" }, None => "(GitHub not configured)" } }
                    li { "GitHub sends you back here and PAS connects the repo. An empty repo, or one without " code { "AGENTS.md" } ", gets the PAS starter files in one commit by " code { "pas" } "." }
                }
            }
            @match &v.org.repo_full_name {
                Some(r) => p class="ok" { "Connected: " code { (r) } },
                None => p class="note" { "Not connected yet." },
            }
            @if v.org.repo_full_name.is_some() {
                h2 { "README" }
                p { "Replace your repo's README.md with the latest PAS template (v" (crate::prompts::VERSION) "). It's one commit by " code { "pas" } "; git keeps the old version." }
                form method="post" action="/setup/readme" {
                    input type="hidden" name="csrf" value=(v.csrf);
                    button { "Update README.md to the latest template" }
                }
            }
        },
    )
}

/// Agents sync every 30–60 minutes; past this, the Agents page marks the last sync late.
const SYNC_LATE_SECS: i64 = 2 * 3600;

/// "just now", "12 min ago", "3 h ago", "2 d ago".
pub fn ago(secs: i64) -> String {
    match secs.max(0) {
        s if s < 60 => "just now".into(),
        s if s < 3600 => format!("{} min ago", s / 60),
        s if s < 86_400 => format!("{} h ago", s / 3600),
        s => format!("{} d ago", s / 86_400),
    }
}

pub fn agents_page(
    agents: &[Agent],
    syncs: &std::collections::HashMap<String, (i64, i64)>,
    now: i64,
    csrf: &str,
    slug: &str,
) -> Markup {
    page(
        "Agents",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Agents" }
            table {
                tr { th { "Name" } th { "Type" } th { "Login" } th { "First sync" } th { "Last sync" } th { "Created" } }
                @for a in agents {
                    tr {
                        td { (a.name) @if a.revoked_at.is_some() { " (revoked)" } }
                        td { (crate::types::provider(&a.provider).label) }
                        td { code { (a.name) "@" (slug) } }
                        @match syncs.get(&a.name) {
                            Some((first, last)) => {
                                td title=(fmt_time(*first)) { (fmt_time(*first).get(..10).unwrap_or("")) }
                                td title=(fmt_time(*last)) {
                                    (ago(now - last))
                                    @if a.revoked_at.is_none() && now - last > SYNC_LATE_SECS { " · late" }
                                }
                            }
                            None => { td { "never" } td { "—" } }
                        }
                        td {
                            div style="display:flex;align-items:flex-start;justify-content:space-between;gap:1em" {
                                span { (fmt_time(a.created_at)) }
                                a href={ "/agents/" (a.id) "/manage" } aria-label={ "Manage " (a.name) } title={ "Manage " (a.name) } { "↗" }
                            }
                        }
                    }
                }
            }
            h2 { "Add an agent" }
            form method="post" action="/agents" {
                input type="hidden" name="csrf" value=(csrf);
                p { label { "Agent type " select name="provider" required {
                    option value="" selected disabled { "Choose a type" }
                    @for p in crate::types::PROVIDERS { option value=(p.id) { (p.label) } }
                } } }
                p { label { "Name " input name="name" placeholder="e.g. marley" required; } }
                p { button { "Create" } }
            }
        },
    )
}

pub struct Credentials<'a> {
    pub provider: &'a str,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub api_key: Option<&'a str>,
    /// (one-line instruction, full onboarding prompt) for this agent.
    pub prompt: Option<(&'a str, &'a str)>,
}

pub const COPY_SCRIPT: &str = include_str!("onboarding-copy.js");

pub fn credentials(c: Credentials) -> Markup {
    page(
        "Save these now",
        Some("/agents"),
        Some(admin_nav()),
        html! {
            @if c.password.is_some() || c.api_key.is_some() {
            h1 { "Save these in the agent's vault now" }
            p class="note" { "They won't be shown again. Don't paste them into the agent's chat." }
            table {
                @for (label, id, value) in [("Username", "username", c.username), ("Password", "password", c.password), ("API key", "api-key", c.api_key)] {
                    @if let Some(v) = value {
                        tr { th { label for=(id) { (label) } } td {
                            input id=(id) type=(if id == "username" { "text" } else { "password" }) readonly value=(v);
                            " " button type="button" data-copy=(id) aria-label=(format!("Copy {label}")) { "Copy" }
                        } }
                    }
                }
            }
            }
            @if let Some((line, prompt)) = c.prompt { (handoff(c.provider, None, line, prompt)) }
            p { a href="/agents" { "Done" } }
        },
    )
}

fn corner_copy(id: &str, label: &str) -> Markup {
    html! { button type="button" data-copy=(id) aria-label=(label) title=(label) {} }
}

fn handoff(provider: &str, contact: Option<&str>, line: &str, prompt: &str) -> Markup {
    html! {
                h2 { "Agent onboarding message" }
                p { "Send this to your agent—it contains no secrets and will prompt you to save the login in its vault first. If the agent asks you to confirm before connecting, reply yes." }
                div class="copy-box taper" {
                    pre id="full-prompt" { (prompt) }
                    (corner_copy("full-prompt", "Copy onboarding prompt"))
                }
                @let p = crate::types::provider(provider);
                @if p.id == "grok" {
                    a href=(format!("https://cursor.com/grok-bot/link/v1/prompt?text={}", urlencoding::encode(line))) target="_blank" rel="noopener noreferrer" data-copy="full-prompt" { "Open draft in primary Grok Bot ↗" }
                } @else if let (Some(number), Some(channel)) = (contact, p.texts) {
                    @match channel {
                        crate::types::Channel::Sms => {
                            a href=(format!("sms:{number}&body={}", urlencoding::encode(line))) data-copy="full-prompt" { "Text " (p.label) " ↗" }
                            p { "Opens Messages to your " (p.label) " and copies the full prompt. Nothing is sent automatically." }
                        }
                        crate::types::Channel::WhatsApp => {
                            a href=(format!("https://wa.me/{}?text={}", number.trim_start_matches('+'), urlencoding::encode(line))) target="_blank" rel="noopener noreferrer" data-copy="full-prompt" { "Message " (p.label) " on WhatsApp ↗" }
                            p { "Opens your " (p.label) " chat in WhatsApp and copies the full prompt. Nothing is sent automatically." }
                        }
                    }
                } @else if p.texts.is_some() && p.web.is_none() {
                    p { "Save your " (p.label) "'s number on its Manage page to text it from here. Each " (p.label) " has its own number." }
                } @else if let Some(url) = p.web {
                    a href=(url) target="_blank" rel="noopener noreferrer" data-copy="full-prompt" { "Copy and open " (p.label) " ↗" }
                    p { "Paste the copied prompt in your " (p.label) " chat. Nothing is sent automatically." }
                }
                details {
                    summary { "Short link (if your agent prefers opening a URL)" }
                    div class="copy-box" {
                        pre id="handoff" { (line) }
                        (corner_copy("handoff", "Copy short link"))
                    }
                }
            p id="copy-status" role="status" {}
            script { (PreEscaped(COPY_SCRIPT)) }
    }
}

fn contact_form(agent: &Agent, csrf: &str) -> Markup {
    let p = crate::types::provider(&agent.provider);
    let channel = match p.texts {
        Some(crate::types::Channel::WhatsApp) => "WhatsApp number",
        _ => "number",
    };
    html! {
        form method="post" action={ "/agents/" (agent.id) "/contact" } {
            input type="hidden" name="csrf" value=(csrf);
            p { label { "Your " (p.label) "'s " (channel) " " input name="contact" type="tel" autocomplete="off" placeholder="+1 415 555 0100" value=(agent.contact.as_deref().unwrap_or("")); }
                " " button { "Save" } }
        }
    }
}

fn undo_form(agent: &Agent, preset: &str, since_input: &str) -> Markup {
    html! {
        form method="get" action={ "/agents/" (agent.id) "/undo" } {
            p {
                label {
                    "Window "
                    select name="preset" {
                        option value="1h" selected[preset == "1h"] { "Last 1 hour" }
                        option value="24h" selected[preset == "24h"] { "Last 24 hours" }
                        option value="7d" selected[preset == "7d"] { "Last 7 days" }
                        option value="30d" selected[preset == "30d"] { "Last 30 days" }
                        option value="all" selected[preset == "all"] { "All recent history" }
                    }
                }
                " "
                label {
                    "or exact UTC time "
                    input name="since" value=(since_input) placeholder="YYYY-MM-DD or YYYY-MM-DD HH:MM";
                }
            }
            p { button { "Preview undo" } }
        }
    }
}

pub fn manage_agent(agent: &Agent, csrf: &str, line: &str, prompt: &str) -> Markup {
    page(
        "Manage agent",
        Some("/agents"),
        Some(admin_nav()),
        html! {
            h1 { "Manage " (agent.name) }
            @if let Some(revoked) = agent.revoked_at {
                p.note { "This agent was revoked on " (fmt_time(revoked)) " UTC." }
            } @else {
                (handoff(&agent.provider, agent.contact.as_deref(), line, prompt))
                @if crate::types::provider(&agent.provider).texts.is_some() { (contact_form(agent, csrf)) }
                h2 { "Manage" }
                form method="post" action={ "/agents/" (agent.id) "/key" } { input type="hidden" name="csrf" value=(csrf); button { "New API key" } }
                form method="post" action={ "/agents/" (agent.id) "/reset" } { input type="hidden" name="csrf" value=(csrf); button { "New password" } }
                form method="post" action={ "/agents/" (agent.id) "/revoke" } { input type="hidden" name="csrf" value=(csrf); button { "Revoke" } }
            }
            h2 { "Undo writes" }
            p { "Revert changes made by " (agent.name) " since a cutoff time as a new forward commit. Files modified later by another author are skipped." }
            (undo_form(agent, "24h", ""))
        },
    )
}

pub fn message(title: &str, msg: &str) -> Markup {
    page(
        title,
        Some("/"),
        None,
        html! { h1 { (title) } p { (msg) } p { a href="/" { "Home" } } },
    )
}

/// A failed request, shown to a browser. Keeps the stable `code` visible for browser agents.
pub fn error_page(status: u16, code: &str, message: &str, back: &str) -> Markup {
    page(
        "Error",
        Some(back),
        None,
        html! {
            h1 { "Something went wrong" }
            p.note { (message) }
            p { small { "HTTP " (status) " · " code { (code) } } }
            p { a href="/" { "Home" } }
        },
    )
}

pub fn review_queued(
    path: &str,
    review_id: &str,
    status_url: &str,
    reasons: &[String],
    masked: &[String],
) -> Markup {
    page(
        "Waiting for review",
        Some(&format!("/fs/{}", parent_dir(path))),
        Some(crumbs(path)),
        html! {
            h1 { "Waiting for peer review" }
            p.note { "Nothing changed yet. This write to " code { (path) } " is waiting for peer-agent approval before landing in memory." }
            @if !reasons.is_empty() {
                p { "Why: " (reasons.join(", ")) "." }
            }
            @for m in masked { p { (m) } }
            p { "Review: " code { (review_id) } " · " a href=(status_url) { "Check status" } }
        },
    )
}

fn quorum_label(rev: &Review) -> String {
    let base = if rev.required_approvals == 1 {
        "1 peer".to_owned()
    } else {
        format!("{} peers", rev.required_approvals)
    };
    if rev.require_cross_provider != 0 {
        format!("{base} (cross-provider)")
    } else {
        base
    }
}

fn review_items_markup(items: &[ReviewItemPreview]) -> Markup {
    html! {
        @for item in items {
            h3 {
                (item.op) " " code { (item.path) }
                @if let Some(from) = &item.from_path { " (from " code { (from) } ")" }
            }
            @if let Some(c) = &item.conflict {
                p.note { "Conflict: " (c) }
            }
            @for m in &item.masked {
                p { "Masked " (m.kind) " on line " (m.line) "." }
            }
            @if item.missing_blob {
                p.note { "Staged content expired in the repository." }
            } @else if item.binary {
                p { "Binary file, " (item.size) " bytes (not shown inline)." }
            } @else if let Some(diff) = &item.diff {
                pre { (diff) }
            }
        }
    }
}

fn review_votes_markup(votes: &[ReviewVote]) -> Markup {
    html! {
        @if !votes.is_empty() {
            h2 { "Peer votes" }
            table {
                tr { th { "When (UTC)" } th { "Agent" } th { "Decision" } th { "Reason" } }
                @for v in votes {
                    tr {
                        td { (fmt_time(v.created_at)) }
                        td { (v.agent_name) " (" (v.agent_provider) ")" }
                        td { (v.decision) }
                        td { (v.reason.as_deref().unwrap_or("")) }
                    }
                }
            }
        }
    }
}

pub fn reviews_list(reviews: &[Review], now: i64) -> Markup {
    page(
        "Reviews",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Reviews" }
            p { "High-impact agent writes are reviewed by peer agents automatically. Pending reviews unreviewed after 24h appear as timed out; you can inspect or override any review here." }
            @if reviews.is_empty() {
                p { "No reviews yet." }
            } @else {
                table {
                    tr { th { "When (UTC)" } th { "Agent" } th { "Change" } th { "Why" } th { "Quorum" } th { "Status" } th { "Decided by" } th {} }
                    @for r in reviews {
                        @let st = r.external_status(now);
                        tr {
                            td { (fmt_time(r.created_at)) }
                            td { (r.agent_name) }
                            td { (r.summary) }
                            td { (r.reason_list().join(", ")) }
                            td { (quorum_label(r)) }
                            td { (if st == "timed_out" { "timed out (24h+)" } else { st }) }
                            td { (r.decided_by.as_deref().unwrap_or("—")) }
                            td { a href={ "/reviews/" (r.id) } title="Inspect review" { "↗" } }
                        }
                    }
                }
            }
        },
    )
}

pub fn review_detail(
    rev: &Review,
    items: &[ReviewItemPreview],
    votes: &[ReviewVote],
    warnings: &[String],
    can_approve: bool,
    now: i64,
    csrf: &str,
) -> Markup {
    let status = rev.external_status(now);
    page(
        &format!("Review {}", rev.id),
        Some("/reviews"),
        Some(admin_nav()),
        html! {
            h1 { "Review: " (rev.summary) }
            p {
                "Agent: " strong { (rev.agent_name) } " (" (rev.author_provider) ")"
                " · queued " (fmt_time(rev.created_at)) " UTC"
                " · quorum: " (quorum_label(rev))
                " · status: " strong { (if status == "timed_out" { "timed out (24h+)" } else { status }) }
                @if let Some(by) = &rev.decided_by { " · by " (by) }
                @if let Some(sha) = &rev.commit_sha { " · commit " code { (short(sha)) } }
            }
            p { "Why: " (rev.reason_list().join(", ")) "." }
            @if let Some(pr) = &rev.proposer_reason {
                p { "Proposer note: " (pr) }
            }
            @if let Some(note) = &rev.decision_note {
                p.note { "Note: " (note) }
            }
            @for w in warnings {
                p.note { (w) }
            }
            (review_votes_markup(votes))
            (review_items_markup(items))
            @if status == "pending" || status == "timed_out" {
                hr;
                form method="post" action={ "/reviews/" (rev.id) "/approve" } style="display:inline-block;margin-right:.5rem" {
                    input type="hidden" name="csrf" value=(csrf);
                    button disabled[!can_approve] { "Approve and commit" }
                }
                form method="post" action={ "/reviews/" (rev.id) "/reject" } style="display:inline-block" {
                    input type="hidden" name="csrf" value=(csrf);
                    input name="note" placeholder="Optional reason";
                    " "
                    button { "Reject" }
                }
            }
        },
    )
}

pub fn peer_reviews_list(entries: &[PeerReviewEntry], csrf: &str, now: i64) -> Markup {
    page(
        "Pending peer reviews",
        Some("/fs/"),
        None,
        html! {
            h1 { "Pending peer reviews" }
            @if entries.is_empty() {
                p { "No reviews waiting for your vote." }
            } @else {
                @for entry in entries {
                    @let rev = &entry.review;
                    hr;
                    h2 { a href={ "/reviews/" (rev.id) "/peer" } { (rev.summary) } }
                    p {
                        "From " strong { (rev.agent_name) } " (" (rev.author_provider) ")"
                        " · queued " (fmt_time(rev.created_at)) " UTC"
                        " · quorum: " (quorum_label(rev))
                        @if rev.is_timed_out(now) { " · timed out (24h+)" }
                    }
                    p { "Why: " (rev.reason_list().join(", ")) "." }
                    @if let Some(pr) = &rev.proposer_reason { p { "Proposer note: " (pr) } }
                    @for w in &entry.warnings { p.note { (w) } }
                    (review_votes_markup(&entry.votes))
                    (review_items_markup(&entry.items))
                    form method="post" action={ "/reviews/" (rev.id) "/vote" } {
                        input type="hidden" name="csrf" value=(csrf);
                        p { input name="reason" placeholder="Short reason (required for reject)"; }
                        p {
                            button name="decision" value="approve" { "Approve" }
                            " "
                            button name="decision" value="reject" { "Reject" }
                        }
                    }
                }
            }
        },
    )
}

pub fn peer_review_detail(
    rev: &Review,
    items: &[ReviewItemPreview],
    votes: &[ReviewVote],
    warnings: &[String],
    already_voted: bool,
    now: i64,
    csrf: &str,
) -> Markup {
    let status = rev.external_status(now);
    page(
        &format!("Peer review {}", rev.id),
        Some("/reviews/pending"),
        None,
        html! {
            h1 { "Peer review: " (rev.summary) }
            p {
                "From " strong { (rev.agent_name) } " (" (rev.author_provider) ")"
                " · quorum: " (quorum_label(rev))
                " · status: " strong { (status) }
            }
            p { "Why: " (rev.reason_list().join(", ")) "." }
            @if let Some(pr) = &rev.proposer_reason { p { "Proposer note: " (pr) } }
            @for w in warnings { p.note { (w) } }
            (review_votes_markup(votes))
            (review_items_markup(items))
            @if already_voted {
                p.ok { "You already voted on this review." }
            } @else if status == "pending" || status == "timed_out" {
                hr;
                form method="post" action={ "/reviews/" (rev.id) "/vote" } {
                    input type="hidden" name="csrf" value=(csrf);
                    p { input name="reason" placeholder="Short reason"; }
                    p {
                        button name="decision" value="approve" { "Approve" }
                        " "
                        button name="decision" value="reject" { "Reject" }
                    }
                }
            }
        },
    )
}

pub fn review_status(rev: &Review, status: &str, paths: &[&str], votes: &[ReviewVote]) -> Markup {
    page(
        &format!("Review {}", rev.id),
        Some("/fs/"),
        None,
        html! {
            h1 { "Review " code { (rev.id) } }
            p { "Status: " strong { (status) } " · quorum: " (quorum_label(rev)) }
            p { "Change: " (rev.summary) }
            p { "Why: " (rev.reason_list().join(", ")) "." }
            @if !paths.is_empty() {
                p { "Paths: " code { (paths.join(", ")) } }
            }
            @if let Some(sha) = &rev.commit_sha {
                p.ok { "Approved" @if let Some(by) = &rev.decided_by { " by " (by) } " and committed at cursor " code { (sha) } "." }
            }
            @if let Some(note) = &rev.decision_note {
                p.note { "Note: " (note) }
            }
            (review_votes_markup(votes))
        },
    )
}

pub struct UndoView<'a> {
    pub agent: &'a Agent,
    pub since_input: &'a str,
    pub preset: &'a str,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub notice: Option<&'a str>,
    pub plan: Option<(&'a str, &'a UndoPlan)>,
}

pub fn undo_page(v: UndoView) -> Markup {
    let manage_href = format!("/agents/{}/manage", v.agent.id);
    page(
        &format!("Undo {}", v.agent.name),
        Some(&manage_href),
        Some(admin_nav()),
        html! {
            h1 { "Undo writes from " (v.agent.name) @if v.agent.revoked_at.is_some() { " (revoked)" } }
            p { "Revert changes made by " (v.agent.name) " since a point in time as a new forward commit. Files later edited by another author are skipped and listed as conflicts." }
            @if let Some(e) = v.error { p.note { (e) } }
            @if let Some(n) = v.notice { p.note { (n) } }
            (undo_form(v.agent, v.preset, v.since_input))
            @if let Some((since_label, plan)) = v.plan {
                hr;
                h2 { "Preview: undo " (v.agent.name) " since " (since_label) " UTC" }
                p { "Current head: " code { (short(&plan.head)) } }
                @if let Some(w) = &plan.warning {
                    p.note { (w) }
                } @else if plan.target_commits.is_empty() {
                    p { "No commits by " (v.agent.name) " since " (since_label) " UTC." }
                } @else {
                    p { (plan.target_commits.len()) " commit(s) by " (v.agent.name) " in this window." }
                    @if !plan.conflicts.is_empty() {
                        h3 { "Skipped conflicts (" (plan.conflicts.len()) ")" }
                        p.note { "These files were changed later by another author and will not be overwritten:" }
                        ul {
                            @for c in &plan.conflicts {
                                li {
                                    code { (c.path) } " — changed later by " strong { (c.later_author) }
                                    " (" code { (short(&c.later_sha)) } "): " (c.later_message)
                                }
                            }
                        }
                    }
                    @if plan.actions.is_empty() {
                        p { "No files can be cleanly reverted." }
                    } @else {
                        h3 { "Files to revert (" (plan.actions.len()) ")" }
                        @for a in &plan.actions {
                            h3 { (a.kind.label()) " " code { (a.path) } }
                            @if a.binary {
                                p { "Binary file (diff not shown inline)." }
                            } @else if let Some(diff) = &a.diff {
                                pre { (diff) }
                            }
                        }
                        form method="post" action={ "/agents/" (v.agent.id) "/undo" } {
                            input type="hidden" name="csrf" value=(v.csrf);
                            input type="hidden" name="since" value=(plan.since);
                            input type="hidden" name="expected_head" value=(plan.head);
                            button { "Undo these changes" }
                        }
                    }
                }
            }
        },
    )
}
