//! Server-rendered pages. Plain HTML, no JavaScript: browser agents must be able to read
//! and submit every page.

use crate::repo::{Entry, EntryKind};
use crate::review::ReviewItemPreview;
use crate::store::{Agent, AuditRow, DeviceCode, Org, Review};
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
                style { (PreEscaped(STYLE)) (".page-back{display:flex;align-items:center;width:max-content;min-width:1.5rem;min-height:1.5rem;margin:-1rem 0 .25rem -.2rem;color:var(--muted);text-decoration:none}.page-back:hover,.page-back:focus-visible{color:var(--fg)}.copy-box{position:relative}.copy-box pre,.copy-box textarea{padding-inline-end:3.8rem;overflow-wrap:anywhere}.copy-box textarea{display:block;resize:vertical}.copy-box button[data-copy]{position:absolute;inset-block-start:.45rem;inset-inline-end:.9rem;width:2.4rem;height:2.2rem;margin:0}") }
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
        nav { a href="/" { "Home" } " · " a href="/agents" { "Agents" } " · " a href="/reviews" { "Reviews" } " · " a href="/undo" { "Undo" } " · " a href="/device/approve" { "Device codes" } " · "
              a href="/import" { "Import context" } " · " a href="/bundle" { "Copy for an agent" } " · " a href="/paste" { "Paste updates" } " · " a href="/audit" { "Audit" } " · "
              a href="/fs/" { "Files" } " · "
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
                p { label { "One-time code (only if set up) " input name="totp" inputmode="numeric" autocomplete="one-time-code"; } }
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
            p { "A memory you own, shared with your personal agents." }
            @if github { p { a href="/auth/github" { "Sign in with GitHub" } " (admins)" } }
            @if dev { p { a href="/auth/dev" { "Dev sign-in" } " (memory backend only)" } }
            p { "Agents: " a href="/login" { "sign in here" } ", then read " a href="/fs/README.md" { "/fs/README.md" } "." }
        },
    )
}

pub struct Dashboard<'a> {
    pub org: &'a Org,
    pub agents: &'a [Agent],
    pub recent: &'a [AuditRow],
    pub head: Option<&'a str>,
    pub pending_reviews: i64,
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
            @if d.pending_reviews > 0 {
                p class="note" { (d.pending_reviews) " agent write(s) waiting for review. " a href="/reviews" { "Review now" } "." }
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
            ol {
                li { "Create a private repo from the PAS template: "
                     @match &v.template_url { Some(u) => a href=(u) { "create repo" }, None => "(GitHub not configured)" } }
                li { "Install the PAS GitHub App on " strong { "only that repo" } ": "
                     @match &v.install_url { Some(u) => a href=(u) { "install" }, None => "(GitHub not configured)" } }
                li { "GitHub sends you back here and PAS connects the repo." }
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

pub fn import_page(source: Option<&str>, result: Option<(&str, &str)>) -> Markup {
    page(
        "Import context",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Import context" }
            p { "Bring context from anywhere (a Drive folder, Notion, an export, another agent's memory) into PAS as originals, with text copies, a manifest, and hubs. The agent doing the import needs access to the source." }
            form method="get" action="/import" {
                p { label { "What to import " input name="source" size="60" value=(source.unwrap_or("")) placeholder="my Google Drive folder \"Instinct\", including nested folders" required; } }
                p { label { "Short name for it (optional) " input name="origin" placeholder="google-drive"; } }
                p { button { "Build import prompt" } }
            }
            @if let Some((line, prompt)) = result {
                h2 { "Send this to the agent" }
                pre { "Follow the instructions at " (line) }
                details {
                    summary { "Full import prompt" }
                    textarea rows="40" readonly { (prompt) }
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
                tr { th { "Name" } th { "Type" } th { "Login" } th { "TOTP" } th { "First sync" } th { "Last sync" } th { "Created" } }
                @for a in agents {
                    tr {
                        td { (a.name) @if a.revoked_at.is_some() { " (revoked)" } }
                        td { (crate::types::provider(&a.provider).label) }
                        td { @if a.password_hash.is_some() { code { (a.name) "@" (slug) } } @else { "device only" } }
                        td { @if a.totp_secret.is_some() { "on" } @else { "off" } }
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
                                @if a.revoked_at.is_none() {
                                    a href={ "/agents/" (a.id) "/manage" } aria-label={ "Manage " (a.name) } title={ "Manage " (a.name) } { "↗" }
                                }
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
                p { label { input type="checkbox" name="totp"; " Require a one-time code (only if the agent's vault supports TOTP)" } }
                p { button { "Create" } }
            }
        },
    )
}

pub struct Credentials<'a> {
    pub provider: &'a str,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub totp_secret: Option<&'a str>,
    pub totp_uri: Option<&'a str>,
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
                @for (label, id, value) in [("Username", "username", c.username), ("Password", "password", c.password), ("TOTP secret", "totp", c.totp_secret), ("TOTP URI", "totp-uri", c.totp_uri), ("API key", "api-key", c.api_key)] {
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
                p { "After the login is in its vault, send the agent this one line. It contains no secrets." }
                div class="copy-box" {
                    pre id="handoff" { (line) }
                    (corner_copy("handoff", "Copy onboarding message"))
                }
                @let p = crate::types::provider(provider);
                @if p.id == "grok" {
                    a href=(format!("https://cursor.com/grok-bot/link/v1/prompt?text={}", urlencoding::encode(line))) target="_blank" rel="noopener noreferrer" { "Open draft in primary Grok Bot ↗" }
                } @else if let (Some(number), Some(channel)) = (contact, p.texts) {
                    @match channel {
                        crate::types::Channel::Sms => {
                            a href=(format!("sms:{number}&body={}", urlencoding::encode(line))) data-copy="handoff" { "Text " (p.label) " ↗" }
                            p { "Opens Messages to your " (p.label) " with the message filled in, and copies it in case Messages leaves it out. Nothing is sent automatically." }
                        }
                        crate::types::Channel::WhatsApp => {
                            a href=(format!("https://wa.me/{}?text={}", number.trim_start_matches('+'), urlencoding::encode(line))) target="_blank" rel="noopener noreferrer" data-copy="handoff" { "Message " (p.label) " on WhatsApp ↗" }
                            p { "Opens your " (p.label) " chat in WhatsApp with the message filled in. Nothing is sent automatically." }
                        }
                    }
                } @else if p.texts.is_some() && p.web.is_none() {
                    p { "Save your " (p.label) "'s number on its Manage page to text it from here. Each " (p.label) " has its own number." }
                } @else if let Some(url) = p.web {
                    a href=(url) target="_blank" rel="noopener noreferrer" data-copy="handoff" { "Copy and open " (p.label) " ↗" }
                    p { "Paste the copied message in your " (p.label) " chat. Nothing is sent automatically." }
                }
                details {
                    summary { "Full onboarding prompt (same thing, if the agent can't open links)" }
                    div class="copy-box" {
                        textarea id="full-prompt" rows="22" readonly { (prompt) }
                        (corner_copy("full-prompt", "Copy full prompt"))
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

pub fn manage_agent(agent: &Agent, csrf: &str, line: &str, prompt: &str) -> Markup {
    page(
        "Manage agent",
        Some("/agents"),
        Some(admin_nav()),
        html! {
            h1 { "Manage " (agent.name) }
            (handoff(&agent.provider, agent.contact.as_deref(), line, prompt))
            @if crate::types::provider(&agent.provider).texts.is_some() { (contact_form(agent, csrf)) }
            h2 { "Manage" }
                                    form method="post" action={ "/agents/" (agent.id) "/key" } { input type="hidden" name="csrf" value=(csrf); button { "New API key" } }
                                    form method="post" action={ "/agents/" (agent.id) "/reset" } { input type="hidden" name="csrf" value=(csrf); input type="hidden" name="totp" value=(if agent.totp_secret.is_some() { "on" } else { "" }); button { "New password" } }
                                    form method="post" action={ "/agents/" (agent.id) "/revoke" } { input type="hidden" name="csrf" value=(csrf); button { "Revoke" } }
                                    p { a href={ "/undo?agent=" (agent.id) } { "Undo writes from " (agent.name) } }
        },
    )
}

pub fn device_approve(pending: &[DeviceCode], csrf: &str, message: Option<&str>) -> Markup {
    page(
        "Device codes",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Approve a device code" }
            @if let Some(m) = message { p class="ok" { (m) } }
            p { "An agent without a vault asked for access. Check the name and code match what it showed you." }
            @if pending.is_empty() { p { "No pending codes." } }
            @for d in pending {
                form method="post" action="/device/approve" {
                    input type="hidden" name="csrf" value=(csrf);
                    input type="hidden" name="user_code" value=(d.user_code);
                    p { strong { (d.agent_name) } " · code " code { (d.user_code) } " · expires " (fmt_time(d.expires_at)) " UTC " }
                    button name="action" value="approve" { "Approve (24 h, read + create only)" } " "
                    button name="action" value="deny" { "Deny" }
                }
            }
        },
    )
}

pub fn bundle_form(files: &[Entry], agents: &[Agent], csrf: &str) -> Markup {
    page(
        "Copy for an agent",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Copy memory for an agent (L0)" }
            form method="post" action="/bundle" {
                input type="hidden" name="csrf" value=(csrf);
                p { label { "Agent " select name="agent" { option value="" { "(none)" } @for a in agents { @if a.revoked_at.is_none() { option value=(a.id) { (a.name) } } } } } }
                p { label { "Size limit (characters) " input name="limit" value="8000"; } }
                p { "Files:" }
                @for f in files { @if f.path != "README.md" { label { input type="checkbox" name="file" value=(f.path) checked[f.path == "profile.md"]; " " (f.path) } br; } }
                p { button { "Build bundle" } }
            }
        },
    )
}

pub fn bundle_result(text: &str, changed_since_last: Option<&[String]>) -> Markup {
    page(
        "Bundle",
        Some("/bundle"),
        Some(admin_nav()),
        html! {
            h1 { "Copy this into the agent" }
            @if let Some(c) = changed_since_last {
                p { "Changed since this agent's last bundle: " @if c.is_empty() { "nothing" } @else { (c.join(", ")) } }
            }
            textarea rows="30" readonly { (text) }
        },
    )
}

pub fn paste_form(agents: &[Agent], csrf: &str, text: &str, error: Option<&str>) -> Markup {
    page(
        "Paste updates",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Paste updates from an agent (L0)" }
            p { "One block per file: a line " code { "=== <path>" } " followed by the file's full new content." }
            @if let Some(e) = error { p class="note" { (e) } }
            form method="post" action="/paste" {
                input type="hidden" name="csrf" value=(csrf);
                input type="hidden" name="step" value="preview";
                p { label { "From agent " select name="agent" required { @for a in agents { @if a.revoked_at.is_none() { option value=(a.id) { (a.name) } } } } } }
                textarea name="text" rows="20" { (text) }
                p { button { "Preview" } }
            }
        },
    )
}

pub fn paste_preview(
    diffs: &[(String, String)],
    agent_id: &str,
    agent_name: &str,
    text: &str,
    csrf: &str,
    notices: &[String],
) -> Markup {
    page(
        "Review updates",
        Some("/paste"),
        Some(admin_nav()),
        html! {
            h1 { "Review: " (diffs.len()) " file(s) from " (agent_name) }
            @for notice in notices { p { (notice) } }
            @for (path, diff) in diffs { h3 { (path) } pre { (diff) } }
            form method="post" action="/paste" {
                input type="hidden" name="csrf" value=(csrf);
                input type="hidden" name="step" value="commit";
                input type="hidden" name="agent" value=(agent_id);
                input type="hidden" name="text" value=(text);
                button { "Commit these changes" }
            }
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
            h1 { "Waiting for owner review" }
            p.note { "Nothing changed yet. This write to " code { (path) } " requires owner approval before landing in memory." }
            @if !reasons.is_empty() {
                p { "Why: " (reasons.join(", ")) "." }
            }
            @for m in masked { p { (m) } }
            p { "Review: " code { (review_id) } " · " a href=(status_url) { "Check status" } }
        },
    )
}

pub fn reviews_list(reviews: &[Review]) -> Markup {
    page(
        "Reviews",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Reviews" }
            p { "High-impact agent writes wait here until you approve or reject them. Nothing changes on main until approved." }
            @if reviews.is_empty() {
                p { "No reviews yet." }
            } @else {
                table {
                    tr { th { "When (UTC)" } th { "Agent" } th { "Change" } th { "Why" } th { "Status" } th {} }
                    @for r in reviews {
                        tr {
                            td { (fmt_time(r.created_at)) }
                            td { (r.agent_name) }
                            td { (r.summary) }
                            td { (r.reason_list().join(", ")) }
                            td { (if r.status == "committing" { "pending" } else { r.status.as_str() }) }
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
    warnings: &[String],
    can_approve: bool,
    csrf: &str,
) -> Markup {
    let status = if rev.status == "committing" {
        "pending"
    } else {
        rev.status.as_str()
    };
    page(
        &format!("Review {}", rev.id),
        Some("/reviews"),
        Some(admin_nav()),
        html! {
            h1 { "Review: " (rev.summary) }
            p {
                "Agent: " strong { (rev.agent_name) }
                " · queued " (fmt_time(rev.created_at)) " UTC"
                " · status: " strong { (status) }
                @if let Some(sha) = &rev.commit_sha { " · commit " code { (short(sha)) } }
            }
            p { "Why: " (rev.reason_list().join(", ")) "." }
            @if let Some(note) = &rev.decision_note {
                p.note { "Note: " (note) }
            }
            @for w in warnings {
                p.note { (w) }
            }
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
            @if status == "pending" {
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

pub fn review_status(rev: &Review, status: &str, paths: &[&str]) -> Markup {
    page(
        &format!("Review {}", rev.id),
        Some("/fs/"),
        None,
        html! {
            h1 { "Review " code { (rev.id) } }
            p { "Status: " strong { (status) } }
            p { "Change: " (rev.summary) }
            p { "Why: " (rev.reason_list().join(", ")) "." }
            @if !paths.is_empty() {
                p { "Paths: " code { (paths.join(", ")) } }
            }
            @if let Some(sha) = &rev.commit_sha {
                p.ok { "Approved and committed at cursor " code { (sha) } "." }
            }
            @if let Some(note) = &rev.decision_note {
                p.note { "Owner note: " (note) }
            }
        },
    )
}

pub struct UndoView<'a> {
    pub agents: &'a [Agent],
    pub selected_agent: Option<&'a str>,
    pub since_input: &'a str,
    pub preset: &'a str,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub notice: Option<&'a str>,
    pub plan: Option<(&'a Agent, &'a str, &'a UndoPlan)>,
}

pub fn undo_page(v: UndoView) -> Markup {
    page(
        "Undo agent writes",
        Some("/"),
        Some(admin_nav()),
        html! {
            h1 { "Undo agent writes" }
            p { "Revert one agent's changes since a point in time as a new forward commit. Files later edited by another author are skipped and listed as conflicts." }
            @if let Some(e) = v.error { p.note { (e) } }
            @if let Some(n) = v.notice { p.note { (n) } }
            form method="get" action="/undo" {
                p {
                    label {
                        "Agent "
                        select name="agent" required {
                            @for a in v.agents {
                                option value=(a.id) selected[v.selected_agent == Some(a.id.as_str()) || v.selected_agent == Some(a.name.as_str())] {
                                    (a.name) @if a.revoked_at.is_some() { " (revoked)" }
                                }
                            }
                        }
                    }
                }
                p {
                    label {
                        "Window "
                        select name="preset" {
                            option value="1h" selected[v.preset == "1h"] { "Last 1 hour" }
                            option value="24h" selected[v.preset == "24h"] { "Last 24 hours" }
                            option value="7d" selected[v.preset == "7d"] { "Last 7 days" }
                            option value="30d" selected[v.preset == "30d"] { "Last 30 days" }
                            option value="all" selected[v.preset == "all"] { "All recent history" }
                        }
                    }
                    " "
                    label {
                        "or exact UTC time "
                        input name="since" value=(v.since_input) placeholder="YYYY-MM-DD or YYYY-MM-DD HH:MM";
                    }
                }
                p { button { "Preview undo" } }
            }
            @if let Some((agent, since_label, plan)) = v.plan {
                hr;
                h2 { "Preview: undo " (agent.name) " since " (since_label) " UTC" }
                p { "Current head: " code { (short(&plan.head)) } }
                @if let Some(w) = &plan.warning {
                    p.note { (w) }
                } @else if plan.target_commits.is_empty() {
                    p { "No commits by " (agent.name) " since " (since_label) " UTC." }
                } @else {
                    p { (plan.target_commits.len()) " commit(s) by " (agent.name) " in this window." }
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
                        form method="post" action="/undo" {
                            input type="hidden" name="csrf" value=(v.csrf);
                            input type="hidden" name="agent" value=(agent.id);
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
