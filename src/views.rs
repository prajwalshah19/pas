//! Server-rendered pages. Plain HTML, no JavaScript: browser agents must be able to read
//! and submit every page.

use crate::repo::{Entry, EntryKind};
use crate::store::{Agent, AuditRow, DeviceCode, Org};
use maud::{DOCTYPE, Markup, PreEscaped, html};

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;line-height:1.5}\
pre{white-space:pre-wrap;background:#f6f6f6;padding:1rem;border-radius:6px}\
textarea{width:100%;font-family:ui-monospace,monospace}table{border-collapse:collapse}\
td,th{padding:.25rem .75rem;border-bottom:1px solid #ddd;text-align:left}\
.note{background:#fff8e1;padding:.75rem;border-radius:6px}.ok{background:#e8f5e9;padding:.75rem;border-radius:6px}\
code{background:#f0f0f0;padding:0 .25rem;border-radius:3px}";

pub fn page(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · PAS" }
                style { (PreEscaped(STYLE)) }
            }
            body { (body) }
        }
    }
}

fn admin_nav() -> Markup {
    html! {
        nav { a href="/" { "Home" } " · " a href="/agents" { "Agents" } " · " a href="/device/approve" { "Device codes" } " · "
              a href="/import" { "Import context" } " · " a href="/bundle" { "Copy for an agent" } " · " a href="/paste" { "Paste updates" } " · " a href="/audit" { "Audit" } " · "
              a href="/fs/" { "Files" } " · "
              form method="post" action="/logout" style="display:inline" { button { "Sign out" } } }
        hr;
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
        html! {
            p { a href={ "/fs/" (parent_dir(path)) } { "← folder" } " · " a href={ "/edit/" (path) } { "Edit" } }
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
        html! {
            p { a href={ "/fs/" (parent_dir(path)) } { "← folder" } }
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
        html! {
            p { a href={ "/fs/" (v.path) } { "← back" } }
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
}

pub fn dashboard(d: Dashboard) -> Markup {
    page(
        "Home",
        html! {
            (admin_nav())
            h1 { "Memory of " (d.org.admin_name) }
            p { "Org: " code { (d.org.slug) } ". Agents sign in at " code { "/login" } " as " code { "<agent>@" (d.org.slug) } "." }
            @match &d.org.repo_full_name {
                Some(repo) => p class="ok" { "Repo: " code { (repo) } @if let Some(h) = d.head { " · head " code { (short(h)) } } }
                None => p class="note" { "Memory isn't connected to a repo yet. " a href="/setup" { "Finish setup" } "." }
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
        html! {
            (admin_nav())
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
        html! {
            (admin_nav())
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
        html! {
            (admin_nav())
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

pub fn agents_page(agents: &[Agent], csrf: &str, slug: &str) -> Markup {
    page(
        "Agents",
        html! {
            (admin_nav())
            h1 { "Agents" }
            table {
                tr { th { "Name" } th { "Type" } th { "Login" } th { "One-time code" } th { "Created" } th { "" } }
                @for a in agents {
                    tr {
                        td { (a.name) } td { (a.provider) }
                        td { @if a.password_hash.is_some() { code { (a.name) "@" (slug) } } @else { "device only" } }
                        td { @if a.totp_secret.is_some() { "on" } @else { "off" } }
                        td { (fmt_time(a.created_at)) }
                        td {
                            @if a.revoked_at.is_some() { "revoked" } @else {
                                form method="post" action={ "/agents/" (a.id) "/key" } style="display:inline" { input type="hidden" name="csrf" value=(csrf); button { "New API key" } }
                                " "
                                form method="post" action={ "/agents/" (a.id) "/reset" } style="display:inline" { input type="hidden" name="csrf" value=(csrf); input type="hidden" name="totp" value=(if a.totp_secret.is_some() { "on" } else { "" }); button { "New password" } }
                                " "
                                form method="post" action={ "/agents/" (a.id) "/revoke" } style="display:inline" { input type="hidden" name="csrf" value=(csrf); button { "Revoke" } }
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
                    option value="muse" { "Muse" } option value="grok" { "Grok Bot" }
                    option value="instinct" { "Instinct" } option value="other" { "Other" }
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

pub fn credentials(c: Credentials) -> Markup {
    page(
        "Save these now",
        html! {
            (admin_nav())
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
            @if let Some((line, prompt)) = c.prompt {
                h2 { "Then give the agent this" }
                p { "After the login is in its vault, send the agent this one line. It contains no secrets." }
                pre id="handoff" { (line) }
                button type="button" data-copy="handoff" { "Copy onboarding message" }
                @match c.provider {
                    "muse" => { " " button type="button" data-copy="handoff" data-open-muse="true" { "Copy and open Muse" }
                        p { "Paste the copied message in your Muse chat. Nothing is sent automatically." } }
                    "grok" => { " " a href=(format!("grokbot://app/v1/prompt?text={}", urlencoding::encode(line))) { "Open draft in primary Grok Bot" } }
                    "instinct" => { p { "Paste the copied message into your existing Instinct conversation." } }
                    _ => {}
                }
                details {
                    summary { "Full onboarding prompt (same thing, if the agent can't open links)" }
                    textarea id="full-prompt" rows="22" readonly { (prompt) }
                    button type="button" data-copy="full-prompt" { "Copy full prompt" }
                }
            }
            p id="copy-status" role="status" {}
            script { (PreEscaped(r#"document.addEventListener('click', async event => {
                const button = event.target.closest('button[data-copy]');
                if (!button) return;
                const field = document.getElementById(button.dataset.copy);
                const status = document.getElementById('copy-status');
                try {
                    await navigator.clipboard.writeText(field.value ?? field.textContent);
                    if (button.dataset.openMuse) { window.location.assign('https://muse.ai/'); return; }
                    status.textContent = (button.getAttribute('aria-label') || button.textContent).replace(/^Copy /i, '') + ' copied.';
                } catch {
                    if (field.select) { field.focus(); field.select(); }
                    else { const range = document.createRange(); range.selectNodeContents(field); const sel = getSelection(); sel.removeAllRanges(); sel.addRange(range); }
                    status.textContent = 'Use your browser’s Copy command for the selected text.';
                }
            });"#)) }
            p { a href="/agents" { "Done" } }
        },
    )
}

pub fn device_approve(pending: &[DeviceCode], csrf: &str, message: Option<&str>) -> Markup {
    page(
        "Device codes",
        html! {
            (admin_nav())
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
        html! {
            (admin_nav())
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
        html! {
            (admin_nav())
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
        html! {
            (admin_nav())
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
        html! {
            (admin_nav())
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
        html! { h1 { (title) } p { (msg) } p { a href="/" { "Home" } } },
    )
}

/// A failed request, shown to a browser. Keeps the stable `code` visible for browser agents.
pub fn error_page(status: u16, code: &str, message: &str, back: &str) -> Markup {
    page(
        "Error",
        html! {
            h1 { "Something went wrong" }
            p.note { (message) }
            p { small { "HTTP " (status) " · " code { (code) } } }
            p { a href=(back) { "← Back" } " · " a href="/" { "Home" } }
        },
    )
}
