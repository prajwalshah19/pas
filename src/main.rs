use pas::config::{BackendKind, Config};
use pas::repo::RepoBackend;
use pas::repo::github::{GitHub, GitHubSlot};
use pas::repo::memory::MemoryBackend;
use pas::state::{AppState, Shared};
use pas::store::Store;
use std::sync::Arc;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

type Backends = (
    Arc<dyn RepoBackend>,
    Option<Arc<GitHubSlot>>,
    Option<Arc<MemoryBackend>>,
);

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info")),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
}

fn build_backends(cfg: &Config) -> Result<Backends, String> {
    match cfg.backend {
        BackendKind::GitHub => {
            let gh = cfg.github.clone().map(GitHub::new).transpose()?;
            if gh.is_none() {
                tracing::warn!(
                    url = %format!("{}/setup/github-app", cfg.base_url),
                    "no GitHub App configured yet: open this URL to create one"
                );
            }
            if cfg.allowed == pas::config::Allowed::Nobody {
                tracing::warn!(
                    "PAS_ALLOWED_USERS is unset: no GitHub user can sign in until PAS_ALLOWED_USERS is set"
                );
            }
            let slot = Arc::new(GitHubSlot::new(gh));
            Ok((slot.clone(), Some(slot), None))
        }
        BackendKind::Memory => {
            tracing::warn!("PAS_BACKEND=memory: files live in memory and are lost on restart");
            let m = Arc::new(MemoryBackend::new());
            Ok((m.clone(), None, Some(m)))
        }
    }
}

fn spawn_maintenance(
    st: &Shared,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let store = st.store.clone();
    let clock = st.clock.clone();
    let backup_dir = std::env::var("PAS_BACKUP_DIR")
        .ok()
        .filter(|v| !v.is_empty());
    tokio::spawn(async move {
        let mut last_backup = 0i64;
        loop {
            if let Err(e) = store.purge().await {
                tracing::warn!(error = %e, "purge failed");
            }
            if let Some(dir) = &backup_dir
                && clock.now().saturating_sub(last_backup) >= 86400
            {
                match store.backup(dir, 14).await {
                    Ok(path) => {
                        last_backup = clock.now();
                        tracing::info!(%path, "database backup written");
                    }
                    Err(e) => tracing::error!(error = %e, "database backup failed"),
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(3600)) => {}
                _ = stop_rx.changed() => break,
            }
        }
    })
}

fn fatal(context: &str, err: impl std::fmt::Display) -> ! {
    eprintln!("{context}: {err}");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    // `pas healthcheck`: for Docker's HEALTHCHECK (the runtime image has no curl).
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(if healthcheck().await { 0 } else { 1 });
    }
    init_tracing();

    #[cfg(unix)]
    if let Err(e) = drop_root() {
        fatal("privilege drop", e);
    }

    let cfg = Config::from_env().unwrap_or_else(|e| fatal("config error", e));
    let store = Store::connect(&cfg.db_url)
        .await
        .unwrap_or_else(|e| fatal("database error", e));
    let (backend, github, memory) =
        build_backends(&cfg).unwrap_or_else(|e| fatal("backend error", e));

    let bind = cfg.bind.clone();
    let st = AppState::new(cfg, store, backend, github);
    if let Some(m) = &memory
        && let Err(e) = pas::seed_dev(&st, m).await
    {
        fatal("seed error", e);
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let bg = spawn_maintenance(&st, stop_rx);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| fatal(&format!("bind {bind}"), e));
    tracing::info!(%bind, "PAS relay listening");

    let serve_res = axum::serve(listener, pas::router(st))
        .with_graceful_shutdown(shutdown(stop_tx))
        .await;
    if let Err(e) = bg.await {
        tracing::warn!(error = %e, "maintenance task join error");
    }
    if let Err(e) = serve_res {
        fatal("server", e);
    }
}

/// Docker stops containers with SIGTERM; finish in-flight requests and stop background tasks.
async fn shutdown(stop_tx: watch::Sender<bool>) {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "ctrl_c handler failed");
        }
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    stop_tx.send_replace(true);
}

async fn healthcheck() -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let bind = pas::config::bind_from_env();
    let port = bind.rsplit(':').next().unwrap_or("8080");
    let fut = async {
        let mut s = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .ok()?;
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.ok()?;
        let text = String::from_utf8_lossy(&buf);
        Some(text.starts_with("HTTP/1.1 200") && text.contains("\"ok\":true"))
    };
    tokio::time::timeout(std::time::Duration::from_secs(4), fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// The image's unprivileged user (distroless `nonroot`).
#[cfg(unix)]
const RUN_UID: u32 = 65532;

/// When started as root: create the data dir, give it and the files PAS keeps there to
/// `RUN_UID`, then drop to that user for good. Fails closed: PAS never serves as root.
#[cfg(unix)]
fn drop_root() -> Result<(), String> {
    // SAFETY: plain libc calls without pointers, before any other thread exists.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Some(d) = get("PAS_DATA_DIR") {
        dirs.push(d.into());
    }
    if let Some(db) = get("PAS_DB_PATH")
        && let Some(parent) = std::path::Path::new(&db).parent()
        && !parent.as_os_str().is_empty()
    {
        dirs.push(parent.to_path_buf());
    }
    if let Some(d) = get("PAS_BACKUP_DIR") {
        dirs.push(d.into());
    }
    for dir in &dirs {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        chown_tree(dir, 2)?;
    }
    // SAFETY: as above. Order matters: groups and gid before uid.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setgid(RUN_UID as libc::gid_t) != 0
            || libc::setuid(RUN_UID as libc::uid_t) != 0
        {
            return Err(format!(
                "could not switch to uid {RUN_UID} ({}); run the container as {RUN_UID} or give it CAP_SETUID and CAP_SETGID",
                std::io::Error::last_os_error()
            ));
        }
        if libc::setuid(0) == 0 {
            return Err("still able to regain root after dropping privileges".into());
        }
    }
    Ok(())
}

/// `chown RUN_UID:RUN_UID` on `path` and what's under it, `depth` levels down.
#[cfg(unix)]
fn chown_tree(path: &std::path::Path, depth: u32) -> Result<(), String> {
    std::os::unix::fs::chown(path, Some(RUN_UID), Some(RUN_UID))
        .map_err(|e| format!("chown {}: {e}", path.display()))?;
    if depth > 0
        && path.is_dir()
        && let Ok(entries) = std::fs::read_dir(path)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_symlink() {
                chown_tree(&p, depth - 1)?;
            }
        }
    }
    Ok(())
}
