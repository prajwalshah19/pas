use pas::config::{BackendKind, Config};
use pas::repo::RepoBackend;
use pas::repo::github::GitHub;
use pas::repo::memory::MemoryBackend;
use pas::state::AppState;
use pas::store::Store;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    // `pas healthcheck`: for Docker's HEALTHCHECK (the runtime image has no curl).
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(if healthcheck().await { 0 } else { 1 });
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info")),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();

    let cfg = Config::from_env().unwrap_or_else(|e| {
        eprintln!("config error: {e}");
        std::process::exit(2);
    });
    let store = Store::connect(&cfg.db_url).await.unwrap_or_else(|e| {
        eprintln!("database error: {e}");
        std::process::exit(2);
    });

    type Backends = (
        Arc<dyn RepoBackend>,
        Option<Arc<GitHub>>,
        Option<Arc<MemoryBackend>>,
    );
    let (backend, github, memory): Backends = match cfg.backend {
        BackendKind::GitHub => {
            let gh = Arc::new(
                GitHub::new(cfg.github.clone().expect("github config")).unwrap_or_else(|e| {
                    eprintln!("github error: {e}");
                    std::process::exit(2);
                }),
            );
            (gh.clone(), Some(gh), None)
        }
        BackendKind::Memory => {
            tracing::warn!("PAS_BACKEND=memory: files live in memory and are lost on restart");
            let m = Arc::new(MemoryBackend::new());
            (m.clone(), None, Some(m))
        }
    };

    let bind = cfg.bind.clone();
    let st = AppState::new(cfg, store, backend, github);
    if let Some(m) = &memory {
        pas::seed_dev(&st, m).await.unwrap_or_else(|e| {
            eprintln!("seed error: {e}");
            std::process::exit(2);
        });
    }

    // Cleanup of expired sessions, codes, and counters, plus a daily database backup.
    let bg_store = st.store.clone();
    let backup_dir = std::env::var("PAS_BACKUP_DIR")
        .ok()
        .filter(|v| !v.is_empty());
    tokio::spawn(async move {
        let mut last_backup = 0i64;
        loop {
            if let Err(e) = bg_store.purge().await {
                tracing::warn!(error = %e, "purge failed");
            }
            if let Some(dir) = &backup_dir
                && pas::now() - last_backup >= 86400
            {
                match bg_store.backup(dir, 14).await {
                    Ok(path) => {
                        last_backup = pas::now();
                        tracing::info!(%path, "database backup written");
                    }
                    Err(e) => tracing::error!(error = %e, "database backup failed"),
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });

    let app = pas::router(st);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| {
            eprintln!("bind {bind}: {e}");
            std::process::exit(2);
        });
    tracing::info!(%bind, "PAS relay listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await
        .expect("server");
}

/// Docker stops containers with SIGTERM; finish in-flight requests first.
async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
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
}

async fn healthcheck() -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port = std::env::var("PAS_BIND")
        .ok()
        .and_then(|b| b.rsplit(':').next().map(str::to_owned))
        .unwrap_or_else(|| "8080".into());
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
