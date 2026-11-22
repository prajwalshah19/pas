use crate::config::Config;
use crate::repo::RepoBackend;
use crate::repo::github::GitHub;
use crate::store::Store;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub struct AppState {
    pub cfg: Config,
    pub store: Store,
    pub backend: Arc<dyn RepoBackend>,
    /// Present with the GitHub backend; used for admin sign-in and App setup.
    pub github: Option<Arc<GitHub>>,
    /// `/changes` responses never change for a given (repo, since, head, format).
    pub changes_cache: Mutex<HashMap<String, (String, String)>>,
    /// Total tree size per commit, for the repo size limit.
    pub size_cache: Mutex<HashMap<String, u64>>,
}

pub type Shared = Arc<AppState>;

impl AppState {
    pub fn new(
        cfg: Config,
        store: Store,
        backend: Arc<dyn RepoBackend>,
        github: Option<Arc<GitHub>>,
    ) -> Shared {
        Arc::new(AppState {
            cfg,
            store,
            backend,
            github,
            changes_cache: Mutex::new(HashMap::new()),
            size_cache: Mutex::new(HashMap::new()),
        })
    }
}

/// Insert into a cache map, clearing it first if it has grown large. Good enough at this scale.
pub fn cache_put<V>(map: &Mutex<HashMap<String, V>>, key: String, value: V) {
    let mut m = map.lock().unwrap();
    if m.len() > 2000 {
        m.clear();
    }
    m.insert(key, value);
}
