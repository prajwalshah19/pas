use crate::config::Config;
use crate::repo::RepoBackend;
use crate::repo::github::{GitHub, GitHubSlot};
use crate::store::Store;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub struct AppState {
    pub cfg: Config,
    pub store: Store,
    pub backend: Arc<dyn RepoBackend>,
    /// Present with the GitHub backend (empty until first-run setup creates the App);
    /// used for admin sign-in and App setup.
    pub github_slot: Option<Arc<GitHubSlot>>,
    /// `/changes` responses never change for a given (repo, since, head, format).
    pub changes_cache: Mutex<HashMap<String, (String, String)>>,
    /// Total tree size per commit, for the repo size limit.
    pub size_cache: Mutex<HashMap<String, u64>>,
}

pub type Shared = Arc<AppState>;

impl AppState {
    /// The GitHub App, once configured.
    pub fn github(&self) -> Option<Arc<GitHub>> {
        self.github_slot.as_ref().and_then(|s| s.get())
    }

    /// GitHub backend without an App yet: the instance is waiting for first-run setup.
    pub fn needs_app_setup(&self) -> bool {
        self.github_slot.as_ref().is_some_and(|s| s.get().is_none())
    }

    pub fn new(
        cfg: Config,
        store: Store,
        backend: Arc<dyn RepoBackend>,
        github_slot: Option<Arc<GitHubSlot>>,
    ) -> Shared {
        Arc::new(AppState {
            cfg,
            store,
            backend,
            github_slot,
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
