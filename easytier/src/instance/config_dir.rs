//! Local `config.d` management: a directory of per-network TOML files is the
//! source of truth for which networks this process runs.
//!
//! * A persistent [`InstanceStateStore`] (`easytier-state.json`) remembers
//!   which networks were stopped on purpose so a restart does not revive them.
//! * [`scan_config_dir`] loads every file independently: one broken file or a
//!   duplicate instance id never blocks the others.
//! * [`ConfigDirWatcher`] reconciles the running instances with the directory:
//!   new files start, edited files restart, deleted files stop, and networks
//!   stopped through management stay stopped.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    hash::{Hash as _, Hasher as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;

use crate::common::config::{
    ConfigFileControl, ConfigLoader as _, TomlConfigLoader, load_config_from_file,
};

pub const STATE_FILE_NAME: &str = "easytier-state.json";
pub const DEFAULT_CONFIG_DIR: &str = "config.d";
pub const DEFAULT_SCAN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StateFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    instances: BTreeMap<Uuid, InstanceState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct InstanceState {
    enabled: bool,
}

/// Remembers whether each network in the directory should be running.
///
/// The file is only rewritten when something actually changed, and a missing
/// or unreadable file simply starts from an empty state.
pub struct InstanceStateStore {
    path: PathBuf,
    state: Mutex<StateFile>,
}

impl InstanceStateStore {
    pub fn open(config_dir: &Path) -> Self {
        let path = config_dir.join(STATE_FILE_NAME);
        let state = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|error| {
                tracing::warn!(
                    ?path,
                    %error,
                    "ignoring unreadable instance state file"
                );
                StateFile::default()
            }),
            Err(_) => StateFile::default(),
        };
        Self {
            path,
            state: Mutex::new(state),
        }
    }

    /// `None` means the network was never recorded, which counts as enabled.
    pub fn enabled(&self, instance_id: Uuid) -> Option<bool> {
        self.state
            .lock()
            .unwrap()
            .instances
            .get(&instance_id)
            .map(|state| state.enabled)
    }

    pub fn recorded_ids(&self) -> Vec<Uuid> {
        self.state.lock().unwrap().instances.keys().copied().collect()
    }

    pub fn set_enabled(&self, instance_id: Uuid, enabled: bool) {
        self.mutate(|state| {
            let new = InstanceState { enabled };
            if state.instances.get(&instance_id) == Some(&new) {
                return false;
            }
            state.instances.insert(instance_id, new);
            true
        });
    }

    pub fn forget(&self, instance_id: Uuid) {
        self.mutate(|state| state.instances.remove(&instance_id).is_some());
    }

    fn mutate(&self, change: impl FnOnce(&mut StateFile) -> bool) {
        let snapshot = {
            let mut state = self.state.lock().unwrap();
            if !change(&mut state) {
                return;
            }
            state.version = 1;
            state.clone()
        };
        if let Err(error) = write_state(&self.path, &snapshot) {
            tracing::warn!(path = ?self.path, %error, "failed to persist instance state");
        }
    }
}

fn write_state(path: &Path, state: &StateFile) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(state)?;
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, text)?;
    std::fs::rename(&temporary, path)
}

/// One `*.toml` file of the directory after an attempt to load it.
pub struct ScannedConfig {
    pub path: PathBuf,
    /// Changes whenever the file content changes.
    pub fingerprint: u64,
    pub outcome: Result<(TomlConfigLoader, ConfigFileControl), String>,
}

impl ScannedConfig {
    pub fn instance_id(&self) -> Option<Uuid> {
        self.outcome.as_ref().ok().map(|(config, _)| config.get_id())
    }
}

fn is_config_file(path: &Path) -> bool {
    path.is_file() && path.extension().is_some_and(|extension| extension == "toml")
}

/// Loads every `*.toml` file in `dir`, sorted by path so the choice between
/// duplicate instance ids is deterministic.
pub async fn scan_config_dir(
    dir: &Path,
    disable_env_parsing: bool,
) -> std::io::Result<Vec<ScannedConfig>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if is_config_file(&path) {
            paths.push(path);
        }
    }
    paths.sort();

    let dir_buf = dir.to_path_buf();
    let mut seen = HashSet::new();
    let mut scanned = Vec::with_capacity(paths.len());
    for path in paths {
        let fingerprint = match std::fs::read(&path) {
            Ok(bytes) => {
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                bytes.hash(&mut hasher);
                hasher.finish()
            }
            Err(error) => {
                scanned.push(ScannedConfig {
                    path,
                    fingerprint: 0,
                    outcome: Err(format!("failed to read config file: {error}")),
                });
                continue;
            }
        };
        let outcome = match load_config_from_file(&path, Some(&dir_buf), disable_env_parsing).await
        {
            Ok((config, control)) => {
                if seen.insert(config.get_id()) {
                    Ok((config, control))
                } else {
                    Err(format!("duplicate instance id {}", config.get_id()))
                }
            }
            Err(error) => Err(format!("{error:#}")),
        };
        scanned.push(ScannedConfig {
            path,
            fingerprint,
            outcome,
        });
    }
    Ok(scanned)
}

/// The slice of the instance manager the watcher needs.
#[async_trait]
pub trait ConfigDirTarget: Send + Sync + 'static {
    /// Running instances and the config file each one is bound to.
    fn running(&self) -> HashMap<Uuid, Option<PathBuf>>;
    fn running_dump(&self, instance_id: Uuid) -> Option<String>;
    async fn start(
        &self,
        config: TomlConfigLoader,
        control: ConfigFileControl,
    ) -> anyhow::Result<()>;
    async fn stop(&self, instance_id: Uuid) -> anyhow::Result<()>;
}

#[async_trait]
impl ConfigDirTarget for crate::instance::factory::NativeInstanceManager {
    fn running(&self) -> HashMap<Uuid, Option<PathBuf>> {
        self.instance_ids()
            .into_iter()
            .map(|instance_id| {
                let path = self
                    .config_control(instance_id)
                    .and_then(|control| control.path);
                (instance_id, path)
            })
            .collect()
    }

    fn running_dump(&self, instance_id: Uuid) -> Option<String> {
        self.config(instance_id).map(|config| config.dump())
    }

    async fn start(
        &self,
        config: TomlConfigLoader,
        control: ConfigFileControl,
    ) -> anyhow::Result<()> {
        self.run_network_instance(config, control).map(|_| ())
    }

    async fn stop(&self, instance_id: Uuid) -> anyhow::Result<()> {
        self.delete_network_instances([instance_id]).await.map(|_| ())
    }
}

/// Reconciles the running instances with the directory.
pub struct ConfigDirWatcher<T> {
    target: Arc<T>,
    dir: PathBuf,
    store: Arc<InstanceStateStore>,
    disable_env_parsing: bool,
    mutation_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    /// Instances bound to the directory that were running at the last tick.
    observed: Mutex<HashSet<Uuid>>,
    /// Content fingerprint each instance was last reconciled with.
    applied: Mutex<HashMap<Uuid, u64>>,
}

impl<T: ConfigDirTarget> ConfigDirWatcher<T> {
    pub fn new(
        target: Arc<T>,
        dir: PathBuf,
        store: Arc<InstanceStateStore>,
        disable_env_parsing: bool,
    ) -> Self {
        Self {
            target,
            dir,
            store,
            disable_env_parsing,
            mutation_lock: None,
            observed: Mutex::new(HashSet::new()),
            applied: Mutex::new(HashMap::new()),
        }
    }

    /// Serialises reconciliation with other mutations of the same manager.
    pub fn with_mutation_lock(mut self, lock: Arc<tokio::sync::Mutex<()>>) -> Self {
        self.mutation_lock = Some(lock);
        self
    }

    /// Tells the watcher that `instance_id` was started from `fingerprint`
    /// outside of it (for example during startup).
    pub fn mark_applied(&self, instance_id: Uuid, fingerprint: u64) {
        self.applied.lock().unwrap().insert(instance_id, fingerprint);
        self.observed.lock().unwrap().insert(instance_id);
    }

    pub fn spawn(self: Arc<Self>, interval: Duration) -> AbortOnDropHandle<()> {
        AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                self.reconcile().await;
            }
        }))
    }

    fn in_dir(&self, path: &Path) -> bool {
        path.parent() == Some(self.dir.as_path())
    }

    pub async fn reconcile(&self) {
        let _guard = match &self.mutation_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let scanned = match scan_config_dir(&self.dir, self.disable_env_parsing).await {
            Ok(scanned) => scanned,
            Err(error) => {
                tracing::warn!(dir = ?self.dir, %error, "failed to scan config directory");
                return;
            }
        };
        let running = self.target.running();

        // A network we saw running that is gone while its file is still there
        // was stopped through management: keep it stopped.
        let previously_observed = self.observed.lock().unwrap().clone();
        let file_ids: HashSet<Uuid> = scanned.iter().filter_map(ScannedConfig::instance_id).collect();
        for instance_id in &previously_observed {
            if !running.contains_key(instance_id) && file_ids.contains(instance_id) {
                tracing::info!(%instance_id, "network was stopped, keeping it disabled");
                self.store.set_enabled(*instance_id, false);
            }
        }

        let mut present_paths = HashSet::new();
        for entry in scanned {
            present_paths.insert(entry.path.clone());
            let fingerprint = entry.fingerprint;
            let path = entry.path;
            let (config, control) = match entry.outcome {
                Ok(loaded) => loaded,
                Err(reason) => {
                    tracing::warn!(?path, %reason, "skipping config file");
                    continue;
                }
            };
            let instance_id = config.get_id();
            if running.contains_key(&instance_id) {
                self.store.set_enabled(instance_id, true);
                let applied = self.applied.lock().unwrap().get(&instance_id).copied();
                if applied != Some(fingerprint) {
                    let unchanged = self
                        .target
                        .running_dump(instance_id)
                        .is_some_and(|dump| dump == config.dump());
                    if !unchanged {
                        tracing::info!(?path, %instance_id, "config file changed, restarting network");
                        if let Err(error) = self.target.stop(instance_id).await {
                            tracing::warn!(%instance_id, %error, "failed to stop network for restart");
                            continue;
                        }
                        if let Err(error) = self.target.start(config, control).await {
                            tracing::warn!(%instance_id, %error, "failed to restart network");
                            self.observed.lock().unwrap().remove(&instance_id);
                            self.applied.lock().unwrap().remove(&instance_id);
                            continue;
                        }
                    }
                    self.applied.lock().unwrap().insert(instance_id, fingerprint);
                }
                continue;
            }
            if self.store.enabled(instance_id) == Some(false) {
                continue;
            }
            tracing::info!(?path, %instance_id, "starting network from config directory");
            match self.target.start(config, control).await {
                Ok(()) => {
                    self.store.set_enabled(instance_id, true);
                    self.applied.lock().unwrap().insert(instance_id, fingerprint);
                }
                Err(error) => {
                    tracing::warn!(?path, %instance_id, %error, "failed to start network");
                }
            }
        }

        // A file that disappeared stops its network and drops its record.
        let applied_ids: Vec<Uuid> = self.applied.lock().unwrap().keys().copied().collect();
        for (instance_id, path) in &running {
            let Some(path) = path else { continue };
            if !self.in_dir(path) || path.exists() || !applied_ids.contains(instance_id) {
                continue;
            }
            tracing::info!(?path, %instance_id, "config file removed, stopping network");
            if let Err(error) = self.target.stop(*instance_id).await {
                tracing::warn!(%instance_id, %error, "failed to stop network");
                continue;
            }
            self.applied.lock().unwrap().remove(instance_id);
            self.store.forget(*instance_id);
        }
        // Records of networks with no file and no instance are stale.
        let running_after = self.target.running();
        for instance_id in self.store.recorded_ids() {
            if !file_ids.contains(&instance_id) && !running_after.contains_key(&instance_id) {
                // The file may exist but be unreadable; only forget when no
                // `<id>.toml` is left behind.
                if !self.dir.join(format!("{instance_id}.toml")).exists() {
                    self.store.forget(instance_id);
                    self.applied.lock().unwrap().remove(&instance_id);
                }
            }
        }

        let mut observed = self.observed.lock().unwrap();
        observed.clear();
        observed.extend(running_after.iter().filter_map(|(instance_id, path)| {
            path.as_ref()
                .filter(|path| self.in_dir(path))
                .map(|_| *instance_id)
        }));
    }
}

/// The directory a process manages: the explicit one, or an already existing
/// `config.d` below the state directory (current directory when none was
/// given). The default directory is never created implicitly.
pub fn resolve_config_dir(explicit: Option<&Path>, state_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(explicit) = explicit {
        return Some(explicit.to_owned());
    }
    let default = state_dir
        .map(|state_dir| state_dir.join(DEFAULT_CONFIG_DIR))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_DIR));
    default.is_dir().then_some(default)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const ID_A: &str = "018f85a8-a9d0-7d4c-b73d-4ab62c048a20";
    const ID_B: &str = "87ede5a2-9c3d-492d-9bbe-989b9d07e742";

    fn config_text(id: &str, name: &str) -> String {
        format!("instance_id = \"{id}\"\ninstance_name = \"{name}\"\n")
    }

    fn write(dir: &Path, file: &str, text: &str) {
        std::fs::write(dir.join(file), text).unwrap();
    }

    #[derive(Default)]
    struct FakeTarget {
        running: Mutex<HashMap<Uuid, (PathBuf, String)>>,
        starts: AtomicUsize,
        stops: AtomicUsize,
    }

    #[async_trait]
    impl ConfigDirTarget for FakeTarget {
        fn running(&self) -> HashMap<Uuid, Option<PathBuf>> {
            self.running
                .lock()
                .unwrap()
                .iter()
                .map(|(id, (path, _))| (*id, Some(path.clone())))
                .collect()
        }

        fn running_dump(&self, instance_id: Uuid) -> Option<String> {
            self.running
                .lock()
                .unwrap()
                .get(&instance_id)
                .map(|(_, dump)| dump.clone())
        }

        async fn start(
            &self,
            config: TomlConfigLoader,
            control: ConfigFileControl,
        ) -> anyhow::Result<()> {
            self.starts.fetch_add(1, Ordering::Relaxed);
            self.running
                .lock()
                .unwrap()
                .insert(config.get_id(), (control.path.unwrap(), config.dump()));
            Ok(())
        }

        async fn stop(&self, instance_id: Uuid) -> anyhow::Result<()> {
            self.stops.fetch_add(1, Ordering::Relaxed);
            self.running.lock().unwrap().remove(&instance_id);
            Ok(())
        }
    }

    fn watcher(dir: &Path) -> (Arc<FakeTarget>, ConfigDirWatcher<FakeTarget>) {
        let target = Arc::new(FakeTarget::default());
        let store = Arc::new(InstanceStateStore::open(dir));
        (
            target.clone(),
            ConfigDirWatcher::new(target, dir.to_path_buf(), store, true),
        )
    }

    #[test]
    fn state_store_persists_only_real_changes() {
        let dir = tempfile::tempdir().unwrap();
        let id: Uuid = ID_A.parse().unwrap();
        let store = InstanceStateStore::open(dir.path());
        assert_eq!(store.enabled(id), None);

        store.set_enabled(id, false);
        let reopened = InstanceStateStore::open(dir.path());
        assert_eq!(reopened.enabled(id), Some(false));

        let state_file = dir.path().join(STATE_FILE_NAME);
        let before = std::fs::metadata(&state_file).unwrap().modified().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        store.set_enabled(id, false);
        assert_eq!(
            std::fs::metadata(&state_file).unwrap().modified().unwrap(),
            before
        );

        store.forget(id);
        assert_eq!(InstanceStateStore::open(dir.path()).enabled(id), None);
    }

    #[test]
    fn corrupt_state_file_starts_empty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE_NAME), "{ not json").unwrap();
        let store = InstanceStateStore::open(dir.path());
        assert!(store.recorded_ids().is_empty());
    }

    #[tokio::test]
    async fn scan_isolates_broken_files_and_duplicate_ids() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.toml", &config_text(ID_A, "first"));
        write(dir.path(), "b.toml", &config_text(ID_A, "duplicate"));
        write(dir.path(), "c.toml", "this is = = not toml");
        write(dir.path(), "d.toml", &config_text(ID_B, "second"));
        write(dir.path(), "notes.txt", "ignored");

        let scanned = scan_config_dir(dir.path(), true).await.unwrap();
        let outcomes: Vec<(String, bool)> = scanned
            .iter()
            .map(|entry| {
                (
                    entry.path.file_name().unwrap().to_string_lossy().into_owned(),
                    entry.outcome.is_ok(),
                )
            })
            .collect();
        assert_eq!(
            outcomes,
            vec![
                ("a.toml".to_owned(), true),
                ("b.toml".to_owned(), false),
                ("c.toml".to_owned(), false),
                ("d.toml".to_owned(), true),
            ]
        );
        let duplicate = scanned[1].outcome.as_ref().err().unwrap();
        assert!(duplicate.contains("duplicate instance id"));
    }

    #[tokio::test]
    async fn watcher_starts_new_files_and_leaves_running_ones_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (target, watcher) = watcher(dir.path());
        write(dir.path(), "a.toml", &config_text(ID_A, "first"));

        watcher.reconcile().await;
        assert_eq!(target.starts.load(Ordering::Relaxed), 1);
        watcher.reconcile().await;
        assert_eq!(target.starts.load(Ordering::Relaxed), 1);
        assert_eq!(target.stops.load(Ordering::Relaxed), 0);
        assert_eq!(
            InstanceStateStore::open(dir.path()).enabled(ID_A.parse().unwrap()),
            Some(true)
        );
    }

    #[tokio::test]
    async fn watcher_restarts_on_content_change_but_not_on_identical_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let (target, watcher) = watcher(dir.path());
        write(dir.path(), "a.toml", &config_text(ID_A, "first"));
        watcher.reconcile().await;

        // Same semantic content, different bytes: no restart.
        write(
            dir.path(),
            "a.toml",
            &format!("# comment\n{}", config_text(ID_A, "first")),
        );
        watcher.reconcile().await;
        assert_eq!(target.stops.load(Ordering::Relaxed), 0);

        write(dir.path(), "a.toml", &config_text(ID_A, "renamed"));
        watcher.reconcile().await;
        assert_eq!(target.stops.load(Ordering::Relaxed), 1);
        assert_eq!(target.starts.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn watcher_stops_a_network_when_its_file_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let (target, watcher) = watcher(dir.path());
        write(dir.path(), "a.toml", &config_text(ID_A, "first"));
        watcher.reconcile().await;

        std::fs::remove_file(dir.path().join("a.toml")).unwrap();
        watcher.reconcile().await;
        assert!(target.running().is_empty());
        assert_eq!(
            InstanceStateStore::open(dir.path()).enabled(ID_A.parse().unwrap()),
            None
        );
    }

    #[tokio::test]
    async fn network_stopped_through_management_stays_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let (target, watcher) = watcher(dir.path());
        write(dir.path(), "a.toml", &config_text(ID_A, "first"));
        watcher.reconcile().await;

        // Management stops it but leaves the file in place.
        target.stop(ID_A.parse().unwrap()).await.unwrap();
        watcher.reconcile().await;
        watcher.reconcile().await;
        assert!(target.running().is_empty());
        assert_eq!(target.starts.load(Ordering::Relaxed), 1);
        assert_eq!(
            InstanceStateStore::open(dir.path()).enabled(ID_A.parse().unwrap()),
            Some(false)
        );

        // A fresh watcher (process restart) honours the recorded state.
        let (restarted, fresh) = watcher_for(dir.path());
        fresh.reconcile().await;
        assert_eq!(restarted.starts.load(Ordering::Relaxed), 0);
    }

    fn watcher_for(dir: &Path) -> (Arc<FakeTarget>, ConfigDirWatcher<FakeTarget>) {
        watcher(dir)
    }

    #[tokio::test]
    async fn broken_file_does_not_block_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let (target, watcher) = watcher(dir.path());
        write(dir.path(), "a.toml", "broken = = =");
        write(dir.path(), "b.toml", &config_text(ID_B, "second"));
        watcher.reconcile().await;
        assert_eq!(target.starts.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn default_config_dir_is_used_only_when_it_exists() {
        let state = tempfile::tempdir().unwrap();
        assert_eq!(resolve_config_dir(None, Some(state.path())), None);
        std::fs::create_dir(state.path().join(DEFAULT_CONFIG_DIR)).unwrap();
        assert_eq!(
            resolve_config_dir(None, Some(state.path())),
            Some(state.path().join(DEFAULT_CONFIG_DIR))
        );
        assert_eq!(
            resolve_config_dir(Some(Path::new("/etc/et")), Some(state.path())),
            Some(PathBuf::from("/etc/et"))
        );
    }
}
