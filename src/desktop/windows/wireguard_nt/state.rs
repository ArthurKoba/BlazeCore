//! Durable generation intent, written before the persistent filter transaction.
use super::{policy::Policy, wfp::Objects};
use crate::config::windows_wireguard::WindowsWireguardPlan;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub phase: Phase,
    pub plan: WindowsWireguardPlan,
    pub policy: Policy,
    pub objects: Objects,
    pub identity: Vec<u8>,
    pub generation: [u8; 32],
}
pub(super) struct Journal {
    _lock: File,
    path: PathBuf,
    staging: PathBuf,
}
fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    o
}
fn regular(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("invalid native guard journal file"));
    }
    Ok(())
}
impl Journal {
    pub(super) fn open(directory: &Path) -> io::Result<Self> {
        let lock = options()
            .write(true)
            .create(true)
            .open(directory.join("blazecore-native-guard.lock"))?;
        regular(&lock)?;
        let journal = Self {
            _lock: lock,
            path: directory.join("blazecore-native-guard.json"),
            staging: directory.join("blazecore-native-guard.new"),
        };
        if let Ok(file) = options().open(&journal.staging) {
            regular(&file)?;
            drop(file);
            fs::remove_file(&journal.staging)?;
        }
        Ok(journal)
    }
    pub(super) fn load(&self) -> io::Result<Option<Record>> {
        let file = match options().open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        regular(&file)?;
        let mut data = Vec::new();
        file.take(8 * 1024 * 1024 + 1).read_to_end(&mut data)?;
        if data.len() > 8 * 1024 * 1024 {
            return Err(io::Error::other("native guard journal exceeds bounds"));
        }
        serde_json::from_slice(&data)
            .map(Some)
            .map_err(io::Error::other)
    }
    pub(super) fn save(&self, record: &Record) -> io::Result<()> {
        let data = serde_json::to_vec(record).map_err(io::Error::other)?;
        if data.len() > 8 * 1024 * 1024 {
            return Err(io::Error::other("native guard journal exceeds bounds"));
        }
        let mut file = options().write(true).create_new(true).open(&self.staging)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        let source: Vec<_> = self.staging.as_os_str().encode_wide().chain([0]).collect();
        let destination: Vec<_> = self.path.as_os_str().encode_wide().chain([0]).collect();
        if unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub(super) fn clear(&self) -> io::Result<()> {
        fs::remove_file(&self.path)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Phase {
    Prepared,
    Guarded,
    Quiescing,
    Quiesced,
    Releasing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Presence {
    Absent,
    Active,
    Quiesced,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Install,
    Quiesce,
    Adopt,
    Remove,
    Clear,
}
pub(super) fn reconcile(phase: Phase, presence: Presence) -> io::Result<Action> {
    match (phase, presence) {
        (Phase::Prepared, Presence::Absent) => Ok(Action::Install),
        (Phase::Releasing, Presence::Absent) => Ok(Action::Clear),
        (Phase::Releasing, Presence::Active | Presence::Quiesced) => Ok(Action::Remove),
        (_, Presence::Active) => Ok(Action::Quiesce),
        (_, Presence::Quiesced) => Ok(Action::Adopt),
        (_, Presence::Absent) => Err(io::Error::other(
            "guarded native generation lost WFP protection; journal retained",
        )),
    }
}
/// In-memory state changes only after the durable candidate is committed.
pub(super) fn persist_phase(
    current: &mut Phase,
    target: Phase,
    persist: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    persist()?;
    *current = target;
    Ok(())
}
pub(super) trait Committer {
    fn save(&mut self, phase: Phase) -> io::Result<()>;
    fn install(&mut self) -> io::Result<()>;
    fn quiesce(&mut self) -> io::Result<()>;
    fn down(&mut self) -> io::Result<()>;
    fn remove(&mut self) -> io::Result<()>;
    fn clear(&mut self) -> io::Result<()>;
}
/// Close the owned data path BEFORE any SDK profile recovery or foreign refusal.
pub(super) fn protect(action: Action, store: &mut impl Committer) -> io::Result<()> {
    match action {
        Action::Quiesce => quiesce(store),
        Action::Adopt => store.save(Phase::Quiesced),
        Action::Remove => store.quiesce(), // Releasing is already durable: preserve the stop intent.
        Action::Install | Action::Clear => Ok(()),
    }
}
/// Called after every adapter is verified DOWN; a fresh installation starts quiesced.
pub(super) fn complete(action: Action, store: &mut impl Committer) -> io::Result<bool> {
    match action {
        Action::Install => {
            store.save(Phase::Prepared)?;
            store.install()?;
            store.save(Phase::Quiesced)?;
            Ok(true)
        }
        Action::Adopt | Action::Quiesce => Ok(true),
        Action::Remove => {
            release(store)?;
            Ok(false)
        }
        Action::Clear => {
            store.clear()?;
            Ok(false)
        }
    }
}
pub(super) fn quiesce(store: &mut impl Committer) -> io::Result<()> {
    let intent = store.save(Phase::Quiescing);
    // The durable generation already declares this exact alternate filter set. Even a failed
    // phase write must not leave the old live permits open when profile ownership is lost.
    let protected = store.quiesce();
    protected?;
    let committed = store.save(Phase::Quiesced);
    intent.and(committed)
}
/// SCM stop, lease Deactivate and generation failure retain durable protection even if DOWN fails.
pub(super) fn stop(store: &mut impl Committer) -> io::Result<()> {
    let protection = quiesce(store);
    let down = store.down();
    match (protection, down) {
        (Err(a), Err(b)) => Err(io::Error::other(format!(
            "{a}; native DOWN also failed: {b}"
        ))),
        (a, b) => a.and(b),
    }
}
/// An interrupted explicit Release keeps its durable intent even if SCM/drop follows it.
pub(super) fn stop_releasing(presence: Presence, store: &mut impl Committer) -> io::Result<()> {
    let action = reconcile(Phase::Releasing, presence)?;
    let protection = protect(action, store);
    let down = store.down();
    protection.and(down)
}
/// Only an authenticated lease Release reaches removal, after verified DOWN.
pub(super) fn release(store: &mut impl Committer) -> io::Result<()> {
    store.save(Phase::Releasing)?;
    store.remove()?;
    store.clear()
}
#[cfg(test)]
mod transition_tests {
    use super::*;
    struct Store {
        memory: Phase,
        durable: Option<Phase>,
        presence: Presence,
        fail_save: bool,
        fail_install: bool,
        fail_after_remove: bool,
        fail_down: bool,
        down_calls: usize,
        removed: bool,
    }
    impl Store {
        fn active() -> Self {
            Self {
                memory: Phase::Guarded,
                durable: Some(Phase::Guarded),
                presence: Presence::Active,
                fail_save: false,
                fail_install: false,
                fail_after_remove: false,
                fail_down: false,
                down_calls: 0,
                removed: false,
            }
        }
    }
    impl Committer for Store {
        fn save(&mut self, phase: Phase) -> io::Result<()> {
            persist_phase(&mut self.memory, phase, || {
                if std::mem::take(&mut self.fail_save) {
                    return Err(io::Error::other("injected durable save failure"));
                }
                self.durable = Some(phase);
                Ok(())
            })
        }
        fn install(&mut self) -> io::Result<()> {
            if std::mem::take(&mut self.fail_install) {
                return Err(io::Error::other("injected transaction abort"));
            }
            self.presence = Presence::Quiesced;
            Ok(())
        }
        fn quiesce(&mut self) -> io::Result<()> {
            self.presence = Presence::Quiesced;
            Ok(())
        }
        fn down(&mut self) -> io::Result<()> {
            assert!(
                self.presence == Presence::Quiesced
                    || (self.presence == Presence::Absent
                        && self.durable == Some(Phase::Releasing))
            );
            self.down_calls += 1;
            if self.fail_down {
                return Err(io::Error::other(
                    "same-prefix foreign profile; DOWN refused",
                ));
            }
            Ok(())
        }
        fn remove(&mut self) -> io::Result<()> {
            assert_eq!(self.durable, Some(Phase::Releasing));
            self.presence = Presence::Absent;
            self.removed = true;
            if std::mem::take(&mut self.fail_after_remove) {
                return Err(io::Error::other("injected crash after delete commit"));
            }
            Ok(())
        }
        fn clear(&mut self) -> io::Result<()> {
            self.durable = None;
            Ok(())
        }
    }
    #[test]
    fn intent_before_failed_filter_commit_can_resume_without_up() {
        let mut store = Store::active();
        store.presence = Presence::Absent;
        store.fail_install = true;
        assert!(complete(Action::Install, &mut store).is_err());
        let action = reconcile(store.durable.unwrap(), store.presence).unwrap();
        assert!(complete(action, &mut store).unwrap());
        assert_eq!(store.durable, Some(Phase::Quiesced));
        assert_eq!(store.presence, Presence::Quiesced);
    }
    #[test]
    fn phase_save_failure_retry_cannot_delete_before_durable_releasing() {
        let mut store = Store::active();
        stop(&mut store).unwrap();
        store.fail_save = true;
        assert!(release(&mut store).is_err());
        assert_eq!(store.memory, Phase::Quiesced);
        assert_eq!(store.durable, Some(Phase::Quiesced));
        assert!(!store.removed);
        store.fail_after_remove = true;
        assert!(release(&mut store).is_err());
        assert_eq!(store.durable, Some(Phase::Releasing));
        assert_eq!(store.presence, Presence::Absent);
        let action = reconcile(store.durable.unwrap(), store.presence).unwrap();
        assert!(!complete(action, &mut store).unwrap());
        assert_eq!(store.durable, None);
    }
    #[test]
    fn scm_stop_retains_guards_and_restart_stays_quiesced_until_activation() {
        let mut store = Store::active();
        stop(&mut store).unwrap();
        assert_eq!(store.durable, Some(Phase::Quiesced));
        assert!(!store.removed);
        let action = reconcile(store.durable.unwrap(), store.presence).unwrap();
        protect(action, &mut store).unwrap();
        assert!(complete(action, &mut store).unwrap());
        assert_eq!(store.presence, Presence::Quiesced);
        release(&mut store).unwrap();
        assert_eq!(store.presence, Presence::Absent);
    }
    #[test]
    fn foreign_same_prefix_profile_refusal_keeps_quiesced_data_path() {
        let mut store = Store::active();
        store.fail_down = true;
        assert!(stop(&mut store).is_err());
        assert_eq!(store.durable, Some(Phase::Quiesced));
        assert_eq!(store.presence, Presence::Quiesced);
        assert!(!store.removed);
    }
    #[test]
    fn restart_closes_active_guard_before_profile_recovery_even_after_phase_write_failure() {
        let mut store = Store::active();
        store.fail_save = true;
        store.fail_down = true;
        assert!(stop(&mut store).is_err());
        assert_eq!(store.presence, Presence::Quiesced);
        let action = reconcile(Phase::Quiesced, Presence::Active).unwrap();
        protect(action, &mut store).unwrap();
        assert_eq!(store.presence, Presence::Quiesced);
        assert!(reconcile(Phase::Guarded, Presence::Absent).is_err());
    }
    #[test]
    fn scm_stop_after_delete_commit_keeps_releasing_recoverable() {
        let mut store = Store::active();
        stop(&mut store).unwrap();
        store.fail_after_remove = true;
        assert!(release(&mut store).is_err());
        stop_releasing(store.presence, &mut store).unwrap();
        assert_eq!(store.memory, Phase::Releasing);
        assert_eq!(store.durable, Some(Phase::Releasing));
        let action = reconcile(store.memory, store.presence).unwrap();
        assert!(!complete(action, &mut store).unwrap());
        assert_eq!(store.durable, None);
    }
}
