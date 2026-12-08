//! Storage of SHRINCS state counters.
//!
//! The stateful signing path of SHRINCS uses each one-time key once. Which one-time key a signature
//! uses is selected by a _state counter_: the number of stateful signatures the key has issued so
//! far. **Signing two different messages with the same key and the same counter lets anyone who
//! sees both signatures forge more.** The fallback is always available: a signer without
//! trustworthy state signs on the stateless path, which costs block space instead of security.
//!
//! A [`StateStore`] hands out counters. Its contract follows the specification's rules:
//!
//! * [`StateStore::reserve`] must make the consumption of the returned counter durable _before_ it
//!   returns ("store, then sign"), and must never return the same counter twice for a key.
//! * A key has state only if it was explicitly [registered](StateStore::register) when it was
//!   generated. A key the store does not know, for example one restored from a seed backup, has no
//!   state and must sign statelessly.
//! * State must not be backed up, restored, copied between devices, or rolled back.
//!
//! [`MemoryStateStore`] is for tests and for keys which live no longer than the process.
//! [`FileStateStore`] persists counters on a filesystem, which is only as rollback-resistant as
//! the storage underneath it; see its documentation.

use alloc::collections::BTreeMap;
use core::fmt;

use bdk_shrincs::{PublicKey, Structure};

/// The stateful signing state of one SHRINCS key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// The number of stateful signatures issued so far, which is the next counter to use.
    Next(u64),
    /// No stateful signature may be made with this key anymore.
    Exhausted,
}

impl KeyState {
    /// The state after `counter` has been consumed for a tree of the given structure.
    fn after(counter: u64, structure: Structure) -> Self {
        match counter.checked_add(1) {
            Some(next) if structure.leaf_position(next).is_some() => KeyState::Next(next),
            _ => KeyState::Exhausted,
        }
    }

    /// The counter the next signature would use, if a stateful signature is still possible.
    pub fn usable_counter(self, structure: Structure) -> Option<u64> {
        match self {
            KeyState::Next(counter) if structure.leaf_position(counter).is_some() => Some(counter),
            _ => None,
        }
    }
}

/// A store of SHRINCS state counters. See the [module documentation](self) for the contract.
pub trait StateStore {
    /// The error returned when the store cannot be read or written.
    type Error: fmt::Debug + fmt::Display;

    /// Starts tracking a **newly generated** key, with no signatures issued.
    ///
    /// Must fail if the store already has state for the key: state is never reset.
    fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error>;

    /// The current state of a key, or `None` if the store has no state for it.
    fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, Self::Error>;

    /// Consumes and returns the next counter of a key, after durably recording that it is
    /// consumed. Returns `None` if the store has no state for the key or the key is exhausted, in
    /// which case the caller must sign on the stateless path.
    ///
    /// If this returns an error the caller must not sign with any counter.
    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> Result<Option<u64>, Self::Error>;

    /// Permanently disables the stateful path of a key, for example when its state can no longer
    /// be trusted.
    fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error>;
}

impl<S: StateStore + ?Sized> StateStore for &mut S {
    type Error = S::Error;

    fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
        (**self).register(key)
    }

    fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, Self::Error> {
        (**self).state(key)
    }

    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> Result<Option<u64>, Self::Error> {
        (**self).reserve(key, structure)
    }

    fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
        (**self).mark_exhausted(key)
    }
}

/// The error returned by [`MemoryStateStore`] and [`FileStateStore`] when a key is registered
/// twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyRegistered;

impl fmt::Display for AlreadyRegistered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the store already holds state for this SHRINCS key")
    }
}

impl core::error::Error for AlreadyRegistered {}

/// A [`StateStore`] which keeps counters in memory only.
///
/// The state is lost with the value. Use it for tests, or for keys which are generated, used and
/// discarded within one process. **Never** recreate it for a key that has signed before.
#[derive(Debug, Default)]
pub struct MemoryStateStore {
    states: BTreeMap<PublicKey, KeyState>,
}

impl MemoryStateStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl StateStore for MemoryStateStore {
    type Error = AlreadyRegistered;

    fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
        if self.states.contains_key(key) {
            return Err(AlreadyRegistered);
        }
        self.states.insert(*key, KeyState::Next(0));
        Ok(())
    }

    fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, Self::Error> {
        Ok(self.states.get(key).copied())
    }

    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> Result<Option<u64>, Self::Error> {
        let Some(state) = self.states.get_mut(key) else {
            return Ok(None);
        };
        let Some(counter) = state.usable_counter(structure) else {
            *state = KeyState::Exhausted;
            return Ok(None);
        };
        *state = KeyState::after(counter, structure);
        Ok(Some(counter))
    }

    fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
        self.states.insert(*key, KeyState::Exhausted);
        Ok(())
    }
}

#[cfg(feature = "std")]
pub use file::{FileStateStore, FileStateStoreError};

#[cfg(feature = "std")]
mod file {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    use std::string::String;

    use super::*;

    /// The error returned by [`FileStateStore`].
    #[derive(Debug)]
    pub enum FileStateStoreError {
        /// The key is already registered.
        AlreadyRegistered,
        /// Another process, or a crashed one, holds the lock of this key.
        ///
        /// If a previous process crashed while reserving a counter, the lock file is left behind
        /// on purpose: whether the counter was consumed is unknown. Removing the lock file by hand
        /// is only safe after [marking the key exhausted](StateStore::mark_exhausted) or after
        /// making sure no signature was released.
        Locked(PathBuf),
        /// The state file does not have the expected content.
        Corrupt(PathBuf),
        /// An I/O error.
        Io(io::Error),
    }

    impl fmt::Display for FileStateStoreError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::AlreadyRegistered => fmt::Display::fmt(&AlreadyRegistered, f),
                Self::Locked(path) => write!(f, "SHRINCS state is locked by {}", path.display()),
                Self::Corrupt(path) => {
                    write!(f, "SHRINCS state file {} is corrupt", path.display())
                }
                Self::Io(e) => write!(f, "SHRINCS state I/O error: {e}"),
            }
        }
    }

    impl std::error::Error for FileStateStoreError {}

    impl From<io::Error> for FileStateStoreError {
        fn from(e: io::Error) -> Self {
            Self::Io(e)
        }
    }

    /// A [`StateStore`] which keeps one small file per key in a directory.
    ///
    /// Every update is written to a temporary file, flushed to the device, and atomically renamed
    /// over the previous state before [`reserve`](StateStore::reserve) returns; a lock file per key
    /// excludes concurrent signers.
    ///
    /// # This is not rollback-resistant storage
    ///
    /// A filesystem can be restored from a snapshot or a backup, copied to another machine, or
    /// synchronized by a cloud client, and every one of those silently rolls the counter back and
    /// leads to one-time key reuse. The SHRINCS specification asks for rollback-resistant storage
    /// such as a secure element or a TPM counter. Use this store only where you control those
    /// risks: exclude the directory from backups and snapshots, never copy it, and when in doubt
    /// call [`mark_exhausted`](StateStore::mark_exhausted) or sign statelessly.
    #[derive(Debug)]
    pub struct FileStateStore {
        dir: PathBuf,
    }

    struct Lock(PathBuf);

    impl Drop for Lock {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    impl FileStateStore {
        /// Opens the store in `dir`, creating the directory if it does not exist.
        pub fn open(dir: impl AsRef<Path>) -> Result<Self, FileStateStoreError> {
            fs::create_dir_all(dir.as_ref())?;
            Ok(Self {
                dir: dir.as_ref().to_path_buf(),
            })
        }

        fn path(&self, key: &PublicKey, extension: &str) -> PathBuf {
            self.dir.join(format!("{key}.{extension}"))
        }

        fn lock(&self, key: &PublicKey) -> Result<Lock, FileStateStoreError> {
            let path = self.path(key, "lock");
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => Ok(Lock(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    Err(FileStateStoreError::Locked(path))
                }
                Err(e) => Err(e.into()),
            }
        }

        fn read(&self, key: &PublicKey) -> Result<Option<KeyState>, FileStateStoreError> {
            let path = self.path(key, "state");
            let mut content = String::new();
            match File::open(&path) {
                Ok(mut file) => file.read_to_string(&mut content)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let state = match content.trim_end() {
                "exhausted" => Some(KeyState::Exhausted),
                other => other
                    .strip_prefix("next=")
                    .and_then(|n| n.parse::<u64>().ok())
                    .map(KeyState::Next),
            };
            state.map(Some).ok_or(FileStateStoreError::Corrupt(path))
        }

        fn write(&self, key: &PublicKey, state: KeyState) -> Result<(), FileStateStoreError> {
            let tmp = self.path(key, "tmp");
            let path = self.path(key, "state");
            let content = match state {
                KeyState::Next(n) => format!("next={n}\n"),
                KeyState::Exhausted => String::from("exhausted\n"),
            };
            let mut file = File::create(&tmp)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &path)?;
            // Make the rename itself durable.
            File::open(&self.dir)?.sync_all()?;
            Ok(())
        }
    }

    impl StateStore for FileStateStore {
        type Error = FileStateStoreError;

        fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
            let _lock = self.lock(key)?;
            if self.read(key)?.is_some() {
                return Err(FileStateStoreError::AlreadyRegistered);
            }
            self.write(key, KeyState::Next(0))
        }

        fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, Self::Error> {
            self.read(key)
        }

        fn reserve(
            &mut self,
            key: &PublicKey,
            structure: Structure,
        ) -> Result<Option<u64>, Self::Error> {
            let lock = self.lock(key)?;
            let Some(state) = self.read(key)? else {
                return Ok(None);
            };
            let (next, counter) = match state.usable_counter(structure) {
                Some(counter) => (KeyState::after(counter, structure), Some(counter)),
                None if state == KeyState::Exhausted => return Ok(None),
                None => (KeyState::Exhausted, None),
            };
            if let Err(e) = self.write(key, next) {
                // Whether the update reached the disk is unknown: keep the key locked.
                core::mem::forget(lock);
                return Err(e);
            }
            Ok(counter)
        }

        fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
            // Deliberately ignores the lock: exhausting a key is always safe.
            self.write(key, KeyState::Exhausted)
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn key(tag: u8) -> PublicKey {
        PublicKey::from_bytes([tag; 48])
    }

    fn exercise<S: StateStore>(store: &mut S) {
        let unbalanced = Structure::unbalanced(2);
        // An unknown key has no state: stateless.
        assert_eq!(store.state(&key(1)).unwrap(), None);
        assert_eq!(store.reserve(&key(1), unbalanced).unwrap(), None);
        assert_eq!(store.state(&key(1)).unwrap(), None);

        store.register(&key(1)).unwrap();
        assert!(store.register(&key(1)).is_err());
        assert_eq!(store.state(&key(1)).unwrap(), Some(KeyState::Next(0)));
        // Depth 2 unbalanced: counters 0, 1, 2, then exhausted.
        for expected in 0..3 {
            assert_eq!(store.reserve(&key(1), unbalanced).unwrap(), Some(expected));
        }
        assert_eq!(store.state(&key(1)).unwrap(), Some(KeyState::Exhausted));
        assert_eq!(store.reserve(&key(1), unbalanced).unwrap(), None);
        // State is never reset.
        assert!(store.register(&key(1)).is_err());

        // A depth-zero tree has no stateful leaf.
        store.register(&key(2)).unwrap();
        assert_eq!(
            store.reserve(&key(2), Structure::unbalanced(0)).unwrap(),
            None
        );
        assert_eq!(store.state(&key(2)).unwrap(), Some(KeyState::Exhausted));

        // Explicit exhaustion.
        store.register(&key(3)).unwrap();
        let balanced = Structure::balanced(3).unwrap();
        assert_eq!(store.reserve(&key(3), balanced).unwrap(), Some(0));
        store.mark_exhausted(&key(3)).unwrap();
        assert_eq!(store.reserve(&key(3), balanced).unwrap(), None);
    }

    #[test]
    fn memory_store() {
        exercise(&mut MemoryStateStore::new());
    }

    #[test]
    fn counter_overflow_exhausts() {
        let full = Structure::balanced(64).unwrap();
        assert_eq!(
            KeyState::after(u64::MAX - 1, full),
            KeyState::Next(u64::MAX)
        );
        assert_eq!(KeyState::after(u64::MAX, full), KeyState::Exhausted);
        assert_eq!(
            KeyState::Next(u64::MAX).usable_counter(full),
            Some(u64::MAX)
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn file_store() {
        let dir = tempfile::tempdir().unwrap();
        exercise(&mut FileStateStore::open(dir.path()).unwrap());

        // State survives reopening and continues where it stopped.
        let structure = Structure::balanced(4).unwrap();
        let mut store = FileStateStore::open(dir.path()).unwrap();
        store.register(&key(9)).unwrap();
        assert_eq!(store.reserve(&key(9), structure).unwrap(), Some(0));
        assert_eq!(store.reserve(&key(9), structure).unwrap(), Some(1));
        drop(store);
        let mut store = FileStateStore::open(dir.path()).unwrap();
        assert_eq!(store.state(&key(9)).unwrap(), Some(KeyState::Next(2)));
        assert_eq!(store.reserve(&key(9), structure).unwrap(), Some(2));

        // A held lock blocks reservation without consuming a counter.
        let lock = dir.path().join(format!("{}.lock", key(9)));
        std::fs::write(&lock, b"").unwrap();
        assert!(matches!(
            store.reserve(&key(9), structure),
            Err(FileStateStoreError::Locked(_))
        ));
        std::fs::remove_file(&lock).unwrap();
        assert_eq!(store.reserve(&key(9), structure).unwrap(), Some(3));

        // A corrupt state file is an error, never a reset.
        std::fs::write(
            dir.path().join(format!("{}.state", key(9))),
            b"next=banana\n",
        )
        .unwrap();
        assert!(matches!(
            store.reserve(&key(9), structure),
            Err(FileStateStoreError::Corrupt(_))
        ));
    }
}
