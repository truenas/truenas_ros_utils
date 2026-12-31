// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! [`Env`] — an open LMDB environment, and the pool keeping one per path.
//!
//! # Safety
//!
//! This module calls `liblmdb`, so it lifts the workspace's
//! `deny(unsafe_code)`; every block carries a `// SAFETY:` note. Invariants:
//!
//! - A `*mut MDB_env` comes from `mdb_env_create`, is never handed out, and is
//!   created and closed only while its path's slot mutex is held.
//! - LMDB requires one open per environment per process — a second open takes
//!   its own `fcntl` advisory locks and invalidates the first's — so every
//!   [`Env::open`] of a path shares one handle, reference counted, closed
//!   exactly once when the last handle drops. The per-path lock is what
//!   holds it: a concurrent open of the same path waits out an open or a
//!   close in flight, and never runs beside one.
//! - The pool map itself is locked only for map operations, so a slow
//!   open or final close on one path — a stalled backing store — never
//!   blocks another path's. A path's slot persists for the process once
//!   created (an empty shell after the last close): removing it would
//!   race a waiter that already holds it.
//! - An `MDB_env` may be used from any thread and LMDB serializes its own
//!   writers, so the handle is sound to send and share. What is thread-bound is
//!   a *transaction*, and [`crate::txn`] enforces that one never crosses a
//!   thread or overlaps another on the same thread.
#![allow(unsafe_code)]

use crate::error::{Result, check};
use crate::ffi::*;
use crate::gate::Gate;
use crate::transaction::{ReadTxn, WriteTxn};
use crate::txn::Kept;
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::DirBuilder;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

bitflags::bitflags! {
    /// Environment flags for [`Env::open_with`], fixed for the environment's
    /// lifetime by whichever process opens it first.
    ///
    /// Durability, readahead and read-only access are exposed. `MDB_WRITEMAP`
    /// and `MDB_MAPASYNC` are omitted because `lmdb.h` forbids mixing
    /// processes with and without them on one environment; `MDB_NOSUBDIR`
    /// because the directory layout is fixed; `MDB_NOLOCK` because it hands
    /// locking to the caller; and `MDB_NOTLS` because LMDB's per-thread
    /// reader slots are what make [`crate::txn`]'s one-transaction-per-thread
    /// rule enforceable.
    #[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
    #[repr(transparent)]
    pub struct EnvFlags: u32 {
        /// No fsync on commit. Faster; a crash can lose recent transactions
        /// but not corrupt the database.
        const NOSYNC = MDB_NOSYNC;
        /// Flush data but not the meta page on commit. A crash loses at most
        /// the last transaction.
        const NOMETASYNC = MDB_NOMETASYNC;
        /// No readahead. Useful when the database exceeds RAM.
        const NORDAHEAD = MDB_NORDAHEAD;
        /// Open read-only. The data file must already exist. Every write
        /// transaction, [`Db::create`](crate::Db::create) of an absent
        /// database and [`Env::sync`] fail with `EACCES`; reads are
        /// unaffected. The lock file is still created and written, so the
        /// directory must be writable.
        const RDONLY = MDB_RDONLY;
    }
}

/// What [`Env::info`] reports.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct EnvInfo {
    /// The size of the memory map, in bytes.
    pub map_size: usize,
    /// The number of the last page in use, so the data file holds
    /// `last_page + 1` pages of [`Stat::page_size`](crate::Stat::page_size).
    pub last_page: usize,
    /// The id of the last committed transaction.
    pub last_txn_id: usize,
    /// Reader lock-table slots in the environment.
    pub max_readers: u32,
    /// Reader slots in use. A slot stays with the thread that took it until
    /// that thread exits, so this is the number of threads that have read,
    /// not of reads in flight.
    pub readers: u32,
}

/// Options for [`Env::open_with`].
///
/// ```no_run
/// use truenas_mdb::{Env, EnvOptions};
///
/// let env = Env::open_with(
///     "/var/db/example",
///     &EnvOptions { max_dbs: 4, ..Default::default() },
/// )?;
/// # Ok::<(), truenas_mdb::Error>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct EnvOptions {
    /// Size of the memory map, and so the ceiling on the database. Default
    /// 1 GiB.
    ///
    /// Shared with every other process on the environment. LMDB records it in
    /// the meta page, but a process configuring its own overrides that (the
    /// stored value is used only when none was set, and the map is raised to
    /// at least the committed data size). So an undersized process still opens
    /// and reads, then hits [`MdbCode::MapFull`] early, or
    /// [`MdbCode::MapResized`] when another process grows past its map. Costs
    /// address space, not memory. [`Env::set_map_size`] changes it on an open
    /// environment.
    ///
    /// [`MdbCode::MapResized`]: crate::MdbCode::MapResized
    /// [`MdbCode::MapFull`]: crate::MdbCode::MapFull
    pub map_size: usize,
    /// Named databases the environment may hold, default 8. Exceeding it gives
    /// [`MdbCode::DbsFull`](crate::MdbCode::DbsFull); the main database does
    /// not count.
    pub max_dbs: u32,
    /// Reader lock-table slots. `0` (the default) keeps LMDB's own limit of
    /// 126.
    ///
    /// A slot is tied to the thread that first reads, and is released when
    /// that thread exits, so this bounds the number of *threads* that ever
    /// read from the environment, not the number of concurrent reads.
    pub max_readers: u32,
    /// Mode for the environment's files before `umask`, default `0o600`.
    pub mode: libc::mode_t,
    /// Mode for the environment directory if this call creates it, before
    /// `umask`. Default `0o700`.
    pub dir_mode: libc::mode_t,
    /// Environment flags, empty by default (durable commits, readahead on).
    pub flags: EnvFlags,
}

impl Default for EnvOptions {
    fn default() -> EnvOptions {
        EnvOptions {
            map_size: 1024 * 1024 * 1024,
            max_dbs: 8,
            max_readers: 0,
            mode: 0o600,
            dir_mode: 0o700,
            flags: EnvFlags::empty(),
        }
    }
}

/// One path's slot: its environment handle and share count, under a lock
/// of the slot's own, so the work done on one path — an open against a
/// slow store, the final sync-and-close — stalls only that path.
struct PathSlot {
    state: Mutex<SlotState>,
}

/// What the slot holds between locks.
struct SlotState {
    /// The one open environment for the path, null between a last close
    /// and the next open.
    env: *mut MDB_env,
    /// Live [`Env`]s sharing it.
    refcnt: usize,
    /// Fresh per open, since it belongs to the handle's generation.
    generation: Arc<Generation>,
}

/// What one open of an environment shares among its handles.
pub(crate) struct Generation {
    /// Serializes `mdb_dbi_open`, which `lmdb.h` forbids running in concurrent
    /// transactions in one process.
    dbi_lock: Mutex<()>,
    /// The generation's transactions, for [`Env::set_map_size`].
    gate: Gate,
    /// The read transactions that threads keep between their reads.
    kept: Kept,
}

impl Generation {
    fn new() -> Arc<Generation> {
        Arc::new(Generation {
            dbi_lock: Mutex::new(()),
            gate: Gate::new(),
            kept: Kept::new(),
        })
    }

    pub(crate) fn gate(&self) -> &Gate {
        &self.gate
    }

    pub(crate) fn kept(&self) -> &Kept {
        &self.kept
    }
}

// SAFETY: the handle is created and closed only under the slot mutex, is never
// exposed, and is used exactly as in `Env`.
unsafe impl Send for SlotState {}

/// Canonical directory -> its slot. An entry, once made, lives for the
/// process: a waiter may hold the `Arc` while the map is unlocked, so
/// removal could put two slots — and two LMDB opens — on one path.
fn env_pool() -> &'static Mutex<HashMap<PathBuf, Arc<PathSlot>>> {
    static POOL: OnceLock<Mutex<HashMap<PathBuf, Arc<PathSlot>>>> =
        OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The slot for `key`, created empty if the path has none yet. The map
/// lock is held only for the lookup.
fn path_slot(key: &Path) -> Arc<PathSlot> {
    let mut pool = env_pool().lock().unwrap_or_else(|e| e.into_inner());
    match pool.get(key) {
        Some(slot) => Arc::clone(slot),
        None => {
            let slot = Arc::new(PathSlot {
                state: Mutex::new(SlotState {
                    env: ptr::null_mut(),
                    refcnt: 0,
                    generation: Generation::new(),
                }),
            });
            pool.insert(key.to_path_buf(), Arc::clone(&slot));
            slot
        }
    }
}

impl PathSlot {
    /// Lock the slot, recovering from poisoning: the state is consistent
    /// at every point a panic could unwind through, so the guard is taken
    /// rather than the poison propagated to every later open.
    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// An open environment: a directory holding `data.mdb` and `lock.mdb`, with one
/// writer and many readers.
///
/// Reference counted per canonical path: opening a path already open in this
/// process yields another handle to the same environment, which is what LMDB
/// requires. Cloning shares the handle; the last drop syncs and closes it.
pub struct Env {
    /// Canonical pool key, and the environment's directory.
    key: PathBuf,
    /// The path's slot; holding it is what keeps the refcount honest.
    slot: Arc<PathSlot>,
    /// The pooled handle, valid while this `Env` lives: the refcount it
    /// carries keeps the slot's environment open.
    env: *mut MDB_env,
    generation: Arc<Generation>,
}

// SAFETY: an MDB_env may be used from any thread (LMDB serializes writers
// itself); only transactions are thread-bound, and `crate::txn` keeps every one
// of them inside the thread and call that created it. The pointer is never
// exposed and is closed only under the pool mutex when the last handle drops.
unsafe impl Send for Env {}
unsafe impl Sync for Env {}

impl Env {
    /// Open the environment at `path` with [`EnvOptions::default`], creating
    /// the directory if needed.
    pub fn open(path: impl AsRef<Path>) -> Result<Env> {
        Env::open_with(path, &EnvOptions::default())
    }

    /// Open the environment at `path`, creating the directory if needed.
    ///
    /// If this process already has that path open, the existing handle is
    /// shared and `opts` is ignored: environment parameters are fixed by the
    /// first open.
    pub fn open_with(path: impl AsRef<Path>, opts: &EnvOptions) -> Result<Env> {
        let path = path.as_ref();
        DirBuilder::new()
            .recursive(true)
            .mode(opts.dir_mode)
            .create(path)
            .map_err(io_to_error)?;
        // Canonicalize so two spellings of one directory share a pool slot.
        let key = std::fs::canonicalize(path).map_err(io_to_error)?;

        let slot = path_slot(&key);
        // The slot lock is held across the open: LMDB permits one open per
        // path per process, so a second open of the same path must wait,
        // and only the slot's own path does.
        let mut state = slot.lock();
        if !state.env.is_null() {
            state.refcnt += 1;
            let env = state.env;
            let generation = Arc::clone(&state.generation);
            drop(state);
            return Ok(Env {
                key,
                slot,
                env,
                generation,
            });
        }

        let cpath = CString::new(key.as_os_str().as_bytes())
            .map_err(|_| crate::Error::Os(libc::EINVAL))?;
        let mut env: *mut MDB_env = ptr::null_mut();
        // SAFETY: out-param for a freshly created handle.
        check(unsafe { mdb_env_create(&mut env) })?;

        // SAFETY: `env` is valid and not yet opened, which is what each of
        // these configuration calls requires.
        let configured =
            check(unsafe { mdb_env_set_maxdbs(env, opts.max_dbs) })
                .and_then(|()| {
                    check(unsafe { mdb_env_set_mapsize(env, opts.map_size) })
                })
                .and_then(|()| match opts.max_readers {
                    0 => Ok(()), // keep LMDB's default
                    n => check(unsafe { mdb_env_set_maxreaders(env, n) }),
                })
                .and_then(|()| {
                    check(unsafe {
                        mdb_env_open(
                            env,
                            cpath.as_ptr(),
                            opts.flags.bits(),
                            opts.mode,
                        )
                    })
                });
        if let Err(e) = configured {
            // Nothing was recorded, so this handle is ours alone to close.
            // SAFETY: from `mdb_env_create`, non-null, closed exactly once.
            unsafe { mdb_env_close(env) };
            return Err(e);
        }

        let generation = Generation::new();
        state.env = env;
        state.refcnt = 1;
        state.generation = Arc::clone(&generation);
        drop(state);
        Ok(Env {
            key,
            slot,
            env,
            generation,
        })
    }

    /// Flush to disk. Only meaningful with [`EnvFlags::NOSYNC`] or
    /// [`EnvFlags::NOMETASYNC`]; otherwise every commit has already synced.
    /// `force` requests a synchronous flush.
    pub fn sync(&self, force: bool) -> Result<()> {
        // SAFETY: a live `Env` keeps the environment open.
        check(unsafe { mdb_env_sync(self.env, force as std::os::raw::c_int) })
    }

    /// Run `f` in one read transaction: a snapshot of every database in the
    /// environment, consistent across the reads `f` makes, and the only
    /// transaction this thread holds on the environment while `f` runs.
    ///
    /// The slices a [`ReadTxn`] hands out borrow the mmap and live as long as
    /// the transaction, so `f` can read one database while a [`Cursor`]
    /// walks another. The transaction ends when `f` returns, whatever it
    /// returns.
    ///
    /// ```
    /// # use truenas_mdb::{Db, Env};
    /// # let dir = tempfile::tempdir().unwrap();
    /// # let env = Env::open(dir.path().join("env"))?;
    /// # let names = Db::create(&env, "names")?;
    /// # let records = Db::create(&env, "records")?;
    /// # names.put("report.pdf", "7")?;
    /// # records.put("7", "a record")?;
    /// let found = env.read(|txn| {
    ///     let mut cursor = txn.cursor(&names)?;
    ///     let mut found = Vec::new();
    ///     while let Some((name, id)) = cursor.next()? {
    ///         if let Some(record) = txn.get(&records, id)? {
    ///             found.push((name.to_vec(), record.len()));
    ///         }
    ///     }
    ///     Ok(found)
    /// })?;
    /// assert_eq!(found, vec![(b"report.pdf".to_vec(), 8)]);
    /// # Ok::<(), truenas_mdb::Error>(())
    /// ```
    ///
    /// [`Cursor`]: crate::Cursor
    pub fn read<R>(
        &self,
        f: impl FnOnce(&ReadTxn<'_>) -> Result<R>,
    ) -> Result<R> {
        let txn = ReadTxn::begin(self)?;
        f(&txn)
    }

    /// Run `f` in one write transaction, committed when `f` returns `Ok` and
    /// discarded when it returns `Err` or unwinds.
    ///
    /// Every put and delete `f` makes, on any number of databases, becomes
    /// visible to readers at once or not at all. The writer lock is held for
    /// the whole of `f`, so other writers wait; readers never do.
    ///
    /// ```
    /// # use truenas_mdb::{Db, Env};
    /// # let dir = tempfile::tempdir().unwrap();
    /// # let env = Env::open(dir.path().join("env"))?;
    /// # let names = Db::create(&env, "names")?;
    /// # let records = Db::create(&env, "records")?;
    /// env.write(|txn| {
    ///     txn.put(&records, "7", "a record")?;
    ///     txn.put(&names, "report.pdf", "7")
    /// })?;
    /// assert_eq!(names.get("report.pdf")?.as_deref(), Some(&b"7"[..]));
    /// # Ok::<(), truenas_mdb::Error>(())
    /// ```
    pub fn write<R>(
        &self,
        f: impl FnOnce(&mut WriteTxn<'_>) -> Result<R>,
    ) -> Result<R> {
        let mut txn = WriteTxn::begin(self)?;
        let value = f(&mut txn)?;
        txn.commit()?;
        Ok(value)
    }

    /// The environment's map size, last page, last transaction id and reader
    /// slots.
    pub fn info(&self) -> Result<EnvInfo> {
        // LMDB reads the meta pages through the map.
        let entry = self.generation.gate.enter()?;
        let info = self.info_in_gate();
        self.generation.gate.leave(entry);
        info
    }

    /// [`info`](Self::info), where the caller keeps the map in place.
    fn info_in_gate(&self) -> Result<EnvInfo> {
        let mut info = MDB_envinfo::default();
        // SAFETY: a live `Env` keeps the environment open; `info` is an
        // out-param LMDB fills.
        check(unsafe { mdb_env_info(self.env, &mut info) })?;
        Ok(EnvInfo {
            map_size: info.me_mapsize,
            last_page: info.me_last_pgno,
            last_txn_id: info.me_last_txnid,
            max_readers: info.me_maxreaders,
            readers: info.me_numreaders,
        })
    }

    /// Set the size of the memory map, and so the ceiling on the database, of
    /// the open environment, and return the size now in effect.
    ///
    /// LMDB raises a size below the space the data already takes to that
    /// space. A size of `0` adopts the size another process grew the
    /// environment to ([`MdbCode::MapResized`]). A larger size reaches other
    /// processes with this process's next commit.
    ///
    /// LMDB replaces the map, so no transaction on the environment may be open
    /// in this process meanwhile. This waits for every one that is, including
    /// the one a live [`Iter`] holds, and holds back every one that begins
    /// before it returns. It fails with `EDEADLK` when the calling thread
    /// holds one itself.
    ///
    /// It fails with the `errno` of `membarrier(2)`, before anything changes,
    /// where the kernel cannot run a barrier on every thread of the process.
    ///
    /// When the new map cannot be made, the error is returned and the
    /// environment is left without a map. Every later transaction on it and
    /// every later resize then fails with [`MdbCode::Panic`] until the last
    /// handle is dropped and the path is opened again.
    ///
    /// [`Iter`]: crate::Iter
    /// [`MdbCode::MapResized`]: crate::MdbCode::MapResized
    /// [`MdbCode::Panic`]: crate::MdbCode::Panic
    pub fn set_map_size(&self, size: usize) -> Result<usize> {
        if crate::txn::holds(self.gate()) {
            return Err(crate::Error::Os(libc::EDEADLK));
        }
        self.generation.gate.exclusive(|| {
            // SAFETY: a live `Env` keeps the environment open, and the gate
            // keeps every transaction of this process out of it.
            check(unsafe { mdb_env_set_mapsize(self.env, size) })?;
            Ok(self.info_in_gate()?.map_size)
        })
    }

    /// Release the reader slots of processes that no longer exist, and
    /// report how many were released.
    ///
    /// A reader slot held by a dead process pins every page its transaction
    /// could see, so the data file grows until the slot is cleared. A
    /// writer runs this before a batch; LMDB itself runs it only when the
    /// reader table is full.
    pub fn reader_check(&self) -> Result<u32> {
        let mut dead: std::os::raw::c_int = 0;
        // SAFETY: a live `Env` keeps the environment open; `dead` is an
        // out-param LMDB fills.
        check(unsafe { mdb_reader_check(self.env, &mut dead) })?;
        Ok(dead.max(0) as u32)
    }

    /// The environment's directory, canonicalized.
    pub fn path(&self) -> &Path {
        &self.key
    }

    pub(crate) fn ptr(&self) -> *mut MDB_env {
        self.env
    }

    pub(crate) fn gate(&self) -> &Gate {
        &self.generation.gate
    }

    pub(crate) fn generation(&self) -> &Arc<Generation> {
        &self.generation
    }

    pub(crate) fn lock_dbi(&self) -> MutexGuard<'_, ()> {
        self.generation
            .dbi_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }
}

impl Clone for Env {
    fn clone(&self) -> Env {
        // A live `self` keeps the slot's environment open; the new handle
        // adds its own count.
        self.slot.lock().refcnt += 1;
        Env {
            key: self.key.clone(),
            slot: Arc::clone(&self.slot),
            env: self.env,
            generation: Arc::clone(&self.generation),
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let mut state = self.slot.lock();
        state.refcnt -= 1;
        if state.refcnt != 0 {
            return;
        }
        // Last handle: sync (which matters under NOSYNC) and close, both under
        // the slot lock, so a concurrent open of this path blocks, finds the
        // slot empty, and opens a fresh environment instead of observing a
        // half-closed one. Other paths' slots are untouched.
        // No handle is left to read through, so no thread renews what it
        // kept. `lmdb.h` wants every transaction freed before the close.
        self.generation.kept.close();
        // SAFETY: `state.env == self.env`, valid and open, closed exactly once.
        unsafe {
            mdb_env_sync(self.env, 1);
            mdb_env_close(self.env);
        }
        state.env = ptr::null_mut();
    }
}

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Env")
            .field("path", &self.key)
            .finish_non_exhaustive()
    }
}

/// Map an `io::Error` from the directory work onto this crate's error. These
/// are syscall failures, so they always carry an `errno`.
fn io_to_error(e: std::io::Error) -> crate::Error {
    crate::Error::Os(e.raw_os_error().unwrap_or(libc::EIO))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This path's live share count, or `None` if nothing is open for it —
    /// the slot itself persists, empty, after the last close.
    fn refcnt(path: &Path) -> Option<usize> {
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
        let pool = env_pool().lock().unwrap_or_else(|e| e.into_inner());
        let slot = Arc::clone(pool.get(&key)?);
        drop(pool);
        let state = slot.lock();
        (!state.env.is_null()).then_some(state.refcnt)
    }

    fn opts() -> EnvOptions {
        EnvOptions {
            map_size: 1 << 20,
            max_dbs: 4,
            ..Default::default()
        }
    }

    #[test]
    fn same_path_shares_one_env_and_closes_on_last_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");

        let a = Env::open_with(&path, &opts()).unwrap();
        assert_eq!(refcnt(&path), Some(1));

        let b = Env::open_with(&path, &opts()).unwrap();
        assert_eq!(refcnt(&path), Some(2));
        assert_eq!(a.ptr(), b.ptr());

        drop(a);
        assert_eq!(refcnt(&path), Some(1));
        drop(b);
        assert_eq!(refcnt(&path), None);

        // Reopening after a full close gives a fresh environment.
        let c = Env::open_with(&path, &opts()).unwrap();
        assert_eq!(refcnt(&path), Some(1));
        drop(c);
        assert_eq!(refcnt(&path), None);
    }

    #[test]
    fn a_different_spelling_of_one_directory_shares_the_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        let a = Env::open_with(&path, &opts()).unwrap();

        let indirect = path.join("..").join("env");
        let b = Env::open_with(&indirect, &opts()).unwrap();
        assert_eq!(refcnt(&path), Some(2));
        assert_eq!(a.ptr(), b.ptr());
        assert_eq!(a.path(), b.path());
    }

    #[test]
    fn clone_bumps_the_refcount() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");

        let a = Env::open_with(&path, &opts()).unwrap();
        let b = a.clone();
        assert_eq!(refcnt(&path), Some(2));
        assert_eq!(a.ptr(), b.ptr());

        drop(b);
        assert_eq!(refcnt(&path), Some(1));
        drop(a);
        assert_eq!(refcnt(&path), None);
    }

    #[test]
    fn concurrent_open_and_close_is_race_free() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");

        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let e = Env::open_with(&p, &opts()).unwrap();
                    e.sync(false).unwrap();
                    drop(e);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(refcnt(&path), None);
    }

    #[test]
    fn a_failed_open_pools_nothing() {
        // /proc is not writable, so the directory step fails before LMDB.
        let path = Path::new("/proc/truenas_mdb_test");
        let err = Env::open_with(path, &opts()).unwrap_err();
        assert!(matches!(err, crate::Error::Os(_)), "{err:?}");
        assert_eq!(err.as_mdb(), None);
        assert_eq!(refcnt(path), None);
    }

    #[test]
    fn a_failed_lmdb_open_pools_nothing() {
        // map_size 0 is rejected by mdb_env_open, after the handle exists, so
        // this exercises the close-and-return path rather than the directory
        // one. Whatever it returns, nothing may be left pooled.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        let bad = EnvOptions {
            map_size: 0,
            ..Default::default()
        };
        let _ = Env::open_with(&path, &bad);
        assert_eq!(refcnt(&path), None, "a failed open must pool nothing");

        // ...and the path is still usable afterwards.
        let ok = Env::open_with(&path, &opts()).unwrap();
        assert_eq!(refcnt(&path), Some(1));
        drop(ok);
    }
}
