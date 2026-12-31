// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Internal RAII wrappers for transactions and cursors, and the `MDB_val`
//! helpers.
//!
//! # One transaction per thread per environment
//!
//! `lmdb.h`: "A thread can only use one transaction at a time". Attempting a
//! second one has no safe outcome:
//!
//! - A read transaction needs the thread's reader lock-table slot, which the
//!   first one holds, and fails with `MDB_BAD_RSLOT`.
//! - A write transaction blocks on the environment's writer mutex, which is
//!   process-shared and not recursive, so the thread waits on itself. It also
//!   needs `MDB_env`'s single preallocated write transaction, which the first
//!   one is using.
//!
//! [`TxnGuard::begin`] therefore refuses up front with `EDEADLK` when this
//! thread already holds a transaction on this environment. Different
//! environments have separate reader tables and writer mutexes, so the slot is
//! per environment, not global.
//!
//! Callers reach this through the two APIs that hold a transaction open across
//! caller code: the closures given to `Db::scan`/`Db::with_value`, and a live
//! `Db::iter`. Both must finish before the thread touches that environment
//! again.
//!
//! # One kept read transaction per thread per environment
//!
//! A thread keeps the handle of its read transaction on an environment
//! between reads. [`TxnGuard::read`] renews the handle with `mdb_txn_renew`,
//! and the guard resets it with `mdb_txn_reset`, so a read allocates no
//! transaction. A reset handle holds no snapshot and pins no page.
//!
//! The handles of every thread are listed in [`Kept`], which belongs to one
//! open of the environment. The environment's last handle frees them all
//! before it closes the environment. A thread that exits frees its own. A
//! handle is freed under the lock of the list, so each is freed once and
//! while the environment is open.
//!
//! One thread-local record holds the slots that a thread has claimed and the
//! handles that it keeps, so a read reaches the record once when it begins
//! and once when it ends.
//!
//! # Safety
//!
//! This module calls `liblmdb`, so it lifts the workspace's
//! `deny(unsafe_code)`. Every transaction and cursor this crate creates is
//! wrapped here, so none can be leaked or finished twice on any path,
//! including early return through `?` and unwinding. A transaction never
//! crosses a thread: guards hold raw pointers, so they are neither `Send` nor
//! `Sync`, and the only guard a caller can hold is inside a `Db::iter`.
#![allow(unsafe_code)]

use crate::env::{Env, Generation};
use crate::error::{Error, Result, check};
use crate::ffi::*;
use crate::gate::{Entry, Gate};
use std::cell::RefCell;
use std::os::raw::c_void;
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

/// The read transaction that a thread keeps on one open of an environment.
struct Mine {
    /// Names the open. It is compared and never read through, and it keeps
    /// the address from naming a later open.
    generation: Weak<Generation>,
    /// The gate of the open, which names it in [`Thread::active`].
    gate: *const Gate,
    txn: *mut MDB_txn,
}

/// What one thread holds and keeps.
struct Thread {
    /// Environments this thread currently holds a transaction on, by their
    /// gate. Tiny and short-lived: a linear scan beats hashing.
    active: Vec<*const Gate>,
    /// The read transactions that the thread keeps, with the open that it
    /// read last in front.
    mine: Vec<Mine>,
}

impl Drop for Thread {
    fn drop(&mut self) {
        for mine in &self.mine {
            // A guard that outlives this record frees its transaction itself.
            if self.active.contains(&mine.gate) {
                continue;
            }
            if let Some(generation) = mine.generation.upgrade() {
                generation.kept().discard(mine.txn);
            }
        }
    }
}

thread_local! {
    static THREAD: RefCell<Thread> = const {
        RefCell::new(Thread {
            active: Vec::new(),
            mine: Vec::new(),
        })
    };
}

/// Claim this thread's transaction slot for `env`, or fail if it is taken.
fn claim(env: *const Gate) -> Result<()> {
    THREAD.with_borrow_mut(|thread| {
        if thread.active.contains(&env) {
            // Resource deadlock avoided: proceeding would either self-deadlock
            // on the writer mutex or fail with MDB_BAD_RSLOT.
            return Err(Error::Os(libc::EDEADLK));
        }
        thread.active.push(env);
        Ok(())
    })
}

/// [`claim`] for a read, which also gives the transaction that this thread
/// keeps on the open, if it keeps one.
fn claim_read(generation: &Arc<Generation>) -> Result<Option<*mut MDB_txn>> {
    let gate = ptr::from_ref(generation.gate());
    THREAD.with_borrow_mut(|thread| {
        if thread.active.contains(&gate) {
            return Err(Error::Os(libc::EDEADLK));
        }
        thread.active.push(gate);
        let open = Arc::as_ptr(generation);
        let mine = &mut thread.mine;
        let found = mine.iter().position(|m| m.generation.as_ptr() == open);
        Ok(found.map(|at| {
            mine.swap(0, at);
            mine[0].txn
        }))
    })
}

/// Keep `txn` as this thread's read transaction on the open.
fn keep(generation: &Arc<Generation>, txn: *mut MDB_txn) {
    generation.kept().add(txn);
    THREAD.with_borrow_mut(|thread| {
        let mine = &mut thread.mine;
        // An open that has closed freed what the thread kept on it.
        mine.retain(|m| {
            let open = m.generation.upgrade();
            open.is_some_and(|open| !open.kept().is_closed())
        });
        mine.push(Mine {
            generation: Arc::downgrade(generation),
            gate: generation.gate(),
            txn,
        });
        let last = mine.len() - 1;
        mine.swap(0, last);
    });
}

/// Whether this thread holds a transaction on `env`.
pub(crate) fn holds(env: *const Gate) -> bool {
    THREAD.with_borrow(|thread| thread.active.contains(&env))
}

/// Release this thread's transaction slot for `env`, and say whether the
/// thread still has its record.
///
/// Sound only because [`TxnGuard`] holds a raw pointer and is therefore
/// neither `Send` nor `Sync`: a guard is always dropped on the thread that
/// claimed the slot, so this never touches another thread's list.
fn release(env: *const Gate) -> bool {
    // `try_with`, because a guard held in thread-local storage is dropped
    // during this thread's teardown, when the record may already be gone.
    // Nothing can claim a slot on a dying thread, so having no list to
    // update is the same as an empty one.
    let released = THREAD.try_with(|thread| {
        let active = &mut thread.borrow_mut().active;
        if let Some(i) = active.iter().rposition(|e| *e == env) {
            active.swap_remove(i);
        }
    });
    released.is_ok()
}

/// A read transaction in a [`Kept`] list.
struct Listed(*mut MDB_txn);

// SAFETY: the list only frees a handle. A handle that is reset holds no reader
// slot, so any thread may free it.
unsafe impl Send for Listed {}

/// The read transactions that the threads of a process keep on one open of an
/// environment.
pub(crate) struct Kept {
    /// `None` once the environment is closed.
    list: Mutex<Option<Vec<Listed>>>,
}

impl Kept {
    pub(crate) fn new() -> Kept {
        Kept {
            list: Mutex::new(Some(Vec::new())),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Vec<Listed>>> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, txn: *mut MDB_txn) {
        if let Some(list) = self.lock().as_mut() {
            list.push(Listed(txn));
        }
    }

    /// Free `txn` unless [`close`](Self::close) already has.
    fn discard(&self, txn: *mut MDB_txn) {
        let mut list = self.lock();
        let Some(list) = list.as_mut() else { return };
        if let Some(at) = list.iter().position(|kept| kept.0 == txn) {
            list.swap_remove(at);
            // SAFETY: the list held the handle, so nothing has freed it, and
            // the environment stays open while the list is locked.
            unsafe { mdb_txn_abort(txn) };
        }
    }

    /// Free every transaction of the list. The caller holds the last handle
    /// of the environment and closes it afterwards.
    pub(crate) fn close(&self) {
        let list = self.lock().take();
        for kept in list.into_iter().flatten() {
            // SAFETY: the list held the handle, so nothing has freed it, and
            // the caller has not closed the environment yet.
            unsafe { mdb_txn_abort(kept.0) };
        }
    }

    fn is_closed(&self) -> bool {
        self.lock().is_none()
    }
}

/// Begin a read transaction on a handle of its own.
fn begin_read(env: &Env) -> Result<*mut MDB_txn> {
    let mut txn: *mut MDB_txn = ptr::null_mut();
    // SAFETY: a valid environment, no parent, out-param for the new
    // transaction.
    check(unsafe {
        mdb_txn_begin(env.ptr(), ptr::null_mut(), MDB_RDONLY, &mut txn)
    })?;
    Ok(txn)
}

/// Borrow `bytes` as an `MDB_val` for the duration of a call. LMDB treats
/// input values as read-only despite the non-const pointer.
pub(crate) fn val_of(bytes: &[u8]) -> MDB_val {
    MDB_val {
        mv_size: bytes.len(),
        mv_data: bytes.as_ptr().cast::<c_void>().cast_mut(),
    }
}

/// An `MDB_val` for LMDB to fill in.
pub(crate) fn empty_val() -> MDB_val {
    MDB_val {
        mv_size: 0,
        mv_data: ptr::null_mut(),
    }
}

/// View an LMDB-filled `MDB_val` as a slice.
///
/// # Safety
///
/// `val` must have been filled by a successful LMDB read whose transaction is
/// still live: the pointer is into that transaction's mmap.
pub(crate) unsafe fn as_slice<'t>(val: &MDB_val) -> &'t [u8] {
    if val.mv_size == 0 {
        // A stored value may be empty, and LMDB may report it with a null
        // pointer, which `from_raw_parts` does not accept.
        return &[];
    }
    // SAFETY: the caller guarantees a live region of `mv_size` bytes.
    unsafe { std::slice::from_raw_parts(val.mv_data.cast::<u8>(), val.mv_size) }
}

/// The bit of [`TxnGuard::open`] that says that the thread keeps the
/// transaction.
const KEEPS: usize = 1;

const _: () = assert!(align_of::<Generation>() > KEEPS);

/// A transaction, ended on drop unless committed, holding this thread's
/// transaction slot for its environment for as long as it lives. The drop
/// resets a transaction that the thread keeps and aborts any other.
pub(crate) struct TxnGuard {
    /// Null once committed.
    pub(crate) txn: *mut MDB_txn,
    /// The open of the environment, whose gate records this transaction at
    /// `entry` and names the slot this guard holds, for [`release`]. The
    /// lowest bit is [`KEEPS`].
    open: *const Generation,
    entry: Entry,
}

// A larger guard is copied out of `begin` with loads that each span two of its
// stores, and every transaction stalls on them.
const _: () = assert!(size_of::<TxnGuard>() == 3 * size_of::<usize>());

impl TxnGuard {
    /// Begin a transaction on a handle of its own, which may be committed.
    pub(crate) fn begin(env: &Env, read_only: bool) -> Result<TxnGuard> {
        let generation = env.generation();
        let gate = generation.gate();
        claim(gate)?;
        TxnGuard::enter(generation, 0, || {
            let flags = if read_only { MDB_RDONLY } else { 0 };
            let mut txn: *mut MDB_txn = ptr::null_mut();
            // SAFETY: a valid environment, no parent, out-param for the new
            // transaction.
            check(unsafe {
                mdb_txn_begin(env.ptr(), ptr::null_mut(), flags, &mut txn)
            })?;
            Ok(txn)
        })
    }

    /// Begin a read transaction on the handle that this thread keeps for the
    /// environment. The guard must not be committed, because a commit frees
    /// the handle.
    pub(crate) fn read(env: &Env) -> Result<TxnGuard> {
        let generation = env.generation();
        let kept = claim_read(generation)?;
        TxnGuard::enter(generation, KEEPS, || match kept {
            Some(txn) => {
                // SAFETY: this thread reset the handle and no guard holds it,
                // because the thread held no transaction on the environment.
                check(unsafe { mdb_txn_renew(txn) })?;
                Ok(txn)
            }
            None => {
                let txn = begin_read(env)?;
                keep(generation, txn);
                Ok(txn)
            }
        })
    }

    /// Enter the gate of an open whose slot this thread has claimed, and
    /// begin with `begin`. `keeps` is [`KEEPS`] or 0.
    fn enter(
        generation: &Arc<Generation>,
        keeps: usize,
        begin: impl FnOnce() -> Result<*mut MDB_txn>,
    ) -> Result<TxnGuard> {
        let gate = generation.gate();
        let entry = match gate.enter() {
            Ok(entry) => entry,
            Err(e) => {
                release(gate);
                return Err(e);
            }
        };
        match begin() {
            Ok(txn) => {
                let open = Arc::as_ptr(generation);
                Ok(TxnGuard {
                    txn,
                    open: open.map_addr(|addr| addr | keeps),
                    entry,
                })
            }
            Err(e) => {
                // No guard exists to drop, so hand the slot back here.
                gate.leave(entry);
                release(gate);
                Err(e)
            }
        }
    }

    fn keeps(&self) -> bool {
        self.open.addr() & KEEPS != 0
    }

    fn generation(&self) -> &Generation {
        // SAFETY: every holder of a guard keeps the environment it was begun
        // on alive for longer than the guard, and the environment owns the
        // generation.
        unsafe { &*self.open.map_addr(|addr| addr & !KEEPS) }
    }

    /// Commit, consuming the guard.
    ///
    /// `mdb_txn_commit` frees the handle whatever it returns, so the guard
    /// forgets it before the call: the transaction must not be aborted
    /// afterwards even on failure.
    pub(crate) fn commit(mut self) -> Result<()> {
        debug_assert!(!self.keeps());
        let txn = std::mem::replace(&mut self.txn, ptr::null_mut());
        // SAFETY: a live transaction, finished exactly once here.
        check(unsafe { mdb_txn_commit(txn) })
    }
}

impl Drop for TxnGuard {
    fn drop(&mut self) {
        let generation = self.generation();
        let gate = generation.gate();
        if self.keeps() {
            // SAFETY: a live read transaction, which the reset ends.
            unsafe { mdb_txn_reset(self.txn) };
        } else if !self.txn.is_null() {
            // SAFETY: a live transaction, neither committed nor aborted;
            // abort finishes it exactly once.
            unsafe { mdb_txn_abort(self.txn) };
        }
        gate.leave(self.entry);
        // Runs on both paths, since `commit` consumes the guard into a drop.
        if !release(gate) && self.keeps() {
            // The thread is exiting and its record is gone, so nothing else
            // frees the handle.
            generation.kept().discard(self.txn);
        }
    }
}

/// A cursor, closed on drop. Must be declared before the [`TxnGuard`] it was
/// opened in, so that it drops first.
pub(crate) struct CursorGuard {
    pub(crate) cursor: *mut MDB_cursor,
}

impl CursorGuard {
    pub(crate) fn open(txn: &TxnGuard, dbi: MDB_dbi) -> Result<CursorGuard> {
        let mut cursor: *mut MDB_cursor = ptr::null_mut();
        // SAFETY: a live transaction and a valid handle, plus an out-param.
        check(unsafe { mdb_cursor_open(txn.txn, dbi, &mut cursor) })?;
        Ok(CursorGuard { cursor })
    }

    /// Move the cursor and return the pair it landed on, or `None` at the end.
    ///
    /// # Safety
    ///
    /// The returned slices point into the transaction's mmap and are valid
    /// only while it lives; `'t` must not outlive the [`TxnGuard`] this cursor
    /// belongs to. `start` is read only when `op` positions by key.
    pub(crate) unsafe fn step<'t>(
        &self,
        op: std::os::raw::c_uint,
        start: Option<&[u8]>,
    ) -> Result<Option<(&'t [u8], &'t [u8])>> {
        let mut k = match start {
            Some(key) => val_of(key),
            None => empty_val(),
        };
        let mut d = empty_val();
        // SAFETY: a live cursor; `k` either borrows `start` for the call or is
        // an out-param, and `d` is an out-param. Both are filled with pointers
        // into the mmap on success.
        let rc = unsafe { mdb_cursor_get(self.cursor, &mut k, &mut d, op) };
        match rc {
            MDB_SUCCESS => {
                // SAFETY: the call succeeded, so both describe live mmap
                // regions; the caller bounds `'t` by the transaction.
                Ok(Some(unsafe { (as_slice(&k), as_slice(&d)) }))
            }
            MDB_NOTFOUND => Ok(None),
            _ => Err(crate::Error::from_raw(rc)),
        }
    }

    /// One step of the in-order walk shared by `Db::scan*` and `Iter`:
    /// seek on the first call — `MDB_SET_RANGE` for a non-empty start
    /// key, else `MDB_FIRST`, since LMDB rejects a zero-length key and
    /// "at or after nothing" is the beginning — `MDB_NEXT` after, and
    /// `None` at the first key past `prefix` (sorted order: past the
    /// prefix means done).
    ///
    /// # Safety
    ///
    /// As [`step`](Self::step): the caller bounds `'t` by the cursor's
    /// transaction, and the slices must not outlive it.
    pub(crate) unsafe fn walk<'t>(
        &self,
        started: &mut bool,
        start: Option<&[u8]>,
        prefix: Option<&[u8]>,
    ) -> Result<Option<(&'t [u8], &'t [u8])>> {
        let (op, from) = if *started {
            (MDB_NEXT, None)
        } else {
            *started = true;
            match start {
                Some(key) if !key.is_empty() => (MDB_SET_RANGE, Some(key)),
                _ => (MDB_FIRST, None),
            }
        };
        // SAFETY: the caller's own contract, forwarded.
        let Some((key, value)) = (unsafe { self.step(op, from) })? else {
            return Ok(None);
        };
        if prefix.is_some_and(|p| !key.starts_with(p)) {
            return Ok(None);
        }
        Ok(Some((key, value)))
    }
}

impl Drop for CursorGuard {
    fn drop(&mut self) {
        // SAFETY: a live cursor, closed exactly once, before its transaction.
        unsafe { mdb_cursor_close(self.cursor) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnvOptions;

    #[test]
    fn a_second_transaction_on_one_thread_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let env =
            Env::open_with(dir.path().join("env"), &EnvOptions::default())
                .unwrap();

        // All four nestings are refused, including write-inside-write, which
        // the public API cannot reach but which would self-deadlock on the
        // writer mutex if it ever could.
        for held_ro in [true, false] {
            for want_ro in [true, false] {
                let held = TxnGuard::begin(&env, held_ro).unwrap();
                // `.err()` rather than `unwrap_err()`: the guard is internal
                // and deliberately has no Debug impl.
                assert_eq!(
                    TxnGuard::begin(&env, want_ro).err(),
                    Some(Error::Os(libc::EDEADLK)),
                    "held read_only={held_ro}, wanted read_only={want_ro}"
                );
                drop(held);
                // Dropping the first hands the slot back.
                TxnGuard::begin(&env, want_ro).unwrap();
            }
        }
    }

    #[test]
    fn committing_releases_the_slot() {
        let dir = tempfile::tempdir().unwrap();
        let env =
            Env::open_with(dir.path().join("env"), &EnvOptions::default())
                .unwrap();

        // `commit` consumes the guard into a drop, which is what frees the
        // slot; a leak here would wedge the thread after one write.
        for _ in 0..4 {
            TxnGuard::begin(&env, false).unwrap().commit().unwrap();
        }
        TxnGuard::begin(&env, true).unwrap();
    }

    /// How many read transactions the threads keep on `env`, or `None` once
    /// it is closed.
    fn kept(generation: &Generation) -> Option<usize> {
        generation.kept().lock().as_ref().map(Vec::len)
    }

    /// The handle of a read transaction on `env`, which ends at once.
    fn read_handle(env: &Env) -> *mut MDB_txn {
        TxnGuard::read(env).unwrap().txn
    }

    /// Would catch a read that begins a transaction of its own, and a
    /// transaction that may be committed taking the handle that the thread
    /// keeps, which the commit would free.
    #[test]
    fn a_thread_renews_the_read_transaction_that_it_keeps() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::open(dir.path().join("env")).unwrap();
        let other = Env::open(dir.path().join("other")).unwrap();

        let first = read_handle(&env);
        assert_eq!(read_handle(&env), first);
        // Another environment has a handle of its own, and reading it does
        // not replace the first one.
        let second = read_handle(&other);
        assert_ne!(second, first);
        assert_eq!(read_handle(&env), first);
        // The environment that was read last is the one found first.
        assert_eq!(THREAD.with_borrow(|thread| thread.mine[0].txn), first);
        assert_eq!(read_handle(&other), second);
        assert_eq!(THREAD.with_borrow(|thread| thread.mine[0].txn), second);
        assert_eq!(kept(env.generation()), Some(1));
        assert_eq!(kept(other.generation()), Some(1));

        for read_only in [true, false] {
            let own = TxnGuard::begin(&env, read_only).unwrap();
            assert_ne!(own.txn, first);
            own.commit().unwrap();
        }
        assert_eq!(read_handle(&env), first);
        assert_eq!(kept(env.generation()), Some(1));
    }

    /// Would catch a transaction that two threads share, and a thread that
    /// leaves its transaction behind when it exits.
    #[test]
    fn each_thread_keeps_a_transaction_until_it_exits() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::open(dir.path().join("env")).unwrap();
        let mine = read_handle(&env) as usize;
        let (kept_by_both, theirs) = std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let theirs = read_handle(&env) as usize;
                assert_eq!(read_handle(&env) as usize, theirs);
                (kept(env.generation()), theirs)
            });
            reader.join().unwrap()
        });
        assert_eq!(kept_by_both, Some(2));
        assert_ne!(theirs, mine);
        assert_eq!(kept(env.generation()), Some(1));
        assert_eq!(read_handle(&env) as usize, mine);
    }

    /// Would catch a guard in thread-local storage whose transaction is
    /// freed twice or not at all when the storage is destroyed before the
    /// list of the thread.
    #[test]
    fn a_guard_that_the_list_of_its_thread_outlives_gives_its_handle_back() {
        thread_local! {
            static PARKED: RefCell<Option<TxnGuard>> =
                const { RefCell::new(None) };
        }

        let dir = tempfile::tempdir().unwrap();
        let env = Env::open(dir.path().join("env")).unwrap();
        std::thread::scope(|scope| {
            let parker = scope.spawn(|| {
                // The list of the thread is made by this read, before the
                // storage of the guard, so it is destroyed after it.
                read_handle(&env);
                let guard = TxnGuard::read(&env).unwrap();
                PARKED.with(|parked| *parked.borrow_mut() = Some(guard));
                assert_eq!(kept(env.generation()), Some(1));
            });
            parker.join().unwrap();
        });
        assert_eq!(kept(env.generation()), Some(0));
    }

    /// Would catch a guard in thread-local storage whose transaction nothing
    /// frees when the list of the thread is destroyed before the storage.
    #[test]
    fn a_guard_that_outlives_the_list_of_its_thread_frees_its_handle() {
        thread_local! {
            static PARKED: RefCell<Option<TxnGuard>> =
                const { RefCell::new(None) };
        }

        let dir = tempfile::tempdir().unwrap();
        let env = Env::open(dir.path().join("env")).unwrap();
        std::thread::scope(|scope| {
            let parker = scope.spawn(|| {
                // The storage of the guard is made before the thread's first
                // read, so the list of the thread is destroyed before it.
                PARKED.with(|parked| assert!(parked.borrow().is_none()));
                read_handle(&env);
                let guard = TxnGuard::read(&env).unwrap();
                PARKED.with(|parked| *parked.borrow_mut() = Some(guard));
                assert_eq!(kept(env.generation()), Some(1));
            });
            parker.join().unwrap();
        });
        assert_eq!(kept(env.generation()), Some(0));
    }

    /// Would catch a read of the public API that begins a transaction of its
    /// own.
    #[test]
    fn every_read_keeps_its_transaction() {
        use crate::Db;
        use std::ops::ControlFlow;

        let dir = tempfile::tempdir().unwrap();
        let env = Env::open(dir.path().join("env")).unwrap();
        let db = Db::create(&env, "names").unwrap();
        db.put("k", "v").unwrap();
        /// One read of the public API.
        type Read = fn(&Env, &Db);
        let reads: [(&str, Read); 9] = [
            ("get", |_, db| {
                db.get("k").unwrap();
            }),
            ("get_into", |_, db| {
                db.get_into("k", &mut Vec::new()).unwrap();
            }),
            ("with_value", |_, db| {
                db.with_value("k", |value| value.map(<[u8]>::len)).unwrap();
            }),
            ("contains_key", |_, db| {
                db.contains_key("k").unwrap();
            }),
            ("len", |_, db| {
                db.len().unwrap();
            }),
            ("stat", |_, db| {
                db.stat().unwrap();
            }),
            ("scan", |_, db| {
                let all = |_: &[u8], _: &[u8]| ControlFlow::<()>::Continue(());
                db.scan(all).unwrap();
            }),
            ("iter", |_, db| {
                db.iter().unwrap().count();
            }),
            ("Env::read", |env, _| env.read(|_| Ok(())).unwrap()),
        ];
        for (name, read) in reads {
            // A thread of its own reads once, and it keeps nothing before.
            std::thread::scope(|scope| {
                let reader = scope.spawn(|| {
                    assert_eq!(kept(env.generation()), Some(0), "{name}");
                    read(&env, &db);
                    assert_eq!(kept(env.generation()), Some(1), "{name}");
                });
                reader.join().unwrap();
            });
        }
    }

    /// Would catch an environment that closes with transactions on it, a
    /// thread that frees or renews a transaction of a closed environment,
    /// and a thread that keeps an entry for every environment it ever read.
    #[test]
    fn the_last_handle_frees_what_every_thread_keeps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        let env = Env::open(&path).unwrap();
        let generation = Arc::clone(env.generation());
        read_handle(&env);

        let (read, wait_read) = std::sync::mpsc::channel();
        let (closed, wait_closed) = std::sync::mpsc::channel::<()>();
        let reader = std::thread::spawn({
            let env = env.clone();
            move || {
                read_handle(&env);
                drop(env);
                read.send(()).unwrap();
                // The thread outlives the environment and exits after it has
                // closed.
                wait_closed.recv().unwrap();
            }
        });
        wait_read.recv().unwrap();
        assert_eq!(kept(&generation), Some(2));
        drop(env);
        assert_eq!(kept(&generation), None);
        closed.send(()).unwrap();
        reader.join().unwrap();

        // The path opens again, and this thread keeps a transaction on the
        // new open alone.
        let env = Env::open(&path).unwrap();
        assert!(!Arc::ptr_eq(env.generation(), &generation));
        read_handle(&env);
        read_handle(&env);
        assert_eq!(kept(env.generation()), Some(1));
        assert_eq!(THREAD.with_borrow(|thread| thread.mine.len()), 1);
    }

    /// Would catch a kept transaction that reads through the map that a
    /// resize replaced.
    #[test]
    fn a_kept_transaction_reads_after_a_resize() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::open(dir.path().join("env")).unwrap();
        let db = crate::Db::create(&env, "names").unwrap();
        db.put("k", "v").unwrap();
        assert_eq!(db.get("k").unwrap().as_deref(), Some(&b"v"[..]));
        let before = read_handle(&env);

        env.set_map_size(2 << 30).unwrap();
        db.put("k", "w").unwrap();
        assert_eq!(db.get("k").unwrap().as_deref(), Some(&b"w"[..]));
        assert_eq!(read_handle(&env), before);
    }

    #[test]
    fn the_slot_is_per_environment() {
        let dir = tempfile::tempdir().unwrap();
        let a = Env::open_with(dir.path().join("a"), &EnvOptions::default())
            .unwrap();
        let b = Env::open_with(dir.path().join("b"), &EnvOptions::default())
            .unwrap();

        // Separate reader tables and writer mutexes, so holding one says
        // nothing about the other.
        let _held = TxnGuard::begin(&a, false).unwrap();
        let _other = TxnGuard::begin(&b, false).unwrap();
        assert_eq!(
            TxnGuard::begin(&a, true).err(),
            Some(Error::Os(libc::EDEADLK))
        );
    }
}
