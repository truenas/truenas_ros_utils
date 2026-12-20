// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! [`Gate`] keeps every transaction on an environment out of its map while
//! [`Env::set_map_size`](crate::Env::set_map_size) replaces it.
//!
//! Each thread that begins a transaction owns a [`ThreadGates`], which names the
//! gates it is inside. A transaction records its gate there and then reads the
//! gate's state, and a resize closes the gate and then reads every record. At
//! least one of the two sees the other. Either the transaction sees the gate
//! closed and backs out, or the resize sees the transaction and waits for it to
//! end.
//!
//! A transaction orders its write before its read with a compiler fence alone.
//! The resize supplies the processor fence for every thread at once through
//! `membarrier(2)`, between closing the gate and reading the records.
//!
//! A gate holds no state per thread, so an environment costs the same however
//! many threads read it. A thread inside more gates than its record can name
//! counts itself on the gate instead.

use crate::error::{Error, MdbCode, Result};
use std::ptr;
use std::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicUsize, Ordering, compiler_fence,
};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// Gates one thread can name at once.
const HELD: usize = 4;

/// The gates one thread is inside, alone on its cache line and the one beside
/// it, which some CPUs fetch as a pair.
#[repr(align(128))]
struct ThreadGates {
    held: [AtomicPtr<Gate>; HELD],
    /// Whether a live thread owns the record. Read and written under
    /// [`THREADS`].
    owned: AtomicBool,
}

/// Every record ever made. A record is never freed, and a thread that exits
/// hands its record to the next new thread, so there are as many as the most
/// threads that have been in a transaction at once.
static THREADS: Mutex<Vec<&'static ThreadGates>> = Mutex::new(Vec::new());

fn threads() -> MutexGuard<'static, Vec<&'static ThreadGates>> {
    THREADS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// This thread's ownership of its record.
struct Local(&'static ThreadGates);

impl Local {
    fn claim() -> Local {
        let mut threads = threads();
        // A transaction in the thread-local storage of an exited thread may
        // still name a gate in that thread's record. The new owner takes only
        // empty entries, and that transaction only empties its own, so the
        // record can be handed on at once.
        let free = threads
            .iter()
            .find(|record| !record.owned.load(Ordering::Relaxed));
        let record = match free {
            Some(record) => *record,
            None => {
                let record: &'static ThreadGates =
                    Box::leak(Box::new(ThreadGates {
                        held: std::array::from_fn(|_| {
                            AtomicPtr::new(ptr::null_mut())
                        }),
                        owned: AtomicBool::new(false),
                    }));
                threads.push(record);
                record
            }
        };
        record.owned.store(true, Ordering::Relaxed);
        Local(record)
    }
}

impl Drop for Local {
    fn drop(&mut self) {
        let _threads = threads();
        self.0.owned.store(false, Ordering::Relaxed);
    }
}

thread_local! {
    static LOCAL: Local = Local::claim();
}

/// An empty entry of this thread's record, or `None` when the record is full
/// or the thread is exiting. Only this thread writes a gate into its own
/// record, so the entry stays empty until this thread fills it.
#[inline]
fn free_entry() -> Entry {
    let record = LOCAL.try_with(|local| local.0).ok()?;
    record
        .held
        .iter()
        .find(|gate| gate.load(Ordering::Relaxed).is_null())
}

/// Where [`Gate::enter`] recorded a transaction: an entry of its thread's record,
/// or the gate's own count.
pub(crate) type Entry = Option<&'static AtomicPtr<Gate>>;

/// [`Gate::state`] from the moment a resize starts waiting until it is done.
const CLOSED: u8 = 1;
/// [`Gate::state`] once a resize has left the environment without a map.
const BROKEN: u8 = 2;

/// From `linux/membarrier.h`.
const MEMBARRIER_CMD_PRIVATE_EXPEDITED: libc::c_int = 1 << 3;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED: libc::c_int = 1 << 4;

/// Run a memory barrier on every running thread of the process.
fn barrier() -> Result<()> {
    for cmd in [
        MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
        MEMBARRIER_CMD_PRIVATE_EXPEDITED,
    ] {
        // SAFETY: membarrier takes no pointers.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::syscall(libc::SYS_membarrier, cmd, 0, 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(Error::Os(err.raw_os_error().unwrap_or(libc::EIO)));
        }
    }
    Ok(())
}

/// What lets transactions into one environment, and whether a resize holds it.
pub(crate) struct Gate {
    /// Transactions recorded on the gate rather than by their thread.
    overflow: AtomicUsize,
    /// [`CLOSED`] and [`BROKEN`].
    state: AtomicU8,
    /// Held for the whole of a resize, so that two never overlap.
    resize: Mutex<()>,
    /// What a transaction held at the gate and a resize waiting for
    /// transactions to end sleep on.
    sleep: Mutex<()>,
    wake: Condvar,
}

impl Gate {
    pub(crate) fn new() -> Gate {
        Gate {
            overflow: AtomicUsize::new(0),
            state: AtomicU8::new(0),
            resize: Mutex::new(()),
            sleep: Mutex::new(()),
            wake: Condvar::new(),
        }
    }

    fn sleep(&self) -> MutexGuard<'_, ()> {
        self.sleep.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn id(&self) -> *mut Gate {
        ptr::from_ref(self).cast_mut()
    }

    /// Record a transaction as inside the gate. Waits while a resize runs, and
    /// fails once one has left no map.
    #[inline]
    pub(crate) fn enter(&self) -> Result<Entry> {
        if let Some(gate) = free_entry() {
            gate.store(self.id(), Ordering::Relaxed);
            compiler_fence(Ordering::SeqCst);
            if self.state.load(Ordering::Acquire) == 0 {
                return Ok(Some(gate));
            }
            self.leave(Some(gate));
        }
        self.enter_slowly()
    }

    /// [`enter`](Self::enter) where the thread's record is full or the gate
    /// is closed or broken.
    #[cold]
    #[inline(never)]
    fn enter_slowly(&self) -> Result<Entry> {
        loop {
            let entry = free_entry();
            match entry {
                Some(gate) => gate.store(self.id(), Ordering::SeqCst),
                None => {
                    self.overflow.fetch_add(1, Ordering::SeqCst);
                }
            }
            let state = self.state.load(Ordering::SeqCst);
            if state & CLOSED == 0 {
                if state & BROKEN != 0 {
                    self.leave(entry);
                    return Err(Error::Mdb(MdbCode::Panic));
                }
                return Ok(entry);
            }
            self.leave(entry);
            let mut held = self.sleep();
            while self.state.load(Ordering::SeqCst) & CLOSED != 0 {
                held = self
                    .wake
                    .wait(held)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
    }

    /// Remove a transaction that [`enter`](Self::enter) recorded.
    #[inline]
    pub(crate) fn leave(&self, entry: Entry) {
        match entry {
            Some(gate) => {
                gate.store(ptr::null_mut(), Ordering::Release);
                compiler_fence(Ordering::SeqCst);
            }
            None => {
                self.overflow.fetch_sub(1, Ordering::SeqCst);
            }
        }
        if self.state.load(Ordering::Relaxed) & CLOSED != 0 {
            self.wake_resize();
        }
    }

    #[cold]
    #[inline(never)]
    fn wake_resize(&self) {
        let _held = self.sleep();
        self.wake.notify_all();
    }

    #[cfg(test)]
    fn is_closed(&self) -> bool {
        self.state.load(Ordering::SeqCst) & CLOSED != 0
    }

    /// Whether a transaction is recorded as inside the gate.
    fn occupied(&self) -> bool {
        self.overflow.load(Ordering::SeqCst) != 0
            || threads().iter().any(|record| {
                record
                    .held
                    .iter()
                    .any(|gate| gate.load(Ordering::Acquire) == self.id())
            })
    }

    /// Run `f` while no transaction is open and none can begin. An error
    /// from `f` means it left the environment without a map.
    pub(crate) fn exclusive<R>(
        &self,
        f: impl FnOnce() -> Result<R>,
    ) -> Result<R> {
        let _one = self.resize.lock().unwrap_or_else(PoisonError::into_inner);
        if self.state.load(Ordering::SeqCst) & BROKEN != 0 {
            return Err(Error::Mdb(MdbCode::Panic));
        }
        self.state.fetch_or(CLOSED, Ordering::SeqCst);
        let _open = Reopen(self);
        barrier()?;
        {
            let mut held = self.sleep();
            while self.occupied() {
                held = self
                    .wake
                    .wait(held)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
        let out = f();
        if out.is_err() {
            self.state.fetch_or(BROKEN, Ordering::SeqCst);
        }
        out
    }
}

/// Opens the gate again when a resize ends, by any path.
struct Reopen<'g>(&'g Gate);

impl Drop for Reopen<'_> {
    fn drop(&mut self) {
        let _held = self.0.sleep();
        self.0.state.fetch_and(!CLOSED, Ordering::SeqCst);
        self.0.wake.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Env, EnvOptions};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::Duration;

    fn env() -> (tempfile::TempDir, Env) {
        let dir = tempfile::tempdir().unwrap();
        let opts = EnvOptions {
            map_size: 1 << 20,
            ..EnvOptions::default()
        };
        let env = Env::open_with(dir.path().join("env"), &opts).unwrap();
        (dir, env)
    }

    /// Run `inner` inside a read transaction on each of `envs`, nested.
    fn nested(envs: &[Env], inner: &mut dyn FnMut()) {
        match envs.split_first() {
            None => inner(),
            Some((env, rest)) => env
                .read(|_| {
                    nested(rest, inner);
                    Ok(())
                })
                .unwrap(),
        }
    }

    /// The last of these transactions finds its thread's record full and is
    /// recorded on the gate. Would catch a resize that does not wait for it.
    #[test]
    fn a_resize_waits_for_a_transaction_its_thread_cannot_name() {
        let opened: Vec<_> = (0..=HELD).map(|_| env()).collect();
        let envs: Vec<Env> =
            opened.iter().map(|(_, env)| env.clone()).collect();
        let last = envs[HELD].clone();
        let ended = Arc::new(AtomicBool::new(false));
        let (begun, wait) = mpsc::channel();
        let reader = std::thread::spawn({
            let ended = Arc::clone(&ended);
            move || {
                nested(&envs, &mut || {
                    begun.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(300));
                    ended.store(true, Ordering::SeqCst);
                })
            }
        });
        wait.recv().unwrap();

        last.set_map_size(2 << 20).unwrap();
        assert!(ended.load(Ordering::SeqCst));
        reader.join().unwrap();
    }

    /// Would catch a gate that lets a transaction begin while a resize waits,
    /// which a steady stream of transactions would hold off forever.
    #[test]
    fn a_transaction_begun_during_a_resize_waits_for_it() {
        let (_dir, env) = env();
        let ended = Arc::new(AtomicBool::new(false));
        let (begun, wait) = mpsc::channel();
        let reader = std::thread::spawn({
            let (env, ended) = (env.clone(), Arc::clone(&ended));
            move || {
                env.read(|_| {
                    begun.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(300));
                    ended.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .unwrap()
            }
        });
        wait.recv().unwrap();
        let resizer = std::thread::spawn({
            let env = env.clone();
            move || env.set_map_size(2 << 20).unwrap()
        });
        while !env.gate().is_closed() && !resizer.is_finished() {
            std::thread::yield_now();
        }

        // The resize waits for the reader, so a transaction held at the gate
        // begins only after the reader has ended.
        env.read(|_| Ok(())).unwrap();
        assert!(ended.load(Ordering::SeqCst));
        reader.join().unwrap();
        resizer.join().unwrap();
    }

    /// Would catch a thread that keeps its record after it exits, which leaves
    /// a record behind for every thread the process ever runs.
    #[test]
    fn an_exited_thread_hands_its_record_on() {
        let (_dir, env) = env();
        let before = threads().len();
        for _ in 0..256 {
            let env = env.clone();
            std::thread::spawn(move || env.read(|_| Ok(())).unwrap())
                .join()
                .unwrap();
        }
        assert!(threads().len() - before < 128);
    }
}
