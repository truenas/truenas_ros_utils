// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! The state of the calling thread that a server keeps apart from the rest
//! of its process.
//!
//! The threads of a process share one `fs_struct`, which holds the umask,
//! the working folder and the root. [`unshare_fs`] gives the calling thread
//! a copy of its own, and [`umask`] then sets the umask of that thread
//! alone and of the threads it creates after, which share its copy. The
//! workers of an io_uring instance are such threads, created by the thread
//! that submits to it.
//!
//! ```
//! std::thread::spawn(|| {
//!     truenas_thread::unshare_fs().expect("a thread may unshare");
//!     let before = truenas_thread::umask(0);
//!     assert_eq!(truenas_thread::umask(before), 0);
//! })
//! .join()
//! .unwrap();
//! ```
//!
//! Each thread has credentials of its own too. [`act_as`] gives the calling
//! thread alone the effective uid, effective gid, groups and effective
//! capabilities of a caller, until the [`Acting`] it returns is dropped.

// The calls below and the system calls behind `act_as` are the crate's
// whole binding.
#![allow(unsafe_code)]

use std::io;
use std::marker::PhantomData;

/// Give the calling thread an `fs_struct` of its own, a copy of the one it
/// shared, so that its umask, working folder and root no longer follow the
/// rest of the process (`unshare(2)` with `CLONE_FS`). Any thread of a
/// process may, since the kernel refuses a thread only `CLONE_THREAD`,
/// `CLONE_SIGHAND` and `CLONE_VM`. Threads it creates after share its copy.
///
/// # Errors
///
/// The error `unshare(2)` gives, which is ENOMEM when no copy can be made.
pub fn unshare_fs() -> io::Result<()> {
    // SAFETY: unshare takes its flags alone and reads or writes no memory
    // of this process.
    let rc = unsafe { libc::unshare(libc::CLONE_FS) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Set the umask of the calling thread's `fs_struct` to `mask`, of which
/// the kernel keeps the permission bits, and give back the umask before
/// (`umask(2)`). Every thread that shares that `fs_struct` takes it, so a
/// thread sets its own alone once it has called [`unshare_fs`].
pub fn umask(mask: u32) -> u32 {
    // SAFETY: umask takes a mode alone, cannot fail, and reads or writes no
    // memory of this process.
    unsafe { libc::umask(mask) }
}

/// Give the calling thread alone the effective uid `uid`, the effective gid
/// `gid`, the supplementary groups `groups` and the effective capabilities
/// `caps`. Bit n of `caps` is capability n, as the kernel numbers them. The
/// kernel then checks a call on a file against them, since its fsuid and
/// fsgid follow the effective IDs. The real and saved IDs stay as they
/// were. Bits past the kernel's last capability are dropped, as `capset(2)`
/// drops them.
///
/// The calls are the system calls themselves, since the wrappers of glibc
/// change every thread of the process. The kernel clears the effective
/// capabilities of a thread whose effective uid leaves 0. The call then
/// raises `caps` within the permitted set again.
///
/// The thread needs CAP_SETGID, and CAP_SETUID unless `uid` is its own. A
/// change of credentials makes the process not dumpable, as `prctl(2)`
/// describes for `PR_SET_DUMPABLE`. The process then writes a core only as
/// `fs.suid_dumpable` allows.
///
/// ```no_run
/// let acting = truenas_thread::act_as(1000, 1000, &[1000, 27], 0)?;
/// std::fs::File::create("/home/user/made-by-user")?;
/// drop(acting);
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// # Errors
///
/// EINVAL for a `uid` or a `gid` of `u32::MAX`, before anything changes.
/// The kernel takes that ID for no change, so the thread would keep its own.
///
/// Otherwise the error of the first system call that failed, after the
/// thread has been given back what the call changed.
///
/// - EPERM from `setgroups`, `setresgid` or `setresuid` without the
///   capability each needs.
/// - EINVAL from `setgroups` past `NGROUPS_MAX` groups.
/// - ENOMEM when the kernel cannot copy the credentials.
/// - EPERM from `capset` for `caps` outside the permitted set.
pub fn act_as(
    uid: u32,
    gid: u32,
    groups: &[u32],
    caps: u64,
) -> io::Result<Acting> {
    // The kernel answers 0 for this ID and changes nothing, so a root thread
    // would stay root.
    if uid == u32::MAX || gid == u32::MAX {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let old = cap_get()?;
    let mut acting = Acting {
        euid: raw_id(libc::SYS_geteuid),
        egid: raw_id(libc::SYS_getegid),
        groups: own_groups()?,
        caps: old,
        groups_set: false,
        gid_set: false,
        uid_set: false,
        caps_set: false,
        _thread: PhantomData,
    };
    // Each step marks what it changed once it has. A step that fails drops
    // `acting`, which gives back the steps before it.
    set_groups(groups)?;
    acting.groups_set = true;
    if gid != acting.egid {
        set_effective(libc::SYS_setresgid, gid)?;
        acting.gid_set = true;
    }
    if uid != acting.euid {
        set_effective(libc::SYS_setresuid, uid)?;
        acting.uid_set = true;
    }
    // What the kernel left in the effective set (`cap_emulate_setxuid`).
    let left = match (acting.euid == 0, uid == 0) {
        (true, false) => 0,
        (false, true) => old.permitted,
        _ => old.effective,
    };
    if caps != left {
        cap_set(CapSets {
            effective: caps,
            ..old
        })?;
        acting.caps_set = true;
    }
    Ok(acting)
}

/// The credentials a thread had before [`act_as`], which it takes back when
/// this is dropped. It stays on that thread, since it would give back the
/// credentials of whichever thread dropped it.
///
/// ```compile_fail,E0277
/// fn send<T: Send>(_: T) {}
/// send(truenas_thread::act_as(0, 0, &[], 0).unwrap());
/// ```
///
/// A thread that cannot take back its credentials aborts the process, since
/// it would run whatever comes next with part of the caller's.
#[must_use = "dropping it gives the thread back its own credentials at once"]
#[derive(Debug)]
pub struct Acting {
    euid: u32,
    egid: u32,
    groups: Vec<u32>,
    caps: CapSets,
    groups_set: bool,
    gid_set: bool,
    uid_set: bool,
    caps_set: bool,
    _thread: PhantomData<*const ()>,
}

impl Acting {
    /// Take back what [`act_as`] changed. The capabilities come first while
    /// the uid stays, since `setgroups` needs CAP_SETGID. They come again
    /// last once the uid is back, since the kernel then raises the whole
    /// permitted set.
    fn give_back(&self) -> io::Result<()> {
        if self.caps_set {
            cap_set(self.caps)?;
        }
        if self.uid_set {
            set_effective(libc::SYS_setresuid, self.euid)?;
        }
        if self.gid_set {
            set_effective(libc::SYS_setresgid, self.egid)?;
        }
        if self.groups_set {
            set_groups(&self.groups)?;
        }
        if self.uid_set {
            cap_set(self.caps)?;
        }
        Ok(())
    }
}

impl Drop for Acting {
    fn drop(&mut self) {
        if let Err(error) = self.give_back() {
            eprintln!(
                "truenas_thread: a thread could not take back its own \
                 credentials ({error}), so the process aborts"
            );
            std::process::abort();
        }
    }
}

/// The effective, permitted and inheritable capabilities of a thread, each
/// as both words of `_LINUX_CAPABILITY_VERSION_3`.
#[derive(Clone, Copy, Debug)]
struct CapSets {
    effective: u64,
    permitted: u64,
    inheritable: u64,
}

/// `struct __user_cap_header_struct` of `<linux/capability.h>`.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

/// `struct __user_cap_data_struct` of `<linux/capability.h>`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// `_LINUX_CAPABILITY_VERSION_3`, which takes two `CapData` words.
const CAP_VERSION_3: u32 = 0x2008_0522;

/// The capabilities of the calling thread (`capget(2)`).
fn cap_get() -> io::Result<CapSets> {
    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: capget reads the header and writes the two words that version
    // 3 takes, which `data` holds. A pid of 0 names the calling thread.
    let rc = unsafe {
        libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr())
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let joined = |low: u32, high: u32| u64::from(low) | u64::from(high) << 32;
    Ok(CapSets {
        effective: joined(data[0].effective, data[1].effective),
        permitted: joined(data[0].permitted, data[1].permitted),
        inheritable: joined(data[0].inheritable, data[1].inheritable),
    })
}

/// Set the capabilities of the calling thread alone (`capset(2)`).
fn cap_set(sets: CapSets) -> io::Result<()> {
    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let word = |n: u32| CapData {
        effective: (sets.effective >> n) as u32,
        permitted: (sets.permitted >> n) as u32,
        inheritable: (sets.inheritable >> n) as u32,
    };
    let data = [word(0), word(32)];
    // SAFETY: capset reads the header and the two words that version 3
    // takes, which `data` holds. A pid of 0 names the calling thread.
    let rc = unsafe {
        libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr())
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The effective uid or gid of the calling thread, through `SYS_geteuid` or
/// `SYS_getegid`, which cannot fail.
fn raw_id(call: libc::c_long) -> u32 {
    // SAFETY: both calls take no argument and touch no memory.
    let id = unsafe { libc::syscall(call) };
    id as u32
}

/// Set the effective uid or gid of the calling thread alone, through
/// `SYS_setresuid` or `SYS_setresgid`. The -1 given for the real and saved
/// IDs keeps them.
fn set_effective(call: libc::c_long, id: u32) -> io::Result<()> {
    const KEEP: libc::c_long = -1;
    // SAFETY: both calls take three IDs and touch no memory.
    let rc = unsafe { libc::syscall(call, KEEP, libc::c_long::from(id), KEEP) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Set the supplementary groups of the calling thread alone, through
/// `SYS_setgroups`.
fn set_groups(groups: &[u32]) -> io::Result<()> {
    // SAFETY: setgroups reads `groups.len()` gids from a slice that holds
    // them, and reads nothing when there are none.
    let rc = unsafe {
        libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr())
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The supplementary groups of the calling thread (`getgroups(2)`), with no
/// allocation when it has none.
fn own_groups() -> io::Result<Vec<u32>> {
    // SAFETY: a size of 0 asks for the count alone and writes nothing.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    let Ok(count) = usize::try_from(count) else {
        return Err(io::Error::last_os_error());
    };
    let mut groups = Vec::with_capacity(count);
    if count > 0 {
        // SAFETY: getgroups writes at most `count` gids, which the vector
        // has room for. Only this thread changes its own groups, so the
        // count still holds.
        let got = unsafe {
            libc::getgroups(count as libc::c_int, groups.as_mut_ptr())
        };
        let Ok(got) = usize::try_from(got) else {
            return Err(io::Error::last_os_error());
        };
        // SAFETY: getgroups wrote `got` gids, no more than the capacity.
        unsafe { groups.set_len(got) };
    }
    Ok(groups)
}
