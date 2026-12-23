// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! The credentials `act_as` gives one thread, and their return. Each test
//! switches in a thread of its own, which ends with it, and reads what a
//! thread holds from `/proc/thread-self/status`. All but the test of an ID
//! that is no ID need root, and skip otherwise unless
//! `TRUENAS_THREAD_REQUIRE_ROOT` is set.

// The tests take capabilities from a thread's permitted set, which only
// `capset(2)` itself can do.
#![allow(unsafe_code)]

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;

use truenas_thread::act_as;

const REQUIRE_ROOT: &str = "TRUENAS_THREAD_REQUIRE_ROOT";
/// Set in the child that
/// `a_thread_that_cannot_take_back_its_credentials_aborts` runs, which runs
/// that test's body alone.
const ABORT_CHILD: &str = "TRUENAS_THREAD_ABORT_CHILD";

const USER: u32 = 4242;
const GROUP: u32 = 4343;
const OTHER_GROUP: u32 = 4344;

// Capability numbers of `<linux/capability.h>`.
const CAP_CHOWN: u32 = 0;
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;
const CAP_FOWNER: u32 = 3;
const CAP_FSETID: u32 = 4;
const CAP_SETGID: u32 = 6;
const CAP_MKNOD: u32 = 27;
const CAP_SYS_BOOT: u32 = 22;

fn bit(cap: u32) -> u64 {
    1 << cap
}

/// The six capabilities a server gives a caller that is still root, of
/// those the suite holds, since a container's root may lack some.
fn root_caps() -> u64 {
    let status = fs::read_to_string("/proc/thread-self/status").unwrap();
    let permitted = u64::from_str_radix(field(&status, "CapPrm:")[0], 16);
    let six: u64 = [
        CAP_CHOWN,
        CAP_DAC_OVERRIDE,
        CAP_DAC_READ_SEARCH,
        CAP_FOWNER,
        CAP_FSETID,
        CAP_MKNOD,
    ]
    .into_iter()
    .map(bit)
    .sum();
    six & permitted.unwrap()
}

/// Whether the suite runs as root, having said so when it does not.
fn root() -> bool {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    if field(&status, "Uid:")[1] == "0" {
        return true;
    }
    assert!(
        std::env::var_os(REQUIRE_ROOT).is_none(),
        "{REQUIRE_ROOT} is set but the suite is not running as root"
    );
    eprintln!("skipped: the suite is not running as root");
    false
}

fn field<'a>(status: &'a str, name: &str) -> Vec<&'a str> {
    let line = status.lines().find(|l| l.starts_with(name)).unwrap();
    line[name.len()..].split_whitespace().collect()
}

/// What the calling thread holds, as the kernel reports it.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    euid: u32,
    egid: u32,
    fsuid: u32,
    groups: Vec<u32>,
    effective: u64,
}

fn held() -> Held {
    let status = fs::read_to_string("/proc/thread-self/status").unwrap();
    let uid = field(&status, "Uid:");
    let gid = field(&status, "Gid:");
    let mut groups: Vec<u32> = field(&status, "Groups:")
        .into_iter()
        .map(|g| g.parse().unwrap())
        .collect();
    groups.sort_unstable();
    let effective = field(&status, "CapEff:")[0];
    Held {
        euid: uid[1].parse().unwrap(),
        egid: gid[1].parse().unwrap(),
        fsuid: uid[3].parse().unwrap(),
        groups,
        effective: u64::from_str_radix(effective, 16).unwrap(),
    }
}

/// Run `body` in a thread of its own.
fn in_thread<T: Send + 'static>(
    body: impl FnOnce() -> T + Send + 'static,
) -> T {
    thread::spawn(body).join().unwrap()
}

/// A folder of its own under the temporary folder, made by root with
/// `owner`, `group` and `mode`, and removed with what it holds when dropped.
struct Folder(PathBuf);

impl Folder {
    fn new(owner: u32, group: u32, mode: u32) -> Folder {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "truenas_thread-act_as-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        std::os::unix::fs::chown(&path, Some(owner), Some(group)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        Folder(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Take `cap` from every capability set of the calling thread.
fn take_from_permitted(cap: u32) {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    // SAFETY: capget reads the header and writes the two words of version
    // 3, which `data` holds.
    let rc = unsafe {
        libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr())
    };
    assert_eq!(rc, 0, "capget");
    let word = &mut data[(cap / 32) as usize];
    let mask = !(1u32 << (cap % 32));
    word.effective &= mask;
    word.permitted &= mask;
    word.inheritable &= mask;
    // SAFETY: capset reads the header and the two words of version 3, which
    // `data` holds.
    let rc = unsafe {
        libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr())
    };
    assert_eq!(rc, 0, "capset");
}

/// Catches a switch that misses the effective uid or gid, so a new file
/// would belong to root, or that leaves the fsuid behind.
#[test]
fn a_thread_acting_as_a_user_makes_files_the_user_owns() {
    if !root() {
        return;
    }
    let folder = Folder::new(0, 0, 0o777);
    let path = folder.path().join("made");
    let (fsuid, owner) = in_thread(move || {
        let acting = act_as(USER, USER, &[], 0).unwrap();
        let fsuid = held().fsuid;
        File::create(&path).unwrap();
        drop(acting);
        (fsuid, fs::metadata(&path).unwrap())
    });
    assert_eq!(fsuid, USER);
    assert_eq!((owner.uid(), owner.gid()), (USER, USER));
}

/// Catches a switch that leaves the thread root, which writes any folder.
#[test]
fn a_thread_acting_as_a_user_is_refused_a_folder_the_user_may_not_write() {
    if !root() {
        return;
    }
    let folder = Folder::new(0, 0, 0o755);
    let path = folder.path().join("refused");
    let made = in_thread(move || {
        let _acting = act_as(USER, USER, &[], 0).unwrap();
        File::create(&path).map_err(|e| e.kind())
    });
    assert_eq!(made.err(), Some(ErrorKind::PermissionDenied));
}

/// Catches groups that do not reach the thread, which a folder of a
/// supplementary group alone then refuses.
#[test]
fn a_thread_writes_a_folder_through_a_supplementary_group_alone() {
    if !root() {
        return;
    }
    let folder = Folder::new(0, GROUP, 0o770);
    let path = folder.path().join("through-group");
    let made = in_thread(move || {
        let _acting = act_as(USER, USER, &[GROUP], 0).unwrap();
        File::create(&path).map(|_| ()).map_err(|e| e.kind())
    });
    assert_eq!(made, Ok(()));
}

/// Catches capabilities that do not follow `caps`, for a user, whom the
/// kernel leaves none, and for root, whom it leaves them all.
#[test]
fn a_thread_holds_the_capabilities_it_was_given_and_no_other() {
    if !root() {
        return;
    }
    let (user, user_with, root_with) = in_thread(|| {
        let acting = act_as(USER, USER, &[], 0).unwrap();
        let user = held().effective;
        drop(acting);
        let acting = act_as(USER, USER, &[], bit(CAP_FOWNER)).unwrap();
        let user_with = held().effective;
        drop(acting);
        let acting = act_as(0, 0, &[], root_caps()).unwrap();
        let root_with = held().effective;
        drop(acting);
        (user, user_with, root_with)
    });
    assert_eq!(user, 0);
    assert_eq!(user_with, bit(CAP_FOWNER));
    assert_eq!(root_with, root_caps());
}

/// Catches a guard that leaves any part of a caller's credentials on the
/// thread, for a user and for root.
#[test]
fn a_dropped_guard_gives_back_what_the_thread_held() {
    if !root() {
        return;
    }
    let (before, as_user, after_user, after_root) = in_thread(|| {
        let before = held();
        let acting = act_as(USER, GROUP, &[OTHER_GROUP, GROUP], 0).unwrap();
        let as_user = held();
        drop(acting);
        let after_user = held();
        let acting = act_as(0, GROUP, &[OTHER_GROUP], root_caps()).unwrap();
        drop(acting);
        (before, as_user, after_user, held())
    });
    assert_eq!(
        as_user,
        Held {
            euid: USER,
            egid: GROUP,
            fsuid: USER,
            groups: vec![GROUP, OTHER_GROUP],
            effective: 0,
        }
    );
    assert_eq!(after_user, before);
    assert_eq!(after_root, before);
}

/// Catches a guard that leaves the thread the whole permitted set, which
/// the kernel raises when the effective uid comes back to 0, where the
/// thread held less before.
#[test]
fn a_thread_without_cap_fsetid_holds_none_after_it_acted() {
    if !root() {
        return;
    }
    let (narrowed, after_user, after_root) = in_thread(|| {
        let everything = held().effective;
        let _narrow = act_as(0, 0, &[], everything & !bit(CAP_FSETID)).unwrap();
        let narrowed = held().effective;
        drop(act_as(USER, USER, &[], 0).unwrap());
        let after_user = held().effective;
        drop(act_as(0, 0, &[], root_caps()).unwrap());
        (narrowed, after_user, held().effective)
    });
    assert_eq!(narrowed & bit(CAP_FSETID), 0);
    assert_eq!(after_user, narrowed);
    assert_eq!(after_root, narrowed);
}

/// Catches system calls that change every thread of the process, as the
/// wrappers of glibc do.
#[test]
fn another_thread_keeps_its_credentials_throughout() {
    if !root() {
        return;
    }
    // The other thread reads before the switch and again while it holds.
    // Channels order them, and end at once if either thread fails.
    let (ready_tx, ready_rx) = mpsc::channel();
    let (switched_tx, switched_rx) = mpsc::channel();
    let (read_tx, read_rx) = mpsc::channel();
    let other = thread::spawn(move || {
        let before = held();
        ready_tx.send(()).unwrap();
        let during = switched_rx.recv().ok().map(|()| held());
        let _ = read_tx.send(());
        (before, during)
    });
    let acted = thread::spawn(move || {
        ready_rx.recv().unwrap();
        let _acting = act_as(USER, USER, &[GROUP], bit(CAP_FOWNER)).unwrap();
        switched_tx.send(()).unwrap();
        let _ = read_rx.recv();
    })
    .join();
    let (before, during) = other.join().unwrap();
    acted.unwrap();
    assert_eq!(during, Some(before));
}

/// Catches a call that fails after a change and leaves that change on the
/// thread, for a capability set and for too many groups.
#[test]
fn a_call_that_fails_gives_back_what_it_changed() {
    if !root() {
        return;
    }
    let (before, refused, after, too_many, last) = in_thread(|| {
        take_from_permitted(CAP_SYS_BOOT);
        let before = held();
        let refused = act_as(USER, USER, &[GROUP], bit(CAP_SYS_BOOT))
            .map(drop)
            .map_err(|e| e.raw_os_error());
        let after = held();
        let groups = vec![GROUP; 65_537];
        let too_many = act_as(USER, USER, &groups, 0)
            .map(drop)
            .map_err(|e| e.raw_os_error());
        (before, refused, after, too_many, held())
    });
    assert_eq!(refused, Err(Some(libc::EPERM)));
    assert_eq!(after, before);
    assert_eq!(too_many, Err(Some(libc::EINVAL)));
    assert_eq!(last, before);
}

/// Catches a uid or a gid of `u32::MAX` that reaches the kernel, which takes
/// it for no change and leaves a root thread root. As a user, the call
/// would answer EPERM instead.
#[test]
fn an_id_that_is_no_id_is_refused_and_changes_nothing() {
    for (uid, gid) in [(u32::MAX, GROUP), (USER, u32::MAX)] {
        let (before, refused, after) = in_thread(move || {
            let before = held();
            let refused = act_as(uid, gid, &[GROUP], 0)
                .map(drop)
                .map_err(|e| e.raw_os_error());
            (before, refused, held())
        });
        assert_eq!(refused, Err(Some(libc::EINVAL)), "{uid} {gid}");
        assert_eq!(after, before, "{uid} {gid}");
    }
}

/// Catches a guard that goes on when it cannot give back the thread's
/// credentials. The child narrows to the capabilities of a root caller,
/// which hold no CAP_SETGID, and then loses CAP_SETGID from its permitted
/// set, so the guard cannot raise its capabilities again.
#[test]
fn a_thread_that_cannot_take_back_its_credentials_aborts() {
    let name = "a_thread_that_cannot_take_back_its_credentials_aborts";
    if std::env::var_os(ABORT_CHILD).is_some() {
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit reads the one limit it is given.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) }, 0);
        let acting = act_as(0, 0, &[], root_caps()).unwrap();
        take_from_permitted(CAP_SETGID);
        drop(acting);
        // A guard that went on returns here, and the test exits as passed.
        return;
    }
    if !root() {
        return;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--test-threads=1", "--nocapture", "--exact", name])
        .env(ABORT_CHILD, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(libc::SIGABRT), "{status:?}");
}
