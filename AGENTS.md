# Working in this repo

## Charter

- This is a virtual workspace with no umbrella crate. The members are
  independent of each other, and a consumer depends on the one it wants.
- Crate names use underscores.
- Edition 2024 and `rust-version = "1.100.1"` are set once in
  `[workspace.package]`, and every member inherits both.
- Lints come from `[workspace.lints.rust]`, with `lints.workspace = true` in
  each member.
- `Cargo.lock` is committed. rustfmt uses `max_width = 80`.
- `unsafe_code` is `deny` rather than `forbid` so that an FFI crate can lift
  it per module with `#![allow(unsafe_code)]`. A crate with no FFI sets
  `#![forbid(unsafe_code)]` at its own root instead.
- Every `unsafe` block carries a `// SAFETY:` note that names the invariant
  it relies on.

## Licensing

- The workspace is MIT throughout. `LICENSE` holds the text, and every member
  inherits `license.workspace = true`.
- Each source file, manifest and workflow opens with this two-line SPDX
  header, so that the license and its holder travel with the file rather than
  only with the repository.

  ```rust
  // SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
  // SPDX-License-Identifier: MIT
  ```

- `#` replaces `//` in TOML and YAML.
- The copyright line matches `LICENSE` verbatim. Keep the two in step.
- A new file gets the header when it is created.
- Prose files (`README.md`, `AGENTS.md`, `CLAUDE.md`) and `LICENSE` itself
  carry no header.

## Layout

- `truenas_chrony/` judges whether the local chronyd's time can be trusted.
- `truenas_jsonrpc/` is JSON-RPC 2.0 for both roles, with no I/O.
- `truenas_ktls/` engages kernel TLS on accepted and connected sockets over
  the system libssl.
- `truenas_mdb/` binds the system LMDB.
- `truenas_metafmt/` is the versioned record of how a dataset lays out its
  files.
- `truenas_nss/` looks up identities in the system NSS service modules
  directly.
- `truenas_pam/` is a PAM client over the system `libpam`.
- `truenas_siphash/` is SipHash-2-4.
- `truenas_thread/` keeps the umask and the credentials of the calling thread
  apart from the rest of its process.
- `truenas_xdr/` is an engine for XDR (RFC 4506) with a serde layer over
  it. `truenas_xdr_derive/` holds the derive macros of that layer.
- `valgrind.supp` holds the memcheck suppressions.
- `.github/workflows/ci.yml` runs the build, test, memcheck and docs steps on
  Ubuntu, a build and test at the MSRV, and in Debian trixie containers the
  `truenas_chrony` suite and, as root, the `act_as` tests of
  `truenas_thread`.

## Settled decisions

Do not change these without a new reason.

### `truenas_chrony`

- The crate speaks chronyd's monitoring protocol over its Unix socket, which
  covers tracking, sources, selection and authentication. That is enough to
  judge whether the local clock can be trusted.
- Thresholds are the consumer's.
- chronyd ships no header or library for the protocol, so the crate speaks
  the wire format itself and links no C.
- `Request` encodes and decodes without I/O
  (`truenas_chrony/src/request.rs`), and `Client` sends over the socket
  (`truenas_chrony/src/client.rs`).
- Requests are padded to their reply's length.
- Layouts are unchanged since chronyd 4.0, and the floor is 4.6.1. Another
  revision surfaces as an error that `Error::is_unsupported` recognizes.
- `Client::sources` walks again if the list changes mid-walk.
- `Client` replies to a 0711 directory of its own, `/run/truenas_chrony` by
  default, and sets modes and removes stale sockets by path. That directory
  must be on a path that only the caller can modify.
- Reaching the daemon needs root or the chrony user.
- Where AppArmor mediates pathname sockets, chronyd needs
  `@{run}/truenas_chrony/*.sock w`.
- `truenas_chrony/tests/chronyd.rs` puts real chronyd to the documented gate
  scenario by scenario, and in one scenario checks every report against
  chronyc.
- Clock resets use libfaketime with offsets over a second, because smaller
  ones are not measured faithfully under it.
- Certificates come from `openssl` at run time.
- The packaged-layout scenario needs root, `_chrony` and a `TMPDIR` that the
  `_chrony` user can search.
- `TRUENAS_CHRONY_REQUIRE_CHRONYD=1` and `TRUENAS_CHRONY_REQUIRE_ROOT=1` turn
  skips into failures.
- CI runs the crate in a Debian trixie container because Ubuntu's chrony 4.5
  is below the floor.

### `truenas_jsonrpc`

- The crate conforms to JSON-RPC 2.0 with no dialect and nothing
  configurable. What §4 admits is accepted, and what §5 requires is emitted.
- `truenas_jsonrpc/tests/jsonrpc20.rs` follows the specification clause by
  clause and reproduces every worked example from its §7.
- `truenas_jsonrpc/tests/batch.rs` does the same for §6, and
  `truenas_jsonrpc/tests/client.rs` for the request of §4 and the response of
  §5 as a client sees them.
- Check any change to what is accepted or emitted against the document
  first.
- The crate is sans-io and serves both roles.
- `frame` finds where one message ends in a stream, and `parse` reads an
  inbound call.
- `Response` and `batch_frame` build the answer to a call.
- `Caller` with `parse_answer` makes a call and reads what came back.
- Nothing in the crate reads a socket, owns a runtime, spawns anything or
  holds a connection.
- The crate never buffers, so it applies no ceiling to a message. A peer can
  hold `Frame::Incomplete` open indefinitely, and the transport's own limit
  on a buffered message is what bounds that.
- The three verdicts of `frame` are what a stream transport's framer has to
  answer, and they map onto truenas_ros's contract one for one.
- `Complete(n)` maps to `Framing::Complete { header_len: 0, body_len: n }`,
  `Incomplete` to `Framing::More` or `MoreInMessage`, and `Invalid` to
  `Framing::Invalid`.
- Once bytes of a message have been seen, the answer must be
  `MoreInMessage`. The two read identically, but `More` returns the
  connection to the idle clock and disarms its receipt budget, so a peer that
  sends half a message and stops is held by nothing.
- A transport that carries a length prefix does not need `frame`, because its
  own prefix framer has already delimited the message.
- Only an Object or an Array can be framed. §4 makes a request an Object and
  §6 makes a batch an Array.
- Those are also the only shapes whose end is knowable without the next byte.
  A bare Number has no end until a non-digit arrives.
- Framing finds the boundary and does not validate. A mismatched pair is
  delimited by `frame` and refused by `parse`, which reads the bytes anyway,
  so the check is not paid for twice.
- The crate has no method registry and no dispatch. Which methods exist, what
  one does and how long it may run need the application, and anything
  long-running needs to own concurrency.
- Correlating an answer with its call is a map from `Id` to whatever the
  caller wants resumed, which only the caller knows. `Caller` hands back the
  id it minted and stops there.
- `params` and `result` cross the boundary as `RawValue`. An inbound payload
  is decoded once by whoever knows its type, and an outbound one is encoded
  once by whoever built it.
- Neither is ever materialized as a `Value`.
- The three shapes that §6 distinguishes are the three arms of `Incoming`.
- A frame that is neither an Object nor a non-empty Array is answered with
  one Response object.
- A non-empty Array is a batch whose elements are judged separately, so one
  bad element does not condemn its neighbours.
- A batch that produces no responses, because every element is a
  notification, is answered with nothing at all. `batch_frame` reports that
  as `None` rather than as an empty Array.
- A batch answer that arrives as an empty Array is refused for the same
  reason.
- A refusal carries the code and message of §5.1 and no `data`.
- Why a frame was refused travels beside the error as `Reason`. §5.1 leaves
  `data` to the server, and detail that names the validation step describes
  the validator to whoever sent the frame.
- `ErrorObject::with_reason` attaches the reason, and doing so is a decision.
- An id is echoed as it arrived because §5 requires the response to carry the
  same value.
- A Number keeps the `serde_json::Number` it was written as rather than being
  narrowed to an integer. Narrowing would answer `1` to a request that asked
  as `1.0`.
- A refusal is answered against the request's own id wherever it could be
  read, and against Null only where it could not.
- On the calling side the id member is required in a response, unlike in a
  request, where its absence means a notification.
- §4.2 is enforced before the wire. `params` that encode to anything but an
  Array or an Object are `BuildError::ParamsNotStructured` rather than a
  frame that the peer will refuse.
- A build that fails consumes no id, so a gap in the sequence cannot be
  mistaken for a lost call.
- The crate knows JSON-RPC 2.0 and nothing above it. No transport, framing
  policy, authentication or method vocabulary belongs in it.

### `truenas_ktls`

- The crate links the system libssl and implements no TLS itself.
- The crate drives the library's handshake over a caller's connected socket
  with kernel TLS enabled. It reads the kernel's crypto state back for both
  directions and refuses the connection unless that state is there.
- The kernel TLS option is a request, and the readback is the fact.
  Plaintext must never pass for TLS.
- The handshake runs over a socket BIO on the real descriptor, which is what
  lets libssl install kernel TLS. The BIO never owns the descriptor.
- Once `accept` or `connect` returns, nothing of the call remains. Plain
  reads and writes on the socket carry the connection.
- `accept` and `connect` block. The caller bounds them with the socket's own
  timeouts, and an elapsed timeout is `Error::Stalled`.
- An `Acceptor` is `Clone` over a reference-counted context. Certificate
  rotation is building a new acceptor and swapping which one the caller uses.
- An in-flight handshake keeps its own context alive.
- Resumption is refused on every path that the negotiated version can offer,
  so nothing retains the state that it would need.
- The floor is TLS 1.2, and `with_min_version` raises it to TLS 1.3 for every
  handshake that an acceptor runs.
- A peer that offers nothing at or above the floor is refused with libssl's
  `protocol_version` alert. It classifies as `Error::Version`, apart from
  `Error::Handshake`, and so does a peer that refuses this side's versions.
- A `Connector` trusts the system's certificate authorities, or only those
  of a CA file in their place. The server's certificate must also carry the
  name connected to, as a DNS name or an address.
- A certificate that fails either check is `Error::Certificate`, apart from
  `Error::Handshake`.
- A `Connector` offers only the TLS 1.2 suites of the acceptor's profile,
  each an AEAD that the kernel carries. A server that picks another suite
  would otherwise leave the connection unengaged.
- A `Connector` never offers resumption. A TLS 1.3 server still sends
  session tickets after the handshake, and they reach the caller's reads as
  records that are not data.
- `Connected::server_end_point` is the `tls-server-end-point` binding of RFC
  5929 §4.1, for a SASL or GSS-API layer above.
- `truenas_ktls/tests/ktls.rs` generates certificate material in-process and
  drives accepts against a userspace TLS client over loopback TCP.
  `truenas_ktls/tests/connect.rs` drives connects against a userspace TLS
  server the same way.
- The engagement cases probe once with a real loopback handshake. They skip
  where the kernel or libssl cannot install TLS on a socket, and
  `TRUENAS_KTLS_REQUIRE_SYSTEM=1` turns the skip into a failure.
- Only a refused engagement skips. Any other probe failure is the crate's own
  and fails loudly.

### `truenas_mdb`

- The crate links the system `liblmdb` and never vendors it. Exactly one copy
  of LMDB may mediate an environment within a process, and these databases
  are shared with other processes that link `liblmdb0`.
- `MDB_NOTLS` is neither set nor offered, so LMDB's default of one
  transaction per thread per environment applies.
- `truenas_mdb/src/txn.rs` enforces that rule with `EDEADLK`. A second
  transaction is not left to deadlock on the writer mutex or fail with
  `MDB_BAD_RSLOT`.
- Every `Db` operation is a transaction of its own.
- Work that must be one transaction, across operations or databases, goes
  through `Env::read` and `Env::write` (`truenas_mdb/src/transaction.rs`).
- `Env::read` is a snapshot with cursors and borrowed values that live as long
  as it.
- `Env::write` commits whole when the closure returns `Ok` and is discarded
  otherwise.
- Inside either, the `Db` methods on that environment are the second
  transaction that the rule refuses. The transaction's own methods take their
  place.
- There is one environment per path per process, reference counted through
  the pool in `truenas_mdb/src/env.rs`.
- `Env::set_map_size` replaces LMDB's map, which `lmdb.h` allows only while no
  transaction in the process is open. Each transaction records its
  environment's gate in a record of its own thread
  (`truenas_mdb/src/gate.rs`), and a resize closes the gate and waits until no
  thread names it.
- A transaction orders its record before its read of the gate with a compiler
  fence alone, and a resize runs `membarrier(2)` before it reads the records.
  Beginning and ending a read transaction then takes no locked instruction.
- `TxnGuard` stays three words, which a compile-time assertion holds. A larger
  guard is copied out of `TxnGuard::begin` with loads that each span two of
  its stores, and every transaction stalls on them. The lowest bit of its
  pointer to the open of the environment says that the thread keeps the
  transaction.
- A thread keeps the handle of its read transaction on an environment between
  reads. `TxnGuard::read` renews it with `mdb_txn_renew`, and the guard resets
  it with `mdb_txn_reset`, so a read allocates no transaction. A reset handle
  holds no snapshot and pins no page.
- A transaction that may be committed begins on a handle of its own, because a
  commit frees the handle. Opening a database handle is such a transaction.
- The last handle of an environment frees the kept handles of every thread
  before it closes the environment, and a thread that exits frees its own.
  Each is freed under the lock of the list of its open (`Kept` in
  `truenas_mdb/src/txn.rs`), so it is freed once and while the environment is
  open.
- One thread-local record holds the slots that a thread has claimed and the
  handles that it keeps. A read reaches thread-local storage once when it
  begins and once when it ends.
- A gate holds no state per thread, so an environment costs the same however
  many threads read it. Thread records are never freed, and a new thread takes
  the record of one that exited.
- LMDB leaves an environment without a map when a resize cannot make the new
  one, so every later transaction on it fails with `MdbCode::Panic`.
- An environment directory is trusted like the process's own memory because
  LMDB dereferences the mapped pages and a value's length is data on them.
  Only an environment that this process controls may be opened.
- Values are stored byte for byte with no header, envelope or encoding, so
  another reader of the database sees what was written.
- `EnvFlags` exposes durability, readahead and read-only access only.
- `MDB_WRITEMAP`, `MDB_MAPASYNC`, `MDB_NOSUBDIR` and `MDB_NOLOCK` stay out.
  Each omission is documented where the type is defined.
- `truenas_mdb/tests/python_interop.rs` holds interoperability to account
  against `python3-lmdb` over one shared environment.
- That must be the distro package, which links `liblmdb0`.
  `pip install lmdb` bundles its own copy and would test nothing.

### `truenas_metafmt`

- The crate is the record of how a dataset's files are laid out on disk. It
  covers the charset of file names, SFM normalization and the form of the
  xattr that holds a named stream.
- One record describes the dataset whichever protocol writes to it. It is
  kept in the `trusted.truenas_metafmt` xattr of the dataset's root.
- The record is XDR through `truenas_xdr`, the one member that this crate
  takes.
- The crate is sans-io. `pack` and `unpack` convert a record, and
  `compare_stored` says how stored bytes relate to the settings that a writer
  wants.
- Reading and writing the xattr, finding out whether a dataset holds files
  and what to do about a `Verdict` are the consumer's.
- `Verdict::Newer` stays apart from `Verdict::Unreadable` because a record of
  a later version is not damaged.
- A change to the fields or to their meaning is a new version.
- `unpack` converts every version up to `VERSION` to the current fields. A
  comparison goes by the fields, so an older record with the wanted settings
  is `Verdict::Same`.
- The version is read before the body, so a later version is reported
  whatever its body holds.
- `unpack` is `Strictness::Strict` because one set of settings has one
  encoding.
- `pack` refuses a string with a NUL, which the codec would write and
  `unpack` would refuse, so no record is written that cannot be read.
- `truenas_metafmt/tests/metafmt.rs` holds the bytes of each shape of the
  record, written out by hand from the definition in the crate documentation.

### `truenas_nss`

- The crate consumes the system NSS service modules directly.
  `libnss_files.so.2`, `libnss_sss.so.2` and `libnss_winbind.so.2` are
  dlopened by bare soname on first use, and their `_nss_<module>_*` service
  functions are called.
- `nsswitch.conf` and the libc frontends never mediate a lookup.
- Nothing is linked at build time.
- The crate needs glibc 2.34. From there `dlopen` lives in `libc.so.6`, and
  `libnss_files.so.2` is a stub whose `_nss_files_*` functions are reached
  through the handle's dependency scope.
- `dlsym` therefore always goes through the handle and never through
  `RTLD_DEFAULT`.
- A loaded module is never dlclosed because NSS modules keep global and
  thread-local state and are not built to be unloaded.
- Every handle and `Service` lives for the process.
- Every `dlopen`, `dlsym` and `dlerror` sequence runs under one lock because
  `dlerror` reports through shared state.
- Entries name the module that produced them.
- Identity fields, which are names and members, must be present and UTF-8.
  They round-trip into lookups and stand in authorization decisions.
- Descriptive fields (GECOS, directory, shell) decode lossily, so a stray
  byte in one cannot deny the identity.
- The password fields `pw_passwd` and `gr_passwd` are omitted. The hash lives
  in the shadow database, and the placeholder invites misuse.
- The fan-out lookups skip a module that reports `UNAVAIL` and propagate
  every other failure, including a module that cannot be loaded.
- The scratch buffer grows only on `TRYAGAIN` with `ERANGE`, which is the
  pairing that glibc's frontends require. `ERANGE` under any other status is
  not a request for a larger buffer.
- `getgrouplist` drives `_nss_<module>_initgroups_dyn`, which is the only path
  to a directory user's full membership. sssd and winbind compute the closure
  server-side and do not enumerate.
- Membership is additive, so its fan-out is a union of all three modules under
  the skip rule of the lookup fan-out.
- A skipped module is indistinguishable from one with no memberships to add,
  so the union covers whichever modules could answer.
- The gid array is `malloc`-owned because the module grows it with
  `realloc`.
- The limit is passed unbounded because a module at a positive limit
  truncates the list and still reports success. A ceiling belongs to the
  caller, where exceeding it is visible.
- `NOTFOUND` means that no memberships are known here, and it is
  indistinguishable from an unknown user. Existence is the question of
  `getpwnam`.
- Enumeration is per module. An iterator over all modules would invent an
  ordering that NSS does not define.
- `FILES` keeps one cursor per process, so its iterator holds a per-service
  lock for its whole life and another thread's enumeration waits.
- `SSS` and `WINBIND` cursors are per thread, so their iterators are
  `!Send`.
- A same-thread iterator that would share a cursor or the lock is refused
  with `Error::Busy` rather than left to deadlock
  (`truenas_nss/src/service.rs`).
- A cursor fault ends the enumeration because the cursor did not move and a
  retry could only repeat the fault.
- An entry that will not convert is yielded as an error, and the walk goes
  on.
- The exclusion reaches this crate's iterators only. libc's own `setpwent`,
  `getpwent` and `endpwent` drive the same process-global `FILES` stream, so
  a consumer must not mix them with a live enumeration.
- `Service::open` points the crate at a module by explicit path, with one
  `Service` per module. A second `Service` over the same module would put a
  second lock over its one cursor.
- The suites under `truenas_nss/tests/` compile deterministic fixture modules
  from `truenas_nss/tests/fixture/nss_fixture.c` and load them through
  `Service::open`.
- The fixtures are built without a soname, so a fixture can never satisfy the
  registry's bare-soname lookups.
- `truenas_nss/tests/fanout.rs` re-executes itself with `LD_LIBRARY_PATH`
  pointing at fixtures named as the three modules, so a child process drives
  the real registry end to end.
- `innetgr` is the one call that goes through glibc's frontend and
  `nsswitch.conf`, because the netgroup service functions of a module take a
  structure that glibc does not install.
- glibc documents `innetgr` as unsafe across threads over the process's
  netgroup state, so every call holds one lock.
- The crate's `innetgr` returns `false` for an unknown netgroup, for a triple
  that the netgroup does not hold and for a lookup that failed, because
  glibc's `innetgr` does not tell them apart.
- `getnameinfo` gives the name of an address through glibc's frontend and the
  `hosts` line of `nsswitch.conf`.
- `confirmed_name` keeps that name only when a forward lookup through
  `getaddrinfo` gives the address back, so the owner of an address's reverse
  DNS cannot claim a name alone.
- An address mapped from IPv4 into IPv6 is read as IPv4.
- glibc documents both calls as safe across threads, so no lock is held.
- A missing name or address is `None`.
- Any other `EAI_*` code is `Error::Lookup`, with the code kept raw and with
  the errno of `EAI_SYSTEM`. `EAI_AGAIN`, which `is_temporary` reports, stays
  apart from an address that has no name.
- `truenas_nss/tests/netgroup.rs` and `truenas_nss/tests/hosts.rs` run without
  the test harness because a user namespace needs a process of one thread.
- Before its first NSS call, each of those suites enters a mount namespace of
  its own, after a user namespace when it is not root. It then lays an
  overlay on `/etc` whose upper layer holds its own files
  (`truenas_nss/tests/common`).
- The host's `/etc` is never written.
- A running nscd is hidden because it would answer from the host's files.
- The hosts suite puts `files` alone on the `hosts` line, so no DNS is asked.
- The hosts suite sets `multi off` in `host.conf`, so a name on two lines
  resolves forward to its first address alone.
- Each of those suites skips where a namespace cannot be made, and
  `TRUENAS_NSS_REQUIRE_NAMESPACE=1` makes that a failure.

### `truenas_pam`

- The crate links the system `libpam`. A PAM transaction is only meaningful
  against the modules and configuration that the host has installed, so there
  is nothing to vendor.
- `pam_start_confdir` is the entry point rather than `pam_start`, so a
  transaction may be pointed at service files of its own.
- The suites under `truenas_pam/tests/` run their own stacks out of the
  source tree that way, without privilege and without touching
  `/etc/pam.d`.
- The crate needs libpam 1.4.
- `libpam_misc` is not linked, so the read-only variables of
  `pam_misc_setenv` are not offered. `pam_putenv` covers set, replace and
  delete.
- Items are a partial set. Each omission is documented where the accessors
  are defined.
- `PAM_AUTHTOK` and `PAM_OLDAUTHTOK` are omitted because a password reaches a
  module through the conversation. Writing one into the handle leaves it
  there for every later module to read.
- `PAM_CONV` is omitted because the crate owns it.
- The `PAM_FAIL_DELAY` function pointer is omitted in favour of
  `pam_fail_delay()`.
- The X and prompt-text items are omitted because they have no bearing on a
  network service.
- The conversation is the crate's only C callback, and
  `truenas_pam/src/conv.rs` is where the conventions for one live.
- Responses are allocated with `malloc` because the module stack frees them
  with `free`.
- Every array that the stack will not see is scrubbed before release.
- The body runs under `catch_unwind` because unwinding into C is undefined
  and aborting would skip `pam_end`.
- A panic is held until libpam has unwound its own frames, and it is then
  resumed on the thread that drove the call.
- One thread at a time works on a handle, and the types state it. Every
  operation takes `&mut self`.
- `truenas_pam/src/step.rs` moves the whole transaction onto its worker, so
  the caller cannot reach it mid-exchange.
- Cancellation is cooperative because a module cannot be stopped mid-call. A
  step timeout bounds the round trip, and teardown still waits for the
  module.
- The crate knows PAM and nothing above it. Which service to run, what a
  prompt means and what to make of a refusal are policy and belong to the
  consumer.

### `truenas_siphash`

- The crate is SipHash-2-4 as section 2 of the SipHash paper by Aumasson and
  Bernstein defines it, in the paper's version of 2012-07-27
  (<http://cr.yp.to/siphash/siphash-20120727.pdf>).
- The unit tests in `truenas_siphash/src/lib.rs` reproduce every state of the
  paper's Appendix A.
- `truenas_siphash/tests/vectors.rs` holds the 64 vectors of the authors'
  reference implementation byte for byte.
- `truenas_siphash/tests/against_std.rs` checks lengths up to 300 bytes
  against std's `SipHasher`.
- Check any change to the function against the paper first.
- `Key` keeps the state that section 2 starts from, so a key is read once.
- A `Key` never prints its bytes, and it is not zeroed when dropped.
- A result used as a MAC is compared as one `u64` and never as a slice of
  bytes, because a comparison of slices may stop at the first byte that
  differs.
- Written out as bytes, a result goes least significant byte first, as the
  reference vectors are.
- The crate knows SipHash-2-4 and nothing above it. Other round counts, the
  output of 128 bits and input given in pieces wait for a caller that needs
  them.

### `truenas_thread`

- `unshare_fs`, `umask` and `act_as` are the crate's whole binding, so
  `truenas_thread/src/lib.rs` lifts `unsafe_code` for them.
- A thread's umask lives in the `fs_struct` that it shares with the rest of
  its process until it unshares one of its own. The threads it creates after
  that share the copy.
- The kernel keeps only the permission bits of a umask, and the crate takes
  that as given.
- `act_as` gives the calling thread alone a caller's effective uid, effective
  gid, groups and effective capabilities.
- `act_as` makes the system calls itself because the wrappers of glibc change
  every thread.
- `act_as` refuses a uid or a gid of 4294967295 with EINVAL. The kernel takes
  that ID for no change and answers 0, so a root thread would stay root.
- The real and saved IDs stay, so the thread can always become itself again.
- The kernel clears the effective capabilities when the effective uid leaves
  0 and raises the whole permitted set when the uid comes back
  (`cap_emulate_setxuid`). So the call sets the capabilities it was given
  after the IDs.
- The guard, `Acting`, raises the capabilities before it gives back the
  groups because `setgroups` needs CAP_SETGID.
- `Acting` sets the old effective set again last, so a thread that held less
  than its permitted set holds no more afterwards.
- `Acting` is `!Send` because it gives back the credentials of whichever
  thread drops it.
- A guard that cannot give the credentials back aborts the process, because
  the thread would run what comes next with part of a caller's credentials.
- Each test unshares or switches in a thread of its own, which ends with the
  test, and reads a umask or credentials from `/proc/thread-self/status`.
- The process's umask and credentials never change, so tests that run at once
  see nothing of each other's.
- An `unshare_fs` that did nothing shows as a umask that reached a thread
  which never set it.
- The tests of `act_as` need root, except the one of an ID of 4294967295.
  `TRUENAS_THREAD_REQUIRE_ROOT=1` turns their skip into a failure.
- A child that re-executes the test binary holds the guard to its abort.
- CI runs the tests of `act_as` as root in a Debian trixie container, plain
  and under memcheck.
- The rest of the crate's tests run in the jobs of a user, because the
  default seccomp profile of a container refuses `unshare(2)`.

### `truenas_xdr`

- The crate conforms to RFC 4506 (STD 67).
- `truenas_xdr/tests/rfc4506.rs` follows the document section by section and
  ends with the worked example of §7, taken from its hex dump.
- Check any change to encoding or decoding against the standard first.
- `Encoder` and `Decoder` take one call for each item of the standard. They
  need no serde.
- The serde layer reaches the wire only through `Encoder` and `Decoder`, so
  the serde suites check the bytes of both.
- `serde` is an optional, traits-only dependency behind the `serde` feature.
  The feature is on by default. The crate implements `Serializer` and
  `Deserializer` and hand-writes its wrapper impls, so it pulls in no
  `serde_derive`.
- The `derive` feature is the separate `truenas_xdr_derive` crate. It turns
  `serde` on. The serde layer builds and passes its tests without it. The
  engine builds and passes its tests without `serde`.
- A `Decoder` read that fails consumes nothing, so its position stays at the
  start of the item that failed.
- The reads of `Decoder` are `#[inline]` because a caller in another crate
  would otherwise make a call for every item.
- Decoding entry points are explicit about the input they expect.
  `from_bytes` consumes it exactly and reports what is left over, and
  `from_prefix` returns the unread tail.
- Never ignore trailing input silently, because that hides truncation and
  framing errors.
- `Strictness` is a decode-time choice because encoding is identical either
  way.
- `Strict` holds input to what the standard permits an encoder to emit, and
  `Lenient` accepts what real encoders send.
- Decoding bounds its own nesting with `Deserializer::DEFAULT_MAX_DEPTH`,
  which `with_max_depth` raises. A hostile chain of §4.19 optionals is
  therefore `Error::RecursionLimit` and not a stack overflow.
- A sequence count is held to the remaining input before the element loop,
  because an element is at least one 4-byte unit. A count that the input
  cannot meet is `Error::Eof` and not a spin over a zero-size element type.
- `truenas_xdr/tests/robustness.rs` holds every decode path to `Ok` or `Err`
  over a hostile corpus.
- Strings and opaque data decode as borrows of the input.
- A wire format has to round-trip through itself, and `&[u8]` does not
  because serde encodes it as a sequence and decodes it as opaque.
  `VarOpaqueRef` exists for that.
- `VarOpaqueCow` is the same opaque held as a `Cow`, for a type that is
  decoded from a buffer in one place and built in another.
- The decode of `VarOpaqueCow` always borrows, and `into_owned` is the one
  way to keep the bytes past the input.
- `VarArrayRef` is a variable array that stays in the input. It keeps the
  count and the bytes of the elements and decodes an element when it is
  asked for one.
- Decoding a `VarArrayRef` reads every element once to find where the array
  ends, so an array that decodes is one whose elements decode.
- A `VarArrayRef` encodes back to the bytes it was read from.
- A declared upper bound is `Bounded`, which wraps a variable-length type and
  holds its length to the bound in both directions.
- The decoder checks the declared length before it reads what that length
  covers, so a hostile length costs four bytes.
- The bound waits for the next length that the codec handles, so `Bounded`
  accepts only the types whose encoding begins with one.
- A derived union may borrow from the input and may declare the default arm
  of §4.15.
- The default arm keeps the discriminant that it matched as its first field,
  so a value decoded through it encodes back to the same bytes.
- Encoding refuses a default arm whose discriminant has an arm of its own,
  because the bytes would decode as that other arm.
- The codec knows RFC 4506 and nothing above it. No framing, envelope,
  transport or protocol vocabulary belongs in this crate.

## Tests

- Cover the public API surface as closely as is reasonable.
- Test this workspace's own decisions, such as copying, lifetimes, locking,
  error classification and wire layout. Take the correctness of what a crate
  binds to or depends on as given.
- Expected values come from the specification and are written out by hand.
  Do not capture them from a run of the implementation, because such a test
  only proves that the code still does what it did and not that it does the
  right thing.
- A suite that can skip must be able to fail instead, under an environment
  variable that CI sets. A skip must never be able to read as a pass.
- A test comment says what the test would catch.
- Prove that a test bites by breaking what it guards, watching it fail and
  then restoring it.
- Each added test must catch a defect that no other test catches.
- Do not exhaust a process-wide resource like the fd table because the tests
  in one binary share a process.

## Implementing a published standard

- When a crate implements a specification, fetch the specification and test
  against it clause by clause, with each test naming the section that it
  comes from.
- Reproduce any worked example that the document gives byte for byte.
- Read the reference implementations for behaviour that the document leaves
  open and for the error conventions that they use.
- Record what the reference implementations establish in the crate's
  documentation, and not what they are called or where they live.

## Memory safety

- A crate with an FFI boundary runs its whole suite under valgrind memcheck
  in CI, through `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`.
- Only `definite` leak kinds count as errors. A process-lifetime static is
  reported as possibly lost and is not one.
- `--trace-children=yes` follows a suite's re-executed children. The NSS
  fan-out suite drives the module registry only there.
- `cc` and `python3` are skipped under memcheck because they are not under
  test and are not memcheck-clean. The crates under test drive them only as
  child processes.
- The memcheck run needs `--keep-debuginfo=yes` because libpam unloads each
  module before the process ends.
- `truenas_chrony` has no FFI boundary, so the memcheck run leaves it out.
- `valgrind.supp` suppresses leaks inside a bound system library on a path
  that the binding cannot release.
- Each entry is scoped to the allocating library frame, so a leak in this
  workspace's own code cannot match one.
- A leak in a bound library on a path that the crate can release is the
  crate's to fix and not to suppress.

## Commits

- Write a terse subject and wrap the body at 72 columns.
- Add no attribution trailers, tool names or model names.
- Say what changed and why it was wrong. Do not describe the review or the
  agent.
- Make one commit per logical change.
- Write commit messages and pull request descriptions in the same plain style
  as comments.

## Comments

- Documentation and comments are terse and factual. Write no marketing and no
  persuasion, and do not weigh the design against alternatives that were not
  chosen.
- State a constraint as a requirement and not as the consequence of
  violating it.
- Do not reference other repositories, earlier implementations or defects in
  them. This is green-field code and reads as such.
- Do not name a consumer of the crate.
- A comment says what invariant holds or why something non-obvious is the way
  it is. It does not argue for the design.
- Write few comments. Write a comment only for complex logic or a decision
  that is not clear.
- Use plain words.
- Keep each thought in one complete sentence rather than breaking it into
  short sentences or fragments.
- Do not glue separate thoughts into one sentence with commas, colons or
  semicolons.
- Leave out asides and clauses that the reader does not need.
- Do not repeat what the code says. Leave out history and figures from a
  single run.
- A `// SAFETY:` comment gives only the reason that the block is sound.
- Wrap code, comments and Markdown at 80 columns.

## The gate

Run this before you report work as done. Everything in it must pass before a
change lands. Report each failure with its output and name any step you
skipped.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
TRUENAS_MDB_REQUIRE_PYTHON=1 TRUENAS_PAM_REQUIRE_MODULES=1 \
    TRUENAS_NSS_REQUIRE_CC=1 TRUENAS_NSS_REQUIRE_SYSTEM=1 \
    TRUENAS_NSS_REQUIRE_NAMESPACE=1 \
    TRUENAS_KTLS_REQUIRE_SYSTEM=1 \
    TRUENAS_CHRONY_REQUIRE_CHRONYD=1 TRUENAS_CHRONY_REQUIRE_ROOT=1 \
    TRUENAS_THREAD_REQUIRE_ROOT=1 \
    cargo test --workspace
cargo test -p truenas_xdr --no-default-features --features serde
cargo test -p truenas_xdr --no-default-features
cargo doc --workspace --no-deps          # must be warning-free
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="valgrind --error-exitcode=99 \
    --leak-check=full --errors-for-leak-kinds=definite \
    --keep-debuginfo=yes --quiet \
    --suppressions=$PWD/valgrind.supp \
    --trace-children=yes \
    --trace-children-skip=*/cc,*/python3*" \
    TRUENAS_MDB_REQUIRE_PYTHON=1 TRUENAS_PAM_REQUIRE_MODULES=1 \
    TRUENAS_NSS_REQUIRE_CC=1 TRUENAS_NSS_REQUIRE_SYSTEM=1 \
    TRUENAS_NSS_REQUIRE_NAMESPACE=1 \
    TRUENAS_KTLS_REQUIRE_SYSTEM=1 \
    TRUENAS_THREAD_REQUIRE_ROOT=1 \
    cargo test --workspace --exclude truenas_chrony
```

- Building needs `liblmdb-dev`, `libpam0g-dev` and `libssl-dev`.
- The interop suite needs `python3-lmdb`, and the PAM suites need
  `libpam-modules`.
- The NSS fixture suites need a C compiler (`cc`).
- The chrony suite needs `chrony` 4.6.1 or later built with NTS, `openssl`
  and `libfaketime`. Its packaged scenario needs root and the package's
  `_chrony` user.
- The memcheck run needs `valgrind`.
- The kTLS cases need OpenSSL 3.2 or later and the kernel's `tls` module
  loaded. The kernel loads it on demand only for a caller with
  `CAP_NET_ADMIN`.
- CI runs every step.
