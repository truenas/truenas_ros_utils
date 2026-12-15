// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! [`Acceptor`]: context construction, the accept path, and the
//! engagement check.
//!
//! # Safety
//!
//! - The handshake runs over a socket BIO created with `BIO_NOCLOSE`, so
//!   the BIO never owns or closes the caller's descriptor. Freeing the
//!   `SSL` frees the BIO; the kernel's TLS state stays on the socket.
//! - Raw libssl calls are made on pointers obtained from live safe
//!   wrappers, under the signatures `openssl-sys` declares.
#![allow(unsafe_code)]

use crate::error::{Error, Result};
use foreign_types::ForeignType;
use openssl::error::ErrorStack;
use openssl::ssl::{
    NameType, Ssl, SslAcceptor, SslFiletype, SslMethod, SslOptions,
    SslSessionCacheMode, SslVersion,
};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::raw::c_int;
use std::path::Path;
use std::{fmt, io};

/// `BIO_new_socket` close flag: the BIO does not own or close the fd.
const BIO_NOCLOSE: c_int = 0;

/// `SSL_OP_ENABLE_KTLS` = `SSL_OP_BIT(3)`; the `openssl` crate names no
/// constant for it.
const SSL_OP_ENABLE_KTLS: u64 = 1 << 3;

/// `SSL_R_UNEXPECTED_EOF_WHILE_READING` from `<openssl/sslerr.h>`;
/// `openssl-sys` exports no SSL reason codes.
const SSL_R_UNEXPECTED_EOF: c_int = 294;

/// `SSL_R_UNSUPPORTED_PROTOCOL` from `<openssl/sslerr.h>`: the peer
/// offered versions, none of them enabled.
const SSL_R_UNSUPPORTED_PROTOCOL: c_int = 258;

/// `SSL_R_VERSION_TOO_LOW` from `<openssl/sslerr.h>`: the peer offered
/// only versions below every one the library implements.
const SSL_R_VERSION_TOO_LOW: c_int = 396;

/// The lowest protocol version an [`Acceptor`] negotiates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsVersion {
    /// TLS 1.2, the default.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl From<TlsVersion> for SslVersion {
    fn from(version: TlsVersion) -> SslVersion {
        match version {
            TlsVersion::Tls12 => SslVersion::TLS1_2,
            TlsVersion::Tls13 => SslVersion::TLS1_3,
        }
    }
}

/// A TLS server context that accepts connections onto kernel TLS.
///
/// Cloning shares the underlying context by reference count, and an
/// accept in flight keeps its context alive on its own: certificate
/// rotation is building a new acceptor and swapping which one the
/// caller uses, with nothing torn mid-handshake.
#[derive(Clone)]
pub struct Acceptor {
    inner: SslAcceptor,
    rx_no_pad: bool,
    min_version: TlsVersion,
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acceptor").finish_non_exhaustive()
    }
}

/// What an accepted handshake negotiated. Data only: by the time this
/// exists, no userspace object stands between the socket and its consumer.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Handshake {
    /// The negotiated protocol version, e.g. `"TLSv1.3"`.
    pub version: String,
    /// Whether `TLS_RX_EXPECT_NO_PAD` was installed: receive-side
    /// decryption may land directly in the reader's buffers. `false` on
    /// TLS 1.2 - which needs no request to be zero-copy capable - and
    /// when the acceptor declined it
    /// ([`without_rx_no_pad`](Acceptor::without_rx_no_pad)).
    pub rx_no_pad: bool,
    /// The negotiated cipher suite's name.
    pub cipher: String,
    /// The server name the client sent, when it sent one.
    pub server_name: Option<String>,
}

impl Acceptor {
    /// Build an acceptor from a PEM certificate chain and private key.
    ///
    /// The context asks libssl to install kernel TLS when a handshake
    /// completes; [`accept`](Acceptor::accept) verifies per connection
    /// that it did. The key must match the certificate, checked at
    /// construction. Resumption is refused on every path the negotiated
    /// version can offer, so nothing retains the session state it would
    /// need.
    pub fn from_pem_files(
        cert_chain: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<Acceptor> {
        let mut builder =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
                .map_err(setup)?;
        builder
            .set_certificate_chain_file(cert_chain.as_ref())
            .map_err(setup)?;
        builder
            .set_private_key_file(key.as_ref(), SslFiletype::PEM)
            .map_err(setup)?;
        builder.check_private_key().map_err(setup)?;
        // One call per resumption path: `num_tickets` covers the TLS 1.3
        // ticket, `NO_TICKET` the TLS 1.2 stateless one, and the cache mode
        // the TLS 1.2 session ID.
        builder.set_num_tickets(0).map_err(setup)?;
        builder.set_session_cache_mode(SslSessionCacheMode::OFF);
        builder.set_options(
            SslOptions::NO_TICKET
                | SslOptions::from_bits_retain(SSL_OP_ENABLE_KTLS),
        );
        Ok(Acceptor {
            inner: builder.build(),
            rx_no_pad: true,
            min_version: TlsVersion::Tls12,
        })
    }

    /// Refuse a peer that cannot negotiate `version` or a later one.
    ///
    /// The floor holds for every handshake this acceptor runs, and its
    /// clones run. A peer that offers nothing at or above it is refused
    /// with a `protocol_version` alert, as [`Error::Version`]. The
    /// default is [`TlsVersion::Tls12`].
    #[must_use]
    pub fn with_min_version(mut self, version: TlsVersion) -> Acceptor {
        self.min_version = version;
        self
    }

    /// Accept without requesting opportunistic zero-copy receive.
    ///
    /// By default a TLS 1.3 connection gets `TLS_RX_EXPECT_NO_PAD` set
    /// after engagement, which lets the kernel decrypt records straight
    /// into the caller's buffers when they carry no padding
    /// (`tls_update_rx_zc_capable`, `net/tls/tls_sw.c`). The setting is
    /// opportunistic - a padded record decrypts through the ordinary
    /// path and is counted, never corrupted - so declining it is only
    /// for a deployment that expects padding peers and wants the
    /// per-record fallback accounting off its counters.
    #[must_use]
    pub fn without_rx_no_pad(mut self) -> Acceptor {
        self.rx_no_pad = false;
        self
    }

    /// Run the server handshake on a connected socket and hand the
    /// connection to the kernel.
    ///
    /// Blocks until the handshake settles; the caller bounds the wait
    /// with `SO_RCVTIMEO`/`SO_SNDTIMEO` on the socket, and an elapsed
    /// timeout surfaces as [`Error::Stalled`]. The socket must be
    /// blocking — a descriptor with `O_NONBLOCK` set is refused as
    /// [`Error::NonBlocking`] before the handshake starts. On success
    /// the kernel encrypts and decrypts the socket from here on — plain
    /// reads and writes on the descriptor carry the connection — and
    /// nothing of this call remains to release. The connection is
    /// refused with [`Error::NotEngaged`] unless the kernel holds crypto
    /// state in both directions.
    ///
    /// One handshake per connection. TLS control records after the
    /// handshake — the close alert included — are the caller's, sent
    /// through the kernel's own record interface.
    pub fn accept(&self, fd: BorrowedFd<'_>) -> Result<Handshake> {
        let raw = fd.as_raw_fd();
        confirm_blocking(raw)?;
        let mut ssl = Ssl::new(self.inner.context())
            .map_err(|err| Error::Handshake(stack_text(&err)))?;
        ssl.set_min_proto_version(Some(self.min_version.into()))
            .map_err(|err| Error::Handshake(stack_text(&err)))?;
        // SAFETY: `raw` is a live descriptor for the borrow's duration,
        // and BIO_NOCLOSE keeps the BIO from ever closing it. `SSL_set_bio`
        // hands the BIO's one reference to the SSL, which frees it.
        let rc = unsafe {
            let bio = openssl_sys::BIO_new_socket(raw, BIO_NOCLOSE);
            if bio.is_null() {
                return Err(Error::Handshake(drain_stack()));
            }
            openssl_sys::SSL_set_bio(ssl.as_ptr(), bio, bio);
            // `SSL_get_error` requires this thread's error queue to be
            // empty when the I/O call is made.
            openssl_sys::ERR_clear_error();
            openssl_sys::SSL_accept(ssl.as_ptr())
        };
        // errno first: it belongs to the call just made, and the
        // classification below must not read one a later call replaced.
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rc <= 0 {
            // SAFETY: a live SSL and the return value of its own accept.
            let code = unsafe { openssl_sys::SSL_get_error(ssl.as_ptr(), rc) };
            // Taken after `SSL_get_error`, which peeks the queue, and on
            // every failure path, so no entry outlives its
            // classification.
            let stack = ErrorStack::get();
            return Err(classify(code, errno, &stack));
        }
        confirm_engaged(raw)?;
        let version = ssl.version_str().to_owned();
        // TLS 1.3 only: the kernel refuses the option on any other
        // version (`do_tls_setsockopt_no_pad`, `net/tls/tls_main.c`),
        // and 1.2 needs no request - it is zero-copy capable as
        // negotiated (`tls_update_rx_zc_capable`, `net/tls/tls_sw.c`).
        // After `confirm_engaged`, so the RX state the option requires
        // is a fact, not a request.
        let rx_no_pad = self.rx_no_pad && version == "TLSv1.3";
        if rx_no_pad {
            install_rx_no_pad(raw)?;
        }
        Ok(Handshake {
            version,
            cipher: ssl
                .current_cipher()
                .map(|cipher| cipher.name().to_owned())
                .unwrap_or_default(),
            server_name: ssl.servername(NameType::HOST_NAME).map(str::to_owned),
            rx_no_pad,
        })
    }
}

/// A context-construction failure, with the error-stack text.
fn setup(err: ErrorStack) -> Error {
    Error::Setup(stack_text(&err))
}

/// The text of an already-drained error stack.
fn stack_text(err: &ErrorStack) -> Box<str> {
    let text = err.to_string();
    if text.is_empty() {
        Box::from("libssl reported no detail")
    } else {
        text.into_boxed_str()
    }
}

/// Drain this thread's libssl error queue into text.
fn drain_stack() -> Box<str> {
    stack_text(&ErrorStack::get())
}

/// Refuse a non-blocking socket. The handshake is blocking I/O bounded
/// by the socket's timeouts; on a non-blocking descriptor every wait
/// would surface as [`Error::Stalled`] with a healthy peer.
fn confirm_blocking(fd: RawFd) -> Result<()> {
    // SAFETY: `F_GETFL` reads the descriptor's flags and takes no
    // pointer.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(Error::Io {
            op: "fcntl",
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(0),
        });
    }
    if flags & libc::O_NONBLOCK != 0 {
        return Err(Error::NonBlocking);
    }
    Ok(())
}

/// Classify a failed `SSL_accept` from its `SSL_get_error` code, the
/// errno captured at the call, and the error queue drained after it.
fn classify(code: c_int, errno: i32, stack: &ErrorStack) -> Error {
    match code {
        // On a blocking socket, want-read/want-write only ever means the
        // socket timeout elapsed mid-wait.
        openssl_sys::SSL_ERROR_WANT_READ
        | openssl_sys::SSL_ERROR_WANT_WRITE => Error::Stalled,
        openssl_sys::SSL_ERROR_ZERO_RETURN => Error::Disconnected,
        openssl_sys::SSL_ERROR_SYSCALL => match errno {
            // EOF arrives with no errno; a reset or a broken pipe is
            // also the peer vanishing.
            0 | libc::ECONNRESET | libc::EPIPE => Error::Disconnected,
            errno => Error::Io {
                op: "SSL_accept",
                errno,
            },
        },
        _ => {
            // libssl reports a peer that vanished mid-handshake as an
            // SSL-level error, not a syscall EOF, and a peer below the
            // floor by the reason it sent `protocol_version` for; the
            // reason code is the stable name of each.
            let reason = |wanted: &[c_int]| {
                stack
                    .errors()
                    .iter()
                    .any(|err| wanted.contains(&err.reason_code()))
            };
            if reason(&[SSL_R_UNEXPECTED_EOF]) {
                Error::Disconnected
            } else if reason(&[
                SSL_R_UNSUPPORTED_PROTOCOL,
                SSL_R_VERSION_TOO_LOW,
            ]) {
                Error::Version
            } else {
                Error::Handshake(stack_text(stack))
            }
        }
    }
}

/// Request opportunistic zero-copy receive, and read the setting back:
/// the option alone is a request, the readback is the fact. Runs only
/// on a TLS 1.3 socket whose RX state is already confirmed, which
/// excludes every refusal the kernel documents for the option, so a
/// failure here is drift worth surfacing rather than absorbing.
fn install_rx_no_pad(fd: RawFd) -> Result<()> {
    let val: u32 = 1;
    // SAFETY: `setsockopt` reads exactly `optlen` bytes from `val`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TLS,
            libc::TLS_RX_EXPECT_NO_PAD,
            (&raw const val).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(Error::Io {
            op: "setsockopt(TLS_RX_EXPECT_NO_PAD)",
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(0),
        });
    }
    let mut back: u32 = 0;
    let mut len = size_of::<u32>() as libc::socklen_t;
    // SAFETY: `getsockopt` writes at most `len` bytes into `back`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_TLS,
            libc::TLS_RX_EXPECT_NO_PAD,
            (&raw mut back).cast(),
            &mut len,
        )
    };
    if rc != 0 || back != 1 {
        return Err(Error::Io {
            op: "getsockopt(TLS_RX_EXPECT_NO_PAD)",
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(0),
        });
    }
    Ok(())
}

/// Refuse unless the kernel holds TLS crypto state for both directions
/// on `fd`. The option alone is a request; this readback is the fact.
fn confirm_engaged(fd: RawFd) -> Result<()> {
    for (option, direction) in [(libc::TLS_TX, "TX"), (libc::TLS_RX, "RX")] {
        // The fixed header of the kernel's crypto-info record: version
        // and cipher, enough to prove state is installed.
        let mut info = [0u8; 4];
        let mut len = info.len() as libc::socklen_t;
        // SAFETY: `getsockopt` writes at most `len` bytes into `info`
        // and updates `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_TLS,
                option,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(Error::NotEngaged {
                direction,
                errno: io::Error::last_os_error().raw_os_error().unwrap_or(0),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// The engagement check must refuse a socket the kernel holds no TLS
    /// state for, naming the transmit direction it checks first. This is
    /// the fail-closed core: without it, a handshake whose kTLS request
    /// was silently ignored would hand over a socket that transmits
    /// plaintext.
    #[test]
    fn a_plain_socket_is_not_engaged() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (server, _) = listener.accept().unwrap();
        drop(client);

        match confirm_engaged(server.as_raw_fd()) {
            Err(Error::NotEngaged { direction, errno }) => {
                assert_eq!(direction, "TX");
                assert_ne!(errno, 0);
            }
            other => panic!("expected NotEngaged, got {other:?}"),
        }
    }

    /// A socket with `O_NONBLOCK` set must be refused up front. Without
    /// the guard, every handshake on one would surface as a misleading
    /// [`Error::Stalled`].
    #[test]
    fn a_non_blocking_socket_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap());
        let (server, _) = listener.accept().unwrap();

        assert_eq!(confirm_blocking(server.as_raw_fd()), Ok(()));
        server.set_nonblocking(true).unwrap();
        assert_eq!(
            confirm_blocking(server.as_raw_fd()),
            Err(Error::NonBlocking)
        );
        server.set_nonblocking(false).unwrap();
        assert_eq!(confirm_blocking(server.as_raw_fd()), Ok(()));
    }

    /// The classification contract, written out: each `SSL_get_error`
    /// code lands on the error a consumer routes on.
    #[test]
    fn classification_matches_the_contract() {
        let empty = ErrorStack::get();
        assert_eq!(
            classify(openssl_sys::SSL_ERROR_WANT_READ, 0, &empty),
            Error::Stalled
        );
        assert_eq!(
            classify(openssl_sys::SSL_ERROR_WANT_WRITE, 0, &empty),
            Error::Stalled
        );
        assert_eq!(
            classify(openssl_sys::SSL_ERROR_ZERO_RETURN, 0, &empty),
            Error::Disconnected
        );
        assert_eq!(
            classify(openssl_sys::SSL_ERROR_SYSCALL, 0, &empty),
            Error::Disconnected
        );
        assert_eq!(
            classify(openssl_sys::SSL_ERROR_SYSCALL, libc::ECONNRESET, &empty),
            Error::Disconnected
        );
        assert_eq!(
            classify(openssl_sys::SSL_ERROR_SYSCALL, libc::EPIPE, &empty),
            Error::Disconnected
        );
        assert_eq!(
            classify(openssl_sys::SSL_ERROR_SYSCALL, libc::ENETDOWN, &empty),
            Error::Io {
                op: "SSL_accept",
                errno: libc::ENETDOWN,
            }
        );
        assert!(matches!(
            classify(openssl_sys::SSL_ERROR_SSL, 0, &empty),
            Error::Handshake(_)
        ));
    }
}
