// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! The handshake that both sides run over a socket BIO, its error
//! classification, and the engagement check.
//!
//! # Safety
//!
//! - The handshake runs over a socket BIO created with `BIO_NOCLOSE`, so
//!   the BIO never owns or closes the caller's descriptor. Freeing the
//!   `SSL` frees the BIO, and the kernel's TLS state stays on the socket.
//! - Raw libssl calls are made on pointers obtained from live safe
//!   wrappers, under the signatures `openssl-sys` declares.
#![allow(unsafe_code)]

use crate::error::{Error, Result};
use foreign_types::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl::ssl::{SslRef, SslVersion};
use std::io;
use std::os::fd::RawFd;
use std::os::raw::c_int;

/// `BIO_new_socket` close flag: the BIO does not own or close the fd.
const BIO_NOCLOSE: c_int = 0;

/// `SSL_OP_ENABLE_KTLS` = `SSL_OP_BIT(3)`; the `openssl` crate names no
/// constant for it.
pub(crate) const SSL_OP_ENABLE_KTLS: u64 = 1 << 3;

/// `SSL_R_UNEXPECTED_EOF_WHILE_READING` from `<openssl/sslerr.h>`;
/// `openssl-sys` exports no SSL reason codes.
const SSL_R_UNEXPECTED_EOF: c_int = 294;

/// `SSL_R_UNSUPPORTED_PROTOCOL` from `<openssl/sslerr.h>`: the peer
/// offered versions, none of them enabled.
const SSL_R_UNSUPPORTED_PROTOCOL: c_int = 258;

/// `SSL_R_VERSION_TOO_LOW` from `<openssl/sslerr.h>`: the peer offered
/// only versions below every one the library implements.
const SSL_R_VERSION_TOO_LOW: c_int = 396;

/// `SSL_R_TLSV1_ALERT_PROTOCOL_VERSION` from `<openssl/sslerr.h>`: the
/// peer refused this side's versions with a `protocol_version` alert.
const SSL_R_ALERT_PROTOCOL_VERSION: c_int = 1070;

/// The lowest protocol version an [`Acceptor`](crate::Acceptor) or a
/// [`Connector`](crate::Connector) negotiates.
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

/// Which side of the handshake to run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Side {
    Accept,
    Connect,
}

/// A context-construction failure, with the error-stack text.
pub(crate) fn setup(err: ErrorStack) -> Error {
    Error::Setup(stack_text(&err))
}

/// The text of an already-drained error stack.
pub(crate) fn stack_text(err: &ErrorStack) -> Box<str> {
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

/// Run one side of the handshake over a socket BIO on `fd`.
///
/// `fd` must stay open for the duration of the call.
pub(crate) fn run(ssl: &mut SslRef, fd: RawFd, side: Side) -> Result<()> {
    // SAFETY: `fd` is open for the call, and BIO_NOCLOSE keeps the BIO from
    // ever closing it. `SSL_set_bio` hands the BIO's one reference to the
    // SSL, which frees it.
    let rc = unsafe {
        let bio = openssl_sys::BIO_new_socket(fd, BIO_NOCLOSE);
        if bio.is_null() {
            return Err(Error::Handshake(drain_stack()));
        }
        openssl_sys::SSL_set_bio(ssl.as_ptr(), bio, bio);
        // `SSL_get_error` requires this thread's error queue to be
        // empty when the I/O call is made.
        openssl_sys::ERR_clear_error();
        match side {
            Side::Accept => openssl_sys::SSL_accept(ssl.as_ptr()),
            Side::Connect => openssl_sys::SSL_connect(ssl.as_ptr()),
        }
    };
    // errno first: it belongs to the call just made, and the
    // classification below must not read one a later call replaced.
    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if rc <= 0 {
        // SAFETY: a live SSL and the return value of its own handshake call.
        let code = unsafe { openssl_sys::SSL_get_error(ssl.as_ptr(), rc) };
        // Taken after `SSL_get_error`, which peeks the queue, and on
        // every failure path, so no entry outlives its
        // classification.
        let stack = ErrorStack::get();
        return Err(classify(code, errno, &stack, side));
    }
    Ok(())
}

/// Refuse a non-blocking socket. The handshake is blocking I/O bounded
/// by the socket's timeouts; on a non-blocking descriptor every wait
/// would surface as [`Error::Stalled`] with a healthy peer.
pub(crate) fn confirm_blocking(fd: RawFd) -> Result<()> {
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

/// Classify a failed handshake from its `SSL_get_error` code, the errno
/// captured at the call, and the error queue drained after it.
fn classify(code: c_int, errno: i32, stack: &ErrorStack, side: Side) -> Error {
    let op = match side {
        Side::Accept => "SSL_accept",
        Side::Connect => "SSL_connect",
    };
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
            errno => Error::Io { op, errno },
        },
        _ => {
            // libssl reports a peer that vanished mid-handshake as an
            // SSL-level error, not a syscall EOF, and a version that
            // either side refused by the reason it gave; the reason code
            // is the stable name of each.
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
                SSL_R_ALERT_PROTOCOL_VERSION,
            ]) {
                Error::Version
            } else {
                Error::Handshake(stack_text(stack))
            }
        }
    }
}

/// Refuse unless the kernel holds TLS crypto state for both directions
/// on `fd`. The option alone is a request; this readback is the fact.
pub(crate) fn confirm_engaged(fd: RawFd) -> Result<()> {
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
    use std::os::fd::AsRawFd;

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
    /// code lands on the error a consumer routes on, and a failed system
    /// call names the side's own handshake call.
    #[test]
    fn classification_matches_the_contract() {
        let empty = ErrorStack::get();
        for side in [Side::Accept, Side::Connect] {
            assert_eq!(
                classify(openssl_sys::SSL_ERROR_WANT_READ, 0, &empty, side),
                Error::Stalled
            );
            assert_eq!(
                classify(openssl_sys::SSL_ERROR_WANT_WRITE, 0, &empty, side),
                Error::Stalled
            );
            assert_eq!(
                classify(openssl_sys::SSL_ERROR_ZERO_RETURN, 0, &empty, side),
                Error::Disconnected
            );
            assert_eq!(
                classify(openssl_sys::SSL_ERROR_SYSCALL, 0, &empty, side),
                Error::Disconnected
            );
            assert_eq!(
                classify(
                    openssl_sys::SSL_ERROR_SYSCALL,
                    libc::ECONNRESET,
                    &empty,
                    side
                ),
                Error::Disconnected
            );
            assert_eq!(
                classify(
                    openssl_sys::SSL_ERROR_SYSCALL,
                    libc::EPIPE,
                    &empty,
                    side
                ),
                Error::Disconnected
            );
            assert!(matches!(
                classify(openssl_sys::SSL_ERROR_SSL, 0, &empty, side),
                Error::Handshake(_)
            ));
        }
        assert_eq!(
            classify(
                openssl_sys::SSL_ERROR_SYSCALL,
                libc::ENETDOWN,
                &empty,
                Side::Accept
            ),
            Error::Io {
                op: "SSL_accept",
                errno: libc::ENETDOWN,
            }
        );
        assert_eq!(
            classify(
                openssl_sys::SSL_ERROR_SYSCALL,
                libc::ENETDOWN,
                &empty,
                Side::Connect
            ),
            Error::Io {
                op: "SSL_connect",
                errno: libc::ENETDOWN,
            }
        );
    }
}
