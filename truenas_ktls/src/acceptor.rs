// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! [`Acceptor`]: context construction and the accept path.
#![allow(unsafe_code)]

use crate::error::{Error, Result};
use crate::handshake::{
    SSL_OP_ENABLE_KTLS, Side, TlsVersion, confirm_blocking, confirm_engaged,
    run, setup, stack_text,
};
use openssl::ssl::{
    NameType, Ssl, SslAcceptor, SslFiletype, SslMethod, SslOptions,
    SslSessionCacheMode,
};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::path::Path;
use std::{fmt, io};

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
        run(&mut ssl, raw, Side::Accept)?;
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
