// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Kernel TLS for accepted and connected sockets.
//!
//! Nothing here implements TLS: the handshake belongs to the system
//! libssl. This crate drives that handshake over a caller's connected
//! socket with kernel TLS enabled, verifies that the kernel installed
//! crypto state in both directions, and refuses the connection when it
//! did not. After [`Acceptor::accept`] or [`Connector::connect`]
//! returns, plain reads and writes on the socket are encrypted and
//! decrypted by the kernel, and no userspace object stands between the
//! socket and its consumer.
//!
//! ```no_run
//! use std::net::TcpListener;
//! use std::os::fd::AsFd;
//! use truenas_ktls::Acceptor;
//!
//! let acceptor = Acceptor::from_pem_files("cert.pem", "key.pem")?;
//! let listener = TcpListener::bind("0.0.0.0:443")?;
//! let (conn, _) = listener.accept()?;
//! let handshake = acceptor.accept(conn.as_fd())?;
//! // The kernel now carries the connection: this write is encrypted.
//! # use std::io::Write;
//! # let mut conn = conn;
//! conn.write_all(b"hello")?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Connecting
//!
//! [`Connector`] runs the client's side. It trusts the system's
//! certificate authorities, or only those in the file that
//! [`ConnectorBuilder::ca_file`] names, and the server's certificate must
//! carry the name connected to. [`ConnectorBuilder::accept_any_certificate`]
//! turns both checks off. [`ConnectorBuilder::client_certificate`]
//! presents a certificate to a server that asks for one. The connector
//! offers only cipher suites that the kernel carries.
//! [`Connected::server_end_point`] is the channel binding of RFC 5929 for
//! a SASL or GSS-API layer above.
//!
//! ```no_run
//! use std::net::TcpStream;
//! use std::os::fd::AsFd;
//! use truenas_ktls::Connector;
//!
//! let connector = Connector::builder()?.build();
//! let conn = TcpStream::connect("ldap.example.com:636")?;
//! let connected = connector.connect(conn.as_fd(), "ldap.example.com")?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # The socket is the caller's
//!
//! [`Acceptor::accept`] and [`Connector::connect`] borrow the descriptor
//! and close nothing. Each blocks until the handshake settles, so the caller runs it off any
//! event loop and bounds it with the socket's own timeouts — an elapsed
//! `SO_RCVTIMEO` surfaces as [`Error::Stalled`]. The socket must be
//! blocking; one with `O_NONBLOCK` set is refused as
//! [`Error::NonBlocking`] before the handshake starts. One handshake
//! per connection.
//!
//! # Zero-copy receive
//!
//! On TLS 1.3 the accept also sets `TLS_RX_EXPECT_NO_PAD`, letting the
//! kernel decrypt records directly into the reader's buffers when they
//! carry no padding; a padded record decrypts through the ordinary path
//! and is counted, never corrupted. TLS 1.2 needs no request and gets
//! none. [`Handshake::rx_no_pad`] reports what was installed, and
//! [`Acceptor::without_rx_no_pad`] declines it.
//!
//! # Protocol versions
//!
//! An acceptor and a connector negotiate TLS 1.2 and TLS 1.3.
//! [`Acceptor::with_min_version`] and [`Connector::with_min_version`]
//! raise the floor to TLS 1.3. A peer that offers nothing at or above the
//! floor is refused and reported as [`Error::Version`].
//!
//! # Rotation
//!
//! [`Acceptor`] is `Clone + Send + Sync` over a reference-counted
//! context. Rotating certificates is building a new acceptor and
//! swapping which one the caller hands connections to; a handshake in
//! flight holds its own reference, so nothing tears. The floor belongs
//! to the acceptor, so a rotated-in acceptor takes its own.
//!
//! # Requirements
//!
//! Building needs `libssl-dev`. Engaging a connection needs a kernel
//! with the `tls` upper-layer protocol and a libssl built with kTLS
//! support, 3.2 or later for TLS 1.3. The kernel loads the `tls` module
//! on demand only for a caller with `CAP_NET_ADMIN`. Where engagement
//! fails the handshake completes and the connection is refused as
//! [`Error::NotEngaged`], so plaintext never passes for TLS. Checked
//! against OpenSSL 3.5.

mod acceptor;
mod connector;
mod error;
mod handshake;

pub use acceptor::{Acceptor, Handshake};
pub use connector::{Connected, Connector, ConnectorBuilder};
pub use error::{Error, Result};
pub use handshake::TlsVersion;
