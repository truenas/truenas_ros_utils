// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! [`Connector`]: context construction and the connect path.

use crate::error::{Error, Result};
use crate::handshake::{
    SSL_OP_ENABLE_KTLS, Side, TlsVersion, confirm_blocking, confirm_engaged,
    run, setup, stack_text,
};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::ssl::{
    SslConnector, SslConnectorBuilder, SslFiletype, SslMethod, SslOptions,
    SslSessionCacheMode, SslVerifyMode,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509Ref, X509VerifyResult};
use std::fmt;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::Path;

/// The TLS 1.2 suites the connector offers, which are the ones the
/// acceptor's profile takes. Each is an AEAD that the kernel carries.
const TLS12_SUITES: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:\
    ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:\
    ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
    ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:\
    DHE-RSA-AES256-GCM-SHA384";

/// A TLS client context that connects sockets onto kernel TLS.
///
/// Cloning shares the underlying context by reference count.
#[derive(Clone)]
pub struct Connector {
    inner: SslConnector,
    verify: bool,
    min_version: TlsVersion,
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connector")
            .field("verify", &self.verify)
            .field("min_version", &self.min_version)
            .finish_non_exhaustive()
    }
}

/// The settings of a [`Connector`] before it is built.
pub struct ConnectorBuilder {
    inner: SslConnectorBuilder,
    verify: bool,
}

impl fmt::Debug for ConnectorBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorBuilder")
            .field("verify", &self.verify)
            .finish_non_exhaustive()
    }
}

/// What a connected handshake negotiated. Data only: by the time this
/// exists, no userspace object stands between the socket and its
/// consumer.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Connected {
    /// The negotiated protocol version, e.g. `"TLSv1.3"`.
    pub version: String,
    /// The negotiated cipher suite's name.
    pub cipher: String,
    /// The `tls-server-end-point` channel binding of RFC 5929 §4.1. It is
    /// the hash of the server's certificate under the hash function that
    /// the certificate's signature uses, with SHA-256 in place of MD5 and
    /// SHA-1. It is `None` when that signature names no single hash
    /// function, as an Ed25519 signature does.
    pub server_end_point: Option<Vec<u8>>,
}

impl Connector {
    /// Start building a connector that trusts the system's certificate
    /// authorities and checks the server's name.
    ///
    /// Resumption is never offered, so nothing retains session state.
    pub fn builder() -> Result<ConnectorBuilder> {
        let mut inner =
            SslConnector::builder(SslMethod::tls_client()).map_err(setup)?;
        inner.set_cipher_list(TLS12_SUITES).map_err(setup)?;
        inner.set_session_cache_mode(SslSessionCacheMode::OFF);
        inner.set_options(
            SslOptions::NO_TICKET
                | SslOptions::from_bits_retain(SSL_OP_ENABLE_KTLS),
        );
        Ok(ConnectorBuilder {
            inner,
            verify: true,
        })
    }

    /// Refuse a server that cannot negotiate `version` or a later one.
    ///
    /// The default is [`TlsVersion::Tls12`]. A server that offers nothing
    /// at or above the floor is refused as [`Error::Version`].
    #[must_use]
    pub fn with_min_version(mut self, version: TlsVersion) -> Connector {
        self.min_version = version;
        self
    }

    /// Run the client handshake on a connected socket and hand the
    /// connection to the kernel.
    ///
    /// `server_name` is the name the socket was connected for. A host name
    /// is sent as the server name indication. Unless the connector accepts
    /// any certificate, the server's certificate must chain to a trusted
    /// authority and carry `server_name`, as a DNS name or as an IP address,
    /// or the connection is refused as [`Error::Certificate`].
    ///
    /// Blocks until the handshake settles. The caller bounds the wait with
    /// `SO_RCVTIMEO` and `SO_SNDTIMEO` on the socket, and an elapsed timeout
    /// is [`Error::Stalled`]. A socket with `O_NONBLOCK` set is refused as
    /// [`Error::NonBlocking`] before the handshake starts. On success the
    /// kernel encrypts and decrypts the socket, and plain reads and writes
    /// on the descriptor carry the connection. The connection is refused as
    /// [`Error::NotEngaged`] unless the kernel holds crypto state in both
    /// directions.
    ///
    /// A TLS 1.3 server may still send records other than application data
    /// once the handshake is over. The caller's reads must expect them.
    pub fn connect(
        &self,
        fd: BorrowedFd<'_>,
        server_name: &str,
    ) -> Result<Connected> {
        let raw = fd.as_raw_fd();
        confirm_blocking(raw)?;
        let mut ssl = self
            .inner
            .configure()
            .and_then(|config| {
                config.verify_hostname(self.verify).into_ssl(server_name)
            })
            .map_err(|err| Error::Handshake(stack_text(&err)))?;
        ssl.set_min_proto_version(Some(self.min_version.into()))
            .map_err(|err| Error::Handshake(stack_text(&err)))?;
        match run(&mut ssl, raw, Side::Connect) {
            Ok(()) => {}
            Err(Error::Handshake(_))
                if self.verify
                    && ssl.verify_result() != X509VerifyResult::OK =>
            {
                let reason = ssl.verify_result().error_string();
                return Err(Error::Certificate(reason.into()));
            }
            Err(err) => return Err(err),
        }
        confirm_engaged(raw)?;
        Ok(Connected {
            version: ssl.version_str().to_owned(),
            cipher: ssl
                .current_cipher()
                .map(|cipher| cipher.name().to_owned())
                .unwrap_or_default(),
            server_end_point: ssl
                .peer_certificate()
                .and_then(|cert| server_end_point(&cert)),
        })
    }
}

impl ConnectorBuilder {
    /// Trust only the certificate authorities in a PEM file, in place of
    /// the system's.
    pub fn ca_file(
        mut self,
        path: impl AsRef<Path>,
    ) -> Result<ConnectorBuilder> {
        let pem = std::fs::read(path.as_ref()).map_err(|err| {
            Error::Setup(
                format!("{}: {err}", path.as_ref().display()).into_boxed_str(),
            )
        })?;
        let certs = X509::stack_from_pem(&pem).map_err(setup)?;
        if certs.is_empty() {
            return Err(Error::Setup(
                format!("{}: no certificate", path.as_ref().display())
                    .into_boxed_str(),
            ));
        }
        let mut store = X509StoreBuilder::new().map_err(setup)?;
        for cert in certs {
            store.add_cert(cert).map_err(setup)?;
        }
        self.inner.set_cert_store(store.build());
        Ok(self)
    }

    /// Present a client certificate from a PEM certificate chain and
    /// private key, for a server that authenticates its clients by one.
    ///
    /// A key that does not match the certificate is refused here.
    pub fn client_certificate(
        mut self,
        cert_chain: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<ConnectorBuilder> {
        self.inner
            .set_certificate_chain_file(cert_chain.as_ref())
            .map_err(setup)?;
        self.inner
            .set_private_key_file(key.as_ref(), SslFiletype::PEM)
            .map_err(setup)?;
        Ok(self)
    }

    /// Accept any server certificate, checking neither its issuer nor its
    /// name.
    #[must_use]
    pub fn accept_any_certificate(mut self) -> ConnectorBuilder {
        self.inner.set_verify(SslVerifyMode::NONE);
        self.verify = false;
        self
    }

    /// Build the connector.
    pub fn build(self) -> Connector {
        Connector {
            inner: self.inner.build(),
            verify: self.verify,
            min_version: TlsVersion::Tls12,
        }
    }
}

/// The `tls-server-end-point` binding of RFC 5929 §4.1 for `cert`.
fn server_end_point(cert: &X509Ref) -> Option<Vec<u8>> {
    let signature = cert.signature_algorithm().object().nid();
    let digest = end_point_digest(signature.signature_algorithms()?.digest)?;
    cert.digest(digest).ok().map(|hash| hash.to_vec())
}

/// The hash function of RFC 5929 §4.1 for a signature's own.
fn end_point_digest(signature_digest: Nid) -> Option<MessageDigest> {
    match signature_digest {
        Nid::MD5 | Nid::SHA1 => Some(MessageDigest::sha256()),
        other => MessageDigest::from_nid(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5929 §4.1 replaces MD5 and SHA-1 with SHA-256 and keeps every
    /// other hash function. Catches a binding hashed with a broken
    /// function, or one that loses SHA-384 to the replacement.
    #[test]
    fn the_end_point_hash_follows_section_4_1() {
        let size = |nid| end_point_digest(nid).map(|md| md.size());
        assert_eq!(size(Nid::MD5), Some(32));
        assert_eq!(size(Nid::SHA1), Some(32));
        assert_eq!(size(Nid::SHA256), Some(32));
        assert_eq!(size(Nid::SHA384), Some(48));
        assert_eq!(size(Nid::SHA512), Some(64));
        assert_eq!(size(Nid::UNDEF), None);
    }
}
