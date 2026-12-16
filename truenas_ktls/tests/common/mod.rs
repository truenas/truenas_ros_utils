// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Fixtures shared by the suites: certificate material generated
//! in-process, the userspace client the crate's accepts are driven
//! against, the userspace server its connects are driven against, and the
//! engagement gate with its skip-or-fail switch.

// Not every case uses every helper.
#![allow(dead_code)]
// `SslRef::set_session` is unsafe; `resumes_tls12` is the only caller.
#![allow(unsafe_code)]

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    HandshakeError, SslAcceptor, SslConnector, SslMethod, SslSessionRef,
    SslStream, SslVerifyMode, SslVersion,
};
use openssl::x509::extension::{
    BasicConstraints, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509NameBuilder};
use std::io::Read;
use std::net::TcpListener;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::thread::JoinHandle;
use std::time::Duration;
use truenas_ktls::{Acceptor, Error};

/// A fresh self-signed certificate and key, written as PEM files named
/// for `cn`, which is also the subject's common name — what a client
/// reads back to tell one acceptor's certificate from another's.
pub fn cert_pair(dir: &Path, cn: &str) -> (PathBuf, PathBuf) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = builder.build();

    let cert_path = dir.join(format!("{cn}.crt.pem"));
    let key_path = dir.join(format!("{cn}.key.pem"));
    std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    (cert_path, key_path)
}

/// A userspace TLS client over `stream`, deliberately not kernel TLS:
/// the peer that proves the crate's side of the wire is real TLS.
/// Verification is off — the certificates are self-signed, and a case
/// asserting about them reads the peer certificate directly.
///
/// A case hands the stream back from its client thread and drops it only
/// after the server's accept has returned. A TLS 1.3 server installs its
/// keys after its last handshake flight, and the kernel attaches TLS only
/// to an established socket.
pub fn connect(stream: TcpStream, sni: Option<&str>) -> SslStream<TcpStream> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();
    let mut config = connector.configure().unwrap();
    config.set_verify_hostname(false);
    if sni.is_none() {
        config.set_use_server_name_indication(false);
    }
    config.connect(sni.unwrap_or("unnamed"), stream).unwrap()
}

/// As [`connect`], capped at TLS 1.2 - the version the zero-copy
/// receive option does not apply to.
pub fn connect_tls12(
    stream: TcpStream,
    sni: Option<&str>,
) -> SslStream<TcpStream> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    builder
        .set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))
        .unwrap();
    let connector = builder.build();
    let mut config = connector.configure().unwrap();
    config.set_verify_hostname(false);
    if sni.is_none() {
        config.set_use_server_name_indication(false);
    }
    config.connect(sni.unwrap_or("unnamed"), stream).unwrap()
}

/// Attempt [`connect_tls12`]'s handshake against a server that is to
/// refuse it, and return the reason codes the client's libssl recorded
/// for the refusal.
pub fn refused_tls12(stream: TcpStream) -> Vec<i32> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    builder
        .set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))
        .unwrap();
    let connector = builder.build();
    let mut config = connector.configure().unwrap();
    config.set_verify_hostname(false);
    config.set_use_server_name_indication(false);
    match config.connect("unnamed", stream) {
        Ok(_) => panic!("the server accepted a peer capped at TLS 1.2"),
        Err(HandshakeError::Failure(mid)) => mid
            .error()
            .ssl_error()
            .map(|stack| {
                stack.errors().iter().map(|e| e.reason_code()).collect()
            })
            .unwrap_or_default(),
        Err(other) => panic!("the client failed before the server: {other}"),
    }
}

/// Connect at TLS 1.2 offering `session`, and report whether the server
/// resumed from it rather than negotiating afresh.
pub fn resumes_tls12(stream: TcpStream, session: &SslSessionRef) -> bool {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    builder
        .set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))
        .unwrap();
    let connector = builder.build();
    let mut config = connector.configure().unwrap();
    config.set_verify_hostname(false);
    config.set_use_server_name_indication(false);
    let mut ssl = config.into_ssl("unnamed").unwrap();
    // SAFETY: `session` came from a connection made through a context
    // built the same way, which is what `SSL_set_session` requires.
    unsafe { ssl.set_session(session) }.unwrap();
    ssl.connect(stream).unwrap().ssl().session_reused()
}

/// The subject common name of the certificate the server presented.
pub fn peer_cn(stream: &SslStream<TcpStream>) -> String {
    let cert = stream.ssl().peer_certificate().unwrap();
    let entry = cert
        .subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .unwrap();
    entry.data().to_string().unwrap()
}

fn system_required() -> bool {
    std::env::var_os("TRUENAS_KTLS_REQUIRE_SYSTEM").is_some_and(|v| v == "1")
}

/// `Some(())` when this host can engage kernel TLS — probed once with a
/// real loopback handshake — or a skip. `TRUENAS_KTLS_REQUIRE_SYSTEM=1`
/// (set by CI where the stack supports it) turns the skip into a
/// failure, so an environment that cannot engage can never read as a
/// pass. Only [`Error::NotEngaged`] skips: it is the one failure that
/// states the environment's answer, and any other means the crate broke.
pub fn engaged() -> Option<()> {
    static PROBE: OnceLock<Result<(), Error>> = OnceLock::new();
    let outcome = PROBE.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = cert_pair(dir.path(), "probe");
        let acceptor = Acceptor::from_pem_files(&cert, &key).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            connect(TcpStream::connect(addr).unwrap(), None)
        });
        let (conn, _) = listener.accept().unwrap();
        let result = {
            use std::os::fd::AsFd;
            acceptor.accept(conn.as_fd()).map(drop)
        };
        client.join().unwrap();
        result
    });
    match outcome {
        Ok(()) => Some(()),
        Err(Error::NotEngaged { .. }) => {
            assert!(
                !system_required(),
                "TRUENAS_KTLS_REQUIRE_SYSTEM=1 but kernel TLS did not \
                 engage: {}",
                outcome.as_ref().unwrap_err()
            );
            None
        }
        Err(other) => panic!("the engagement probe broke: {other}"),
    }
}

/// A certificate authority for the connector's cases: a self-signed
/// certificate marked as one, and the key it signs with.
pub struct Authority {
    /// The authority's certificate.
    pub cert: X509,
    key: PKey<Private>,
}

fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn name_for(cn: &str) -> openssl::x509::X509Name {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    name.build()
}

fn builder_for(cn: &str, key: &PKey<Private>) -> openssl::x509::X509Builder {
    let name = name_for(cn);
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder
}

/// A new certificate authority named `cn`.
pub fn authority(cn: &str) -> Authority {
    let key = ec_key();
    let mut builder = builder_for(cn, &key);
    builder.set_issuer_name(&name_for(cn)).unwrap();
    builder
        .append_extension(
            BasicConstraints::new().critical().ca().build().unwrap(),
        )
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    Authority {
        cert: builder.build(),
        key,
    }
}

/// A certificate that `ca` issues to `cn` under `digest`, naming the DNS
/// names `dns` and the addresses `ips`, and its key.
pub fn issue(
    ca: &Authority,
    cn: &str,
    dns: &[&str],
    ips: &[&str],
    digest: MessageDigest,
) -> (X509, PKey<Private>) {
    let key = ec_key();
    let mut builder = builder_for(cn, &key);
    builder.set_issuer_name(ca.cert.subject_name()).unwrap();
    if !dns.is_empty() || !ips.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for name in dns {
            san.dns(name);
        }
        for ip in ips {
            san.ip(ip);
        }
        let ext = san
            .build(&builder.x509v3_context(Some(&ca.cert), None))
            .unwrap();
        builder.append_extension(ext).unwrap();
    }
    builder.sign(&ca.key, digest).unwrap();
    (builder.build(), key)
}

/// Write `cert`, and `key` when given, as PEM files named for `name`.
pub fn write_pem(
    dir: &Path,
    name: &str,
    cert: &X509,
    key: Option<&PKey<Private>>,
) -> (PathBuf, PathBuf) {
    let cert_path = dir.join(format!("{name}.crt.pem"));
    let key_path = dir.join(format!("{name}.key.pem"));
    std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
    if let Some(key) = key {
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap())
            .unwrap();
    }
    (cert_path, key_path)
}

/// A userspace TLS server context over `cert` and `key`. It takes
/// versions up to `max`, and verifies client certificates against
/// `client_ca` when one is given. It sends no session tickets, which
/// would reach a client's kernel TLS reads as records other than data.
pub fn server_context(
    cert: &X509,
    key: &PKey<Private>,
    max: Option<SslVersion>,
    client_ca: Option<&X509>,
) -> SslAcceptor {
    let mut builder =
        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    builder.set_certificate(cert).unwrap();
    builder.set_private_key(key).unwrap();
    builder.set_max_proto_version(max).unwrap();
    if let Some(ca) = client_ca {
        let mut store = X509StoreBuilder::new().unwrap();
        store.add_cert(ca.clone()).unwrap();
        builder.set_verify_cert_store(store.build()).unwrap();
        builder.set_verify(
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        );
    }
    builder.set_num_tickets(0).unwrap();
    builder.build()
}

/// Serve one TLS connection in userspace from `listener`, run `then` on
/// it, and keep the connection open until the client closes it.
///
/// The handshake's error text is returned in place of `then`'s result
/// when the handshake fails.
pub fn serve<T: Send + 'static>(
    listener: TcpListener,
    ctx: SslAcceptor,
    then: impl FnOnce(&mut SslStream<TcpStream>) -> T + Send + 'static,
) -> JoinHandle<Result<T, String>> {
    std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut tls = ctx.accept(tcp).map_err(|err| err.to_string())?;
        let out = then(&mut tls);
        let mut sink = [0u8; 64];
        while matches!(tls.read(&mut sink), Ok(n) if n > 0) {}
        Ok(out)
    })
}

/// A blocking client socket to `addr` with a read timeout, so a wedged
/// case fails instead of hanging the binary.
pub fn dial(addr: std::net::SocketAddr) -> TcpStream {
    let conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    conn
}
