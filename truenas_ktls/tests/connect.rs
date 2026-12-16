// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! The connect path against a userspace TLS server over loopback TCP.
//!
//! The cases that refuse a server, or classify a failure before the
//! handshake ends, run anywhere. The cases that prove the kernel carries
//! the connection go through [`common::engaged`], whose skip
//! `TRUENAS_KTLS_REQUIRE_SYSTEM=1` turns into a failure.

mod common;

use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::ssl::{NameType, SslVersion};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::time::Duration;
use truenas_ktls::{Connector, Error, TlsVersion};

/// The name the servers' certificates carry, beside 127.0.0.1.
const NAME: &str = "server.example";

/// A listener for one connection, and its address.
fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

/// An authority, a server certificate it issues for [`NAME`] and
/// 127.0.0.1 under SHA-256, and the authority's certificate as a PEM file
/// in `dir`.
fn trusted(
    dir: &std::path::Path,
) -> (
    common::Authority,
    openssl::x509::X509,
    openssl::pkey::PKey<openssl::pkey::Private>,
    PathBuf,
) {
    let ca = common::authority("authority");
    let (cert, key) = common::issue(
        &ca,
        NAME,
        &[NAME],
        &["127.0.0.1"],
        MessageDigest::sha256(),
    );
    let (ca_file, _) = common::write_pem(dir, "authority", &ca.cert, None);
    (ca, cert, key, ca_file)
}

/// Construction must refuse a CA file that is missing or holds no
/// certificate, and a client key that does not match its certificate.
/// Each would otherwise fail every connection one at a time, and an empty
/// CA file would trust nothing without saying so.
#[test]
fn setup_refuses_bad_material() {
    let dir = tempfile::tempdir().unwrap();

    let missing = dir.path().join("absent.pem");
    let err = Connector::builder().unwrap().ca_file(&missing).unwrap_err();
    assert!(matches!(err, Error::Setup(_)), "got {err:?}");

    let garbage = dir.path().join("garbage.pem");
    std::fs::write(&garbage, b"not a certificate").unwrap();
    let err = Connector::builder().unwrap().ca_file(&garbage).unwrap_err();
    assert!(matches!(err, Error::Setup(_)), "got {err:?}");

    let ca = common::authority("authority");
    let (alpha, alpha_key) =
        common::issue(&ca, "alpha", &[], &[], MessageDigest::sha256());
    let (beta, beta_key) =
        common::issue(&ca, "beta", &[], &[], MessageDigest::sha256());
    let (alpha_cert, _) =
        common::write_pem(dir.path(), "alpha", &alpha, Some(&alpha_key));
    let (_, beta_key) =
        common::write_pem(dir.path(), "beta", &beta, Some(&beta_key));
    let err = Connector::builder()
        .unwrap()
        .client_certificate(&alpha_cert, &beta_key)
        .unwrap_err();
    assert!(matches!(err, Error::Setup(_)), "got {err:?}");
}

/// The failures that settle before a certificate is seen, each classified
/// as the error a consumer routes on: a server that does not speak TLS, a
/// server that closes the connection, and a server that goes silent
/// against the socket's own timeout. None of these needs kernel TLS.
#[test]
fn pre_handshake_failures_classify() {
    let connector = Connector::builder()
        .unwrap()
        .accept_any_certificate()
        .build();
    let (listener, addr) = listen();

    // Not TLS at all.
    let talker = std::thread::spawn({
        let listener = listener.try_clone().unwrap();
        move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut record = [0u8; 5];
            conn.read_exact(&mut record).unwrap();
            conn.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").unwrap();
            // Hold the socket open until the client has classified, so the
            // client reads the reply rather than an EOF.
            let mut sink = Vec::new();
            let _ = conn.read_to_end(&mut sink);
        }
    });
    let conn = common::dial(addr);
    let err = connector.connect(conn.as_fd(), NAME).unwrap_err();
    assert!(matches!(err, Error::Handshake(_)), "got {err:?}");
    drop(conn);
    talker.join().unwrap();

    // Accepts, then closes before saying anything.
    let conn = common::dial(addr);
    drop(listener.accept().unwrap());
    let err = connector.connect(conn.as_fd(), NAME).unwrap_err();
    assert_eq!(err, Error::Disconnected);

    // Accepts and goes silent. The socket's timeout bounds the wait.
    let conn = common::dial(addr);
    let (held, _) = listener.accept().unwrap();
    conn.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let err = connector.connect(conn.as_fd(), NAME).unwrap_err();
    assert_eq!(err, Error::Stalled);
    drop(held);

    // A socket the caller left non-blocking is refused before the
    // handshake, not surfaced as a stall.
    let conn = common::dial(addr);
    let (_held, _) = listener.accept().unwrap();
    conn.set_nonblocking(true).unwrap();
    let err = connector.connect(conn.as_fd(), NAME).unwrap_err();
    assert_eq!(err, Error::NonBlocking);
}

/// By default only the system's authorities are trusted. A server whose
/// certificate a private authority issued is refused as
/// [`Error::Certificate`], apart from a handshake that broke.
#[test]
fn a_server_no_trusted_authority_issued_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_ca, cert, key, _) = trusted(dir.path());
    let (listener, addr) = listen();
    let server = common::serve(
        listener,
        common::server_context(&cert, &key, None, None),
        |_| (),
    );

    let conn = common::dial(addr);
    let connector = Connector::builder().unwrap().build();
    let err = connector.connect(conn.as_fd(), NAME).unwrap_err();
    assert!(matches!(err, Error::Certificate(_)), "got {err:?}");
    drop(conn);
    assert!(server.join().unwrap().is_err(), "the server finished");
}

/// A certificate from a trusted authority must still carry the name the
/// socket was connected for, a host name or an address. Catches a check
/// of the issuer alone, which any certificate the authority issued would
/// pass for any server.
#[test]
fn a_name_the_certificate_does_not_carry_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_ca, cert, key, ca_file) = trusted(dir.path());
    let connector = Connector::builder()
        .unwrap()
        .ca_file(&ca_file)
        .unwrap()
        .build();

    for wrong in ["other.example", "127.0.0.2"] {
        let (listener, addr) = listen();
        let server = common::serve(
            listener,
            common::server_context(&cert, &key, None, None),
            |_| (),
        );
        let conn = common::dial(addr);
        let err = connector.connect(conn.as_fd(), wrong).unwrap_err();
        assert!(matches!(err, Error::Certificate(_)), "{wrong}: got {err:?}");
        drop(conn);
        assert!(
            server.join().unwrap().is_err(),
            "{wrong}: the server finished"
        );
    }
}

/// After a connect to a server the CA file vouches for, plain writes on
/// the descriptor reach the userspace server as TLS it can decrypt, and
/// its TLS arrives as plain reads, so the kernel holds both directions.
/// A host name goes out as the server name indication, and an address
/// verifies as well and goes out as none.
#[test]
fn a_verified_server_is_carried_by_kernel_crypto() {
    let Some(()) = common::engaged() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (_ca, cert, key, ca_file) = trusted(dir.path());
    let connector = Connector::builder()
        .unwrap()
        .ca_file(&ca_file)
        .unwrap()
        .build();

    let (listener, addr) = listen();
    let server = common::serve(
        listener,
        common::server_context(&cert, &key, None, None),
        |tls| {
            let mut heard = [0u8; 15];
            tls.read_exact(&mut heard).unwrap();
            tls.write_all(b"from the server").unwrap();
            let sni =
                tls.ssl().servername(NameType::HOST_NAME).map(str::to_owned);
            (heard, sni)
        },
    );
    let mut conn = common::dial(addr);
    let connected = connector.connect(conn.as_fd(), NAME).unwrap();
    assert_eq!(connected.version, "TLSv1.3");
    assert!(!connected.cipher.is_empty());
    conn.write_all(b"from the client").unwrap();
    let mut heard = [0u8; 15];
    conn.read_exact(&mut heard).unwrap();
    assert_eq!(&heard, b"from the server");
    drop(conn);
    let (heard, sni) = server.join().unwrap().unwrap();
    assert_eq!(&heard, b"from the client");
    assert_eq!(sni.as_deref(), Some(NAME));

    let (listener, addr) = listen();
    let server = common::serve(
        listener,
        common::server_context(&cert, &key, None, None),
        |tls| tls.ssl().servername(NameType::HOST_NAME).map(str::to_owned),
    );
    let conn = common::dial(addr);
    connector.connect(conn.as_fd(), "127.0.0.1").unwrap();
    drop(conn);
    assert_eq!(server.join().unwrap().unwrap(), None);
}

/// Accepting any certificate drops both checks: a server whose
/// certificate no trusted authority issued, presented under a name it
/// does not carry, is connected to.
#[test]
fn any_certificate_is_accepted_when_asked() {
    let Some(()) = common::engaged() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (_ca, cert, key, _) = trusted(dir.path());
    let connector = Connector::builder()
        .unwrap()
        .accept_any_certificate()
        .build();

    let (listener, addr) = listen();
    let server = common::serve(
        listener,
        common::server_context(&cert, &key, None, None),
        |_| (),
    );
    let conn = common::dial(addr);
    connector
        .connect(conn.as_fd(), "unrelated.example")
        .unwrap();
    drop(conn);
    server.join().unwrap().unwrap();
}

/// A TLS 1.2 server engages too, and carries data both ways. The default
/// floor admits it.
#[test]
fn a_tls12_server_is_carried_by_kernel_crypto() {
    let Some(()) = common::engaged() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (_ca, cert, key, ca_file) = trusted(dir.path());
    let connector = Connector::builder()
        .unwrap()
        .ca_file(&ca_file)
        .unwrap()
        .build();

    let (listener, addr) = listen();
    let server = common::serve(
        listener,
        common::server_context(&cert, &key, Some(SslVersion::TLS1_2), None),
        |tls| {
            let mut heard = [0u8; 15];
            tls.read_exact(&mut heard).unwrap();
            tls.write_all(b"from the server").unwrap();
            heard
        },
    );
    let mut conn = common::dial(addr);
    let connected = connector.connect(conn.as_fd(), NAME).unwrap();
    assert_eq!(connected.version, "TLSv1.2");
    conn.write_all(b"from the client").unwrap();
    let mut heard = [0u8; 15];
    conn.read_exact(&mut heard).unwrap();
    assert_eq!(&heard, b"from the server");
    drop(conn);
    assert_eq!(&server.join().unwrap().unwrap(), b"from the client");
}

/// A TLS 1.3 floor refuses a server that offers nothing above TLS 1.2,
/// as [`Error::Version`] rather than a handshake that broke. Catches a
/// floor that is never set on the connection.
#[test]
fn the_floor_refuses_an_older_server() {
    let dir = tempfile::tempdir().unwrap();
    let (_ca, cert, key, ca_file) = trusted(dir.path());
    let connector = Connector::builder()
        .unwrap()
        .ca_file(&ca_file)
        .unwrap()
        .build()
        .with_min_version(TlsVersion::Tls13);

    let (listener, addr) = listen();
    let server = common::serve(
        listener,
        common::server_context(&cert, &key, Some(SslVersion::TLS1_2), None),
        |_| (),
    );
    let conn = common::dial(addr);
    let err = connector.connect(conn.as_fd(), NAME).unwrap_err();
    assert_eq!(err, Error::Version);
    drop(conn);
    assert!(server.join().unwrap().is_err(), "the server finished");
}

/// RFC 5929 §4.1: the `tls-server-end-point` binding is the hash of the
/// server's certificate under the hash function its signature uses. A
/// certificate signed with SHA-256 gives its SHA-256 and one signed with
/// SHA-384 its SHA-384, computed here from the certificate's DER.
#[test]
fn the_server_end_point_is_the_certificate_hash() {
    let Some(()) = common::engaged() else { return };
    let ca = common::authority("authority");
    let connector = Connector::builder()
        .unwrap()
        .accept_any_certificate()
        .build();
    let cases = [
        (MessageDigest::sha256(), Nid::ECDSA_WITH_SHA256),
        (MessageDigest::sha384(), Nid::ECDSA_WITH_SHA384),
    ];
    for (digest, signature) in cases {
        let (cert, key) = common::issue(&ca, NAME, &[NAME], &[], digest);
        assert_eq!(cert.signature_algorithm().object().nid(), signature);
        let (listener, addr) = listen();
        let server = common::serve(
            listener,
            common::server_context(&cert, &key, None, None),
            |_| (),
        );
        let conn = common::dial(addr);
        let connected = connector.connect(conn.as_fd(), NAME).unwrap();
        let expected =
            openssl::hash::hash(digest, &cert.to_der().unwrap()).unwrap();
        assert_eq!(connected.server_end_point.as_deref(), Some(&expected[..]));
        drop(conn);
        server.join().unwrap().unwrap();
    }
}

/// A client certificate reaches a server that asks for one and verifies
/// it against its own authority.
#[test]
fn a_client_certificate_reaches_the_server() {
    let Some(()) = common::engaged() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (ca, cert, key, ca_file) = trusted(dir.path());
    let (client, client_key) =
        common::issue(&ca, "client.example", &[], &[], MessageDigest::sha256());
    let (client_cert, client_key) =
        common::write_pem(dir.path(), "client", &client, Some(&client_key));
    let connector = Connector::builder()
        .unwrap()
        .ca_file(&ca_file)
        .unwrap()
        .client_certificate(&client_cert, &client_key)
        .unwrap()
        .build();

    let (listener, addr) = listen();
    let server = common::serve(
        listener,
        common::server_context(&cert, &key, None, Some(&ca.cert)),
        |tls| common::peer_cn(tls),
    );
    let conn = common::dial(addr);
    connector.connect(conn.as_fd(), NAME).unwrap();
    drop(conn);
    assert_eq!(server.join().unwrap().unwrap(), "client.example");
}
