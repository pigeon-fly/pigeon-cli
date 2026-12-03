//! A real STARTTLS handshake against a tiny made-up server on 127.0.0.1, with the pin checked.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use pigeon_mail_sync::session::{Session, fingerprint};
use pigeon_mail_sync::{Error, Mailstore};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

struct Identity {
    pem: String,
    der: CertificateDer<'static>,
    key: Vec<u8>,
}

fn make_identity() -> Identity {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    Identity {
        pem: certified.cert.pem(),
        der: certified.cert.der().clone(),
        key: certified.signing_key.serialize_der(),
    }
}

/// Reads one CRLF line from the plaintext socket a byte at a time, so nothing sent after it is
/// swallowed before the TLS handshake.
fn plain_line(stream: &mut TcpStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8];
    while !line.ends_with(b"\r\n") {
        if stream.read(&mut byte).unwrap() == 0 {
            break;
        }
        line.push(byte[0]);
    }
    String::from_utf8(line).unwrap()
}

/// Serves one connection: greeting, STARTTLS, then LOGIN and LOGOUT over TLS. Answers the
/// client's lines it saw over TLS, or `None` if the handshake failed.
fn serve(identity: &Identity) -> (u16, JoinHandle<Option<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key.clone())),
        )
        .unwrap();
    let config = Arc::new(config);
    let handle = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Made-up Bridge ready\r\n")
            .unwrap();
        assert_eq!(plain_line(&mut tcp), "A1 STARTTLS\r\n");
        tcp.write_all(b"A1 OK Begin TLS negotiation now\r\n")
            .unwrap();
        let mut conn = ServerConnection::new(config).unwrap();
        while conn.is_handshaking() {
            if conn.complete_io(&mut tcp).is_err() {
                return None;
            }
        }
        let mut tls = BufReader::new(StreamOwned::new(conn, tcp));
        let mut seen = Vec::new();
        loop {
            let mut line = String::new();
            if tls.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let answer = match line.split(' ').nth(1).map(str::trim) {
                Some("LOGIN") if line.contains("\"right password\"") => "A2 OK LOGIN completed\r\n",
                Some("LOGIN") => "A2 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n",
                Some("LOGOUT") => "* BYE See you\r\nA3 OK LOGOUT completed\r\n",
                _ => "* BAD what\r\n",
            };
            seen.push(line);
            let stream = tls.get_mut();
            stream.write_all(answer.as_bytes()).unwrap();
            stream.flush().unwrap();
            if answer.contains("LOGOUT") {
                break;
            }
        }
        Some(seen)
    });
    (port, handle)
}

#[test]
fn connects_with_the_pinned_certificate() {
    let identity = make_identity();
    let (port, server) = serve(&identity);
    let mut session = Session::connect_bridge(port, identity.pem.as_bytes()).unwrap();
    session
        .login("user@example.test", "right password")
        .unwrap();
    session.logout();
    assert_eq!(
        server.join().unwrap().unwrap(),
        vec![
            "A2 LOGIN \"user@example.test\" \"right password\"\r\n".to_owned(),
            "A3 LOGOUT\r\n".to_owned(),
        ]
    );
}

#[test]
fn wrong_password_is_auth() {
    let identity = make_identity();
    let (port, server) = serve(&identity);
    let mut session = Session::connect_bridge(port, identity.pem.as_bytes()).unwrap();
    assert!(matches!(
        session.login("user@example.test", "wrong password"),
        Err(Error::Auth)
    ));
    session.logout();
    server.join().unwrap().unwrap();
}

#[test]
fn another_certificate_is_refused() {
    let identity = make_identity();
    let other = make_identity().pem;
    let (port, server) = serve(&identity);
    match Session::connect_bridge(port, other.as_bytes()) {
        Err(Error::Tls(message)) => assert!(message.contains("certificate"), "{message}"),
        Err(other) => panic!("expected Error::Tls, got {other:?}"),
        Ok(_) => panic!("expected Error::Tls, connected"),
    }
    assert_eq!(server.join().unwrap(), None);
}

#[test]
fn unreadable_pem_is_tls() {
    assert!(matches!(
        Session::connect_bridge(1, b"not a certificate"),
        Err(Error::Tls(_))
    ));
    assert!(matches!(fingerprint(b""), Err(Error::Tls(_))));
}

#[test]
fn fingerprint_is_sha256_of_the_first_certificate() {
    let first = make_identity();
    let second = make_identity();
    let both = format!("{}{}", first.pem, second.pem);
    let print = fingerprint(both.as_bytes()).unwrap();
    assert_eq!(print, fingerprint(first.pem.as_bytes()).unwrap());
    assert_ne!(print, fingerprint(second.pem.as_bytes()).unwrap());
    assert_eq!(print.len(), 32 * 3 - 1);
    assert!(print.split(':').all(|byte| {
        byte.len() == 2
            && byte
                .chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
    }));

    // The digest is of the first certificate's DER, not of the PEM text.
    use sha2::Digest as _;
    let expected = sha2::Sha256::digest(first.der.as_ref())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    assert_eq!(print, expected);
}
