//! The blocking transport and its [`crate::Mailstore`] implementation.
//!
//! [`Client`] drives the protocol over any `Read + Write` stream, so tests replay transcripts
//! over an in-memory one. [`Session`] is a [`Client`] over TCP to `127.0.0.1`, upgraded with
//! `STARTTLS` to rustls with the person's Bridge certificate pinned exactly.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};

use crate::proto::{
    self, Command, MAX_LIST_BYTES, MAX_LIST_LINES, Response, ResponseReader, Status, Untagged,
};
use crate::{CHUNK_BYTES, Error, Examined, Mailbox, Mailstore, Result};

/// Read and write timeout on the socket, as the Python importer uses.
pub const TIMEOUT: Duration = Duration::from_secs(45);

/// The most bytes the answer to any command other than `LIST` may take.
const MAX_COMMAND_BYTES: usize = 16 * CHUNK_BYTES as usize;

/// Bounds on the untagged responses one command may draw.
#[derive(Clone, Copy)]
struct Limits {
    bytes: usize,
    responses: usize,
}

const LIST_LIMITS: Limits = Limits {
    bytes: MAX_LIST_BYTES,
    responses: MAX_LIST_LINES,
};

const COMMAND_LIMITS: Limits = Limits {
    bytes: MAX_COMMAND_BYTES,
    responses: MAX_LIST_LINES,
};

/// The IMAP protocol driver over a blocking stream: read-only commands only.
///
/// After any error other than a refused command the client is out of step with the server and
/// answers `Error::Retryable` to every later call; open a new connection.
pub struct Client<S> {
    stream: S,
    reader: ResponseReader,
    next_tag: u32,
    examined: bool,
    broken: bool,
}

impl<S> Client<S> {
    /// A client over `stream`, before the server's greeting has been read.
    pub fn new(stream: S) -> Self {
        Client {
            stream,
            reader: ResponseReader::default(),
            next_tag: 1,
            examined: false,
            broken: false,
        }
    }

    /// The underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// The underlying stream, mutably. Writing to it puts the client out of step.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Replaces the stream with `upgrade(stream)`, keeping the tag sequence: for `STARTTLS`.
    ///
    /// Refused if the server sent anything after the `STARTTLS` completion, since bytes sent
    /// in the clear must not be read as if they came over TLS.
    pub fn upgrade<T>(self, upgrade: impl FnOnce(S) -> Result<T>) -> Result<Client<T>> {
        if self.broken {
            return Err(closed());
        }
        if !self.reader.is_empty() {
            return Err(Error::Protocol(
                "IMAP server sent data before the TLS handshake".into(),
            ));
        }
        Ok(Client {
            stream: upgrade(self.stream)?,
            reader: ResponseReader::default(),
            next_tag: self.next_tag,
            examined: false,
            broken: false,
        })
    }
}

fn closed() -> Error {
    Error::Retryable("IMAP connection closed".into())
}

fn io_error(error: &io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
            Error::Retryable("IMAP connection timed out".into())
        }
        _ => Error::Retryable("IMAP connection interrupted".into()),
    }
}

impl<S: Read + Write> Client<S> {
    /// Reads the server's greeting, which must be an untagged `OK`.
    ///
    /// `PREAUTH` is refused: a session authenticated before `STARTTLS` could not be upgraded.
    pub fn greeting(&mut self) -> Result<()> {
        let result = self.read_greeting();
        if result.is_err() {
            self.broken = true;
        }
        result
    }

    fn read_greeting(&mut self) -> Result<()> {
        match proto::parse(self.read_response()?)? {
            Response::Untagged(Untagged::Status(status)) => match status.status {
                Status::Ok => Ok(()),
                Status::Bye => Err(Error::Retryable(
                    "IMAP server refused the connection".into(),
                )),
                Status::Preauth => Err(Error::Protocol(
                    "IMAP server skipped authentication before TLS".into(),
                )),
                _ => Err(Error::Protocol("IMAP server sent no greeting".into())),
            },
            _ => Err(Error::Protocol("IMAP server sent no greeting".into())),
        }
    }

    /// Sends `STARTTLS`; on `OK` the caller upgrades the stream with [`Client::upgrade`].
    pub fn starttls(&mut self) -> Result<()> {
        let status = self.run(Command::StartTls, COMMAND_LIMITS, |_| Ok(()))?;
        if status != Status::Ok {
            return Err(Error::Tls("IMAP server refused STARTTLS".into()));
        }
        Ok(())
    }

    /// `LOGIN` with quoted credentials. `Error::Auth` when the server says no.
    pub fn login(&mut self, user: &str, password: &str) -> Result<()> {
        let command = Command::Login { user, password };
        match self.run(command, COMMAND_LIMITS, |_| Ok(())) {
            Ok(Status::Ok) => Ok(()),
            Ok(_) => Err(Error::Auth),
            Err(Error::Retryable(_)) => Err(Error::Retryable(
                "IMAP connection interrupted during login".into(),
            )),
            Err(error) => Err(error),
        }
    }

    /// Sends one command and reads up to its tagged completion, handing each untagged
    /// response to `on`. Answers the completion's status; `BYE` is `Retryable` (except
    /// during `LOGOUT`).
    fn run(
        &mut self,
        command: Command<'_>,
        limits: Limits,
        on: impl FnMut(Untagged) -> Result<()>,
    ) -> Result<Status> {
        if self.broken {
            return Err(closed());
        }
        // A command that cannot be rendered is refused before anything is sent.
        let tag = format!("A{}", self.next_tag);
        let bytes = command.render(&tag)?;
        self.next_tag = self.next_tag.wrapping_add(1);
        let result = self.exchange(&tag, &bytes, matches!(command, Command::Logout), limits, on);
        if result.is_err() {
            self.broken = true;
        }
        result
    }

    fn exchange(
        &mut self,
        tag: &str,
        bytes: &[u8],
        logout: bool,
        limits: Limits,
        mut on: impl FnMut(Untagged) -> Result<()>,
    ) -> Result<Status> {
        self.stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush())
            .map_err(|e| io_error(&e))?;
        let (mut total, mut count) = (0usize, 0usize);
        loop {
            let raw = self.read_response()?;
            total = total.saturating_add(raw.wire_len());
            count += 1;
            if total > limits.bytes || count > limits.responses {
                return Err(Error::Protocol(
                    "IMAP response exceeds the import limit".into(),
                ));
            }
            match proto::parse(raw)? {
                Response::Tagged { tag: got, status } => {
                    if got != tag {
                        return Err(Error::Protocol(
                            "IMAP server answered an unknown command".into(),
                        ));
                    }
                    return Ok(status.status);
                }
                Response::Continuation => {
                    return Err(Error::Protocol(
                        "IMAP server asked for a continuation".into(),
                    ));
                }
                Response::Untagged(Untagged::Status(status))
                    if status.status == Status::Bye && !logout =>
                {
                    return Err(Error::Retryable("IMAP server closed the connection".into()));
                }
                Response::Untagged(untagged) => on(untagged)?,
            }
        }
    }

    fn read_response(&mut self) -> Result<proto::RawResponse> {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            if let Some(raw) = self.reader.next()? {
                return Ok(raw);
            }
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(closed()),
                Ok(n) => self.reader.feed(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(&e)),
            }
        }
    }

    fn require_examined(&self) -> Result<()> {
        if self.examined {
            Ok(())
        } else {
            Err(Error::Protocol("no IMAP mailbox is open".into()))
        }
    }

    /// The first `FETCH` for `uid` that `pick` accepts, from `UID FETCH`.
    fn fetch<T>(
        &mut self,
        command: Command<'_>,
        uid: u32,
        mut pick: impl FnMut(proto::Fetch) -> Option<T>,
    ) -> Result<T> {
        self.require_examined()?;
        let mut found = None;
        let status = self.run(command, COMMAND_LIMITS, |untagged| {
            if let Untagged::Fetch(fetch) = untagged
                && fetch.uid == Some(uid)
                && found.is_none()
            {
                found = pick(fetch);
            }
            Ok(())
        })?;
        if status != Status::Ok {
            return Err(Error::Retryable("IMAP fetch was rejected".into()));
        }
        found.ok_or_else(|| Error::Retryable("IMAP message disappeared after listing".into()))
    }
}

impl<S: Read + Write> Mailstore for Client<S> {
    fn list(&mut self) -> Result<Vec<Mailbox>> {
        let mut mailboxes = Vec::new();
        let status = self.run(Command::List, LIST_LIMITS, |untagged| {
            let Untagged::List(entry) = untagged else {
                return Ok(());
            };
            if !entry.is_selectable() {
                return Ok(());
            }
            let special_use = entry.special_use();
            let name = String::from_utf8(entry.name)
                .ok()
                .filter(|name| name.is_ascii())
                .ok_or_else(|| {
                    Error::Protocol("IMAP mailbox name was not modified UTF-7".into())
                })?;
            mailboxes.push(Mailbox { name, special_use });
            Ok(())
        })?;
        if status != Status::Ok {
            return Err(Error::Retryable("IMAP mailbox listing was rejected".into()));
        }
        Ok(mailboxes)
    }

    fn examine(&mut self, mailbox: &str) -> Result<Examined> {
        self.examined = false;
        let (mut exists, mut uid_validity, mut uid_next) = (None, None, None);
        let status = self.run(Command::Examine(mailbox), COMMAND_LIMITS, |untagged| {
            match untagged {
                Untagged::Exists(n) => exists = Some(n),
                Untagged::Status(status) if status.status == Status::Ok => {
                    if let Some(code) = status.code {
                        // The last report wins, as in imaplib; a malformed one counts as none.
                        match code.name.as_str() {
                            "UIDVALIDITY" => uid_validity = Some(code.number()),
                            "UIDNEXT" => uid_next = Some(code.number()),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
        if status != Status::Ok {
            return Err(Error::Retryable(
                "IMAP read-only mailbox selection was rejected".into(),
            ));
        }
        let missing = |name: &str| Error::Retryable(format!("IMAP did not report {name}"));
        let examined = Examined {
            exists: exists.ok_or_else(|| missing("EXISTS"))?,
            uid_validity: uid_validity
                .flatten()
                .ok_or_else(|| missing("UIDVALIDITY"))?,
            uid_next: uid_next.flatten().ok_or_else(|| missing("UIDNEXT"))?,
        };
        self.examined = true;
        Ok(examined)
    }

    fn uid_search(&mut self, first: u32, last: u32) -> Result<Vec<u32>> {
        self.require_examined()?;
        if first == 0 {
            return Err(Error::Protocol("IMAP UIDs start at 1".into()));
        }
        if first > last {
            return Ok(Vec::new());
        }
        let mut uids = Vec::new();
        let command = Command::UidSearch { first, last };
        let status = self.run(command, COMMAND_LIMITS, |untagged| {
            if let Untagged::Search(found) = untagged {
                if found.iter().any(|uid| !(first..=last).contains(uid)) {
                    return Err(proto::search_out_of_range());
                }
                uids.extend(found);
            }
            Ok(())
        })?;
        if status != Status::Ok {
            return Err(Error::Retryable("IMAP UID search was rejected".into()));
        }
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    fn size(&mut self, uid: u32) -> Result<u64> {
        let size = self.fetch(Command::UidFetchSize(uid), uid, |fetch| fetch.size)?;
        if size == 0 {
            return Err(Error::Retryable(
                "IMAP did not report a positive message size".into(),
            ));
        }
        Ok(size)
    }

    fn fetch_range(&mut self, uid: u32, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len == 0 || len > CHUNK_BYTES || offset.checked_add(len).is_none() {
            return Err(Error::Protocol("IMAP fetch range out of bounds".into()));
        }
        let command = Command::UidFetchBody { uid, offset, len };
        let body = self.fetch(command, uid, |fetch| fetch.body)?;
        match body.data {
            Some(data) if body.origin == Some(offset) && data.len() as u64 == len => Ok(data),
            _ => Err(Error::Retryable(
                "IMAP returned an incomplete message".into(),
            )),
        }
    }

    fn logout(&mut self) {
        if !self.broken {
            let _ = self.run(Command::Logout, COMMAND_LIMITS, |_| Ok(()));
        }
        self.broken = true;
        self.examined = false;
    }
}

/// The TLS stream a [`Session`] runs over.
pub type TlsStream = StreamOwned<ClientConnection, TcpStream>;

/// An IMAP session over TCP (STARTTLS with a pinned certificate).
pub struct Session {
    client: Client<TlsStream>,
}

impl Session {
    /// Connects to Proton Mail Bridge on `127.0.0.1:port`, upgrades with STARTTLS and accepts
    /// only the certificate in `cert_pem` (Bridge's exported certificate, PEM). Not logged in.
    pub fn connect_bridge(port: u16, cert_pem: &[u8]) -> Result<Session> {
        let config = pinned_config(cert_pem)?;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let tcp = TcpStream::connect_timeout(&address, TIMEOUT).map_err(|e| match e.kind() {
            io::ErrorKind::ConnectionRefused => {
                Error::Retryable("could not connect to Proton Mail Bridge".into())
            }
            _ => io_error(&e),
        })?;
        tcp.set_read_timeout(Some(TIMEOUT))
            .and_then(|()| tcp.set_write_timeout(Some(TIMEOUT)))
            .map_err(|e| io_error(&e))?;
        let mut client = Client::new(tcp);
        client.greeting()?;
        client.starttls()?;
        let client = client.upgrade(|tcp| handshake(tcp, config))?;
        Ok(Session { client })
    }

    /// `LOGIN` with quoted credentials. `Error::Auth` when the server says no.
    pub fn login(&mut self, user: &str, password: &str) -> Result<()> {
        self.client.login(user, password)
    }
}

impl Mailstore for Session {
    fn list(&mut self) -> Result<Vec<Mailbox>> {
        self.client.list()
    }
    fn examine(&mut self, mailbox: &str) -> Result<Examined> {
        self.client.examine(mailbox)
    }
    fn uid_search(&mut self, first: u32, last: u32) -> Result<Vec<u32>> {
        self.client.uid_search(first, last)
    }
    fn size(&mut self, uid: u32) -> Result<u64> {
        self.client.size(uid)
    }
    fn fetch_range(&mut self, uid: u32, offset: u64, len: u64) -> Result<Vec<u8>> {
        self.client.fetch_range(uid, offset, len)
    }
    fn logout(&mut self) {
        self.client.logout();
        let stream = self.client.get_mut();
        stream.conn.send_close_notify();
        let _ = stream.conn.complete_io(&mut stream.sock);
    }
}

/// The first certificate in `cert_pem`.
fn first_certificate(cert_pem: &[u8]) -> Result<CertificateDer<'static>> {
    let unreadable = || Error::Tls("could not read a certificate from the PEM given".into());
    rustls_pemfile::certs(&mut &cert_pem[..])
        .next()
        .ok_or_else(unreadable)?
        .map_err(|_| unreadable())
}

/// The SHA-256 fingerprint of the first certificate in `cert_pem`, as colon-separated
/// upper-case hex (`7F:2A:…`), for the person to compare with Bridge's.
pub fn fingerprint(cert_pem: &[u8]) -> Result<String> {
    let digest = Sha256::digest(first_certificate(cert_pem)?.as_ref());
    Ok(digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

/// Accepts exactly one end-entity certificate (byte for byte) and still checks the handshake
/// signatures. No hostname check: Bridge's certificate names `localhost`, and the socket is
/// already pinned to `127.0.0.1`.
#[derive(Debug)]
struct PinnedCertificate {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.certificate.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn pinned_config(cert_pem: &[u8]) -> Result<Arc<ClientConfig>> {
    let certificate = first_certificate(cert_pem)?;
    // ring, as the workspace chooses. rustls deprecates it for lacking post-quantum key
    // exchange, which does not matter on a loopback connection to Bridge.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(format!("TLS setup failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertificate {
            certificate,
            provider,
        }))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn handshake(mut tcp: TcpStream, config: Arc<ClientConfig>) -> Result<TlsStream> {
    let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let mut conn = ClientConnection::new(config, name)
        .map_err(|e| Error::Tls(format!("TLS setup failed: {e}")))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| {
            match e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                Some(rustls::Error::InvalidCertificate(_)) => Error::Tls(
                    "the server's certificate is not the Bridge certificate given".into(),
                ),
                Some(other) => Error::Tls(format!("TLS handshake failed: {other}")),
                None => io_error(&e),
            }
        })?;
    }
    Ok(StreamOwned::new(conn, tcp))
}
