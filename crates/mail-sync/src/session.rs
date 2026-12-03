//! The blocking transport and its [`crate::Mailstore`] implementation. (Agent A builds this.)

use crate::Result;

/// An IMAP session over TCP (STARTTLS with a pinned certificate).
pub struct Session {
    // Agent A: the stream, tag counter, examined state.
}

impl Session {
    /// Connects to Proton Mail Bridge on `127.0.0.1:port`, upgrades with STARTTLS and accepts
    /// only the certificate in `cert_pem` (Bridge's exported certificate, PEM). Not logged in.
    pub fn connect_bridge(port: u16, cert_pem: &[u8]) -> Result<Session> {
        let _ = (port, cert_pem);
        todo!("agent A")
    }

    /// `LOGIN` with quoted credentials. `Error::Auth` when the server says no.
    pub fn login(&mut self, user: &str, password: &str) -> Result<()> {
        let _ = (user, password);
        todo!("agent A")
    }
}

/// The SHA-256 fingerprint of the first certificate in `cert_pem`, as colon-separated
/// upper-case hex (`7F:2A:…`), for the person to compare with Bridge's.
pub fn fingerprint(cert_pem: &[u8]) -> Result<String> {
    let _ = cert_pem;
    todo!("agent A")
}

impl crate::Mailstore for Session {
    fn list(&mut self) -> Result<Vec<crate::Mailbox>> {
        todo!("agent A")
    }
    fn examine(&mut self, mailbox: &str) -> Result<crate::Examined> {
        let _ = mailbox;
        todo!("agent A")
    }
    fn uid_search(&mut self, first: u32, last: u32) -> Result<Vec<u32>> {
        let _ = (first, last);
        todo!("agent A")
    }
    fn size(&mut self, uid: u32) -> Result<u64> {
        let _ = uid;
        todo!("agent A")
    }
    fn fetch_range(&mut self, uid: u32, offset: u64, len: u64) -> Result<Vec<u8>> {
        let _ = (uid, offset, len);
        todo!("agent A")
    }
    fn logout(&mut self) {}
}
