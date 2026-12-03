//! Transcript replays: the protocol driver over an in-memory stream with made-up mail.

use std::io::{self, Read, Write};

use pigeon_mail_sync::session::Client;
use pigeon_mail_sync::{CHUNK_BYTES, Error, Examined, Mailbox, Mailstore};

/// The server's side, scripted, handed out a few bytes at a time; and what the client wrote.
struct Wire {
    input: Vec<u8>,
    at: usize,
    step: usize,
    output: Vec<u8>,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.step.min(buf.len()).min(self.input.len() - self.at);
        buf[..n].copy_from_slice(&self.input[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const GREETING: &[u8] = b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Made-up IMAP ready\r\n";

/// A client that has read the greeting; the server then says `script`.
fn connect(script: &[u8], step: usize) -> Client<Wire> {
    let mut input = GREETING.to_vec();
    input.extend_from_slice(script);
    let mut client = Client::new(Wire {
        input,
        at: 0,
        step,
        output: Vec::new(),
    });
    client.greeting().expect("greeting");
    client
}

fn written(client: &Client<Wire>) -> String {
    String::from_utf8(client.get_ref().output.clone()).unwrap()
}

const EXAMINE_INBOX: &[u8] = b"* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
* OK [PERMANENTFLAGS ()] No permanent flags permitted\r\n\
* 3 EXISTS\r\n\
* 0 RECENT\r\n\
* OK [UIDVALIDITY 1700000001] UIDs valid\r\n\
* OK [UIDNEXT 42] Predicted next UID\r\n\
A1 OK [READ-ONLY] EXAMINE completed\r\n";

fn examined(script: &[u8]) -> Client<Wire> {
    let mut input = EXAMINE_INBOX.to_vec();
    input.extend_from_slice(script);
    let mut client = connect(&input, 13);
    client.examine("INBOX").expect("examine");
    client
}

fn message(len: usize) -> Vec<u8> {
    let mut message =
        b"From: user@example.test\r\nTo: user@example.test\r\nSubject: Made up\r\n\r\n".to_vec();
    let mut i = 0u8;
    while message.len() < len {
        message.push(b'a' + i % 26);
        i = i.wrapping_add(1);
        if message.len().is_multiple_of(70) {
            message.extend_from_slice(b"\r\n");
        }
    }
    message.truncate(len);
    message
}

fn retryable(result: Result<impl std::fmt::Debug, Error>, text: &str) {
    match result {
        Err(Error::Retryable(message)) => assert!(message.contains(text), "{message}"),
        other => panic!("expected Retryable({text}), got {other:?}"),
    }
}

fn protocol(result: Result<impl std::fmt::Debug, Error>) {
    assert!(
        matches!(result, Err(Error::Protocol(_))),
        "expected Protocol, got {result:?}"
    );
}

#[test]
fn login_then_list() {
    let mut client = connect(
        b"A1 OK [CAPABILITY IMAP4rev1 IDLE] LOGIN completed\r\n\
* LIST (\\HasNoChildren) \"/\" INBOX\r\n\
* LIST (\\Noselect \\HasChildren) \"/\" Folders\r\n\
* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n\
* LIST (\\NonExistent) NIL Gone\r\n\
* LIST (\\HasNoChildren \\All) NIL {8}\r\nAll Mail\r\n\
* LIST (\\HasNoChildren \\Trash \\Junk) \"/\" \"Folders/a \\\"b\\\" \\\\c\"\r\n\
* LIST (\\HasNoChildren) \"/\" Folders/&ZeVnLIqe-\r\n\
A2 OK LIST completed\r\n",
        9,
    );
    client
        .login("user@example.test", "made-up password")
        .unwrap();
    let mailboxes = client.list().unwrap();
    let mailbox = |name: &str, special: &[&str]| Mailbox {
        name: name.to_owned(),
        special_use: special.iter().map(|s| s.to_string()).collect(),
    };
    assert_eq!(
        mailboxes,
        vec![
            mailbox("INBOX", &[]),
            mailbox("Sent", &["\\Sent"]),
            mailbox("All Mail", &["\\All"]),
            mailbox("Folders/a \"b\" \\c", &["\\Trash", "\\Junk"]),
            mailbox("Folders/&ZeVnLIqe-", &[]),
        ]
    );
    assert_eq!(
        written(&client),
        "A1 LOGIN \"user@example.test\" \"made-up password\"\r\nA2 LIST \"\" \"*\"\r\n"
    );
}

#[test]
fn list_rejects_non_ascii_names_and_refusals() {
    let mut client = connect(
        b"* LIST () \"/\" {4}\r\ncaf\xe9\r\nA1 OK LIST completed\r\n",
        64,
    );
    protocol(client.list());

    let mut client = connect(b"A1 NO LIST failed\r\n", 64);
    retryable(client.list(), "listing was rejected");
}

#[test]
fn list_is_bounded() {
    let mut script = Vec::new();
    for i in 0..16_385 {
        script.extend_from_slice(format!("* LIST () \"/\" Box{i}\r\n").as_bytes());
    }
    script.extend_from_slice(b"A1 OK LIST completed\r\n");
    let mut client = connect(&script, 4096);
    protocol(client.list());
    // The connection is out of step now.
    retryable(client.list(), "closed");
}

#[test]
fn examine_reports_numbers() {
    let mut client = connect(EXAMINE_INBOX, 5);
    assert_eq!(
        client.examine("INBOX").unwrap(),
        Examined {
            exists: 3,
            uid_validity: 1_700_000_001,
            uid_next: 42
        }
    );
    assert_eq!(written(&client), "A1 EXAMINE \"INBOX\"\r\n");
}

#[test]
fn examine_needs_uidvalidity_and_uidnext() {
    let mut client = connect(b"* 3 EXISTS\r\n* OK [UIDNEXT 42] x\r\nA1 OK done\r\n", 64);
    retryable(client.examine("INBOX"), "IMAP did not report UIDVALIDITY");

    let mut client = connect(
        b"* 3 EXISTS\r\n* OK [UIDVALIDITY 1] x\r\n* OK [UIDNEXT 0] x\r\nA1 OK done\r\n",
        64,
    );
    retryable(client.examine("INBOX"), "IMAP did not report UIDNEXT");

    let mut client = connect(b"A1 NO Mailbox does not exist\r\n", 64);
    retryable(client.examine("Nowhere"), "selection was rejected");
    // A refused command leaves the connection usable, but nothing is examined.
    protocol(client.uid_search(1, 2));
}

#[test]
fn examine_refuses_names_it_cannot_quote() {
    let mut client = connect(b"", 64);
    protocol(client.examine(""));
    protocol(client.examine("Caf\u{e9}"));
    assert_eq!(written(&client), "");
}

#[test]
fn nothing_is_read_before_a_mailbox_is_examined() {
    let mut client = connect(b"", 64);
    protocol(client.uid_search(1, 10));
    protocol(client.size(1));
    protocol(client.fetch_range(1, 0, 10));
    assert_eq!(written(&client), "");
}

#[test]
fn search_sorts_and_checks_the_range() {
    let mut client = examined(b"* SEARCH 9 3 5\r\n* SEARCH 3\r\nA2 OK SEARCH completed\r\n");
    assert_eq!(client.uid_search(1, 41).unwrap(), vec![3, 5, 9]);
    assert!(written(&client).ends_with("A2 UID SEARCH UID 1:41\r\n"));

    let mut client = examined(b"* SEARCH 3 50\r\nA2 OK SEARCH completed\r\n");
    retryable(client.uid_search(1, 41), "outside its requested range");

    let mut client = examined(b"* SEARCH 3 x\r\nA2 OK SEARCH completed\r\n");
    retryable(client.uid_search(1, 41), "outside its requested range");

    let mut client = examined(b"A2 NO SEARCH failed\r\n");
    retryable(client.uid_search(1, 41), "search was rejected");

    let mut client = examined(b"");
    assert_eq!(client.uid_search(5, 4).unwrap(), Vec::<u32>::new());
    protocol(client.uid_search(0, 4));
}

#[test]
fn size_finds_its_uid() {
    let mut client = examined(
        b"* 1 FETCH (UID 6 FLAGS (\\Seen))\r\n* 2 FETCH (UID 7 FLAGS (\\Seen))\r\n* 2 FETCH (UID 7 RFC822.SIZE 2048)\r\nA2 OK FETCH completed\r\n",
    );
    assert_eq!(client.size(7).unwrap(), 2048);
    assert!(written(&client).ends_with("A2 UID FETCH 7 (UID RFC822.SIZE)\r\n"));
}

#[test]
fn size_of_a_vanished_message_is_retryable() {
    let mut client = examined(b"A2 OK FETCH completed\r\n");
    retryable(client.size(7), "message disappeared");

    let mut client = examined(b"* 2 FETCH (UID 7 RFC822.SIZE 0)\r\nA2 OK FETCH completed\r\n");
    retryable(client.size(7), "positive message size");

    let mut client = examined(b"A2 NO FETCH failed\r\n");
    retryable(client.size(7), "fetch was rejected");
}

#[test]
fn fetch_range_reads_a_message_in_chunks() {
    let size = CHUNK_BYTES as usize + 10;
    let body = message(size);
    let chunk = CHUNK_BYTES as usize;
    let mut script = format!("* 2 FETCH (UID 7 RFC822.SIZE {size})\r\nA2 OK done\r\n").into_bytes();
    script.extend_from_slice(format!("* 2 FETCH (UID 7 BODY[]<0> {{{chunk}}}\r\n").as_bytes());
    script.extend_from_slice(&body[..chunk]);
    script.extend_from_slice(b")\r\nA3 OK done\r\n");
    script.extend_from_slice(b"* 2 FETCH (BODY[]<1048576> {10}\r\n");
    script.extend_from_slice(&body[chunk..]);
    script.extend_from_slice(b" UID 7)\r\nA4 OK done\r\nA5 OK done\r\n");
    let mut client = examined(&script);

    assert_eq!(client.size(7).unwrap(), size as u64);
    let mut got = Vec::new();
    let mut offset = 0u64;
    while offset < size as u64 {
        let len = CHUNK_BYTES.min(size as u64 - offset);
        got.extend(client.fetch_range(7, offset, len).unwrap());
        offset += len;
    }
    assert_eq!(got, body);
    client.logout();
    assert_eq!(
        written(&client),
        "A1 EXAMINE \"INBOX\"\r\n\
A2 UID FETCH 7 (UID RFC822.SIZE)\r\n\
A3 UID FETCH 7 (UID BODY.PEEK[]<0.1048576>)\r\n\
A4 UID FETCH 7 (UID BODY.PEEK[]<1048576.10>)\r\n\
A5 LOGOUT\r\n"
    );
}

#[test]
fn fetch_range_checks_origin_and_length() {
    let mut client = examined(b"* 2 FETCH (UID 7 BODY[]<5> {4}\r\nabcd)\r\nA2 OK done\r\n");
    retryable(client.fetch_range(7, 0, 4), "incomplete message");

    let mut client = examined(b"* 2 FETCH (UID 7 BODY[] {4}\r\nabcd)\r\nA2 OK done\r\n");
    retryable(client.fetch_range(7, 0, 4), "incomplete message");

    let mut client = examined(b"* 2 FETCH (UID 7 BODY[]<0> {3}\r\nabc)\r\nA2 OK done\r\n");
    retryable(client.fetch_range(7, 0, 4), "incomplete message");

    let mut client = examined(b"* 2 FETCH (UID 7 BODY[]<0> NIL)\r\nA2 OK done\r\n");
    retryable(client.fetch_range(7, 0, 4), "incomplete message");

    let mut client = examined(b"* 2 FETCH (UID 8 BODY[]<0> {4}\r\nabcd)\r\nA2 OK done\r\n");
    retryable(client.fetch_range(7, 0, 4), "message disappeared");

    let mut client = examined(b"");
    protocol(client.fetch_range(7, 0, 0));
    protocol(client.fetch_range(7, 0, CHUNK_BYTES + 1));
    protocol(client.fetch_range(7, u64::MAX, 1));
}

#[test]
fn oversized_literal_is_refused_before_it_is_read() {
    let mut script = format!("* 2 FETCH (UID 7 BODY[]<0> {{{}}}\r\n", CHUNK_BYTES + 1).into_bytes();
    let announced = EXAMINE_INBOX.len() + GREETING.len() + script.len();
    // The literal's bytes would follow; the client must stop at the announcement.
    script.extend(std::iter::repeat_n(b'x', 64 * 1024));
    let mut client = examined(&script);
    retryable(client.fetch_range(7, 0, CHUNK_BYTES), "literal larger");
    assert!(
        client.get_ref().at <= announced + 13,
        "read past the announcement"
    );
    retryable(client.size(7), "closed");
}

#[test]
fn auth_failure() {
    let mut client = connect(b"A1 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n", 64);
    assert!(matches!(
        client.login("user@example.test", "wrong"),
        Err(Error::Auth)
    ));

    let mut client = connect(b"A1 BAD Command syntax\r\n", 64);
    assert!(matches!(
        client.login("user@example.test", "wrong"),
        Err(Error::Auth)
    ));

    let mut client = connect(b"", 64);
    retryable(client.login("user@example.test", "pw"), "during login");
}

#[test]
fn bye_is_retryable() {
    let mut client = connect(b"* BYE Server shutting down\r\n", 64);
    retryable(client.list(), "closed the connection");
    retryable(client.list(), "closed");

    let mut client = Client::new(Wire {
        input: b"* BYE Too many connections\r\n".to_vec(),
        at: 0,
        step: 64,
        output: Vec::new(),
    });
    retryable(client.greeting(), "refused the connection");
}

#[test]
fn logout_accepts_bye_and_ignores_errors() {
    let mut client = connect(b"* BYE Logging out\r\nA1 OK LOGOUT completed\r\n", 64);
    client.logout();
    assert_eq!(written(&client), "A1 LOGOUT\r\n");

    let mut client = connect(b"", 64);
    client.logout();
    client.logout();
    assert_eq!(written(&client), "A1 LOGOUT\r\n");
}

#[test]
fn preauth_greeting_is_refused() {
    let mut client = Client::new(Wire {
        input: b"* PREAUTH Already logged in\r\n".to_vec(),
        at: 0,
        step: 64,
        output: Vec::new(),
    });
    protocol(client.greeting());
}

#[test]
fn unknown_tag_and_continuation_are_refused() {
    let mut client = connect(b"Z9 OK nothing\r\n", 64);
    protocol(client.list());

    let mut client = connect(b"+ go ahead\r\n", 64);
    protocol(client.list());
}

#[test]
fn starttls_refuses_injected_plaintext() {
    let mut client = connect(b"A1 OK Begin TLS\r\n", 64);
    client.starttls().unwrap();
    let upgraded = client.upgrade(Ok).unwrap();
    assert_eq!(written(&upgraded), "A1 STARTTLS\r\n");

    // Bytes after the completion arrive in the same read and would be read as if over TLS.
    let mut client = connect(b"A1 OK Begin TLS\r\n* OK injected\r\n", 64);
    client.starttls().unwrap();
    protocol(client.upgrade(Ok).map(|_| ()));

    let mut client = connect(b"A1 NO TLS not available\r\n", 64);
    assert!(matches!(client.starttls(), Err(Error::Tls(_))));
}
