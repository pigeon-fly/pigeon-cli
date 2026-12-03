//! Sans-I/O tests: command rendering, the response reader and the parser.

use pigeon_mail_sync::proto::{
    Body, Command, MAX_LINE, Part, Response, ResponseReader, Status, Untagged, parse, quote,
};
use pigeon_mail_sync::{CHUNK_BYTES, Error};

fn read_all(bytes: &[u8], step: usize) -> Vec<Response> {
    let mut reader = ResponseReader::default();
    let mut out = Vec::new();
    for chunk in bytes.chunks(step) {
        reader.feed(chunk);
        while let Some(raw) = reader.next().expect("read") {
            out.push(parse(raw).expect("parse"));
        }
    }
    assert!(reader.is_empty());
    out
}

#[test]
fn renders_read_only_commands() {
    let cases: [(Command, &str); 7] = [
        (Command::StartTls, "A1 STARTTLS\r\n"),
        (
            Command::Login {
                user: "user@example.test",
                password: "p\"w\\d",
            },
            "A1 LOGIN \"user@example.test\" \"p\\\"w\\\\d\"\r\n",
        ),
        (Command::List, "A1 LIST \"\" \"*\"\r\n"),
        (Command::Examine("INBOX"), "A1 EXAMINE \"INBOX\"\r\n"),
        (
            Command::UidSearch {
                first: 1,
                last: 1024,
            },
            "A1 UID SEARCH UID 1:1024\r\n",
        ),
        (
            Command::UidFetchSize(7),
            "A1 UID FETCH 7 (UID RFC822.SIZE)\r\n",
        ),
        (
            Command::UidFetchBody {
                uid: 7,
                offset: 1048576,
                len: 10,
            },
            "A1 UID FETCH 7 (UID BODY.PEEK[]<1048576.10>)\r\n",
        ),
    ];
    for (command, expected) in cases {
        assert_eq!(command.render("A1").unwrap(), expected.as_bytes());
    }
}

#[test]
fn login_debug_hides_the_password() {
    let command = Command::Login {
        user: "user@example.test",
        password: "hunter2-secret",
    };
    assert!(!format!("{command:?}").contains("hunter2"));
}

#[test]
fn quote_matches_the_python() {
    assert_eq!(quote("Sent").unwrap(), "\"Sent\"");
    assert_eq!(quote("a\"b\\c").unwrap(), "\"a\\\"b\\\\c\"");
    assert_eq!(quote("&ZeVnLIqe-").unwrap(), "\"&ZeVnLIqe-\"");
    for bad in ["", "caf\u{e9}", "a\r\nb", "tab\there", "\u{7f}"] {
        assert!(matches!(quote(bad), Err(Error::Protocol(_))), "{bad:?}");
        assert!(Command::Examine(bad).render("A1").is_err());
    }
}

#[test]
fn reader_splits_lines_and_literals_byte_by_byte() {
    let wire = b"* LIST () \"/\" {5}\r\nINBOX\r\n* 1 FETCH (UID 4 BODY[]<0> {3}\r\na\r\n)\r\nA1 OK done\r\n";
    for step in [1, 2, 7, wire.len()] {
        let responses = read_all(wire, step);
        assert_eq!(responses.len(), 3);
        let Response::Untagged(Untagged::List(entry)) = &responses[0] else {
            panic!("{responses:?}")
        };
        assert_eq!(entry.name, b"INBOX");
        let Response::Untagged(Untagged::Fetch(fetch)) = &responses[1] else {
            panic!()
        };
        assert_eq!(fetch.uid, Some(4));
        assert_eq!(
            fetch.body,
            Some(Body {
                origin: Some(0),
                data: Some(b"a\r\n".to_vec())
            })
        );
        assert!(
            matches!(&responses[2], Response::Tagged { tag, status } if tag == "A1" && status.status == Status::Ok)
        );
    }
}

#[test]
fn reader_keeps_raw_parts() {
    let mut reader = ResponseReader::default();
    reader.feed(b"* LIST () NIL {2}\r\nab\r\n");
    let raw = reader.next().unwrap().unwrap();
    assert_eq!(
        raw.parts,
        vec![
            Part::Text(b"* LIST () NIL ".to_vec()),
            Part::Literal(b"ab".to_vec()),
            Part::Text(Vec::new()),
        ]
    );
}

#[test]
fn oversized_literal_is_refused_from_its_announcement() {
    let mut reader = ResponseReader::default();
    reader.feed(format!("* 1 FETCH (UID 1 BODY[]<0> {{{}}}\r\n", CHUNK_BYTES + 1).as_bytes());
    assert!(matches!(reader.next(), Err(Error::Retryable(_))));

    let mut reader = ResponseReader::default();
    reader.feed(b"* 1 FETCH (BODY[]<0> {99999999999999999999999}\r\n");
    assert!(matches!(reader.next(), Err(Error::Retryable(_))));

    // Two literals in one response count together.
    let mut reader = ResponseReader::new(10);
    reader.feed(b"* 1 FETCH (X {6}\r\n123456 Y {6}\r\n");
    assert!(matches!(reader.next(), Err(Error::Retryable(_))));
}

#[test]
fn over_long_line_is_refused_without_a_line_end() {
    let mut reader = ResponseReader::default();
    reader.feed(b"* OK ");
    reader.feed(&vec![b'x'; MAX_LINE]);
    assert!(matches!(reader.next(), Err(Error::Protocol(_))));

    let mut reader = ResponseReader::default();
    let mut line = vec![b'x'; MAX_LINE + 1];
    line.extend_from_slice(b"\r\n");
    reader.feed(&line);
    assert!(matches!(reader.next(), Err(Error::Protocol(_))));

    // The cap holds across the lines that literals split a response into.
    let mut reader = ResponseReader::default();
    let mut wire = Vec::new();
    for _ in 0..40 {
        wire.extend_from_slice(&[b'y'; 2000]);
        wire.extend_from_slice(b" {1}\r\nz");
    }
    reader.feed(&wire);
    assert!(matches!(reader.next(), Err(Error::Protocol(_))));
}

#[test]
fn parses_status_codes() {
    let responses = read_all(
        b"* OK [UIDVALIDITY 3857529045] UIDs valid\r\n* OK [UIDNEXT 4392] Predicted next UID\r\n* 172 EXISTS\r\nA2 OK [READ-ONLY] EXAMINE completed\r\n",
        5,
    );
    let Response::Untagged(Untagged::Status(status)) = &responses[0] else {
        panic!()
    };
    let code = status.code.as_ref().unwrap();
    assert_eq!(code.name, "UIDVALIDITY");
    assert_eq!(code.number(), Some(3857529045));
    assert_eq!(status.text, "UIDs valid");
    assert_eq!(responses[2], Response::Untagged(Untagged::Exists(172)));
    let Response::Tagged { status, .. } = &responses[3] else {
        panic!()
    };
    assert_eq!(status.code.as_ref().unwrap().name, "READ-ONLY");
    assert_eq!(status.code.as_ref().unwrap().value, None);
}

#[test]
fn code_numbers_must_be_positive_32_bit() {
    for (wire, expected) in [
        (&b"* OK [UIDNEXT 0] x\r\n"[..], None),
        (b"* OK [UIDNEXT 4294967295] x\r\n", Some(u32::MAX)),
        (b"* OK [UIDNEXT 4294967296] x\r\n", None),
        (b"* OK [UIDNEXT -1] x\r\n", None),
        (b"* OK [UIDNEXT] x\r\n", None),
    ] {
        let responses = read_all(wire, wire.len());
        let Response::Untagged(Untagged::Status(status)) = &responses[0] else {
            panic!()
        };
        assert_eq!(status.code.as_ref().unwrap().number(), expected);
    }
}

#[test]
fn parses_list_names() {
    let responses = read_all(
        b"* LIST (\\HasNoChildren) \"/\" INBOX\r\n* LIST (\\Sent \\HasNoChildren) \"/\" \"Sent \\\"Mail\\\"\"\r\n* list (\\Noselect) nil Folders\r\n* LIST () \"\\\\\" {4}\r\nA\"\\B\r\n",
        3,
    );
    let entries: Vec<_> = responses
        .into_iter()
        .map(|r| match r {
            Response::Untagged(Untagged::List(entry)) => entry,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(entries[0].name, b"INBOX");
    assert_eq!(entries[0].delimiter.as_deref(), Some(&b"/"[..]));
    assert_eq!(entries[1].name, b"Sent \"Mail\"");
    assert_eq!(entries[1].special_use(), vec!["\\Sent".to_owned()]);
    assert!(!entries[2].is_selectable());
    assert_eq!(entries[2].delimiter, None);
    assert_eq!(entries[3].name, b"A\"\\B");
    assert_eq!(entries[3].delimiter.as_deref(), Some(&b"\\"[..]));
}

#[test]
fn malformed_list_is_a_protocol_error() {
    for wire in [
        &b"* LIST \\Noselect \"/\" INBOX\r\n"[..],
        b"* LIST () \"/\"\r\n",
        b"* LIST () \"/\" \"unterminated\r\n",
        b"* LIST () \"/\" INBOX extra\r\n",
        b"* LIST () / INBOX\r\n",
    ] {
        let mut reader = ResponseReader::default();
        reader.feed(wire);
        let raw = reader.next().unwrap().unwrap();
        assert!(matches!(parse(raw), Err(Error::Protocol(_))), "{wire:?}");
    }
}

#[test]
fn parses_search() {
    let responses = read_all(b"* SEARCH 3 1 2\r\n* SEARCH\r\n", 4);
    assert_eq!(
        responses[0],
        Response::Untagged(Untagged::Search(vec![3, 1, 2]))
    );
    assert_eq!(responses[1], Response::Untagged(Untagged::Search(vec![])));
    for wire in [
        &b"* SEARCH 1 x\r\n"[..],
        b"* SEARCH 0\r\n",
        b"* SEARCH 4294967296\r\n",
    ] {
        let mut reader = ResponseReader::default();
        reader.feed(wire);
        assert!(matches!(
            parse(reader.next().unwrap().unwrap()),
            Err(Error::Retryable(_))
        ));
    }
}

#[test]
fn parses_fetch_items_and_skips_others() {
    let responses = read_all(
        b"* 12 FETCH (FLAGS (\\Seen (nested)) UID 44 BODY[HEADER.FIELDS (FROM)] {2}\r\nhi RFC822.SIZE 4096 X-GM-LABELS (\"a b\"))\r\n* 3 FETCH (UID 5 BODY[] NIL)\r\n",
        6,
    );
    let Response::Untagged(Untagged::Fetch(fetch)) = &responses[0] else {
        panic!()
    };
    assert_eq!(
        (fetch.seq, fetch.uid, fetch.size),
        (12, Some(44), Some(4096))
    );
    assert_eq!(fetch.body, None);
    let Response::Untagged(Untagged::Fetch(fetch)) = &responses[1] else {
        panic!()
    };
    assert_eq!(
        fetch.body,
        Some(Body {
            origin: None,
            data: None
        })
    );
}

#[test]
fn hostile_input_never_panics() {
    let samples: [&[u8]; 16] = [
        b"\r\n",
        b"*\r\n",
        b"* \r\n",
        b"+\r\n",
        b"A1\r\n",
        b"A1 MAYBE\r\n",
        b"* 1\r\n",
        b"* 99999999999 EXISTS\r\n",
        b"* 1 FETCH\r\n",
        b"* 1 FETCH (UID)\r\n",
        b"* 1 FETCH (UID 1\r\n",
        b"* 1 FETCH (BODY[]<x> {1}\r\na)\r\n",
        b"* 1 FETCH (BODY[ 1)\r\n",
        b"* 1 FETCH ())))\r\n",
        b"* OK [UNTERMINATED\r\n",
        b"* LIST (((((\r\n",
    ];
    for sample in samples {
        let mut reader = ResponseReader::default();
        reader.feed(sample);
        if let Ok(Some(raw)) = reader.next() {
            let _ = parse(raw);
        }
    }
    // Deep nesting is skipped without recursion.
    let mut deep = b"* 1 FETCH (X ".to_vec();
    deep.extend(std::iter::repeat_n(b'(', 30_000));
    deep.extend(std::iter::repeat_n(b')', 30_000));
    deep.extend_from_slice(b" UID 9)\r\n");
    let mut reader = ResponseReader::default();
    reader.feed(&deep);
    let Response::Untagged(Untagged::Fetch(fetch)) =
        parse(reader.next().unwrap().unwrap()).unwrap()
    else {
        panic!()
    };
    assert_eq!(fetch.uid, Some(9));
}
