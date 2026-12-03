# pigeon-cli

`pigeon`, a command-line client for [Pigeon](https://github.com/pigeon-security/pigeon) spaces,
for macOS first.

```sh
pigeon space authorize     # sign this Mac in to a space: OAuth, allowed with your passkey
pigeon data import         # an interactive wizard; first: email from Proton Mail
```

Status: **v0.1**, the first version. See [docs/design.md](docs/design.md) for the example
session, the diagrams, what v0.1 ships and the phases after it.

## Build

```sh
cargo build --release      # target/release/pigeon
```

Signed, notarized macOS releases come later (design phase 7).

## Use

```sh
pigeon space authorize     # opens your browser; allow with your passkey
pigeon space list          # spaces you can use; * marks the default
pigeon space status        # who this Mac acts for
pigeon data import         # the wizard: email › Proton Mail › Bridge
pigeon data import --resume
pigeon data import status
```

Before importing Proton Mail:

1. Install and sign in to [Proton Mail Bridge](https://proton.me/mail/bridge) on the same Mac.
2. Export Bridge's TLS certificate (Bridge › Settings › Advanced) and note its IMAP username
   and password (Bridge's own, not your Proton password).
3. Turn on **Data Ingest Email** for your space, and set its mail-import key (the
   `MAIL_IMPORT_KEY` secret of the space's Data Worker, 32 characters or more). In v0.1 the
   CLI signs uploads with that key; passkey-approved upload grants replace it later.

The wizard asks for anything it needs that no flag gives (`pigeon data import --help`).
Secrets go to the macOS Keychain under `dev.pigeon.cli`, never to files or logs. Proton is
only read: nothing is flagged, moved or deleted.

## What it is

- One more client of a Pigeon platform, like its iOS app: it registers itself, the person
  allows it with their passkey on the platform's own page, and it keeps its tokens in the
  macOS Keychain.
- It reads and proposes. Every write to a space (starting an import) waits for the person's
  passkey approval, exactly as the console does.
- It reads Proton Mail through Proton Mail Bridge on the same Mac, read-only, and uploads each
  message's exact bytes to the space's Data Worker.

## Not in this repository

The platform changes the CLI needs (loopback redirect matching, per-run upload grants, the
`data-mail-local-import` approval card) are made in `pigeon-security/pigeon`, which this
repository depends on for its shared wire types. See "Platform dependencies" in the design.

## Privacy

This repository is public. Nothing in it names a real space, person, account, bucket or domain
other than the platform's own public ones: examples use `home-a`, `tenant-a`, `Person B` and
`user@example.test`.
