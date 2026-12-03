# pigeon-cli

`pigeon`, a command-line client for [Pigeon](https://github.com/pigeon-security/pigeon) spaces,
for macOS first.

```sh
pigeon space authorize     # sign this Mac in to a space: OAuth, allowed with your passkey
pigeon data import         # an interactive wizard; first: email from Proton Mail
```

Status: **designed, nothing built.** See [docs/design.md](docs/design.md) for the example
session, the diagrams and the phases.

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
