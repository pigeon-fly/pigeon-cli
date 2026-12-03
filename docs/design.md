# `pigeon` CLI: sign in to a space, import data with a wizard

Status: **designed** (2026-12-03). Nothing built.

Paths such as `src/capabilities/src/oauth.rs` or `docs/plans/ios.md` are in the platform
repository, [pigeon-security/pigeon](https://github.com/pigeon-security/pigeon).

A Rust command-line program, `pigeon`, for the person's Mac. It signs in to a space the way the
iOS app does (the platform's OAuth, allowed with the person's passkey) and walks the person
through importing data. The first import is **email from Proton Mail**.

```
pigeon space authorize          # sign this Mac in to a space (OAuth + passkey)
pigeon data import              # interactive wizard; first: email › protonmail
```

## Decisions

| # | Decision |
|---|---|
| C1 | **A space is an instance** (the console's word for it, `docs/plans/console-timeline.md` T8). `pigeon space …` names spaces as the console does. |
| C2 | **Sign-in is the platform's OAuth 2.1, unchanged in kind**: RFC 8414 discovery, RFC 7591 registration, `/oauth/authorize` with PKCE S256 and `state`, `/oauth/token`. The CLI is one more client, like Claude, Codex and the iOS app (`src/capabilities/src/oauth.rs`). |
| C3 | **The passkey ceremony runs in the person's browser**, on the platform's own `/oauth/authorize` page (Touch ID through iCloud Keychain, or a security key). A bare CLI binary has no window and no associated-domains entitlement, so it cannot use `ASAuthorization` itself. The callback is a **loopback redirect** (RFC 8252 §7.3): `http://127.0.0.1:<port>/callback/<nonce>`, which `redirect_allowed` already accepts. |
| C4 | **One registration per Mac, reused.** The client id, refresh token and client name (`Pigeon CLI (<computer name>)`) are kept in the macOS Keychain, service `dev.pigeon.cli`, one item per space. Re-authorizing reuses the client id; it never registers again unless the server forgot the client. |
| C5 | **Loopback redirects match on any port** (platform change). Today a client registered for `127.0.0.1:59061` cannot come back on another port, so loopback clients register again each time (the `oauth_clients` list shows that). RFC 8252 §7.3 asks the server to ignore the port of a loopback redirect; the CLI then registers `http://127.0.0.1/callback/<nonce>` once and listens on any free port. |
| C6 | **The CLI calls the same contract as the iOS app**: the bearer on `/mcp` (tools) and `/app/op` (the console's read-only ops). No new read API. |
| C7 | **Writes still need the passkey at the moment of the write.** Starting an import is a passkey-bound approval, as `data-mail-backfill-start` is on the console. The CLI proposes the card, opens its approval page in the browser, and waits on `approvals_status`. A signed-in CLI alone can read and propose; it cannot write data. |
| C8 | **Uploads use a per-run grant, not the shared `MAIL_IMPORT_KEY`** (platform change). When the person approves the import, the Data Worker issues a random upload grant (`pgn_mi_…`, kept as a hash) bound to the run, the account and the provider, good for the staged and terminal mail-import routes only, for 24 h, renewable inside the approval's 14-day window. The CLI never holds a key that could import into any account. The HMAC route stays for `mail-import.py`. |
| C9 | **The wire protocol is the existing staged mail import** (`/data/mail-import/staged`, `/terminal`): 1 MiB ranges, SHA-256 of the whole message, `Source::Imap {server: "proton-bridge", …}`, the UID advanced only after a committed receipt. The CLI is a Rust port of `src/data-worker/tools/mail-import.py`, with the grant in place of the signature. |
| C10 | **Two Proton methods**: **Bridge** (IMAP on `127.0.0.1:1143`, STARTTLS, Bridge's certificate pinned) and **Export** (a folder of `.eml` files from Proton's export, manifest built locally as `mail-export-manifest.py` does, uploaded, then imported by the Worker as `proton_export`). Bridge is the default: it resumes and picks up new mail on the next run. |
| C11 | **Its own public repository, macOS first.** The CLI lives in `pigeon-fly/pigeon-cli`, not in the platform's workspace (which builds WASM by default and lands through its own gate). Keychain and `open` calls sit behind `cfg(target_os = "macos")`, with a 0600 file store under `$XDG_CONFIG_HOME` elsewhere, so Linux CI can lint and test it too. |
| C13 | **Shared wire types come from the platform, pinned.** `pigeon-email` (`Source`) and `pigeon-ingest` (`protocol`) are pure Rust with no Worker dependency, so the CLI takes them as git dependencies on `pigeon-security/pigeon` at a pinned commit. Moving the pin is a reviewed change here; CI fails if the pinned frames no longer match the platform's live contract version. |
| C14 | **The platform changes land in the platform**, through its Lander, as separate changes the CLI's phases wait on (below). This repository never carries Worker code. |
| C12 | **Interactive by default, scriptable by flags.** Every wizard answer has a flag; `--yes` skips confirmations but never the passkey. |

## v0.1: what the initial version ships

v0.1 needs no platform change, so it can ship before phases 2a and 4 land:

- **Sign-in without re-registering (stands in for C5).** The platform matches a redirect URI
  exactly, but a client may register several. The CLI registers four loopback URIs
  (`http://127.0.0.1:<port>/callback`, ports drawn once per Mac) and listens on the first one
  that is free. It registers again only when none is free or with `--reregister`. C5 still
  lands later, so any port works.
- **Uploads are signed with the space's mail-import key (stands in for C8).** This is how the
  Python client signs: an HMAC over each request, with a key the person sets in the Data
  Worker's secrets. The CLI keeps the key in the Keychain. Per-run grants issued on a passkey
  approval, and the `data-mail-local-import` card (C7), replace it in phase 4; until then the
  plan screen says which signing is in use.
- **Proton Mail through Bridge only.** The export method (phase 6) and the other providers
  come later. The wizard lists them as "(soon)".
- **No dry run yet.** The plan screen shows folders and message counts; the Worker's staged
  route has no dry-run mode for this path.

## Example session

```text
$ pigeon space authorize
? Pigeon host › https://platform.pigeon.dev
  Found authorization server  https://platform.pigeon.dev  (PKCE S256)
  Registering this Mac as "Pigeon CLI (Studio)"… done
  Opening your browser to sign in with your passkey…
  (If it does not open: https://platform.pigeon.dev/oauth/authorize?client_id=…)

  ⠋ Waiting for you to allow access in the browser…

      ┌ browser ─────────────────────────────────────────────────────┐
      │ Pigeon CLI (Studio) asks to act for you on pigeon.           │
      │ Sign in with your passkey to allow it.                       │
      │            [ Sign in with passkey and allow ]  ← Touch ID    │
      └──────────────────────────────────────────────────────────────┘

✔ Signed in as Person B
? Default space ›
  ❯ home-a        owner
    tenant-a      member
✔ Saved to the Keychain (dev.pigeon.cli / home-a). Tokens refresh by themselves for 30 days.

$ pigeon data import
? What do you want to import? ›
  ❯ Email
    Files from a bucket          (soon)
    Photos                       (soon)
? Which provider? ›
  ❯ Proton Mail
    iCloud Mail                  (soon)
    Gmail                        (soon)
    Fastmail                     (soon)
? How should pigeon read Proton Mail? ›
  ❯ Proton Mail Bridge (recommended: resumable, picks up new mail)
    A folder of .eml files exported from Proton
? Into which space? › home-a

  Checking home-a…
  ✔ Data is on
  ✔ Data Ingest Email is on
  ✔ Multipart publisher configured (messages over 25 MiB)

  Looking for Proton Mail Bridge…
  ✔ Bridge is listening on 127.0.0.1:1143 (STARTTLS)
? Bridge certificate › ~/Downloads/cert.pem
  (Bridge › Settings › Advanced › Export TLS certificates)
  SHA-256 7F:2A:…:C4  — trust this certificate? › Yes
? Bridge username › user@example.test
? Bridge password › ****************   (Bridge's generated password, not your Proton password)
? Remember the Bridge login in the Keychain? › Yes

  Reading folders (read-only, EXAMINE)…
? Folders to import (space to toggle) ›
  ◉ INBOX                 12,408 messages
  ◉ Sent                   4,112
  ◉ Archive               31,950
  ◉ Folders/Receipts       2,207
  ◉ Labels/Travel            318   (copies of messages in other folders: stored once)
  ◉ Spam                     611
  ◉ Trash                    904
  ◯ All Mail              (skipped: every message is in another folder)
? Dry run first? (checks matches, stores nothing) › No

  ── Plan ─────────────────────────────────────────────────
  Space         home-a
  Source        Proton Mail via Bridge · user@example.test
  Folders       7 of 8 · 52,510 messages · ≈ 9.8 GiB
  Mode          live (read-only on Proton; nothing moved, flagged or deleted)
  Estimate      ≈ 2 h 10 min at 10 MB/s (measured once the run starts)
  ─────────────────────────────────────────────────────────
? Start? › Yes

  Proposed approval "Import Proton Mail into home-a".
  Opening your browser to approve with your passkey…
  ⠋ Waiting for approval…
✔ Approved. Run 2026-12-03-mail-7f2a, upload grant valid until 2026-12-04 14:02.

  INBOX       ████████████████████░░░░  10,212/12,408   stored 9,880 · dup 332
  Sent        ██████░░░░░░░░░░░░░░░░░░   1,140/4,112
  Archive     waiting
  ↑ 2.1 GiB · 31 MB/s · ETA 1 h 48 min      (Ctrl-C pauses; resume with `pigeon data import --resume`)

✔ Done in 2 h 04 min.
  Messages     52,510 read · 51,307 stored · 1,203 duplicates · 0 failed
  Attachments  18,944 (6.1 GiB) · 2,310 shared with other messages
  Parse        3 warnings (see `pigeon data import status 2026-12-03-mail-7f2a`)
  Receipt      sent to the space's Jobs audit

  Next: run `pigeon data import --resume` again any time to pick up new mail,
  or set up forwarding to the space's capture address (Settings › Data › Email).
```

Non-interactive, the same run:

```sh
pigeon data import email --provider protonmail --via bridge --space home-a \
  --bridge-cert ~/Downloads/cert.pem --account user@example.test --all-folders --yes
```

## Commands

| Command | What it does | Calls |
|---|---|---|
| `pigeon space authorize [--host URL] [--space NAME]` | Discovery, registration (once), browser passkey sign-in, token exchange, Keychain | `/.well-known/oauth-authorization-server`, `/oauth/register`, `/oauth/authorize`, `/oauth/token` |
| `pigeon space list` | Spaces the person is a member of, the default marked | `instances_list` |
| `pigeon space status` | Who the CLI acts for, token expiry, the client's name | `users_whoami` |
| `pigeon space use NAME` | Sets the default space | local |
| `pigeon space signout [--revoke]` | Deletes the Keychain items; `--revoke` also revokes the client | `oauth_revoke` |
| `pigeon data import` | The wizard (below) | see the sequence |
| `pigeon data import --resume [RUN]` | Continues the last (or named) run from its checkpoint | grant renew, staged routes |
| `pigeon data import status [RUN]` | Progress, totals, per-folder results, parse warnings | `data_ingest_status`, `data_ingest_report` |

## Diagram: what changes

```mermaid
flowchart LR
  subgraph Mac["Person's Mac"]
    CLI["pigeon CLI (new)<br/>pigeon-fly/pigeon-cli"]
    KC[("macOS Keychain<br/>dev.pigeon.cli")]
    ST[("Checkpoint SQLite<br/>~/Library/Application Support/dev.pigeon.cli")]
    BR["Proton Mail Bridge<br/>127.0.0.1:1143 STARTTLS"]
    BRW["Browser<br/>passkey (Touch ID)"]
  end

  subgraph Platform["platform Worker"]
    OA["OAuth /oauth/*<br/>(changed: loopback any port)"]
    MCP["/mcp and /app/op<br/>(bearer)"]
    AP["Approvals<br/>(new card: data-mail-local-import)"]
  end

  subgraph Space["space's Data Worker"]
    GR["Upload grants (new)<br/>per run, 24 h, hashed"]
    MI["/data/mail-import/staged, /terminal<br/>(changed: accepts a grant)"]
    R2[("R2 + Data DB<br/>blobs, sightings")]
    JB[("Jobs audit")]
  end

  CLI -- "1 register, authorize (PKCE)" --> OA
  OA -- "passkey page" --> BRW
  BRW -- "code → 127.0.0.1 callback" --> CLI
  CLI <-- "tokens" --> KC
  CLI -- "2 reads: whoami, email status" --> MCP
  CLI -- "3 propose import" --> AP
  BRW -- "approve with passkey" --> AP
  AP -- "issue grant" --> GR
  CLI -- "4 IMAP read-only" --> BR
  CLI -- "5 1 MiB ranges + grant" --> MI
  MI --> R2
  MI --> JB
  CLI <--> ST
```

New boxes: the CLI, upload grants, the `data-mail-local-import` card. Changed: OAuth loopback
port matching, the mail-import routes accepting a grant as well as the HMAC signature.

### Sequence

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant C as pigeon CLI
  participant B as Browser
  participant O as Platform OAuth / MCP
  participant D as Data Worker
  participant X as Proton Bridge

  P->>C: pigeon space authorize
  C->>O: GET /.well-known/oauth-authorization-server
  C->>O: POST /oauth/register (first time only)
  C->>C: listen on 127.0.0.1:<free port>, PKCE verifier, state
  C->>B: open /oauth/authorize?…&redirect_uri=http://127.0.0.1:<port>/callback/<nonce>
  P->>B: passkey (Touch ID)
  B->>C: GET /callback/<nonce>?code&state
  C->>O: POST /oauth/token (code, verifier)
  O-->>C: access 1 h, refresh 30 d → Keychain

  P->>C: pigeon data import
  C->>O: data_email_status {space} (capability checks)
  C->>X: STARTTLS, LOGIN, LIST, EXAMINE (counts)
  C->>O: card_propose data-mail-local-import {space, account, provider, folders, mode}
  C->>B: open approval page
  P->>B: approve with passkey
  O->>D: approval → issue grant (hash stored)
  C->>O: approvals_status (poll) → grant
  loop each message, oldest UID first
    C->>X: UID FETCH BODY.PEEK[]<offset.1MiB>
    C->>D: POST /data/mail-import/staged (Bearer grant, frame + range)
    D-->>C: committed receipt
    C->>C: checkpoint UID
  end
  C->>D: POST /data/mail-import/terminal (redacted receipt)
```

## The wizard as a state machine

The wizard is data, not prompts sprinkled through code: each step reads the answers so far and
the probes, and answers the next question or a stop with a reason. That keeps every step
testable in the smoke suite without a terminal and lets flags pre-answer steps.

```
Kind ─► Provider ─► Method ─► Space ─► Checks ─► Source setup ─► Folders ─► Mode ─► Plan ─► Approve ─► Run ─► Receipt
                                         │            │
                                         └ stop: "Data Ingest Email is off in home-a. Enable it in
                                           Settings › Data (needs your passkey), then run again."
                                                      └ Bridge not listening: how to start it, or
                                                        switch to Export
```

| Step | Asks | Probes | Stops when |
|---|---|---|---|
| Kind | email (others listed as soon) | — | — |
| Provider | protonmail | — | — |
| Method | bridge / export | is `127.0.0.1:1143` open | — |
| Space | the default, or another | `whoami`, membership role (writer or above) | not a member |
| Checks | — | `data_email_status`: Data on, `data.email_import` on, multipart publisher | a part is off (says where to turn it on) |
| Source setup | bridge: certificate, username, password; export: folder | STARTTLS with the pinned cert, LOGIN; or the folder's `.eml` count | login fails, cert mismatch |
| Folders | multi-select, default all but All Mail | LIST + EXAMINE counts, SPECIAL-USE | none selected |
| Mode | dry run or live | — (the estimate uses the folders' sizes and a default rate; the run measures the real one) | — |
| Plan | confirm | — | declined |
| Approve | — (browser) | `approvals_status` | denied, expired |
| Run | Ctrl-C pauses | — | — |

## Repository layout

```
pigeon-cli/                   this repository, a Cargo workspace (native targets only)
  Cargo.toml                  workspace; deps pinned: pigeon-email, pigeon-ingest
                              (git = "https://github.com/pigeon-security/pigeon", rev = "<commit>")
  crates/pigeon-cli/          binary `pigeon`
    src/main.rs               clap tree: space {authorize,list,status,use,signout}, data import
    src/auth/                 discovery, registration, loopback server, PKCE, refresh
    src/store.rs              Keychain on macOS (security-framework), 0600 file elsewhere
    src/api.rs                /mcp tools/call and /app/op with the bearer, refresh on 401
    src/wizard/               the step machine (pure) and the inquire front end
    src/import/email/         Proton Bridge + export sources, staged upload, checkpoint, receipt
  crates/mail-sync/           sans-I/O IMAP4rev1 (STARTTLS, LIST, EXAMINE, UID FETCH ranges);
                              may move to the platform later for its Worker-side iCloud import
  tests/                      fake OAuth server, IMAP transcript replays (made-up mail),
                              wizard scenarios, staged-upload frames against pinned types
  docs/design.md              this file
  .github/workflows/          ci.yml (Linux + macOS), release.yml (macOS, on tag)
```

- Dependencies: clap, tokio, reqwest (rustls), inquire, indicatif, rusqlite (bundled),
  security-framework (macOS only), serde_json. `pigeon_core::oauth` is Worker-bound, so the CLI
  keeps its own small PKCE and form code.
- CI (GitHub Actions; macOS runners are free for public repositories): `fmt`, `clippy -D
  warnings`, tests on `ubuntu-latest` and `macos-latest`; a weekly job builds against the
  platform's `main` to catch drift before the pin moves.
- Releases: on a `v*` tag, a universal macOS binary (arm64 + x86_64), signed with a Developer ID
  and notarized (`notarytool`), attached to a GitHub Release with its SHA-256; a Homebrew tap
  (`pigeon-fly/homebrew-tap`) follows. Signing secrets live only in the repository's Actions
  secrets, in a `release` environment that needs a reviewer.
- Privacy: this repository is public. Examples use `home-a`, `tenant-a`, `Person B`,
  `user@example.test`; recorded IMAP transcripts are made up; no real space, account or path.

## Platform dependencies

These land in `pigeon-security/pigeon` (C14). The CLI phase that needs each is given.

| Platform change | Where | Needed by |
|---|---|---|
| Loopback redirects match on any port (C5); consent names "Pigeon CLI (computer)" | `src/core/src/oauth.rs`, `src/capabilities/src/oauth.rs` | phase 2 |
| Upload grants: issued on approval, hashed, per run, 24 h, renewable in the 14-day window | Data Worker (`src/data-worker`) | phase 4 |
| The `data-mail-local-import` approval card | `src/capabilities/src/cards`, console | phase 4 |
| Staged and terminal mail-import routes accept a grant beside the HMAC signature | `src/data-worker/src/mail_import.rs` | phase 4 |
| Upload route for Proton export objects under a grant | Data Worker | phase 6 |
| A plan entry pointing here | `docs/plans/cli.md` | phase 0 |

## Security notes

- The refresh token is the CLI's only lasting secret; it lives in the Keychain, never on disk
  in clear, never in logs. `signout --revoke` ends it server-side.
- The loopback listener binds `127.0.0.1` only, accepts exactly one request on the random
  `/callback/<nonce>` path, checks `state`, and closes.
- The Bridge password stays local (Keychain, only if the person says so). It is never sent to
  pigeon. Proton itself is read with `EXAMINE` and `BODY.PEEK`: nothing flagged, moved or
  deleted.
- The upload grant is write-only, scoped to one run, account and provider, and expires; the
  Data Worker still verifies every message's SHA-256 before it publishes.
- What the CLI writes is gated by the same approvals as the console: no approval, no grant.

## Phases

| # | What | Repo | Waits on | Done when |
|---|---|---|---|---|
| 0 | This design; the person answers the open questions | here | — | answers recorded below |
| 1 | Skeleton: workspace, clap tree, store (Keychain + file), `api.rs`, CI on Linux and macOS; `pigeon space status` with a pasted token | here | — | CI green on both |
| 2a | Loopback port matching; consent page names the CLI | platform | — | landed |
| 2b | **`pigeon space authorize`**: discovery, registration reused per Mac, loopback + PKCE, refresh; `list`, `use`, `signout --revoke` | here | 2a | a Mac signs in with a passkey; one registered client after three sign-ins |
| 3 | `mail-sync`: sans-I/O IMAP with transcript replays | here | — | replays pass |
| 4 | Upload grants, the `data-mail-local-import` card, routes accepting a grant | platform | — | a grant imports one made-up message in a test space; HMAC path unchanged |
| 5 | **`pigeon data import`, email › protonmail › bridge**: checks, folder picker, plan, approval, run with progress, checkpoint, `--resume`, `status`, terminal receipt | here | 3, 4 | a dry run, then a live run on the person's mailbox; counts match Bridge's |
| 6 | Proton **export** method (local manifest, upload, Worker-side `proton_export` run) | both | 5 | the export links to the Bridge copies by fingerprint |
| 7 | Release: signed, notarized universal binary on a tag; Homebrew tap; `pigeon --version` checks the platform's contract version | here | 5 | a download runs on a fresh Mac without Gatekeeper prompts |
| 8 | iCloud, Fastmail, Gmail in the same wizard; then files and photos | both | 7 | — |

## Open questions for the person

1. Should a signed-in CLI be allowed to **read** mail (`data_email_list`/`get`) too, or only
   import? This plan reads only status.
2. Bridge login in the Keychain by default, or ask every run?
3. Is Homebrew distribution wanted, or a direct download is enough?
4. A device-code flow (RFC 8628) for a Mac reached over SSH: wanted now, or later?
5. The licence: GPL-3.0-or-later like the platform, or something more permissive (MIT or
   Apache-2.0) for a client?
6. The binary name `pigeon`: an earlier `pigeon-cli` project exists elsewhere; should this one
   replace it, or install side by side under another name?

## Log

- 2026-12-03: designed. Read `src/capabilities/src/oauth.rs`, `src/core/src/oauth.rs`, ios.md's
  sign-in, mail-connectors.md (Proton through Bridge on the person's machine, historical import,
  local IMAP backfill) and `src/data-worker/tools/mail-import.py`. The registered clients show
  loopback clients registering again on each new port, hence C5. Nothing built.
- 2026-12-03: moved to its own public repository, `pigeon-fly/pigeon-cli` (C11, C13, C14):
  the platform's changes split out as platform dependencies, CI and releases on GitHub Actions.
- 2026-12-03: v0.1 scoped (above): several registered loopback ports, HMAC-signed uploads,
  Bridge only. Built with sub-agents in three parts: mail-sync, sign-in and API, import.
