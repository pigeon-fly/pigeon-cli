# Contributing

- `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo test --workspace` must pass on Linux and macOS (CI runs both).
- This repository is public. Never commit a real space, person, account, address, bucket,
  domain or path. Use `home-a`, `tenant-a`, `Person B`, `user@example.test`, `example.test`.
  IMAP transcripts in tests are made up.
- Platform-side changes (OAuth, the Data Worker, approval cards) belong in
  `pigeon-security/pigeon`, not here (docs/design.md, C14).
