# Contributing

Thanks for helping! This is a security tool, so changes are reviewed with that in mind.

## Development

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check && cargo audit --deny warnings   # supply chain
```

Docker-backed tests (need a local Docker daemon):

```sh
VAULT_BROKER_DOCKER_TESTS=1 cargo test -p sandbox -- --nocapture
cargo build && tests/e2e.sh
```

## Layout

| crate | what |
|---|---|
| `crates/broker` | `vault-broker` binary: HTTP API, agent tokens, CLI (`serve`, `agent`, `audit`, `check`) |
| `crates/vault-exec` | tiny client used by agents |
| `crates/policy` | `policy.yaml` schema, validation, decisions, worktree → project mapping |
| `crates/redact` | streaming redaction of secret values and encodings |
| `crates/sandbox` | disposable Docker container per command (bollard) |
| `crates/backends` | `SecretBackend` trait, `bw` CLI backend, file/memory backends |
| `crates/audit` | JSONL audit log |

## Rules

- Never log, print, audit or return secret values — not even in errors or tests' output.
- Every behaviour change comes with a test. Redaction and policy changes need tests for
  the bypass you are closing.
- Dependencies: pin exact versions (`=x.y.z`) in the workspace `Cargo.toml`, prefer
  releases that are at least 7 days old, keep the dependency count small, and make sure
  `cargo deny` and `cargo audit` pass. GitHub Actions are pinned by commit SHA.
- CI runs on GitHub-hosted runners only.
- Small, focused PRs. By contributing you agree your work is licensed under the MIT license.
