//! Tiny client for vault-broker: run a command with secrets the agent never sees.
//!
//! Scaffold: implemented in follow-up PRs.

fn main() {
    println!("vault-exec {}", env!("CARGO_PKG_VERSION"));
}
