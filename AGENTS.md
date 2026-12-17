# Notes for coding agents

- `inventory/hosts.toml` is the source of truth for machines. Update it when you learn a fact about a host.
- Record services, ports, quirks and fixes in `docs/machines/<host>.md`, not in agent memory, so every machine and agent sees them.
- Never write private keys, passwords or tokens into this repo. Run `fleet check` before committing.
- An agent never uses a person's key. Each agent gets its own credential and grant.
- Edit SSH aliases in `ssh/config.d/`, then run `fleet sync-ssh --apply`. `~/.ssh/config.d` is a deployed copy.
- The CLI is in `src/`. Before committing code, run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test`. Never test against the real `~/.ssh`: use the temporary repo and home in `tests/common`.
- A private copy of this template can follow `Raghav-56/fleet-oss`. Before changing `src/`, check for updates there as described in `docs/following-upstream.md`. Show the person what an update changes before you merge it. Never push the private copy, its branches or its inventory to fleet-oss. Send generic fixes from a separate fork.
