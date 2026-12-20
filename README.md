# fleet

A small command-line tool for people with a handful of personal machines. You keep a private Git repo that lists your machines, their SSH aliases, and who may log in where. Use `fleet` to manage the machines in that inventory.

- It copies the right SSH config fragments to each machine.
- It shows which machines are online and whether SSH answers.
- It compares what you wrote down with what is really there: `authorized_keys`, the SSH keys on your GitHub account, and your Tailscale devices.
- It can [set up tools and dotfiles](docs/setup.md) over SSH and report what changed.

There is no server or daemon. `fleet` is one Rust binary that calls `git`, and `gh` and `tailscale` for the commands that need them.

```
$ fleet access
HOST    ACCOUNT  IDENTITY    KIND    ROUTE          CREDENTIAL    STATUS  LIMITS
laptop  alice    backup-job  agent   key-tailnet    backup-key    active  from=100.64.0.1 command
server  ubuntu   alice       person  tailscale-ssh  -             active  -
server  ubuntu   alice       person  key-public     alice-laptop  active  -
```

## Make your own

This repo is a GitHub template. It holds the CLI and an example inventory with fictional machines. Make a **private** copy, because your inventory maps your hosts, addresses and logins. On GitHub, choose **Use this template**, then **Private**. Or use `gh`:

```sh
gh repo create my-fleet --template Raghav-56/fleet-oss --private
gh repo clone my-fleet ~/.ssh/fleet
cd ~/.ssh/fleet
git config core.hooksPath hooks   # refuse commits that contain private keys
```

Then install the CLI with Rust 1.94 or newer:

```sh
cargo install --locked --path .
```

Or download a binary from the [releases page](https://github.com/Raghav-56/fleet-oss/releases) for Linux (x86_64, aarch64) or Windows (x86_64).

Now put your machines in:

1. Replace the examples in `inventory/`, `ssh/` and `docs/machines/`. Only `inventory/hosts.toml` is required. Delete the three other inventory files and `ssh/pubkeys/` if you only want the list and SSH config sync.
2. Run `fleet check` until it prints `ok`.
3. Put `Include ~/.ssh/config.d/*.sshconfig` at the top of `~/.ssh/config`.
4. Run `fleet sync-ssh` to preview, then `fleet sync-ssh --apply`.
5. Commit and push. Clone the repo to `~/.ssh/fleet` on your other machines. [docs/adding-a-machine.md](docs/adding-a-machine.md) covers each one.

| Path | What goes there |
|---|---|
| `inventory/` | Your machines, identities, keys and grants |
| `ssh/config.d/` | SSH config fragments that `sync-ssh` copies |
| `ssh/pubkeys/<host>/` | Public keys, grouped by the machine that holds the private half |
| `docs/machines/` | Notes for each machine |
| `AGENTS.md` | Rules for coding agents that work in the repo |
| `src/`, `tests/` | The CLI |

### Getting updates

`fleet self-update` installs the latest release from this repo. It needs `gh`, logged in. To also merge later source and doc changes into your copy, follow [docs/following-upstream.md](docs/following-upstream.md). If you only use release binaries, you can delete `src/`, `tests/`, `build.rs`, `Cargo.toml`, `Cargo.lock` and `.github/`.

## Commands

| Command | What it does |
|---|---|
| `fleet list` | Lists every host |
| `fleet show <host>` | Prints one host's record and the path of its notes |
| `fleet status` | Shows the Tailscale state and tries each SSH port |
| `fleet sync-ssh [--apply]` | Previews or writes this host's fragments in `~/.ssh/config.d` |
| `fleet update` | Runs `git pull`, then `sync-ssh --apply` |
| `fleet access [name]` | Shows who can reach what |
| `fleet check` | Looks for private keys in the repo and validates the inventory |
| `fleet render [--host X]` | Prints the `authorized_keys` lines each account should have |
| `fleet render --tailscale` | Prints the Tailscale policy rules your grants need |
| `fleet audit` | Compares this account's `authorized_keys` with your grants |
| `fleet audit --github <user>` | Compares the keys on a GitHub account with your records |
| `fleet audit --tailnet` | Compares `hosts.toml` with `tailscale status` |
| `fleet self-update` | Installs the latest release |

`fleet` looks for your repo at `--root`, then `$FLEET_ROOT`, then the current directory and its parents, then `~/.ssh/fleet`.

## Before you rely on it

- **`fleet` does not change access.** `render` and `audit` only print. You edit `authorized_keys` and the Tailscale policy yourself.
- **Write access to your private repo lets someone run commands on your machines.** `fleet update` deploys SSH config from it, and SSH config can run commands through `ProxyCommand`. Limit who can push.
- **The private key scan looks for PEM, OpenSSH and PuTTY key headers.** It does not find passwords or API tokens.
- **Releases are not signed.** `self-update` installs whatever the latest GitHub release holds.

## More

- [docs/model.md](docs/model.md): every field and rule, and what `render` and `audit` print
- [docs/following-upstream.md](docs/following-upstream.md): how to merge later changes from this repo into your copy, and send fixes back
- [docs/ssh-troubleshooting.md](docs/ssh-troubleshooting.md): what to check when SSH over Tailscale fails
- [GLOSSARY.md](GLOSSARY.md): the terms used in the docs and code

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- check
```

The end-to-end tests use a temporary repo and home directory, so they never touch your `~/.ssh`. The keys in `tests/keys/` and `ssh/pubkeys/` were generated for this repo, and their private halves were deleted.

To publish your own version, change `repository` in `Cargo.toml`, then push a `v*` tag. `self-update` downloads from that repository.

## License

[Apache-2.0](LICENSE)
