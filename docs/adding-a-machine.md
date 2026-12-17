# Adding a machine

1. Join it to your tailnet with `tailscale up`. Add `--ssh` on Linux servers to use Tailscale SSH.
2. Add a `[hosts.<name>]` table to `inventory/hosts.toml`, and its alias to a fragment in `ssh/config.d/`.
3. To reach it with a key, add your public key to its `~/.ssh/authorized_keys`. For administrators on Windows the file is `C:\ProgramData\ssh\administrators_authorized_keys`, and only Administrators and SYSTEM may have access to it.
4. If it logs in to other machines, generate a key on it with `ssh-keygen -t ed25519`. Commit only the `.pub` file, under `ssh/pubkeys/<name>/`. Never copy a private key between machines. If a laptop is lost, you then have one key to remove.
5. Record the key in `credentials.toml` and each login in `grants.toml`.
6. Write `docs/machines/<name>.md`: what runs there, on which ports, and how to recover it.
7. On the new machine, install `fleet`, clone your private repo to `~/.ssh/fleet`, run `git config core.hooksPath hooks`, then `fleet sync-ssh --apply`.
8. Run `fleet status` from another machine, and `fleet audit` on the new one.

## Removing a machine

1. Remove its keys from every `authorized_keys` and from GitHub.
2. Delete its Tailscale device.
3. Delete its host table, SSH alias and notes.
4. Delete its credentials and their `.pub` files, and every grant that names it. `fleet check` lists anything that still points at it.
