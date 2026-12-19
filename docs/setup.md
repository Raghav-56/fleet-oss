# Set up a Host over SSH

Use `fleet setup` when you want several machines to use the same version of a
mise configuration. Skip this step if you only need SSH aliases or access audits.

Start with a disposable Linux account. Fleet replaces the account's entire
`~/.config/mise` directory on apply. Review the pinned repositories before
you run even a plan. The Host runs mise with their configuration.

## Try an empty profile

Create an HTTPS Git repository for the setup files. Commit these three files
at the paths shown. The empty profile lets you check transport and recovery
before adding tools.

`loadout.toml`
```toml
[mise]
version = "2026.12.10"
[repos]
[components]
```

`miserc.toml`
```toml
[env_sets]
minimal = []
```

`hosts/lab/mise.host-lab.toml`
```toml
# Host-specific mise settings go here.
```

Push the commit. On the controller, put its HTTPS URL and full commit ID in
`inventory/setup.toml`. Replace both example values.

```toml
[loadout]
url = "https://example.org/team/loadout"
commit = "0123456789abcdef0123456789abcdef01234567"
```

In `inventory/hosts.toml`, use an SSH alias that already works with key
authentication. The controller needs Git access to the pinned repositories.
The remote account needs curl, sha256sum and mktemp for bootstrap.

```toml
[hosts.lab]
os = "linux"
ssh_alias = "lab"
accounts = ["alice"]
setup = { account = "alice", profile = "minimal", overlay = "lab" }
```

```sh
fleet check
fleet setup bootstrap lab
fleet setup bootstrap lab --apply
fleet setup plan lab
fleet setup apply lab
fleet setup status lab
```

Bootstrap previews by default. With `--apply`, it installs missing Fleet and
mise binaries in `~/.local/bin` and refuses to overwrite different builds.
For a different target architecture, pass `--host-binary PATH` with a trusted
Linux build for the Host. Status exits with 0 for a match, 1 for drift or 2
for an error.

## Recover an interrupted apply

First confirm that no apply is running. Read the Host's
`~/.config/fleet-setup.unfinished` marker and inspect the directories it names.
If the old tree still sits at `~/.config/mise`, leave it there. If the backup
exists, move any replacement tree to an unused path and rename the backup
to `~/.config/mise`. If the marker says `old tree none`, preserve any new
tree elsewhere to restore the previous empty state.

Remove the marker only after checking the restored state. Run status and plan
again before retrying. Restoring the directory does not undo package installs,
repository clones, dotfiles or Git settings. Check those separately.
