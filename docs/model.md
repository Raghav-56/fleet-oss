# Access model reference

Who may reach what, with which **Credential**, by which **Route**. Terms in bold are in [GLOSSARY.md](../GLOSSARY.md).

| File | Holds |
|---|---|
| `inventory/hosts.toml` | **Hosts**. `accounts` lists the OS logins a **Grant** may land in. `owner` is the device's tailnet owner as `tailscale status` shows it: a login such as `alice@github`, or a tag such as `tag:server` |
| `inventory/identities.toml` | **Identities**, one `[identities.<name>]` table each |
| `inventory/credentials.toml` | **Credentials**, one `[credentials.<name>]` table each. This is the key register |
| `inventory/grants.toml` | **Grants**, one `[[grants]]` entry each |

`fleet check` validates the model. `fleet access [identity|host]` prints the matrix. `fleet render` prints the authorized_keys block each **Account** should hold, and `fleet audit` compares one authorized_keys file with it. Both are read-only. A missing file counts as empty. An unknown field is an error, so a misspelt `expires` can't silently drop a limit.

## Fields

### Identity

| Field | Required | Meaning |
|---|---|---|
| `kind` | yes | `person`, `agent` or `device` |
| `runs_on` | agent: this or `external` | The **Host** the **Agent** runs on |
| `external` | agent: this or `runs_on` | Where it runs outside the fleet, e.g. a GitHub-hosted runner |
| `tag` | agent on Tailscale SSH | Its own tailnet tag, e.g. `tag:ci` |
| `tailnet_login` | no | A **Person**'s tailnet login, e.g. `alice@github` |
| `notes` | no | Free text |

### Credential

| Field | Required | Meaning |
|---|---|---|
| `kind` | yes | `ssh-key`, `api-token` or `tailnet-node-key` (a device's key in tailscaled state; recorded when it is not the Host's own Device) |
| `identity` | yes | The **Identity** it proves |
| `holder` | this or `external` | The **Host** holding the private half |
| `external` | this or `holder` | Where the private half lives outside the fleet: another **Person**'s device, a CI secret |
| `fingerprint` | ssh-key | `SHA256:…` as `ssh-keygen -lf` prints it |
| `public_key` | no | Repo path of the `.pub` file, under `ssh/pubkeys/`, holding one key. `fleet check` recomputes its fingerprint |
| `purpose` | yes | What it is for |
| `status` | no | `active` (default), `unknown` (purpose not established) or `retired` (removed from every **Enforcement point** that grants a shell; copies of the private half may remain, see `notes`) |
| `github` | no | `auth` or `signing`: how the key is registered on the owner's GitHub account. `fleet audit --github <user>` checks it |
| `created`, `rotate_by` | no | Dates, e.g. `2027-06-01` |
| `notes` | no | Free text |

### Grant

| Field | Required | Meaning |
|---|---|---|
| `identity`, `host`, `account` | yes | Who reaches which **Account** on which **Host** |
| `route` | yes | `tailscale-ssh`, `key-tailnet`, `key-public` or `console` |
| `credential` | key routes only | The **Credential** used |
| `from` | no, key routes | Source addresses (`from=` in authorized_keys) |
| `command` | no, key routes | Forced command (`command=`) |
| `expires` | no | Date after which the **Grant** should be gone |
| `status` | no | `active` (default, confirmed at the **Enforcement point**), `unverified` (seen only indirectly: SSH config, a runbook sentence) or `planned` (decided, not in any **Enforcement point** yet) |
| `reason` | yes | Why it exists |
| `evidence` | no | Where it was observed or decided |

## Rules

`fleet check` fails on a **problem** and prints a **warning** without failing.

| Rule | Level |
|---|---|
| Every reference (identity, host, account, credential, `runs_on`, `holder`) exists. TOML itself rejects a repeated name | problem |
| Identity and credential names use only letters, digits, `.`, `_` and `-`, since they end up in rendered lines | problem |
| No two grants share identity, host, account, route and credential; each has a reason | problem |
| `expires` and `rotate_by` are dates, not bare times | problem |
| A host's `ssh_user` is one of its `accounts` | problem |
| An **Agent** sets exactly one of `runs_on` and `external`; only an **Agent** has `runs_on` | problem |
| A **Credential** sets exactly one of `holder` and `external`, and has a purpose | problem |
| Only an ssh-key sets `github` | problem |
| An ssh-key has a well-formed fingerprint, unique across credentials, matching its `public_key` file | problem |
| `public_key` is a path under `ssh/pubkeys/` to a file with exactly one key (`#` lines skipped) | problem |
| Once any model file exists, every `ssh/pubkeys/**/*.pub` is some credential's `public_key` | problem |
| Key routes name a credential of kind `ssh-key`; other routes name none and set no `from` or `command` | problem |
| `from` entries are addresses, CIDRs or sshd patterns (letters, digits, `.:/*?!-_`); `command` has no quote, backslash or control character, so neither can break out of the rendered line | problem |
| A **Grant**'s credential belongs to the **Grant**'s own identity (no **Agent** uses a **Person**'s key) | problem |
| A **Grant** doesn't use a retired credential | problem |
| The route fits the host: Tailscale SSH needs Linux or macOS and a `ts_ip`, `key-tailnet` a `ts_ip`, `key-public` a `public_ip` | problem |
| A Tailscale SSH **Grant**, `planned` ones included, can be written as a tailnet rule: the host's `owner` is a tag, or is exactly the **Identity**'s own `tailnet_login` (Tailscale reaches another login's untagged device only through a tag) | problem |
| A **Person** with a Tailscale SSH **Grant** has a `tailnet_login` | warning |
| An **Agent** on Tailscale SSH has its own `tag`, which starts with `tag:` | problem |
| An **Agent**'s key **Grant** has neither `from` nor `command` | warning |
| A credential's status is `unknown`, or it is past `rotate_by` (retired ones excepted) | warning |
| An **Agent**'s credential is held on a different **Host** than the one it runs on | warning |
| A **Host** deploys an SSH fragment whose `IdentityFile` isn't a non-retired credential held on that **Host**. Matched by file name against `public_key`, so a credential without one never matches; `none` and `%` tokens are skipped | warning |
| A **Grant** is past `expires` | warning |

Not yet checked: that Tailscale SSH **Grants** match your real tailnet policy. `fleet render --tailscale` prints the rules the **Grants** imply, for you to compare.

## Render and audit

`fleet render [--host X]` prints, per **Account** with key **Grants**, a block between `# BEGIN fleet` and `# END fleet`:

- One line per **Credential**, ending in `fleet:<credential>`. `from=` is the union of its **Grants**' sources, or absent if any of them is unrestricted. `command=` must agree across them. Only `active` **Grants** count when the **Credential** has any, so an `unverified` one can't widen a live line.
- On Windows, an administrator's keys go in `administrators_authorized_keys`, which every administrator shares. A line there reaches all administrator **Accounts**.
- A **Credential** whose public half isn't in the repo (another **Person**'s key) appears as a comment with its fingerprint. Keep the host's existing line for it.
- An `unverified` **Grant** appears commented out (`# unverified: …`), and a `planned` one not at all.
- Tailscale SSH **Grants** are listed as comments. The tailnet policy enforces them, not authorized_keys.

`fleet render --host X --account A --file PATH` shows what that block would change in a real authorized_keys file, as a future `fleet apply` would write it. It still writes nothing.

- **Where the block goes.** The block replaces the file's one managed block in place, or is appended to the end. Every byte outside the block is kept, including each line's own ending (LF or CRLF), a BOM and an unterminated last line; new block lines take the old block's line ending, or the file's. The preview reports "no change" only when the result is byte-identical. Markers are lines that are exactly `# BEGIN fleet`, exactly the begin line render prints, or exactly `# END fleet`. The file must be UTF-8. A file with an unmatched marker, two blocks, or a line that looks like a marker but isn't one exactly (indented, trailing spaces, `# BEGIN fleetwood`) is refused: fleet doesn't guess which lines it owns.
- **Accounts.** The **Account** must be listed under the **Host**'s `accounts` in `hosts.toml`, since a misspelt name would preview an empty block over a real one. Windows hosts are refused: administrators share `administrators_authorized_keys`, which needs one block for all of them, and that isn't built yet.
- **Notes on the lines outside it.** The notes say where the block's keys also appear and what sshd's line order means for that. They don't judge whether sshd accepts those lines' options; `fleet audit` compares options with the **Grants**. sshd tries lines in order and uses the first one that authorizes the connection. A managed **Credential** that also appears before the block can decide what that key may do, so the note says to remove it. One after the block can be reached for a connection the block's line refuses (say, from outside its `from=`), so it can allow more than the **Grants**. On a line that starts with a BOM, sshd reads the BOM as part of the line, so that key never matches. A **Credential** whose public half isn't in the repo must keep its own line outside the block, so the note lists every such line, or says that no line outside the block holds it. The same goes for an `unverified` one: the lines outside, not fleet, decide whether it gets in. Any other key lines are only counted; `fleet audit` explains them.

`fleet render --tailscale` prints the tailnet policy rules the Tailscale SSH **Grants** imply, as HuJSON. It writes nothing.
- **Two rules per Grant.** Each **Grant** needs a `grants` entry opening `tcp:22` and an `ssh` rule naming the **Account**, because Tailscale SSH needs both. Rules with the same source and destination are merged.
- **Sources.** A **Person** is named by `tailnet_login`, an **Agent** by `tag`.
- **Destinations.** A tagged host is named by its tag. An untagged host is reached through `autogroup:self` in the `ssh` rule, and through its `ts_ip` in the network grant. `autogroup:self` reaches every device that login owns that runs Tailscale SSH, and a tag reaches every device that carries it. Give a host its own tag to narrow either.
- **Action.** Every rule is `accept`, for **People** and **Agents** alike. The tailnet login and device keys already authenticate the source. Check mode would make a **Person** sign in again every 12 hours, and changing that period (`checkPeriod`) needs Tailscale's Premium plan.
- **Not carried over.** `expires` isn't enforced by the rule; `fleet check` warns once it passes. A **Device** with a `tailnet_login` is treated like a **Person**.
- **Status.** `unverified` **Grants** are commented out and `planned` ones are left out, as in the authorized_keys block. **Grants** that can't be rendered are listed at the end with the reason.

`fleet audit [--host X] [--account A] [--file F]` reads one authorized_keys file (default `~/.ssh/authorized_keys` of the current user) and matches every key by fingerprint:

| Line | Meaning |
|---|---|
| `ok` | Granted and present, with the expected `from=` and `command=`, and otherwise only options that narrow access (`restrict`, `no-pty`, `no-port-forwarding`, `no-agent-forwarding`, `no-x11-forwarding`, `no-user-rc`, `verify-required`, `expiry-time`) |
| `confirms` | Present, and the only **Grants** for it are `unverified`: set them to `active` |
| `drift` | An unknown key, a retired or ungranted key, a repeated key (sshd tries a later copy when an earlier line refuses the connection, so the audit also compares that copy's options with the **Grants**), a key on a line that starts with a byte-order mark (sshd reads the mark as part of the line, so the key never matches; a granted key whose only copy is such a line counts as missing; deleting just the mark can turn the line on as written), a `from=` or `command=` that differs from the **Grants**, any other option (`cert-authority`, `environment=`, `permitopen=`, `no-touch-required`, …), a repeated `from=` or `command=`, options sshd refuses (an unquoted value, text after a closing quote, a flag given a value; the line then grants nothing), or a granted key that is missing. Options are parsed as sshd parses them: names without regard to case, `\"` as the only escape, and a space or tab ending the field |

It exits 1 when there is drift. It never writes.

`fleet audit --github <user>` reads the account's public authentication and signing keys through `gh api --paginate` (no extra token scope) and matches them by fingerprint. A registered key is `ok` when its **Credential** says that `github` use. It is `drift` when the key is unknown, the **Credential** is retired, or the use isn't recorded. A **Credential** whose `github` use is recorded but isn't registered is also `drift`.

`fleet audit --tailnet` reads `tailscale status --json` and matches each device to the **Host** with its Tailscale IP. A device is `drift` when its owner (its tags, or its login) or its MagicDNS name or OS differs from `hosts.toml`, or when no **Host** has its address. A **Host** whose `ts_ip` is not in the tailnet is `drift` too. An `owner` without `@` matches the login's local part with any provider, so a person's email address need not be in the repo; prefer the full login where it is public. An empty owner never matches. The audit refuses to run unless tailscale reports `Running`, since a stopped client lists no devices.

Nothing writes the block for you yet. Paste it in yourself, and keep a second way into the host open while you do.
