//! `fleet render`: what each Enforcement point should contain, from the Grants.
//! Read-only: it prints and never writes. Today it renders the authorized_keys
//! managed block per Host and Account.
//! [`block`] gives one account's block with what each line stands for, so
//! `fleet render --file` can show how it would change a real file.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::inventory::{Host, Inventory};
use crate::model::{Grant, GrantStatus, Model, Route};

pub const BEGIN: &str = "# BEGIN fleet";
pub const END: &str = "# END fleet";
/// The begin marker as render writes it.
pub const BEGIN_LINE: &str = "# BEGIN fleet (managed: edit inventory/grants.toml, not this block)";

/// Every Host with Grants, or only `host`.
pub fn run(
    root: &Path,
    inventory: &Inventory,
    model: &Model,
    host: Option<&str>,
) -> Result<String> {
    let hosts: Vec<&Host> = match host {
        Some(name) => vec![
            inventory
                .find(name)
                .with_context(|| format!("unknown host: {name}"))?,
        ],
        None => inventory
            .hosts
            .iter()
            .filter(|h| model.grants.iter().any(|g| g.host == h.name))
            .collect(),
    };
    let mut out = String::new();
    for (i, host) in hosts.into_iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&render_host(root, host, model)?);
    }
    Ok(out)
}

/// Key grants to `host` that render shows (all but planned ones), by account.
fn key_grants<'a>(model: &'a Model, host: &Host) -> BTreeMap<&'a str, Vec<&'a Grant>> {
    let mut by_account = BTreeMap::<&str, Vec<&Grant>>::new();
    for grant in &model.grants {
        if grant.host == host.name && grant.status != GrantStatus::Planned && grant.route.uses_key()
        {
            by_account.entry(&grant.account).or_default().push(grant);
        }
    }
    by_account
}

/// One account's managed block, `BEGIN` to `END`, and what its lines stand for.
pub struct Block {
    pub lines: Vec<String>,
    pub credentials: Vec<BlockCredential>,
}

/// A credential the block speaks for.
pub struct BlockCredential {
    pub name: String,
    /// `None` if its fingerprint isn't recorded.
    pub fingerprint: Option<String>,
    pub line: LineKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    /// A key line sshd will use.
    Live,
    /// Commented out: its grants are all unverified.
    Unverified,
    /// Only a comment: the public half is not in this repo, so the host's own
    /// line for it has to stay.
    External,
}

/// The managed block for `account` on `host`; empty if it has no key grants.
pub fn block(root: &Path, model: &Model, host: &Host, account: &str) -> Result<Block> {
    let grants = key_grants(model, host).remove(account).unwrap_or_default();
    let mut lines = vec![BEGIN_LINE.to_string()];
    let mut credentials = Vec::new();
    for (line, credential) in key_lines(root, model, &grants)? {
        lines.push(line);
        credentials.push(credential);
    }
    lines.push(END.to_string());
    Ok(Block { lines, credentials })
}

fn render_host(root: &Path, host: &Host, model: &Model) -> Result<String> {
    let by_account = key_grants(model, host);
    let tailnet: Vec<&Grant> = model
        .grants
        .iter()
        .filter(|g| {
            g.host == host.name
                && g.status != GrantStatus::Planned
                && g.route == Route::TailscaleSsh
        })
        .collect();

    let mut out = String::new();
    writeln!(out, "## {}", host.name)?;
    if by_account.is_empty() {
        writeln!(
            out,
            "# No key grants: authorized_keys holds nothing fleet manages."
        )?;
    }
    let windows = host.spec.os.as_deref() == Some("windows");
    for account in by_account.keys() {
        let file = if windows {
            format!(
                "C:\\Users\\{account}\\.ssh\\authorized_keys if {account} is not an administrator. \
                 For an administrator sshd reads only C:\\ProgramData\\ssh\\administrators_authorized_keys, \
                 which every administrator shares (ACL: Administrators and SYSTEM only), \
                 so lines there reach all administrator accounts"
            )
        } else {
            "~/.ssh/authorized_keys".to_string()
        };
        writeln!(out, "\n# {account}@{}: {file}", host.name)?;
        for line in block(root, model, host, account)?.lines {
            writeln!(out, "{line}")?;
        }
    }
    if !tailnet.is_empty() {
        writeln!(
            out,
            "\n# Tailscale SSH (enforced by the tailnet policy, not authorized_keys):"
        )?;
        for g in tailnet {
            let note = if g.status == GrantStatus::Unverified {
                " (unverified)"
            } else {
                ""
            };
            writeln!(out, "#   {} -> {}{note}", g.identity, g.account)?;
        }
    }
    Ok(out)
}

/// One line per credential. Two grants of one key to one account (say over the
/// tailnet and the public IP) share a line: sshd uses the first line that holds
/// the key, so separate lines would make the second unreachable.
fn key_lines(
    root: &Path,
    model: &Model,
    grants: &[&Grant],
) -> Result<Vec<(String, BlockCredential)>> {
    let mut by_credential = BTreeMap::<&str, Vec<&Grant>>::new();
    for grant in grants {
        let credential = grant
            .credential
            .as_deref()
            .context("key grant without a credential; run fleet check")?;
        by_credential.entry(credential).or_default().push(grant);
    }
    let mut lines = Vec::new();
    for (name, grants) in by_credential {
        let credential = model
            .credential(name)
            .with_context(|| format!("unknown credential {name}; run fleet check"))?;
        let about = |line| BlockCredential {
            name: name.to_string(),
            fingerprint: credential.fingerprint.clone(),
            line,
        };
        let Some(file) = &credential.public_key else {
            lines.push((
                format!(
                    "# {name}: public half not in this repo ({}); keep the host's existing line",
                    credential
                        .fingerprint
                        .as_deref()
                        .unwrap_or("no fingerprint")
                ),
                about(LineKind::External),
            ));
            continue;
        };
        let key = public_key(root, file)?;
        let effective = effective(&grants);
        let options = options(name, &effective)?;
        let sep = if options.is_empty() { "" } else { " " };
        // Shown, but not as a live line, until an audit confirms the grant.
        let unverified = effective
            .iter()
            .all(|g| g.status == GrantStatus::Unverified);
        let (prefix, kind) = if unverified {
            ("# unverified: ", LineKind::Unverified)
        } else {
            ("", LineKind::Live)
        };
        let mut about = about(kind);
        if let Ok(fingerprint) = crate::fingerprint::of_public_key(&key) {
            about.fingerprint = Some(fingerprint);
        }
        lines.push((format!("{prefix}{options}{sep}{key} fleet:{name}"), about));
    }
    Ok(lines)
}

/// The grants a key line is built from: the active ones, so an unverified
/// grant can't widen a live line; only when none is active, the unverified.
pub fn effective<'a>(grants: &[&'a Grant]) -> Vec<&'a Grant> {
    let active: Vec<&Grant> = grants
        .iter()
        .copied()
        .filter(|g| g.status == GrantStatus::Active)
        .collect();
    if active.is_empty() {
        grants.to_vec()
    } else {
        active
    }
}

/// The sources one key line should allow: the union of the grants' `from`,
/// or `None` (anywhere) if any grant has none.
pub fn expected_from(grants: &[&Grant]) -> Option<Vec<String>> {
    if grants.iter().any(|g| g.from.is_empty()) {
        return None;
    }
    let mut from: Vec<String> = grants.iter().flat_map(|g| g.from.clone()).collect();
    from.sort_unstable();
    from.dedup();
    Some(from)
}

/// `from=` per [`expected_from`]; `command=` must agree across grants.
fn options(name: &str, grants: &[&Grant]) -> Result<String> {
    let mut parts = Vec::new();
    if let Some(from) = expected_from(grants) {
        if let Some(bad) = from.iter().find(|f| !crate::model::is_source(f)) {
            bail!("credential {name}: from entry {bad:?} is not an address or pattern");
        }
        parts.push(format!("from=\"{}\"", from.join(",")));
    }
    let mut commands: Vec<Option<&str>> = grants.iter().map(|g| g.command.as_deref()).collect();
    commands.dedup();
    match commands.as_slice() {
        [Some(command)] => {
            if !crate::model::is_safe_command(command) {
                bail!("credential {name}: command has a quote, backslash or control character");
            }
            parts.push(format!("command=\"{command}\""));
        }
        [None] => {}
        _ => bail!("credential {name}: its grants to one account disagree on command"),
    }
    Ok(parts.join(","))
}

/// `<type> <base64>` from a .pub file, without its comment.
fn public_key(root: &Path, file: &str) -> Result<String> {
    let path = root.join(file);
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("can't read {}", path.display()))?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or_default();
    let (options, rest) = crate::fingerprint::split_options(line);
    let mut words = rest.split_whitespace();
    match (words.next(), words.next()) {
        (Some(kind), Some(blob)) if options.is_empty() && crate::fingerprint::is_key_type(kind) => {
            Ok(format!("{kind} {blob}"))
        }
        _ => bail!("{file} is not an OpenSSH public key"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const BOT: &str = include_str!("../tests/keys/bot.pub");

    /// A repo with one host, a person key (public half external) and an agent key.
    fn repo(grants: &str) -> (tempfile::TempDir, Inventory, Model) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let write = |file: &str, text: &str| {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write(
            "inventory/hosts.toml",
            "[hosts.h]\nos = \"linux\"\nts_ip = \"100.64.0.1\"\npublic_ip = \"198.51.100.1\"\naccounts = [\"a\", \"b\"]\n\
             [hosts.w]\nos = \"windows\"\nts_ip = \"100.64.0.2\"\naccounts = [\"me\"]\n",
        );
        write("ssh/pubkeys/h/bot.pub", BOT);
        write(
            "inventory/identities.toml",
            "[identities.me]\nkind = \"person\"\n[identities.bot]\nkind = \"agent\"\nruns_on = \"h\"\n",
        );
        write(
            "inventory/credentials.toml",
            "[credentials.bot-key]\nkind = \"ssh-key\"\nidentity = \"bot\"\nholder = \"h\"\n\
             fingerprint = \"SHA256:GeFckfYlcmfNLAgcYlAa2UPEMEWiHnm5BHri4xz1Og0\"\n\
             public_key = \"ssh/pubkeys/h/bot.pub\"\npurpose = \"p\"\n\
             [credentials.me-key]\nkind = \"ssh-key\"\nidentity = \"me\"\nexternal = \"laptop\"\n\
             fingerprint = \"SHA256:JFpTFO2xXeTynMWyt7b6rgNf9IoClqvUd7i3W9PsJSU\"\npurpose = \"p\"\n",
        );
        write("inventory/grants.toml", grants);
        let inventory = Inventory::load(root).unwrap();
        let model = Model::load(root).unwrap();
        (dir, inventory, model)
    }

    fn grant(identity: &str, account: &str, route: &str, extra: &str) -> String {
        let credential = match (route, identity) {
            ("tailscale-ssh" | "console", _) => String::new(),
            (_, "bot") => "credential = \"bot-key\"\n".into(),
            _ => "credential = \"me-key\"\n".into(),
        };
        format!(
            "[[grants]]\nidentity = \"{identity}\"\nhost = \"h\"\naccount = \"{account}\"\nroute = \"{route}\"\n{credential}{extra}reason = \"r\"\n"
        )
    }

    fn key() -> String {
        let mut words = BOT.split_whitespace();
        format!("{} {}", words.next().unwrap(), words.next().unwrap())
    }

    #[test]
    fn renders_a_managed_block_per_account() {
        let grants = [
            grant(
                "bot",
                "a",
                "key-tailnet",
                "from = [\"100.64.0.9\"]\ncommand = \"/bin/true\"\n",
            ),
            grant("me", "b", "key-public", ""),
            grant("me", "a", "tailscale-ssh", ""),
            grant("me", "b", "console", ""),
        ]
        .concat();
        let (dir, inventory, model) = repo(&grants);
        let out = run(dir.path(), &inventory, &model, Some("h")).unwrap();
        let expected = format!(
            "## h\n\
             \n# a@h: ~/.ssh/authorized_keys\n{BEGIN} (managed: edit inventory/grants.toml, not this block)\n\
             from=\"100.64.0.9\",command=\"/bin/true\" {} fleet:bot-key\n{END}\n\
             \n# b@h: ~/.ssh/authorized_keys\n{BEGIN} (managed: edit inventory/grants.toml, not this block)\n\
             # me-key: public half not in this repo (SHA256:JFpTFO2xXeTynMWyt7b6rgNf9IoClqvUd7i3W9PsJSU); keep the host's existing line\n{END}\n\
             \n# Tailscale SSH (enforced by the tailnet policy, not authorized_keys):\n#   me -> a\n",
            key()
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn one_line_per_key_with_merged_sources() {
        let grants = [
            grant("bot", "a", "key-tailnet", "from = [\"100.64.0.9\"]\n"),
            grant(
                "bot",
                "a",
                "key-public",
                "from = [\"203.0.113.5\", \"100.64.0.9\"]\n",
            ),
        ]
        .concat();
        let (dir, inventory, model) = repo(&grants);
        let out = run(dir.path(), &inventory, &model, Some("h")).unwrap();
        let lines: Vec<_> = out
            .lines()
            .filter(|l| l.contains("fleet:bot-key"))
            .collect();
        assert_eq!(
            lines,
            [format!(
                "from=\"100.64.0.9,203.0.113.5\" {} fleet:bot-key",
                key()
            )]
        );

        // One unrestricted grant makes the line unrestricted.
        let grants = [
            grant("bot", "a", "key-tailnet", "from = [\"100.64.0.9\"]\n"),
            grant("bot", "a", "key-public", ""),
        ]
        .concat();
        let (dir, inventory, model) = repo(&grants);
        let out = run(dir.path(), &inventory, &model, Some("h")).unwrap();
        assert!(
            out.contains(&format!("\n{} fleet:bot-key\n", key())),
            "{out}"
        );
    }

    #[test]
    fn conflicting_commands_are_an_error() {
        let grants = [
            grant("bot", "a", "key-tailnet", "command = \"/bin/a\"\n"),
            grant("bot", "a", "key-public", "command = \"/bin/b\"\n"),
        ]
        .concat();
        let (dir, inventory, model) = repo(&grants);
        let err = run(dir.path(), &inventory, &model, Some("h")).unwrap_err();
        assert!(format!("{err}").contains("disagree on command"), "{err}");

        let (dir, inventory, model) =
            repo(&grant("bot", "a", "key-public", "command = 'echo \"x\"'\n"));
        assert!(run(dir.path(), &inventory, &model, None).is_err());
    }

    #[test]
    fn planned_grants_and_other_hosts_are_left_out() {
        let grants = grant("bot", "a", "key-public", "status = \"planned\"\n");
        let (dir, inventory, model) = repo(&grants);
        let out = run(dir.path(), &inventory, &model, Some("h")).unwrap();
        assert_eq!(
            out,
            "## h\n# No key grants: authorized_keys holds nothing fleet manages.\n"
        );
        // Without --host, only hosts named by a grant.
        assert_eq!(run(dir.path(), &inventory, &model, None).unwrap(), out);
        assert!(run(dir.path(), &inventory, &model, Some("nope")).is_err());
    }

    #[test]
    fn unverified_grants_are_shown_commented_out() {
        let grants = [
            grant("bot", "a", "key-public", "status = \"unverified\"\n"),
            grant("me", "a", "tailscale-ssh", "status = \"unverified\"\n"),
        ]
        .concat();
        let (dir, inventory, model) = repo(&grants);
        let out = run(dir.path(), &inventory, &model, Some("h")).unwrap();
        assert!(
            out.contains(&format!("\n# unverified: {} fleet:bot-key\n", key())),
            "{out}"
        );
        assert!(out.contains("#   me -> a (unverified)\n"), "{out}");
    }

    #[test]
    fn an_unverified_grant_does_not_widen_a_live_line() {
        let grants = [
            grant("bot", "a", "key-tailnet", "from = [\"100.64.0.9\"]\n"),
            grant("bot", "a", "key-public", "status = \"unverified\"\n"),
        ]
        .concat();
        let (dir, inventory, model) = repo(&grants);
        let out = run(dir.path(), &inventory, &model, Some("h")).unwrap();
        assert!(
            out.contains(&format!("\nfrom=\"100.64.0.9\" {} fleet:bot-key\n", key())),
            "{out}"
        );
    }

    #[test]
    fn unsafe_values_are_refused() {
        let (dir, inventory, model) = repo(&grant(
            "bot",
            "a",
            "key-public",
            "from = [\"1.2.3.4\\\" x\"]\n",
        ));
        assert!(run(dir.path(), &inventory, &model, None).is_err());
        let (dir, inventory, model) =
            repo(&grant("bot", "a", "key-public", "command = \"a\\nb\"\n"));
        assert!(run(dir.path(), &inventory, &model, None).is_err());
    }

    #[test]
    fn windows_hosts_name_both_key_files() {
        let grants = grant("me", "me", "key-tailnet", "").replace("host = \"h\"", "host = \"w\"");
        let (dir, inventory, model) = repo(&grants);
        let out = run(dir.path(), &inventory, &model, Some("w")).unwrap();
        assert!(
            out.contains(
                "# me@w: C:\\Users\\me\\.ssh\\authorized_keys if me is not an administrator."
            ),
            "{out}"
        );
        assert!(out.contains("every administrator shares"), "{out}");
    }
}
