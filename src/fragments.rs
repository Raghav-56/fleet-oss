//! SSH config fragments against the Credential register: each `IdentityFile`
//! a host deploys should be a Credential that host holds.

use std::path::Path;

use crate::inventory::{self, Inventory};
use crate::model::{CredentialStatus, Model};

/// The key file names (`id_ed25519`, not the path) a fragment's
/// `IdentityFile` lines point at, in order.
pub fn identity_files(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            // `IdentityFile x` or `IdentityFile=x`; keywords are case-insensitive.
            let (keyword, value) = line
                .split_once(|c: char| c == '=' || c.is_whitespace())
                .unwrap_or((line, ""));
            keyword.eq_ignore_ascii_case("identityfile").then(|| {
                let value = value.trim_start_matches(|c: char| c == '=' || c.is_whitespace());
                let value = value.trim().trim_matches('"');
                value
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(value)
                    .to_string()
            })
        })
        // `none` and `%h`-style tokens name no fixed file.
        .filter(|name| !name.is_empty() && name != "none" && !name.contains('%'))
        .collect()
}

/// Warnings for IdentityFiles a host deploys but doesn't hold as a Credential.
pub fn check(inventory: &Inventory, model: &Model, root: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    for host in &inventory.hosts {
        for fragment in &host.spec.ssh_fragments {
            let Ok(text) = std::fs::read_to_string(inventory::fragment_path(root, fragment)) else {
                continue; // A missing fragment is an inventory problem already.
            };
            for file in identity_files(&text) {
                let same_name: Vec<_> = model
                    .credentials
                    .iter()
                    .filter(|(_, c)| {
                        c.public_key
                            .as_deref()
                            .and_then(|p| p.rsplit(['/', '\\']).next())
                            .and_then(|p| p.strip_suffix(".pub"))
                            == Some(file.as_str())
                    })
                    .collect();
                let held_here = same_name
                    .iter()
                    .find(|(_, c)| c.holder.as_deref() == Some(host.name.as_str()));
                let at = format!("host {}: fragment {fragment} uses {file}", host.name);
                match held_here {
                    Some((name, c)) if c.status == CredentialStatus::Retired => {
                        warnings.push(format!("{at}, which is retired credential {name}"));
                    }
                    Some(_) => {}
                    None => {
                        let elsewhere: Vec<String> = same_name
                            .iter()
                            .map(|(name, c)| {
                                let holder = c.holder.as_deref().or(c.external.as_deref());
                                format!("{name} on {}", holder.unwrap_or("?"))
                            })
                            .collect();
                        warnings.push(if elsewhere.is_empty() {
                            format!("{at}, which no credential held there records")
                        } else {
                            format!("{at}, which is held elsewhere ({})", elsewhere.join(", "))
                        });
                    }
                }
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reads_identity_file_names() {
        let text = "Host a\n    IdentityFile ~/.ssh/id_a\n  identityfile=\"C:\\\\keys\\\\id_b\"\n# IdentityFile ~/.ssh/commented\nIdentitiesOnly yes\nIdentityFile none\nIdentityFile ~/.ssh/id_%h\n";
        assert_eq!(identity_files(text), ["id_a", "id_b"]);
    }

    #[test]
    fn warns_about_keys_a_host_does_not_hold() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("ssh/config.d")).unwrap();
        fs::write(
            inventory::fragment_path(root, "f"),
            "Host x\n  IdentityFile ~/.ssh/mine\n  IdentityFile ~/.ssh/theirs\n  IdentityFile ~/.ssh/old\n  IdentityFile ~/.ssh/nobody\n",
        )
        .unwrap();
        let inventory =
            Inventory::parse("[hosts.a]\nssh_fragments = [\"f\"]\n[hosts.b]\n").unwrap();
        let cred = |name: &str, holder: &str, status: &str| {
            format!(
                "[credentials.{name}]\nkind = \"ssh-key\"\nidentity = \"me\"\nholder = \"{holder}\"\n\
                 fingerprint = \"SHA256:x\"\npublic_key = \"ssh/pubkeys/{holder}/{name}.pub\"\n\
                 purpose = \"p\"\nstatus = \"{status}\"\n"
            )
        };
        let credentials = [
            cred("mine", "a", "active"),
            cred("theirs", "b", "active"),
            cred("old", "a", "retired"),
        ]
        .concat();
        let model = Model::parse("[identities.me]\nkind = \"person\"\n", &credentials, "").unwrap();
        assert_eq!(
            check(&inventory, &model, root),
            [
                "host a: fragment f uses theirs, which is held elsewhere (theirs on b)",
                "host a: fragment f uses old, which is retired credential old",
                "host a: fragment f uses nobody, which no credential held there records",
            ]
        );
    }
}
