//! `fleet audit --github <user>`: the SSH keys registered on a GitHub account
//! against the Credentials that say `github = "auth"` or `"signing"`.
//! Reads GitHub's public key lists through `gh`; writes nothing.

use std::collections::BTreeSet;
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::audit::Finding;
use crate::fingerprint;
use crate::model::{CredentialStatus, GithubUse, Model};

/// Public keys registered on `user`'s account, one per line, for one use.
pub fn fetch(user: &str, kind: GithubUse) -> Result<Vec<String>> {
    if !is_user(user) {
        bail!("{user:?} is not a GitHub user name");
    }
    let endpoint = match kind {
        GithubUse::Auth => format!("users/{user}/keys"),
        GithubUse::Signing => format!("users/{user}/ssh_signing_keys"),
    };
    // GitHub pages these lists at 30; an unseen page would hide drift.
    let out = Command::new("gh")
        .args(["api", "--paginate", &endpoint, "--jq", ".[].key"])
        .output()
        .context("can't run gh; install the GitHub CLI and `gh auth login`")?;
    if !out.status.success() {
        bail!(
            "gh api {endpoint} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(key_lines(&String::from_utf8_lossy(&out.stdout)))
}

/// GitHub's rule: letters, digits and single inner hyphens, at most 39. The
/// name goes into an API path, so `..`, `/` or `?` must not.
pub fn is_user(name: &str) -> bool {
    (1..=39).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
}

fn key_lines(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// Findings for the keys registered for one use.
pub fn compare(model: &Model, kind: GithubUse, registered: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for key in registered {
        let fp = match fingerprint::of_public_key(key) {
            Ok(fp) => fp,
            Err(err) => {
                findings.push(Finding::Drift(format!("{kind}: unreadable key ({err})")));
                continue;
            }
        };
        let credential = model
            .credentials
            .iter()
            .find(|(_, c)| c.fingerprint.as_deref() == Some(fp.as_str()));
        let Some((name, credential)) = credential else {
            findings.push(Finding::Drift(format!(
                "{kind}: unknown key {fp}; record it in credentials.toml or remove it from GitHub"
            )));
            continue;
        };
        seen.insert(name.as_str());
        findings.push(if credential.status == CredentialStatus::Retired {
            Finding::Drift(format!("{kind}: {name} is retired but still registered"))
        } else if credential.github != Some(kind) {
            Finding::Drift(format!(
                "{kind}: {name} is registered, but credentials.toml doesn't say github = \"{kind}\""
            ))
        } else {
            Finding::Ok(format!("{kind}: {name}"))
        });
    }
    for (name, credential) in &model.credentials {
        if credential.github == Some(kind)
            && credential.status != CredentialStatus::Retired
            && !seen.contains(name.as_str())
        {
            findings.push(Finding::Drift(format!(
                "{kind}: {name} says github = \"{kind}\" but isn't registered"
            )));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOT: &str = include_str!("../tests/keys/bot.pub");
    const LAPTOP: &str = include_str!("../tests/keys/laptop.pub");
    const OLD: &str = include_str!("../tests/keys/old.pub");
    const STRANGER: &str = include_str!("../tests/keys/stranger.pub");

    fn model() -> Model {
        Model::parse(
            "[identities.me]\nkind = \"person\"\n",
            r#"
[credentials.auth-key]
kind = "ssh-key"
identity = "me"
external = "x"
fingerprint = "SHA256:GeFckfYlcmfNLAgcYlAa2UPEMEWiHnm5BHri4xz1Og0"
purpose = "p"
github = "auth"
[credentials.unflagged]
kind = "ssh-key"
identity = "me"
external = "x"
fingerprint = "SHA256:V6UEKVhZk0Rv58bibvtO3LdhLylHTptIQR6icKhZM0A"
purpose = "p"
[credentials.old]
kind = "ssh-key"
identity = "me"
external = "x"
fingerprint = "SHA256:DikYEg3s9XkYXssC11Y5ekVtlgqQeCOp8Qv1wgGRKnY"
purpose = "p"
status = "retired"
github = "auth"
"#,
            "",
        )
        .unwrap()
    }

    fn keys(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|l| l.trim().to_string()).collect()
    }

    fn text(findings: Vec<Finding>) -> Vec<String> {
        findings.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn matches_registered_keys_by_fingerprint() {
        assert_eq!(
            text(compare(&model(), GithubUse::Auth, &keys(&[BOT]))),
            ["ok: auth: auth-key"]
        );
    }

    #[test]
    fn reports_every_mismatch() {
        let registered = keys(&[LAPTOP, OLD, STRANGER, "garbage"]);
        assert_eq!(
            text(compare(&model(), GithubUse::Auth, &registered)),
            [
                "drift: auth: unflagged is registered, but credentials.toml doesn't say github = \"auth\"",
                "drift: auth: old is retired but still registered",
                "drift: auth: unknown key SHA256:nP13dlcK9Y2cmi4aAnnzW21yL0EAEuNQ5f2QGUIGO3U; record it in credentials.toml or remove it from GitHub",
                "drift: auth: unreadable key (no key type found)",
                "drift: auth: auth-key says github = \"auth\" but isn't registered",
            ]
        );
    }

    #[test]
    fn uses_are_kept_apart() {
        // An auth key registered for signing is drift for signing.
        let out = text(compare(&model(), GithubUse::Signing, &keys(&[BOT])));
        assert_eq!(
            out,
            [
                "drift: signing: auth-key is registered, but credentials.toml doesn't say github = \"signing\""
            ]
        );
    }

    #[test]
    fn user_names_stay_in_their_path() {
        for good in ["Some-User-1", "a", "x-y-z"] {
            assert!(is_user(good), "{good}");
        }
        for bad in [
            "",
            "x/../../zen",
            "a?per_page=1",
            "-a",
            "a-",
            "a--b",
            &"a".repeat(40),
        ] {
            assert!(!is_user(bad), "{bad}");
        }
        assert!(fetch("x/../y", GithubUse::Auth).is_err());
    }

    #[test]
    fn reads_one_key_per_line() {
        assert_eq!(key_lines(&format!("{BOT}\n\n{LAPTOP}")).len(), 2);
        assert!(key_lines("").is_empty());
    }

    #[test]
    fn nothing_registered_is_drift_for_recorded_uses() {
        let findings: Vec<_> = compare(&model(), GithubUse::Auth, &[])
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            findings,
            ["drift: auth: auth-key says github = \"auth\" but isn't registered"]
        );
    }
}
