//! `fleet check`: no private keys in the repo, and a consistent inventory.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::inventory::Inventory;
use crate::model::Model;

// Split so this file doesn't match its own scan.
const PRIVATE_MARKERS: [&str; 2] = [
    concat!("PRIVATE ", "KEY-----"),
    concat!("PuTTY-User-", "Key-File"),
];

pub fn run(root: &Path) -> Result<()> {
    let files = repo_files(root)?;
    let mut failures = Vec::new();

    let leaked = files_with_keys(root, &files)?;
    if !leaked.is_empty() {
        failures.push(format!(
            "Private key material found, do not commit:\n  {}",
            leaked.join("\n  ")
        ));
    }
    // Loaded after the scan so a broken inventory can't hide a leaked key.
    match Inventory::load(root) {
        Ok(inventory) => {
            let problems = inventory.validate(root);
            if !problems.is_empty() {
                failures.push(format!("Inventory problems:\n  {}", problems.join("\n  ")));
            }
            match Model::load(root) {
                Ok(model) => {
                    let today = chrono::Local::now().date_naive();
                    let report = model.validate(&inventory, root, today);
                    for warning in &report.warnings {
                        println!("warning: {warning}");
                    }
                    if !report.problems.is_empty() {
                        failures.push(format!(
                            "Access model problems:\n  {}",
                            report.problems.join("\n  ")
                        ));
                    }
                }
                Err(err) => failures.push(format!("{err:#}")),
            }
        }
        Err(err) => failures.push(format!("{err:#}")),
    }

    if !failures.is_empty() {
        bail!("{}", failures.join("\n"));
    }
    println!("ok: {} files, no private key material.", files.len());
    Ok(())
}

/// Tracked and untracked-but-not-ignored files, relative to `root`.
fn repo_files(root: &Path) -> Result<Vec<String>> {
    let out = Command::new("git")
        .args(["ls-files", "-z", "-co", "--exclude-standard"])
        .current_dir(root)
        .output()
        .context("can't run git")?;
    if !out.status.success() {
        bail!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect())
}

fn files_with_keys(root: &Path, files: &[String]) -> Result<Vec<String>> {
    let mut leaked = Vec::new();
    for file in files {
        let path = root.join(file);
        if !path.is_file() {
            continue;
        }
        let content =
            std::fs::read(&path).with_context(|| format!("can't read {}", path.display()))?;
        if has_marker(&content) {
            leaked.push(file.clone());
        }
    }
    Ok(leaked)
}

fn has_marker(content: &[u8]) -> bool {
    PRIVATE_MARKERS.iter().any(|marker| {
        content
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn detects_each_marker() {
        for marker in PRIVATE_MARKERS {
            assert!(has_marker(format!("junk\n{marker}\njunk").as_bytes()));
        }
        assert!(!has_marker(b"ssh-ed25519 AAAA public key"));
        assert!(!has_marker(b""));
    }

    #[test]
    fn own_sources_do_not_match() {
        assert!(!has_marker(include_bytes!("check.rs")));
    }

    #[test]
    fn scans_untracked_files_but_not_ignored_ones() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let init = Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap();
        assert!(init.success());
        fs::write(root.join(".gitignore"), "ignored\n").unwrap();
        fs::write(root.join("ignored"), PRIVATE_MARKERS[0]).unwrap();
        fs::write(root.join("clean"), "nothing here").unwrap();
        fs::write(root.join("leaked file"), PRIVATE_MARKERS[0]).unwrap();

        let files = repo_files(root).unwrap();
        assert_eq!(files_with_keys(root, &files).unwrap(), ["leaked file"]);
    }
}
