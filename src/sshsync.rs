//! Deploying a host's SSH fragments into `~/.ssh/config.d`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::inventory::{self, Inventory};

/// `git pull --ff-only`, then apply this host's fragments from the new inventory.
pub fn update(root: &Path, host: Option<&str>) -> Result<()> {
    let pulled = Command::new("git")
        .args(["pull", "--ff-only", "-q"])
        .current_dir(root)
        .status()
        .context("can't run git")?;
    if !pulled.success() {
        bail!("git pull failed; resolve it, then re-run.");
    }
    run(root, &Inventory::load(root)?, host, true)
}

pub fn run(root: &Path, inventory: &Inventory, host: Option<&str>, apply: bool) -> Result<()> {
    let hostname = gethostname::gethostname().to_string_lossy().into_owned();
    let name = host.or_else(|| this_host(inventory, &hostname));
    let Some(host) = name.and_then(|name| inventory.get(name)) else {
        bail!("can't tell which inventory host this is ({hostname}); pass --host <name>");
    };
    let wanted = &host.spec.ssh_fragments;
    if wanted.is_empty() {
        bail!("{} has no ssh_fragments in inventory/hosts.toml", host.name);
    }
    println!("host {}: fragments {}", host.name, wanted.join(", "));

    let ssh_dir = std::env::home_dir()
        .context("no home directory")?
        .join(".ssh");
    let dst_dir = ssh_dir.join("config.d");
    fs::create_dir_all(&dst_dir).with_context(|| format!("can't create {}", dst_dir.display()))?;

    let changes = plan(root, wanted, &dst_dir)?;
    if changes.is_empty() {
        println!("~/.ssh/config.d already matches the repo.");
        return Ok(());
    }
    for change in &changes {
        let verb = if change.dst.exists() { "update" } else { "add" };
        println!("{verb:6} {}", change.dst.display());
    }
    if !apply {
        println!(
            "\nDry run. Re-run with --apply to write (existing files get a .bak-<timestamp> copy)."
        );
        return Ok(());
    }

    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    write(&changes, &stamp)?;

    let main_config = fs::read(ssh_dir.join("config")).unwrap_or_default();
    if !String::from_utf8_lossy(&main_config).contains("config.d/*.sshconfig") {
        println!("\nNote: ~/.ssh/config has no `Include ~/.ssh/config.d/*.sshconfig`; add it.");
    }
    println!("done.");
    Ok(())
}

/// The inventory host whose name or Tailscale name matches the short hostname.
pub fn this_host<'a>(inventory: &'a Inventory, hostname: &str) -> Option<&'a str> {
    let me = hostname
        .split('.')
        .next()
        .unwrap_or_default()
        .to_lowercase();
    inventory
        .hosts
        .iter()
        .find(|host| {
            let ts_name = host.spec.ts_name.as_deref().unwrap_or_default();
            me == host.name.to_lowercase() || me == ts_name.to_lowercase()
        })
        .map(|host| host.name.as_str())
}

struct Change {
    src: PathBuf,
    dst: PathBuf,
    content: Vec<u8>,
}

/// The fragments whose deployed copy differs from the repo.
fn plan(root: &Path, wanted: &[String], dst_dir: &Path) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    for fragment in wanted {
        let src = inventory::fragment_path(root, fragment);
        if !src.is_file() {
            bail!("missing fragment {}", src.display());
        }
        let content = with_final_newline(
            fs::read(&src).with_context(|| format!("can't read {}", src.display()))?,
        );
        let dst = dst_dir.join(format!("{fragment}.sshconfig"));
        if dst.exists() {
            let deployed =
                fs::read(&dst).with_context(|| format!("can't read {}", dst.display()))?;
            if lf(&deployed) == lf(&content) {
                continue;
            }
        }
        changes.push(Change { src, dst, content });
    }
    Ok(changes)
}

fn write(changes: &[Change], stamp: &str) -> Result<()> {
    for Change { src, dst, content } in changes {
        let fail = || format!("can't write {}", dst.display());
        if dst.exists() {
            let mut backup = dst.clone().into_os_string();
            backup.push(format!(".bak-{stamp}"));
            fs::copy(dst, &backup).with_context(fail)?;
        }
        fs::write(dst, content).with_context(fail)?;
        // ssh rejects config files with loose permissions, so mirror the source's.
        let permissions = fs::metadata(src).with_context(fail)?.permissions();
        fs::set_permissions(dst, permissions).with_context(fail)?;
    }
    Ok(())
}

/// Concatenated fragments must not run into each other, so each ends with a newline.
fn with_final_newline(mut content: Vec<u8>) -> Vec<u8> {
    if !content.ends_with(b"\n") {
        let crlf = content.windows(2).any(|pair| pair == b"\r\n");
        content.extend_from_slice(if crlf { b"\r\n" } else { b"\n" });
    }
    content
}

/// CRLF folded to LF, so a Windows checkout compares equal to an LF copy.
fn lf(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len());
    let mut bytes = content.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        if !(byte == b'\r' && bytes.peek() == Some(&b'\n')) {
            out.push(byte);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(source: &[u8]) -> (tempfile::TempDir, PathBuf, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("ssh/config.d")).unwrap();
        fs::write(inventory::fragment_path(dir.path(), "a"), source).unwrap();
        let dst = dir.path().join("deployed");
        fs::create_dir(&dst).unwrap();
        (dir, dst, vec!["a".to_string()])
    }

    #[test]
    fn adds_a_final_newline_in_the_files_own_style() {
        assert_eq!(with_final_newline(b"Host a".to_vec()), b"Host a\n");
        assert_eq!(with_final_newline(b"Host a\n".to_vec()), b"Host a\n");
        assert_eq!(with_final_newline(b"a\r\nb".to_vec()), b"a\r\nb\r\n");
    }

    #[test]
    fn written_fragment_ends_with_newline_and_is_then_up_to_date() {
        let (repo, dst, wanted) = fixture(b"Host a\n    Port 22");
        let changes = plan(repo.path(), &wanted, &dst).unwrap();
        write(&changes, "stamp").unwrap();
        assert_eq!(
            fs::read(dst.join("a.sshconfig")).unwrap(),
            b"Host a\n    Port 22\n"
        );
        assert!(plan(repo.path(), &wanted, &dst).unwrap().is_empty());
    }

    #[test]
    fn ignores_line_ending_differences() {
        let (repo, dst, wanted) = fixture(b"Host a\r\n    Port 22\r\n");
        fs::write(dst.join("a.sshconfig"), "Host a\n    Port 22\n").unwrap();
        assert!(plan(repo.path(), &wanted, &dst).unwrap().is_empty());
    }

    #[test]
    fn deployed_copy_without_final_newline_is_rewritten_with_a_backup() {
        let (repo, dst, wanted) = fixture(b"Host a");
        fs::write(dst.join("a.sshconfig"), "Host a").unwrap();
        let changes = plan(repo.path(), &wanted, &dst).unwrap();
        write(&changes, "stamp").unwrap();
        assert_eq!(fs::read(dst.join("a.sshconfig")).unwrap(), b"Host a\n");
        assert_eq!(
            fs::read(dst.join("a.sshconfig.bak-stamp")).unwrap(),
            b"Host a"
        );
    }

    #[test]
    fn missing_fragment_is_an_error() {
        let (repo, dst, _) = fixture(b"Host a\n");
        assert!(plan(repo.path(), &["nope".to_string()], &dst).is_err());
    }

    #[test]
    fn matches_this_host_by_name_or_tailscale_name() {
        let inventory = Inventory::parse("[hosts.Box]\n[hosts.b]\nts_name = \"other\"\n").unwrap();
        assert_eq!(this_host(&inventory, "box.example.net"), Some("Box"));
        assert_eq!(this_host(&inventory, "OTHER"), Some("b"));
        assert_eq!(this_host(&inventory, "unknown"), None);
    }
}
