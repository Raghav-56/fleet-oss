//! Replacing the running binary with the latest GitHub release asset.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

/// `owner/name`, from `repository` in Cargo.toml, so a fork only edits that line.
const REPO: &str = env!("FLEET_REPO");
const TARGET: &str = env!("FLEET_TARGET");

fn asset_name() -> String {
    format!("fleet-{TARGET}{}", std::env::consts::EXE_SUFFIX)
}

pub fn run() -> Result<()> {
    let exe = std::env::current_exe().context("can't locate the running binary")?;
    let dir = exe.parent().context("binary has no parent directory")?;
    // Next to the binary, so the final rename stays on one filesystem.
    let temp = tempfile::Builder::new()
        .prefix(".fleet-update-")
        .tempdir_in(dir)
        .with_context(|| format!("can't write to {}", dir.display()))?;

    let status = Command::new("gh")
        .args(["release", "download", "--repo", REPO, "--pattern"])
        .arg(format!("fleet-{TARGET}*"))
        .arg("--dir")
        .arg(temp.path())
        .status()
        .context("can't run gh; install the GitHub CLI and `gh auth login`")?;
    if !status.success() {
        bail!("gh release download failed");
    }
    let new = temp.path().join(asset_name());
    if !new.is_file() {
        bail!("the latest release has no asset named {}", asset_name());
    }
    if fs::read(&new)? == fs::read(&exe)? {
        println!("already up to date.");
        return Ok(());
    }
    make_executable(&new)?;

    // Refuse to install something that can't run here.
    let version = Command::new(&new)
        .arg("--version")
        .output()
        .context("the downloaded binary doesn't run; keeping the current one")?;
    if !version.status.success() {
        bail!("the downloaded binary doesn't run; keeping the current one");
    }

    replace(&exe, &new)?;
    println!(
        "updated {} to {}",
        exe.display(),
        String::from_utf8_lossy(&version.stdout).trim()
    );
    Ok(())
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<()> {
    Ok(())
}

/// Renaming over a running binary is fine on Unix.
#[cfg(not(windows))]
fn replace(exe: &Path, new: &Path) -> Result<()> {
    fs::rename(new, exe).with_context(|| format!("can't replace {}", exe.display()))
}

/// Windows won't overwrite a running exe but will rename it out of the way.
#[cfg(windows)]
fn replace(exe: &Path, new: &Path) -> Result<()> {
    swap_via_old(exe, new)
}

#[cfg(any(windows, test))]
fn swap_via_old(exe: &Path, new: &Path) -> Result<()> {
    let mut old = exe.as_os_str().to_owned();
    old.push(".old");
    let old = std::path::PathBuf::from(old);
    // Left behind by the previous update, which couldn't delete a running exe.
    if old.exists() {
        fs::remove_file(&old).with_context(|| format!("can't remove {}", old.display()))?;
    }
    fs::rename(exe, &old).with_context(|| format!("can't rename {}", exe.display()))?;
    if let Err(err) = fs::rename(new, exe) {
        fs::rename(&old, exe).with_context(|| {
            format!(
                "install failed and the previous binary is at {}",
                old.display()
            )
        })?;
        return Err(err).with_context(|| format!("can't install {}", exe.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_keeps_the_old_binary_and_tolerates_a_leftover() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("fleet.exe");
        let new = dir.path().join("new");
        let old = dir.path().join("fleet.exe.old");
        fs::write(&exe, "v1").unwrap();
        fs::write(&old, "v0").unwrap();
        fs::write(&new, "v2").unwrap();
        swap_via_old(&exe, &new).unwrap();
        assert_eq!(fs::read_to_string(&exe).unwrap(), "v2");
        assert_eq!(fs::read_to_string(&old).unwrap(), "v1");
    }

    #[test]
    fn swap_restores_the_binary_when_install_fails() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("fleet.exe");
        fs::write(&exe, "v1").unwrap();
        assert!(swap_via_old(&exe, &dir.path().join("missing")).is_err());
        assert_eq!(fs::read_to_string(&exe).unwrap(), "v1");
    }
}
