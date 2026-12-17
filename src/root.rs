//! Finding the fleet repo.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// `--root`, else `$FLEET_ROOT`, else the nearest ancestor of the current
/// directory holding `inventory/hosts.toml`, else `~/.ssh/fleet`.
pub fn discover(flag: Option<PathBuf>) -> Result<PathBuf> {
    let env = std::env::var_os("FLEET_ROOT").map(PathBuf::from);
    let cwd = std::env::current_dir().ok();
    let root = resolve(flag, env, cwd.as_deref(), std::env::home_dir().as_deref())
        .context("can't find the fleet repo: no home directory; pass --root <dir>")?;
    std::path::absolute(&root).with_context(|| format!("bad root path {}", root.display()))
}

fn resolve(
    flag: Option<PathBuf>,
    env: Option<PathBuf>,
    cwd: Option<&Path>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    flag.or_else(|| env.filter(|path| !path.as_os_str().is_empty()))
        .or_else(|| {
            cwd?.ancestors()
                .find(|dir| dir.join("inventory").join("hosts.toml").is_file())
                .map(Path::to_path_buf)
        })
        .or_else(|| Some(home?.join(".ssh").join("fleet")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("inventory")).unwrap();
        fs::write(dir.path().join("inventory/hosts.toml"), "[hosts]\n").unwrap();
        fs::create_dir_all(dir.path().join("docs/machines")).unwrap();
        dir
    }

    #[test]
    fn flag_beats_env_beats_cwd() {
        let repo = repo();
        let cwd = Some(repo.path());
        let flag = Some(PathBuf::from("from-flag"));
        let env = Some(PathBuf::from("from-env"));
        assert_eq!(resolve(flag.clone(), env.clone(), cwd, None), flag);
        assert_eq!(resolve(None, env.clone(), cwd, None), env);
        assert_eq!(resolve(None, None, cwd, None).unwrap(), repo.path());
    }

    #[test]
    fn walks_up_from_a_subdirectory() {
        let repo = repo();
        let nested = repo.path().join("docs/machines");
        let found = resolve(None, Some(PathBuf::new()), Some(&nested), None);
        assert_eq!(found.unwrap(), repo.path());
    }

    #[test]
    fn falls_back_to_home() {
        let empty = tempfile::tempdir().unwrap();
        let home = Path::new("home");
        let found = resolve(None, None, Some(empty.path()), Some(home));
        assert_eq!(found.unwrap(), home.join(".ssh").join("fleet"));
    }
}
