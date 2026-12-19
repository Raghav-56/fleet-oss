//! Receive a complete file map over authenticated SSH. Nothing from stdin is a command.
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use tempfile::TempDir;

use super::{
    Mode,
    mise::Mise,
    report::{Release, Status},
    source::Bundle,
};

pub(super) fn run(mode: Mode) -> Result<bool> {
    let bundle: Bundle =
        serde_json::from_reader(io::stdin().lock()).context("invalid setup bundle")?;
    bundle.validate()?;
    let config = std::env::home_dir()
        .context("no home directory")?
        .join(".config");
    fs::create_dir_all(&config)?;
    let deployment = Deployment {
        live: config.join("mise"),
        marker: config.join("fleet-setup.unfinished"),
        success: config.join("fleet-setup.json"),
        config,
    };
    if mode != Mode::Status {
        deployment.preflight()?;
    }
    let stage = receive(&deployment.config, &bundle)?;
    let matches = deployment.matches(&bundle)?;
    let dir = if mode == Mode::Status && matches {
        &deployment.live
    } else {
        stage.path()
    };
    let mise = Mise::checked(dir, &bundle)?;
    if mode != Mode::Status {
        if !matches && deployment.live.symlink_metadata().is_ok() {
            println!(
                "Apply will move the existing {} aside as {}* and install the new tree.",
                deployment.live.display(),
                deployment.config.join(BACKUP).display()
            );
        }
        mise.plan(&bundle)?;
        verify(stage.path(), &bundle, false)?;
        if mode == Mode::Plan {
            return Ok(false);
        }
    }

    let mut status = deployment.status(&bundle, matches)?;
    if mode == Mode::Status {
        status.tools = mise.status(&mut status.drift)?;
        serde_json::to_writer(io::stdout(), &status)?;
        return Ok(!status.drift.is_empty());
    }

    // Compare managed links against their live sources before skipping a repeat apply.
    if status.drift.is_empty() {
        Mise::checked(&deployment.live, &bundle)?.status(&mut status.drift)?;
        if status.drift.is_empty() {
            println!("Already applied. No drift.");
            return Ok(false);
        }
    }
    deployment.apply(stage.path(), bundle, mise)?;
    Ok(false)
}

const BACKUP: &str = "mise.backup-";
const FAILED: &str = "mise.failed-";
const KEEP_BACKUPS: usize = 3;

fn receive(config: &Path, bundle: &Bundle) -> Result<TempDir> {
    let stage = private_dir(config, ".fleet-stage-")?;
    for (name, data) in &bundle.files {
        let file = stage.path().join(name);
        fs::create_dir_all(file.parent().unwrap())?;
        let mut out = File::create_new(&file)?;
        out.write_all(&STANDARD.decode(data)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if bundle.exec.contains(name) {
                0o755
            } else {
                0o644
            };
            out.set_permissions(fs::Permissions::from_mode(mode))?;
        }
    }
    verify(stage.path(), bundle, false)?;
    Ok(stage)
}

struct Deployment {
    config: PathBuf,
    live: PathBuf,
    marker: PathBuf,
    success: PathBuf,
}

type Rename<'a> = &'a dyn Fn(&Path, &Path) -> io::Result<()>;

impl Deployment {
    /// Refuse before anything is written: an unfinished apply, or a live directory
    /// that is a link, which a rename would replace instead of preserve.
    fn preflight(&self) -> Result<()> {
        if self.marker.try_exists()? {
            let note = fs::read_to_string(&self.marker).unwrap_or_default();
            bail!(
                "unfinished apply: {} exists. Check that no apply is running, recover as in docs/setup.md, then remove it.\n{}",
                self.marker.display(),
                note.trim_end()
            );
        }
        match self.live.symlink_metadata() {
            Ok(meta) => {
                #[cfg(windows)]
                let linked = {
                    use std::os::windows::fs::MetadataExt;
                    meta.file_attributes() & 0x400 != 0
                };
                #[cfg(not(windows))]
                let linked = meta.file_type().is_symlink();
                ensure!(
                    !linked && meta.is_dir(),
                    "{} is a link or not a directory. Fleet replaces this directory by renaming it, so replace the link with a real directory first.",
                    self.live.display()
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).context("can't inspect the deployed config"),
        }
        Ok(())
    }

    fn matches(&self, bundle: &Bundle) -> Result<bool> {
        if !self.live.try_exists()? {
            return Ok(false);
        }
        match verify(&self.live, bundle, true) {
            Ok(()) => Ok(true),
            Err(err) if err.is::<io::Error>() => Err(err.context("can't inspect deployed config")),
            Err(_) => Ok(false),
        }
    }

    fn status(&self, bundle: &Bundle, matches: bool) -> Result<Status> {
        let mut drift = Vec::new();
        if self.marker.try_exists()? {
            drift.push("unfinished apply".into());
        }
        let deployed: Option<Release> = if self.success.try_exists()? {
            Some(
                serde_json::from_slice(&fs::read(&self.success)?)
                    .context("invalid setup success record")?,
            )
        } else {
            None
        };
        if deployed
            .as_ref()
            .is_none_or(|r| r.release != bundle.release || r.profile != bundle.profile)
        {
            drift.push("release or profile differs".into());
        }
        if !matches {
            drift.push("deployed config missing or modified".into());
        }

        Ok(Status {
            deployed,
            drift,
            tools: Default::default(),
        })
    }

    fn apply(&self, stage: &Path, bundle: Bundle, mise: Mise<'_>) -> Result<()> {
        // Nothing before the swap leaves state behind. Package and tool installs happen
        // against the stage and write nothing to the config directory.
        mise.install()?;
        verify(stage, &bundle, false)?;
        let backup = self
            .live
            .symlink_metadata()
            .is_ok()
            .then(|| self.fresh(BACKUP));
        let label = format!("{} {}", bundle.release, bundle.profile);
        self.swap(stage, &label, backup.as_deref(), &|a, b| fs::rename(a, b))?;
        if let Some(backup) = &backup {
            println!(
                "Moved {} to {} as the backup.",
                self.live.display(),
                backup.display()
            );
        }
        let record = match self.finish(&bundle) {
            Ok(record) => record,
            Err(err) => {
                return Err(self.roll_back(backup.as_deref(), &|a, b| fs::rename(a, b), err));
            }
        };
        fs::remove_file(&self.marker)?;
        self.prune_backups();
        println!("Applied {}.", record.release);
        Ok(())
    }

    /// Everything that runs against the live tree. Any error rolls the swap back.
    fn finish(&self, bundle: &Bundle) -> Result<Release> {
        Mise::checked(&self.live, bundle)?.apply()?;
        verify(&self.live, bundle, true)?;
        let record = Release {
            release: bundle.release.clone(),
            profile: bundle.profile.clone(),
            timestamp: chrono::Utc::now().to_rfc3339(),
        };
        let mut tmp = tempfile::NamedTempFile::new_in(&self.config)?;
        serde_json::to_writer(&mut tmp, &record)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.success)?;
        Ok(record)
    }

    /// Write the marker, move the live tree aside, then move the stage into place.
    /// The marker names the old tree and exists only while a rename can have happened.
    fn swap(&self, stage: &Path, label: &str, backup: Option<&Path>, rename: Rename) -> Result<()> {
        let mut lock = File::create_new(&self.marker).with_context(|| {
            format!("check for an unfinished apply at {}", self.marker.display())
        })?;
        let written = writeln!(lock, "{label}")
            .and_then(|()| match backup {
                Some(old) => writeln!(lock, "old tree {}", old.display()),
                None => writeln!(lock, "old tree none"),
            })
            .and_then(|()| lock.sync_all());
        drop(lock);
        if let Err(err) = written {
            let _ = fs::remove_file(&self.marker);
            return Err(err.into());
        }
        if let Some(old) = backup
            && let Err(err) = rename(&self.live, old)
        {
            fs::remove_file(&self.marker)?;
            return Err(err).with_context(|| format!("move {} aside", self.live.display()));
        }
        if let Err(err) = rename(stage, &self.live) {
            let err = anyhow::Error::from(err).context("move the new config into place");
            return Err(self.restore(backup, rename, err));
        }
        Ok(())
    }

    /// The new tree never went live: put the old one back. Clears the marker on success.
    fn restore(
        &self,
        backup: Option<&Path>,
        rename: Rename,
        cause: anyhow::Error,
    ) -> anyhow::Error {
        if let Some(old) = backup
            && let Err(err) = rename(old, &self.live)
        {
            return self.stuck(backup, None, &format!("{cause:#}; restoring failed: {err}"));
        }
        match fs::remove_file(&self.marker) {
            Ok(()) => cause.context("the previous config is back in place"),
            Err(err) => cause.context(format!(
                "the previous config is back, but removing the marker failed: {err}"
            )),
        }
    }

    /// The new tree went live and a later step failed: move it aside, put the old one
    /// back and clear the marker. If that fails, keep the marker and say how to finish.
    fn roll_back(
        &self,
        backup: Option<&Path>,
        rename: Rename,
        cause: anyhow::Error,
    ) -> anyhow::Error {
        let failed = self.fresh(FAILED);
        if let Err(err) = rename(&self.live, &failed) {
            return self.stuck(
                backup,
                Some(&failed),
                &format!("{cause:#}; moving the new tree aside failed: {err}"),
            );
        }
        if let Some(old) = backup
            && let Err(err) = rename(old, &self.live)
        {
            return self.stuck(
                backup,
                Some(&failed),
                &format!("{cause:#}; restoring failed: {err}"),
            );
        }
        if let Err(err) = fs::remove_file(&self.marker) {
            return cause.context(format!(
                "rolled back (failed tree in {}), but removing the marker failed: {err}",
                failed.display()
            ));
        }
        cause.context(match backup {
            Some(_) => format!(
                "rolled back to the previous config; the failed tree is in {}",
                failed.display()
            ),
            None => format!(
                "rolled back to no config; the failed tree is in {}",
                failed.display()
            ),
        })
    }

    /// Automatic recovery failed. Keep the marker and print exact manual steps.
    fn stuck(&self, backup: Option<&Path>, failed: Option<&Path>, why: &str) -> anyhow::Error {
        let mut steps = String::from("Recovery by hand (first check that no apply is running):\n");
        let mut n = 1;
        if self.live.symlink_metadata().is_ok() {
            let dest = failed.map_or_else(|| self.fresh(FAILED), Path::to_path_buf);
            steps += &format!("  {n}. mv {} {}\n", self.live.display(), dest.display());
            n += 1;
        }
        if let Some(old) = backup {
            steps += &format!("  {n}. mv {} {}\n", old.display(), self.live.display());
            n += 1;
        }
        steps += &format!("  {n}. rm {}\n", self.marker.display());
        if let Ok(mut marker) = File::options().append(true).open(&self.marker) {
            let _ = writeln!(marker, "recovery needed: {why}\n{steps}");
        }
        anyhow::anyhow!(
            "apply failed and the old config was not restored: {why}\nThe marker {} names both trees.\n{steps}",
            self.marker.display()
        )
    }

    /// A fresh sibling name like `mise.backup-20261218T064135Z`, sortable by time.
    fn fresh(&self, prefix: &str) -> PathBuf {
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let mut path = self.config.join(format!("{prefix}{stamp}"));
        for n in 1.. {
            if path.symlink_metadata().is_err() {
                break;
            }
            path = self.config.join(format!("{prefix}{stamp}-{n}"));
        }
        path
    }

    /// Keep the newest backups that Fleet named itself. Older `mise.backup-<random>`
    /// copies from earlier versions are left alone.
    fn prune_backups(&self) {
        let Ok(entries) = fs::read_dir(&self.config) else {
            return;
        };
        let mut backups: Vec<_> = entries
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name().to_str().is_some_and(is_backup_name)
                    && e.file_type().is_ok_and(|t| t.is_dir())
            })
            .map(|e| e.path())
            .collect();
        backups.sort();
        let excess = backups.len().saturating_sub(KEEP_BACKUPS);
        for old in &backups[..excess] {
            match fs::remove_dir_all(old) {
                Ok(()) => println!("Pruned old backup {}.", old.display()),
                Err(err) => eprintln!("Could not prune {}: {err}", old.display()),
            }
        }
    }
}

fn is_backup_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(BACKUP) else {
        return false;
    };
    let (stamp, n) = rest.split_once('-').map_or((rest, ""), |(s, n)| (s, n));
    let b = stamp.as_bytes();
    b.len() == 16
        && b[..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'T'
        && b[9..15].iter().all(u8::is_ascii_digit)
        && b[15] == b'Z'
        && n.bytes().all(|c| c.is_ascii_digit())
}

fn private_dir(parent: &Path, prefix: &str) -> Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    Ok(builder.prefix(prefix).tempdir_in(parent)?)
}

fn metadata(path: &Path) -> Result<fs::Metadata> {
    let meta = path.symlink_metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "reparse point: {}",
            path.display()
        );
    }
    ensure!(
        meta.is_dir() || meta.is_file(),
        "link or special file: {}",
        path.display()
    );
    Ok(meta)
}

/// Compare a tree with the bundle. For the live tree (`live`), mise owns the lock files
/// of the selected modules, so a lock's content may differ and an unlisted one may exist.
fn verify(dir: &Path, bundle: &Bundle, live: bool) -> Result<()> {
    ensure!(metadata(dir)?.is_dir(), "expected a config directory");
    let mut pending = vec![(dir.to_owned(), String::new())];
    let mut count = 0;
    while let Some((path, prefix)) = pending.pop() {
        for item in fs::read_dir(path)? {
            let item = item?;
            let key = format!(
                "{prefix}{}",
                item.file_name().to_str().context("invalid file name")?
            );
            let path = item.path();
            if metadata(&path)?.is_dir() {
                let prefix = format!("{key}/");
                ensure!(
                    bundle.files.keys().any(|k| k.starts_with(&prefix)),
                    "unexpected directory: {key}"
                );
                pending.push((path, prefix));
            } else if live && bundle.mise_owned(&key) {
                count += usize::from(bundle.files.contains_key(&key));
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    ensure!(
                        (item.metadata()?.permissions().mode() & 0o111 != 0)
                            == bundle.exec.contains(&key),
                        "changed executable bit: {key}"
                    );
                }
                let expected = bundle
                    .files
                    .get(&key)
                    .with_context(|| format!("unexpected file: {key}"))?;
                ensure!(
                    STANDARD.encode(fs::read(path)?) == *expected,
                    "changed file: {key}"
                );
                count += 1;
            }
        }
    }
    ensure!(count == bundle.files.len(), "missing setup files");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn deployment(root: &Path) -> Deployment {
        let config = root.join(".config");
        fs::create_dir_all(config.join("mise")).unwrap();
        fs::write(config.join("mise/old"), "initial").unwrap();
        let stage = config.join(".fleet-stage-x");
        fs::create_dir_all(&stage).unwrap();
        fs::write(stage.join("new"), "new").unwrap();
        Deployment {
            live: config.join("mise"),
            marker: config.join("fleet-setup.unfinished"),
            success: config.join("fleet-setup.json"),
            config,
        }
    }

    /// Fail the nth rename (1-based), or every rename from then on when `from` is set.
    fn failing(nth: usize, from: bool) -> impl Fn(&Path, &Path) -> io::Result<()> {
        let calls = Cell::new(0);
        move |a, b| {
            calls.set(calls.get() + 1);
            if calls.get() == nth || (from && calls.get() > nth) {
                return Err(io::Error::other("injected rename failure"));
            }
            fs::rename(a, b)
        }
    }

    #[test]
    fn a_failed_move_into_place_restores_the_old_tree_and_clears_the_marker() {
        let dir = tempfile::tempdir().unwrap();
        let d = deployment(dir.path());
        let stage = d.config.join(".fleet-stage-x");
        let backup = d.fresh(BACKUP);
        let err = d
            .swap(&stage, "rel prof", Some(&backup), &failing(2, false))
            .unwrap_err();
        assert!(format!("{err:#}").contains("injected"), "{err:#}");
        assert_eq!(fs::read_to_string(d.live.join("old")).unwrap(), "initial");
        assert!(!backup.exists());
        assert!(!d.marker.exists());
        assert!(stage.join("new").exists());
    }

    #[test]
    fn a_failed_restore_keeps_the_marker_naming_both_trees_with_recovery_steps() {
        let dir = tempfile::tempdir().unwrap();
        let d = deployment(dir.path());
        let stage = d.config.join(".fleet-stage-x");
        let backup = d.fresh(BACKUP);
        let err = d
            .swap(&stage, "rel prof", Some(&backup), &failing(2, true))
            .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("mv ") && text.contains("rm "), "{text}");
        assert!(text.contains(backup.to_str().unwrap()), "{text}");
        let marker = fs::read_to_string(&d.marker).unwrap();
        assert!(marker.contains(&format!("old tree {}", backup.display())));
        assert!(marker.contains("recovery needed"));
        // The old tree is intact where the marker says it is.
        assert_eq!(fs::read_to_string(backup.join("old")).unwrap(), "initial");
        assert!(!d.live.exists());
    }

    #[test]
    fn a_failed_first_move_leaves_the_live_tree_and_no_marker() {
        let dir = tempfile::tempdir().unwrap();
        let d = deployment(dir.path());
        let stage = d.config.join(".fleet-stage-x");
        let backup = d.fresh(BACKUP);
        d.swap(&stage, "rel prof", Some(&backup), &failing(1, false))
            .unwrap_err();
        assert_eq!(fs::read_to_string(d.live.join("old")).unwrap(), "initial");
        assert!(!d.marker.exists());
    }

    #[test]
    fn rolling_back_a_live_tree_puts_the_old_one_back_and_keeps_the_failed_one() {
        let dir = tempfile::tempdir().unwrap();
        let d = deployment(dir.path());
        let stage = d.config.join(".fleet-stage-x");
        let backup = d.fresh(BACKUP);
        d.swap(&stage, "rel prof", Some(&backup), &|a, b| fs::rename(a, b))
            .unwrap();
        assert!(d.marker.exists());
        let err = d.roll_back(
            Some(&backup),
            &|a, b| fs::rename(a, b),
            anyhow::anyhow!("boom"),
        );
        assert!(format!("{err:#}").contains("rolled back"));
        assert_eq!(fs::read_to_string(d.live.join("old")).unwrap(), "initial");
        assert!(!d.marker.exists());
        let failed: Vec<_> = fs::read_dir(&d.config)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.join("new").exists() && p != &stage)
            .collect();
        assert_eq!(failed.len(), 1);
    }

    #[test]
    fn backup_names_match_only_what_fleet_creates() {
        assert!(is_backup_name("mise.backup-20261218T064135Z"));
        assert!(is_backup_name("mise.backup-20261218T064135Z-2"));
        for other in [
            "mise.backup-8mj6Zq",
            "mise.backup-",
            "mise.backup-20261218T064135Zx",
            "mise",
        ] {
            assert!(!is_backup_name(other), "{other}");
        }
    }
}
