//! Read Git objects directly. No checkout, filters, hooks or working-tree files.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Pin, Selection, name};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Loadout {
    mise: Mise,
    repos: BTreeMap<String, Pin>,
    components: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mise {
    version: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profiles {
    env_sets: BTreeMap<String, Vec<String>>,
}

#[derive(Serialize)]
struct Local {
    env: [String; 2],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bundle {
    pub release: String,
    pub profile: String,
    pub modules: Vec<String>,
    pub mise: String,
    pub files: BTreeMap<String, String>,
    /// Files that Git records as executable (mode 100755). Applied on Unix only.
    #[serde(default)]
    pub exec: BTreeSet<String>,
}

/// Names Windows treats as devices, with or without an extension.
fn windows_reserved(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = stem.to_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM", "LPT"].iter().any(|device| {
            upper.strip_prefix(device).is_some_and(|n| {
                n.chars().count() == 1
                    && n.starts_with([
                        '1', '2', '3', '4', '5', '6', '7', '8', '9', '\u{b9}', '\u{b2}', '\u{b3}',
                    ])
            })
        })
}

impl Bundle {
    /// A lock that mise owns after apply: `mise lock` and an unlocked `mise install` may
    /// rewrite `mise.<module>.lock` for a selected module in place.
    pub fn mise_owned(&self, key: &str) -> bool {
        key.strip_prefix("mise.")
            .and_then(|rest| rest.strip_suffix(".lock"))
            .is_some_and(|module| self.modules.iter().any(|m| m == module))
    }

    pub fn modules(&self) -> impl Iterator<Item = String> + '_ {
        self.modules
            .iter()
            .map(|m| format!("conf.d/{m}/mise.{m}.toml"))
    }

    pub fn locked(&self) -> bool {
        self.modules
            .iter()
            .any(|m| self.files.contains_key(&format!("mise.{m}.lock")))
    }

    pub fn validate(&self) -> Result<()> {
        super::commit(&self.release)?;
        name(&self.profile, "profile")?;
        ensure!(
            self.mise.split('.').count() == 3
                && self
                    .mise
                    .split('.')
                    .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())),
            "invalid mise version"
        );
        ensure!(
            self.modules.last().is_some_and(|m| m.starts_with("host-")),
            "missing Host overlay"
        );
        let mut dirs = BTreeSet::new();
        for m in &self.modules {
            name(m, "module")?;
            ensure!(!windows_reserved(m), "reserved Windows name: {m}");
            ensure!(dirs.insert(m.to_ascii_lowercase()), "duplicate module: {m}");
        }
        for file in self
            .modules()
            .chain(["miserc.toml".into(), "miserc.local.toml".into()])
        {
            ensure!(self.files.contains_key(&file), "missing {file}");
        }
        for path in self.files.keys() {
            if matches!(path.as_str(), "miserc.toml" | "miserc.local.toml") {
                continue;
            }
            if let Some(module) = path
                .strip_prefix("mise.")
                .and_then(|rest| rest.strip_suffix(".lock"))
            {
                ensure!(
                    self.modules.iter().any(|m| m == module),
                    "unexpected mise lock: {path}"
                );
                continue;
            }
            let (module, file) = path
                .strip_prefix("conf.d/")
                .and_then(|rest| rest.split_once('/'))
                .context("unexpected file outside conf.d")?;
            ensure!(
                self.modules.iter().any(|m| m == module)
                    && file.split('/').all(|part| !part.is_empty()
                        && !part.ends_with(['.', ' '])
                        && !windows_reserved(part)
                        && !part.contains(['\\', ':', '\0'])
                        && !part.chars().any(char::is_control)),
                "unsafe module path: {path:?}"
            );
            if file.starts_with("mise.") && file.ends_with(".lock") {
                ensure!(
                    file == format!("mise.{module}.lock")
                        && self.files.get(file) == self.files.get(path),
                    "module lock must match its root lock: {path}"
                );
            }
            if !file.contains('/') && file.starts_with("mise.") && file.ends_with(".toml") {
                ensure!(
                    file == format!("mise.{module}.toml"),
                    "unexpected mise file: {path}"
                );
            }
        }
        for path in &self.exec {
            ensure!(
                self.files.contains_key(path) && path.starts_with("conf.d/"),
                "executable bit on an unknown file: {path}"
            );
        }
        Ok(())
    }
}

pub(super) fn assemble(
    url: &str,
    release: &str,
    s: &Selection,
    platform: impl FnOnce() -> Result<String>,
) -> Result<Bundle> {
    let repo = Repo::fetch(url, release)?;
    let manifest: Loadout = repo.toml("loadout.toml")?;
    let mut profiles: Profiles = repo.toml("miserc.toml")?;
    let mut modules = profiles
        .env_sets
        .remove(&s.profile)
        .with_context(|| format!("unknown profile: {}", s.profile))?;
    let selected = Profiles {
        env_sets: BTreeMap::from([(s.profile.clone(), modules.clone())]),
    };
    let overlay = format!("host-{}", s.overlay);
    let local = Local {
        env: [s.profile.clone(), overlay.clone()],
    };
    let mut exec = BTreeSet::new();
    let mut files = BTreeMap::from([
        (
            "miserc.toml".into(),
            STANDARD.encode(toml::to_string(&selected)?),
        ),
        (
            "miserc.local.toml".into(),
            STANDARD.encode(toml::to_string(&local)?),
        ),
    ]);
    let mut repos = BTreeMap::new();
    for (key, pin) in &manifest.repos {
        name(key, "repository")?;
        pin.validate().with_context(|| format!("repos.{key}"))?;
        repos.insert(
            key,
            Repo::fetch(&pin.url, &pin.commit).with_context(|| format!("fetching {key}"))?,
        );
    }
    for module in &modules {
        name(module, "component")?;
        let key = manifest.components.get(module).with_context(|| {
            format!("unknown component: {module} (profiles expand one level only)")
        })?;
        let src = repos
            .get(key)
            .with_context(|| format!("unknown component repo: {key}"))?;
        src.copy(module, module, &mut files, &mut exec)?;
    }
    repo.copy(
        &format!("hosts/{}", s.overlay),
        &overlay,
        &mut files,
        &mut exec,
    )?;
    modules.push(overlay);
    let platform = platform()?;
    let prefix = format!("locks/{}-{platform}/", s.profile);
    for path in repo.entries.keys().filter_map(|p| p.strip_prefix(&prefix)) {
        let (folder, file) = path
            .split_once('/')
            .map_or((None, path), |(dir, file)| (Some(dir), file));
        let module = file
            .strip_prefix("mise.")
            .and_then(|s| s.strip_suffix(".lock"))
            .filter(|m| !m.contains('/') && folder.is_none_or(|dir| dir == *m))
            .with_context(|| format!("unexpected lock path: {prefix}{path}"))?;
        if modules.iter().any(|m| m == module) {
            let data = STANDARD.encode(repo.read(&format!("{prefix}{path}"))?);
            // mise 2026.12.10 only reads the root copy, even for conf.d modules.
            if folder.is_some() {
                files.insert(format!("conf.d/{path}"), data.clone());
            }
            ensure!(
                files.insert(file.to_owned(), data).is_none(),
                "duplicate lock for {module}"
            );
        }
    }
    let bundle = Bundle {
        release: release.to_owned(),
        profile: s.profile.clone(),
        modules,
        mise: manifest.mise.version,
        files,
        exec,
    };
    bundle.validate()?;
    Ok(bundle)
}

struct Repo {
    dir: PathBuf,
    entries: BTreeMap<String, String>,
}

impl Repo {
    fn git(&self, args: &[&str]) -> Result<Vec<u8>> {
        let out = Command::new("git")
            .current_dir(&self.dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env("GIT_ALLOW_PROTOCOL", "https")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "fetch.recurseSubmodules=false",
            ])
            .args(args)
            .output()
            .context("can't run git")?;
        ensure!(
            out.status.success(),
            "git {} failed: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(out.stdout)
    }

    fn fetch(url: &str, commit: &str) -> Result<Self> {
        let cache = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::home_dir().map(|p| p.join(".cache")))
            .context("no cache directory")?;
        let dir = cache.join("fleet/setup").join(format!(
            "{}.git",
            URL_SAFE_NO_PAD.encode(Sha256::digest(url.as_bytes()))
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&dir)?;
        // Applies to several hosts can run at once and share this cache; git
        // refuses a second fetch into the same repository. Held until return.
        let lock = fs::File::create(dir.join("fleet.lock"))?;
        lock.lock()?;
        let mut repo = Self {
            dir,
            entries: BTreeMap::new(),
        };
        if !repo.dir.join("HEAD").is_file() {
            repo.git(&["init", "--bare", "--template="])?;
        }
        let pin = commit.to_ascii_lowercase();
        if !repo.dir.join("refs/fleet").join(&pin).is_file() {
            repo.git(&[
                "fetch",
                "--no-tags",
                "--depth=1",
                url,
                &format!("{pin}:refs/fleet/{pin}"),
            ])?;
        }
        ensure!(
            repo.git(&["cat-file", "-t", &pin])? == b"commit\n",
            "pin is not a commit"
        );
        let tree = String::from_utf8(repo.git(&["ls-tree", "-rz", &pin])?)?;
        for entry in tree.split_terminator('\0') {
            let (object, path) = entry.split_once('\t').context("invalid git tree")?;
            repo.entries.insert(path.into(), object.into());
        }
        Ok(repo)
    }

    fn read(&self, path: &str) -> Result<Vec<u8>> {
        let object = self
            .entries
            .get(path)
            .with_context(|| format!("missing {path}"))?;
        let hash = object
            .strip_prefix("100644 blob ")
            .or_else(|| object.strip_prefix("100755 blob "))
            .with_context(|| format!("refusing link or non-file: {path}"))?;
        self.git(&["cat-file", "blob", hash])
    }

    fn toml<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        toml::from_str(&String::from_utf8(self.read(path)?)?)
            .with_context(|| format!("invalid {path}"))
    }

    fn copy(
        &self,
        folder: &str,
        module: &str,
        files: &mut BTreeMap<String, String>,
        exec: &mut BTreeSet<String>,
    ) -> Result<()> {
        let prefix = format!("{folder}/");
        for path in self.entries.keys() {
            if let Some(file) = path.strip_prefix(&prefix) {
                ensure!(
                    !(file.starts_with("mise.") && file.ends_with(".lock")),
                    "mise locks must come from loadout/locks: {path}"
                );
                let dest = format!("conf.d/{module}/{file}");
                if self.entries[path].starts_with("100755 ") {
                    exec.insert(dest.clone());
                }
                ensure!(
                    files
                        .insert(dest, STANDARD.encode(self.read(path)?))
                        .is_none(),
                    "duplicate component: {module}"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::windows_reserved;

    #[test]
    fn windows_device_names_are_reserved_with_or_without_an_extension() {
        for bad in [
            "CON",
            "con",
            "Prn.txt",
            "AUX.toml",
            "nul",
            "NUL.tar.gz",
            "COM1",
            "com9.txt",
            "LPT5",
            "lpt\u{b2}",
            "con .txt",
        ] {
            assert!(windows_reserved(bad), "{bad}");
        }
        for good in [
            "COM0",
            "COM10",
            "CONF",
            "console.txt",
            "aux-x",
            "LPT",
            "notes.con",
            "a.nul",
        ] {
            assert!(!windows_reserved(good), "{good}");
        }
    }
}
