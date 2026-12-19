//! Keep every invocation in the same isolated config search path.
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::report::Tool;
use super::source::Bundle;

pub(super) struct Mise<'a> {
    dir: &'a Path,
    locked: bool,
    packages: bool,
    git: bool,
}

#[derive(Deserialize)]
struct Config {
    path: PathBuf,
}

impl<'a> Mise<'a> {
    fn command(&self, args: &[&str]) -> Command {
        let bin = if cfg!(windows) { "mise.exe" } else { "mise" };
        let local = env::home_dir().unwrap().join(".local/bin").join(bin);
        let mut cmd = Command::new(if local.is_file() { local } else { bin.into() });
        for (key, _) in env::vars_os() {
            if key
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("MISE_")
            {
                cmd.env_remove(key);
            }
        }
        cmd.args(args)
            .current_dir(self.dir)
            .env("MISE_CONFIG_DIR", self.dir)
            .env("MISE_SYSTEM_CONFIG_DIR", self.dir.join("no-system-config"))
            .env("MISE_CEILING_PATHS", self.dir)
            .stdin(Stdio::null());
        cmd
    }

    fn output(&self, args: &[&str], missing: bool) -> Result<Output> {
        let out = self
            .command(args)
            .stderr(Stdio::inherit())
            .output()
            .context("can't run mise")?;
        ensure!(
            out.status.success() || (missing && out.status.code() == Some(1)),
            "mise {} failed: {}",
            args.join(" "),
            out.status
        );
        Ok(out)
    }

    fn run(&self, args: &[&str]) -> Result<()> {
        let status = self.command(args).status().context("can't run mise")?;
        ensure!(status.success(), "mise {} failed: {status}", args.join(" "));
        Ok(())
    }

    pub fn checked(dir: &'a Path, bundle: &Bundle) -> Result<Self> {
        let mut mise = Self {
            dir,
            locked: bundle.locked(),
            packages: false,
            git: false,
        };
        let version = String::from_utf8(mise.output(&["--version"], false)?.stdout)?;
        ensure!(
            version.split_whitespace().next() == Some(&bundle.mise),
            "expected mise {}, found {}",
            bundle.mise,
            version.trim()
        );
        let configs: Vec<Config> =
            serde_json::from_slice(&mise.output(&["config", "--json"], false)?.stdout)
                .context("invalid mise config JSON")?;
        let expected: BTreeSet<_> = bundle.modules().map(|file| dir.join(file)).collect();
        let loaded: BTreeSet<_> = configs.into_iter().map(|c| c.path).collect();
        ensure!(
            loaded == expected,
            "unexpected mise config files: {:?}",
            loaded.symmetric_difference(&expected).collect::<Vec<_>>()
        );
        for path in expected {
            let doc: toml::Table = toml::from_str(&fs::read_to_string(path)?)?;
            if let Some(bootstrap) = doc.get("bootstrap") {
                mise.packages |= bootstrap.get("packages").is_some();
                mise.git |= bootstrap
                    .get("settings")
                    .and_then(|s| s.get("git"))
                    .is_some();
            }
        }
        Ok(mise)
    }

    pub fn plan(&self, bundle: &Bundle) -> Result<()> {
        println!(
            "mise {}: {} [{}]",
            bundle.mise,
            bundle.modules.join(", "),
            if self.locked { "locked" } else { "no lock" }
        );
        if self.locked {
            // A bun lock can include a musl download on glibc. Checking every
            // listed platform would require musl builds of unrelated tools too.
            self.run(&[
                "lock",
                "--global",
                "--check",
                "--platform",
                &super::host_platform()?,
            ])?;
        }
        self.run(&["bootstrap", "--dry-run"])
    }

    pub fn install(&self) -> Result<()> {
        if self.packages {
            self.run(&["bootstrap", "packages", "apply"])?;
        }
        if self.locked {
            self.run(&["install", "--locked"])
        } else {
            self.run(&["install"])
        }
    }

    pub fn apply(&self) -> Result<()> {
        self.run(&["bootstrap", "repos", "apply"])?;
        self.run(&["dot", "apply", "--yes"])?;
        if self.git {
            self.run(&["bootstrap", "settings", "apply", "git"])?;
        }
        self.run(&["bootstrap", "status", "--missing"])
    }

    pub fn status(&self, drift: &mut Vec<String>) -> Result<BTreeMap<String, Vec<Tool>>> {
        // mise returns 1 for both Drift and command errors. Only accept Drift with a
        // valid report. Clean reports still list applied dotfiles and Git settings.
        for (part, args) in [
            (
                "bootstrap",
                &["bootstrap", "status", "--missing", "--json"][..],
            ),
            (
                "settings",
                &["bootstrap", "settings", "status", "--missing", "--json"][..],
            ),
        ] {
            let out = self.output(args, true)?;
            let report: Value = serde_json::from_slice(&out.stdout)
                .with_context(|| format!("invalid mise {part} status JSON"))?;
            ensure!(
                match part {
                    "bootstrap" => report.is_object() && report.get("error").is_none(),
                    _ => report
                        .as_array()
                        .is_some_and(|items| items.iter().all(|item| item["state"].is_string())),
                },
                "invalid mise {part} report"
            );
            if !out.status.success() {
                drift.push(format!("missing or changed {part} items"));
            }
        }
        let tools: BTreeMap<String, Vec<Tool>> =
            serde_json::from_slice(&self.output(&["ls", "--json"], false)?.stdout)
                .context("invalid mise ls JSON")?;
        for (name, versions) in &tools {
            if versions.iter().any(|t| t.installed == Some(false)) {
                drift.push(format!("{name} is not installed"));
            }
        }
        Ok(tools)
    }
}
