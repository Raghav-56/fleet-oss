//! Controller and Host share a binary. Only the controller needs the inventory or Git.
mod bootstrap;
mod host;
mod mise;
mod report;
mod routes;
mod source;

pub use routes::Routes;

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Args, Subcommand, ValueEnum};
use serde::Deserialize;

use crate::inventory::{Host, Inventory};
use report::Status;
use source::Bundle;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    account: String,
    profile: String,
    overlay: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    loadout: Pin,
    trial: Option<Trial>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    url: String,
    commit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    host: String,
    commit: String,
}

fn name(value: &str, field: &str) -> Result<()> {
    ensure!(
        value.starts_with(|c: char| c.is_ascii_alphanumeric())
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)),
        "invalid {field}: {value:?}"
    );
    Ok(())
}

fn commit(value: &str) -> Result<()> {
    ensure!(
        value.len() == 40 && value.bytes().all(|c| c.is_ascii_hexdigit()),
        "commit must be 40 hex digits"
    );
    Ok(())
}

impl Pin {
    fn validate(&self) -> Result<()> {
        let url = self
            .url
            .strip_prefix("https://")
            .context("expected an HTTPS repository URL")?;
        ensure!(
            url.contains('/')
                && url
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._/".contains(&c))
                && url.split('/').all(|part| !matches!(part, "" | "." | "..")),
            "invalid HTTPS repository URL"
        );
        commit(&self.commit)
    }
}

impl Pins {
    pub fn load(root: &Path, inventory: &Inventory) -> Result<Option<Self>> {
        let mut enabled = false;
        for host in &inventory.hosts {
            if let Some(s) = &host.spec.setup {
                enabled = true;
                name(&host.name, "setup host")?;
                name(&s.profile, "profile")?;
                name(&s.account, "setup account")?;
                name(&s.overlay, "overlay")?;
                let alias = host
                    .spec
                    .ssh_alias
                    .as_deref()
                    .context("setup requires ssh_alias")?;
                ensure!(
                    !alias.is_empty()
                        && !alias.starts_with('-')
                        && alias
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                    "invalid setup ssh_alias"
                );
                ensure!(
                    matches!(host.spec.os.as_deref(), Some("linux" | "windows")),
                    "unsupported setup OS for {}",
                    host.name
                );
                ensure!(
                    host.spec
                        .accounts
                        .as_deref()
                        .unwrap_or_default()
                        .contains(&s.account)
                        && !s.account.is_empty(),
                    "setup account {:?} is not in {}'s accounts",
                    s.account,
                    host.name
                );
            }
        }
        let path = root.join("inventory/setup.toml");
        if !enabled && !path.try_exists()? {
            return Ok(None);
        }
        let pins: Self =
            toml::from_str(&fs::read_to_string(&path).context("can't read inventory/setup.toml")?)
                .context("invalid inventory/setup.toml")?;
        pins.loadout.validate().context("loadout")?;
        if let Some(trial) = &pins.trial {
            ensure!(
                inventory.get(&trial.host).is_some(),
                "unknown trial host: {}",
                trial.host
            );
            commit(&trial.commit).context("trial")?;
        }
        Ok(Some(pins))
    }
}

#[derive(Args)]
pub struct Target {
    /// Inventory Host or SSH alias
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    host: Option<String>,
    /// Visit opted-in Hosts in inventory order
    #[arg(long)]
    all: bool,
}

#[derive(Subcommand)]
pub enum Action {
    /// Check a fresh Linux Host over SSH. With --apply install Fleet and pinned mise
    Bootstrap {
        host: String,
        /// Install missing binaries after checking the profile and platform
        #[arg(long)]
        apply: bool,
        /// Trusted Linux Fleet build for a different target architecture
        #[arg(long)]
        host_binary: Option<PathBuf>,
    },
    /// Preview changes on the Host
    Plan(Target),
    /// Recheck and install the selected Components
    Apply {
        #[command(flatten)]
        target: Target,
        /// Skip the interactive approval
        #[arg(long)]
        yes: bool,
    },
    /// Check for Drift (exit 1) or errors (exit 2)
    Status {
        #[command(flatten)]
        target: Target,
        /// Update the Host's runbook table
        #[arg(long, conflicts_with = "all")]
        record: bool,
    },
    #[command(hide = true)]
    HostRun {
        #[arg(long)]
        mode: Mode,
    },
    #[command(hide = true)]
    HostPlatform,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Mode {
    Plan,
    Apply,
    Status,
}

fn host_platform() -> Result<String> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => bail!("unsupported architecture: {other}"),
    };
    Ok(format!("{}-{arch}", std::env::consts::OS))
}

pub fn run(action: Action, root: Option<PathBuf>) -> Result<bool> {
    let mut bootstrap = None;
    let (target, mode, confirm, record) = match action {
        Action::HostRun { mode } => return host::run(mode),
        Action::HostPlatform => {
            println!("{}", host_platform()?);
            return Ok(false);
        }
        Action::Bootstrap {
            host,
            apply,
            host_binary,
        } => {
            bootstrap = Some((apply, host_binary));
            (
                Target {
                    host: Some(host),
                    all: false,
                },
                Mode::Plan,
                false,
                false,
            )
        }
        Action::Plan(t) => (t, Mode::Plan, false, false),
        Action::Apply { target, yes } => (target, Mode::Apply, !yes, false),
        Action::Status { target, record } => (target, Mode::Status, false, record),
    };
    let root = crate::root::discover(root)?;
    let inventory = Inventory::load(&root)?;
    let pins = Pins::load(&root, &inventory)?.context("no Hosts opted in to setup")?;
    ensure!(
        !target.all || pins.trial.is_none(),
        "a trial pin blocks --all"
    );
    let hosts = match target.host {
        Some(h) => vec![
            inventory
                .find(&h)
                .with_context(|| format!("unknown host: {h}"))?,
        ],
        None => inventory
            .hosts
            .iter()
            .filter(|h| h.spec.setup.is_some())
            .collect(),
    };
    ensure!(!hosts.is_empty(), "no Hosts opted in to setup");
    ensure!(
        !confirm || io::stdin().is_terminal(),
        "interactive approval required or pass --yes"
    );
    for host in hosts {
        let selection = host
            .spec
            .setup
            .as_ref()
            .with_context(|| format!("{} has no setup", host.name))?;
        if let Some(routes) = &host.spec.routes {
            let problems = routes.problems(host);
            ensure!(problems.is_empty(), "{}", problems.join("\n"));
        }
        let remote = Remote { host, selection };
        let release = pins
            .trial
            .as_ref()
            .filter(|t| t.host == host.name)
            .map_or(&pins.loadout.commit, |t| &t.commit);
        println!(
            "{}@{}: {} ({release})",
            selection.account, host.name, selection.profile
        );
        if let Some((apply, binary)) = &bootstrap {
            remote.bootstrap(&pins.loadout.url, release, *apply, binary.as_deref())?;
            return Ok(false);
        }
        let bundle = source::assemble(&pins.loadout.url, release, selection, || remote.platform())?;
        if confirm {
            remote.send(&bundle, Mode::Plan)?;
            eprint!("Apply to {}? [y/N] ", host.name);
            io::stderr().flush()?;
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            ensure!(
                matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
                "apply cancelled"
            );
        }
        if let Some(mut status) = remote.send(&bundle, mode)? {
            if let Some(routes) = &host.spec.routes {
                status.drift.extend(routes.audit(&remote)?);
            }
            status.show();
            if record {
                status.record(&root, &host.name, &bundle)?;
            }
            if !status.drift.is_empty() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

struct Remote<'a> {
    host: &'a Host,
    selection: &'a Selection,
}

impl Remote<'_> {
    // The machine running fleet is reached directly: it may hold no SSH key for
    // itself, and `~/.local/bin/fleet` there may be another program.
    fn is_local(&self) -> bool {
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let hostname = hostname.trim();
        cfg!(target_os = "linux")
            && self.host.spec.os.as_deref() == Some("linux")
            && !hostname.is_empty()
            && (self.host.name == hostname || self.host.spec.ts_name.as_deref() == Some(hostname))
            && std::env::var("USER").is_ok_and(|u| u == self.selection.account)
    }

    // SSH joins its command arguments into shell text. Only fixed verbs go here.
    fn ssh(&self, verb: &str) -> Command {
        if self.is_local() {
            let mut cmd = Command::new(std::env::current_exe().expect("current executable"));
            cmd.arg("setup")
                .args(verb.split_whitespace())
                .stderr(Stdio::inherit());
            return cmd;
        }
        let command = if self.host.spec.os.as_deref() == Some("windows") {
            let script = format!(
                r#"$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; & "$env:USERPROFILE\.local\bin\fleet.exe" setup {verb}; exit $LASTEXITCODE"#
            );
            let encoded = STANDARD.encode(
                script
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>(),
            );
            // Windows PowerShell 5.1 ships with every Windows, unlike a usable
            // pwsh.exe (a Store install's alias fails over SSH). The command
            // has no quotes or backslashes, so cmd, PowerShell and Git Bash
            // as the SSH shell all pass it through unchanged. Progress is
            // silenced: over SSH, Windows PowerShell writes it to stdout as
            // CLIXML, which would corrupt the platform probe and status JSON.
            format!("powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded}")
        } else {
            format!(r#"exec "$HOME/.local/bin/fleet" setup {verb}"#)
        };
        self.ssh_command(&command)
    }

    fn ssh_command(&self, command: &str) -> Command {
        let mut ssh = Command::new("ssh");
        ssh.args([
            "-T",
            "-oBatchMode=yes",
            "-oForwardAgent=no",
            "-oIdentitiesOnly=yes",
            "-l",
            &self.selection.account,
            "--",
        ])
        .arg(self.host.spec.ssh_alias.as_ref().unwrap())
        .arg(command)
        .stderr(Stdio::inherit());
        ssh
    }

    fn platform(&self) -> Result<String> {
        let out = self.ssh("host-platform").output()?;
        ensure!(
            out.status.success(),
            "Host platform probe failed: {}",
            out.status
        );
        let platform = String::from_utf8(out.stdout)?.trim().to_string();
        name(&platform, "platform")?;
        ensure!(
            platform
                .split_once('-')
                .is_some_and(|(os, arch)| Some(os) == self.host.spec.os.as_deref()
                    && matches!(arch, "arm64" | "x64")),
            "Host OS differs from inventory"
        );
        Ok(platform)
    }

    fn send(&self, bundle: &Bundle, mode: Mode) -> Result<Option<Status>> {
        let mut cmd = self.ssh(match mode {
            Mode::Plan => "host-run --mode plan",
            Mode::Apply => "host-run --mode apply",
            Mode::Status => "host-run --mode status",
        });
        if mode == Mode::Status {
            cmd.stdout(Stdio::piped());
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .spawn()
            .context("can't start the Host side")?;
        let send = serde_json::to_writer(child.stdin.take().unwrap(), bundle);
        let Output { status, stdout, .. } = child.wait_with_output()?;
        send.context("sending setup tree over SSH")?;
        if mode == Mode::Status && matches!(status.code(), Some(0 | 1)) {
            let report: Status = serde_json::from_slice(&stdout).context("invalid Host status")?;
            ensure!(
                status.success() == report.drift.is_empty(),
                "inconsistent Host status"
            );
            return Ok(Some(report));
        }
        ensure!(status.success(), "remote setup failed: {status}");
        Ok(None)
    }
}
