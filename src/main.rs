//! fleet: inventory, reachability and SSH-config sync for personal machines.

mod audit;
mod check;
mod fingerprint;
mod fragments;
mod github;
mod inventory;
mod model;
mod plan;
mod render;
mod root;
mod selfupdate;
mod setup;
mod sshsync;
mod status;
mod table;
mod tailnet;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use crate::inventory::Inventory;

#[derive(Parser)]
#[command(
    name = "fleet",
    version,
    about = "Inventory, reachability and SSH-config sync for personal machines"
)]
struct Cli {
    /// Fleet repo to use [default: $FLEET_ROOT, then the repo around the current directory, then ~/.ssh/fleet]
    #[arg(long, global = true, value_name = "DIR")]
    root: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Plan, apply or check pinned mise Components over SSH
    #[command(subcommand)]
    Setup(setup::Action),
    /// Table of hosts
    List,
    /// Tailscale state + TCP probe of each SSH port
    Status {
        /// Include hosts with the role `shared` or `unmanaged`
        #[arg(long)]
        all: bool,
    },
    /// Full record + runbook path
    Show {
        /// Host name or SSH alias
        host: String,
    },
    /// Copy this host's SSH fragments into ~/.ssh/config.d (dry run unless --apply)
    SyncSsh {
        /// Write the files, backing up any that are replaced
        #[arg(long)]
        apply: bool,
        /// Inventory host to sync as [default: matched from the hostname]
        #[arg(long)]
        host: Option<String>,
    },
    /// git pull, then sync-ssh --apply for this host
    Update {
        /// Inventory host to sync as [default: matched from the hostname]
        #[arg(long)]
        host: Option<String>,
        /// Also replace this binary with the latest release
        #[arg(long = "self")]
        update_self: bool,
    },
    /// Refuse tracked private keys and an inconsistent inventory or access model
    Check,
    /// Print what each enforcement point should hold (authorized_keys blocks); writes nothing
    Render {
        /// Only this host (name or SSH alias)
        #[arg(long, conflicts_with = "tailscale")]
        host: Option<String>,
        /// The tailnet policy rules (port 22 grants and Tailscale SSH rules) instead
        #[arg(long)]
        tailscale: bool,
        /// Account whose block to compare with --file
        #[arg(long, requires = "file")]
        account: Option<String>,
        /// Show how this account's block would change this authorized_keys file
        /// (needs --host and --account; still writes nothing)
        #[arg(long, value_name = "PATH", requires_all = ["host", "account"])]
        file: Option<PathBuf>,
    },
    /// Compare an authorized_keys file with the grants and report drift (reads only)
    Audit {
        /// Inventory host the file belongs to [default: matched from the hostname]
        #[arg(long)]
        host: Option<String>,
        /// Account the file belongs to [default: the current user]
        #[arg(long)]
        account: Option<String>,
        /// File to read [default: ~/.ssh/authorized_keys]
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        /// Instead, compare the keys registered on this GitHub account (needs gh)
        #[arg(long, value_name = "USER", conflicts_with_all = ["host", "account", "file", "tailnet"])]
        github: Option<String>,
        /// Instead, compare hosts.toml with `tailscale status` (needs tailscale)
        #[arg(long, conflicts_with_all = ["host", "account", "file"])]
        tailnet: bool,
    },
    /// Who can reach what: grants by host, account and route
    Access {
        /// Only grants for this identity or host
        name: Option<String>,
    },
    /// Replace this binary with the latest GitHub release (needs gh)
    SelfUpdate,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Setup(action) = cli.command {
        return match setup::run(action, cli.root) {
            Ok(drift) => ExitCode::from(u8::from(drift)),
            Err(err) => {
                eprintln!("{err:#}");
                ExitCode::from(2)
            }
        };
    }
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    // Doesn't need a repo, so it works on a machine that only has the binary.
    if let Command::SelfUpdate = cli.command {
        return selfupdate::run();
    }

    let root = root::discover(cli.root)?;
    match cli.command {
        Command::List => print!("{}", Inventory::load(&root)?.list_table()),
        Command::Status { all } => status::run(&Inventory::load(&root)?, all),
        Command::Show { host } => print!("{}", Inventory::load(&root)?.show(&root, &host)?),
        Command::SyncSsh { apply, host } => {
            let inventory = Inventory::load(&root)?;
            sshsync::run(&root, &inventory, host.as_deref(), apply)?;
        }
        Command::Update { host, update_self } => {
            let synced = sshsync::update(&root, host.as_deref());
            // Run even if the sync failed: a newer binary may be what fixes it.
            let upgraded = if update_self {
                selfupdate::run()
            } else {
                Ok(())
            };
            if let (Err(_), Err(err)) = (&synced, &upgraded) {
                eprintln!("{err:#}");
            }
            synced.and(upgraded)?;
        }
        Command::Check => check::run(&root)?,
        Command::Render {
            host,
            tailscale,
            account,
            file,
        } => {
            let inventory = Inventory::load(&root)?;
            let model = model::Model::load(&root)?.in_force(today());
            if let (Some(name), Some(account), Some(file)) = (&host, &account, &file) {
                let host = inventory
                    .find(name)
                    .with_context(|| format!("unknown host: {name}"))?;
                // On Windows an administrator's keys live in one file that every
                // administrator shares, so a per-account block would drop the others.
                if host.spec.os.as_deref() == Some("windows") {
                    anyhow::bail!(
                        "{} runs Windows: administrators share administrators_authorized_keys, \
                         which needs one block for all of them; render --file handles one account's file only",
                        host.name
                    );
                }
                // A misspelt account would preview an empty block over a real one.
                let accounts = host.spec.accounts.as_deref().unwrap_or_default();
                if !accounts.iter().any(|a| a == account) {
                    anyhow::bail!(
                        "{account} is not an account of {} in hosts.toml ({})",
                        host.name,
                        if accounts.is_empty() {
                            "it lists none".to_string()
                        } else {
                            accounts.join(", ")
                        }
                    );
                }
                let text = read_or_empty(file)?;
                let block = render::block(&root, &model, host, account)?;
                let plan = plan::plan(&text, &block).with_context(|| {
                    format!("can't place the managed block in {}", file.display())
                })?;
                println!("{account}@{}: {}", host.name, file.display());
                print!("{}", plan.report());
            } else if tailscale {
                print!("{}", tailnet::render(&inventory, &model));
            } else {
                print!(
                    "{}",
                    render::run(&root, &inventory, &model, host.as_deref())?
                );
            }
        }
        Command::Audit {
            github: Some(user), ..
        } => run_github_audit(&root, &user)?,
        Command::Audit { tailnet: true, .. } => {
            let inventory = Inventory::load(&root)?;
            let json = status::tailscale_json().context(
                "`tailscale status --json` gave nothing; is tailscale installed and running?",
            )?;
            report(tailnet::audit(&inventory, &json)?)?;
        }
        Command::Audit {
            host,
            account,
            file,
            github: None,
            tailnet: false,
        } => run_audit(&root, host, account, file)?,
        Command::Access { name } => {
            print!(
                "{}",
                model::Model::load(&root)?.access_table(name.as_deref())?
            );
        }
        Command::SelfUpdate | Command::Setup(_) => unreachable!("handled above"),
    }
    Ok(())
}

fn run_github_audit(root: &std::path::Path, user: &str) -> Result<()> {
    let model = model::Model::load(root)?;
    println!("github.com/{user}");
    let mut drift = 0;
    for kind in [model::GithubUse::Auth, model::GithubUse::Signing] {
        let registered = github::fetch(user, kind)?;
        for finding in github::compare(&model, kind, &registered) {
            drift += usize::from(finding.is_drift());
            println!("{finding}");
        }
    }
    if drift > 0 {
        anyhow::bail!("{drift} drift finding(s)");
    }
    println!("no drift.");
    Ok(())
}

fn run_audit(
    root: &std::path::Path,
    host: Option<String>,
    account: Option<String>,
    file: Option<PathBuf>,
) -> Result<()> {
    let inventory = Inventory::load(root)?;
    let model = model::Model::load(root)?.in_force(today());
    let hostname = gethostname::gethostname().to_string_lossy().into_owned();
    let host = match &host {
        Some(name) => inventory.find(name).map(|h| h.name.as_str()),
        None => sshsync::this_host(&inventory, &hostname),
    }
    .with_context(|| {
        format!("can't tell which inventory host this is ({hostname}); pass --host <name>")
    })?;
    let account = account
        .or_else(|| std::env::var("USER").ok())
        .or_else(|| std::env::var("USERNAME").ok())
        .context("can't tell the account; pass --account <name>")?;
    let file = match file {
        Some(file) => file,
        None => std::env::home_dir()
            .context("no home directory; pass --file")?
            .join(".ssh")
            .join("authorized_keys"),
    };
    let text = read_or_empty(&file)?;
    println!("{account}@{host}: {}", file.display());
    report(audit::authorized_keys(&model, host, &account, &text))
}

/// A file's text; a missing file reads as empty, like a missing authorized_keys.
fn read_or_empty(file: &std::path::Path) -> Result<String> {
    match std::fs::read_to_string(file) {
        Ok(text) => Ok(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(err).with_context(|| format!("can't read {}", file.display())),
    }
}

fn today() -> chrono::NaiveDate {
    chrono::Local::now().date_naive()
}

/// Print findings; fail if any is drift.
fn report(findings: Vec<audit::Finding>) -> Result<()> {
    for finding in &findings {
        println!("{finding}");
    }
    let drift = findings.iter().filter(|f| f.is_drift()).count();
    if drift > 0 {
        anyhow::bail!("{drift} drift finding(s)");
    }
    println!("no drift.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
