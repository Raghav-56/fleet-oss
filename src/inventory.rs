//! The inventory model: `inventory/hosts.toml`, its validation, and the views of it.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::table;

/// The fields fleet acts on. Unknown fields are allowed and shown by `show`.
#[derive(Debug, Default, Deserialize)]
pub struct HostSpec {
    pub owner: Option<String>,
    pub os: Option<String>,
    pub ts_name: Option<String>,
    pub ts_ip: Option<String>,
    pub public_ip: Option<String>,
    pub lan_ip: Option<String>,
    pub ssh_alias: Option<String>,
    pub ssh_user: Option<String>,
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub workload: Option<String>,
    pub runbook: Option<String>,
    #[serde(default)]
    pub ssh_fragments: Vec<String>,
    /// OS logins that Grants may land in.
    pub accounts: Option<Vec<String>>,
    pub routes: Option<crate::setup::Routes>,
    pub setup: Option<crate::setup::Selection>,
}

#[derive(Debug)]
pub struct Host {
    pub name: String,
    pub spec: HostSpec,
    /// Every field as written, in file order.
    fields: toml::Table,
}

impl Host {
    /// Tailscale IP, else public IP, else LAN IP.
    pub fn address(&self) -> Option<&str> {
        [&self.spec.ts_ip, &self.spec.public_ip, &self.spec.lan_ip]
            .into_iter()
            .filter_map(|ip| ip.as_deref())
            .find(|ip| !ip.is_empty())
    }
}

/// Hosts in file order.
#[derive(Debug)]
pub struct Inventory {
    pub hosts: Vec<Host>,
}

pub fn path(root: &Path) -> PathBuf {
    root.join("inventory").join("hosts.toml")
}

pub fn fragment_path(root: &Path, fragment: &str) -> PathBuf {
    root.join("ssh")
        .join("config.d")
        .join(format!("{fragment}.sshconfig"))
}

impl Inventory {
    pub fn load(root: &Path) -> Result<Self> {
        let path = path(root);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("can't read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut doc: toml::Table = toml::from_str(text)?;
        let Some(toml::Value::Table(tables)) = doc.remove("hosts") else {
            bail!("no [hosts.<name>] tables");
        };
        let hosts = tables
            .into_iter()
            .map(|(name, value)| {
                let toml::Value::Table(fields) = value else {
                    bail!("hosts.{name} is not a table");
                };
                let spec = HostSpec::deserialize(fields.clone())
                    .with_context(|| format!("hosts.{name}"))?;
                Ok(Host { name, spec, fields })
            })
            .collect::<Result<_>>()?;
        Ok(Self { hosts })
    }

    pub fn get(&self, name: &str) -> Option<&Host> {
        self.hosts.iter().find(|host| host.name == name)
    }

    /// By host name first, then by SSH alias.
    pub fn find(&self, name_or_alias: &str) -> Option<&Host> {
        self.get(name_or_alias).or_else(|| {
            self.hosts
                .iter()
                .find(|host| host.spec.ssh_alias.as_deref() == Some(name_or_alias))
        })
    }

    /// Every problem `fleet check` should report, empty when consistent.
    pub fn validate(&self, root: &Path) -> Vec<String> {
        let mut problems = Vec::new();
        let mut ts_ips = BTreeMap::<&str, Vec<&str>>::new();
        let mut aliases = BTreeMap::<&str, Vec<&str>>::new();
        for host in &self.hosts {
            let name = host.name.as_str();
            if let Some(routes) = &host.spec.routes {
                problems.extend(routes.problems(host));
            }
            for fragment in &host.spec.ssh_fragments {
                let file = fragment_path(root, fragment);
                if !file.is_file() {
                    problems.push(format!("{name}: missing fragment {}", file.display()));
                }
            }
            if let Some(ip) = &host.spec.ts_ip {
                ts_ips.entry(ip).or_default().push(name);
            }
            if let Some(alias) = &host.spec.ssh_alias {
                aliases.entry(alias).or_default().push(name);
            }
            if let Some(workload) = &host.spec.workload
                && !matches!(workload.as_str(), "light" | "heavy")
            {
                problems.push(format!(
                    "{name}: workload must be light or heavy, not {workload:?}"
                ));
            }
        }
        for (field, values) in [("ts_ip", ts_ips), ("ssh_alias", aliases)] {
            for (value, names) in values {
                if names.len() > 1 {
                    problems.push(format!("duplicate {field} {value}: {}", names.join(", ")));
                }
            }
        }
        problems
    }

    pub fn list_table(&self) -> String {
        let rows: Vec<_> = self
            .hosts
            .iter()
            .map(|host| {
                let spec = &host.spec;
                [
                    host.name.clone(),
                    spec.owner.clone().unwrap_or_default(),
                    spec.os.clone().unwrap_or_default(),
                    host.address().unwrap_or_default().to_string(),
                    spec.ssh_alias.clone().unwrap_or_else(|| "-".into()),
                    spec.workload.clone().unwrap_or_else(|| "-".into()),
                    spec.roles.join(","),
                ]
            })
            .collect();
        table::render(
            ["HOST", "OWNER", "OS", "ADDRESS", "SSH", "WORKLOAD", "ROLES"],
            &rows,
        )
    }

    pub fn show(&self, root: &Path, name_or_alias: &str) -> Result<String> {
        let Some(host) = self.find(name_or_alias) else {
            bail!("unknown host: {name_or_alias}");
        };
        let mut out = String::new();
        for (key, value) in &host.fields {
            writeln!(out, "{key:10} {}", display(value))?;
        }
        if let Some(runbook) = host.spec.runbook.as_deref().filter(|r| !r.is_empty()) {
            let path = root.join("docs").join("machines").join(runbook);
            writeln!(out, "{:10} {}", "runbook", path.display())?;
        }
        Ok(out)
    }
}

/// Strings unquoted and lists comma-separated.
fn display(value: &toml::Value) -> String {
    match value {
        toml::Value::String(s) => s.clone(),
        toml::Value::Array(items) => items.iter().map(display).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn repo_with_fragment(name: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("ssh/config.d")).unwrap();
        fs::write(fragment_path(dir.path(), name), "Host x\n").unwrap();
        dir
    }

    #[test]
    fn rejects_wrong_types_naming_the_host() {
        let err = Inventory::parse("[hosts.a]\nssh_port = \"22\"\n").unwrap_err();
        assert!(format!("{err:#}").contains("hosts.a"), "{err:#}");
        assert!(Inventory::parse("other = 1\n").is_err());
    }

    #[test]
    fn reports_every_problem() {
        let repo = repo_with_fragment("cloud");
        let inventory = Inventory::parse(
            r#"
[hosts.a]
ts_ip = "100.0.0.1"
ssh_alias = "same"
workload = "medium"
ssh_fragments = ["cloud", "gone"]
[hosts.b]
ts_ip = "100.0.0.1"
ssh_alias = "same"
"#,
        )
        .unwrap();
        let problems = inventory.validate(repo.path()).join("\n");
        assert!(problems.contains("a: missing fragment"), "{problems}");
        assert!(problems.contains("gone.sshconfig"), "{problems}");
        assert!(!problems.contains("cloud.sshconfig"), "{problems}");
        assert!(problems.contains("workload must be light or heavy"));
        assert!(problems.contains("duplicate ts_ip 100.0.0.1: a, b"));
        assert!(problems.contains("duplicate ssh_alias same: a, b"));
    }
}
