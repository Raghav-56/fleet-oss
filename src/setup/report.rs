//! Only these status fields cross back to the controller. Settings can contain secrets.
use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs;
use std::path::Path;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use super::source::Bundle;

#[derive(Serialize, Deserialize)]
pub(super) struct Release {
    pub release: String,
    pub profile: String,
    pub timestamp: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Tool {
    version: String,
    install_path: Option<String>,
    pub installed: Option<bool>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Status {
    pub deployed: Option<Release>,
    pub drift: Vec<String>,
    pub tools: BTreeMap<String, Vec<Tool>>,
}

const BEGIN: &str = "<!-- fleet-setup:begin -->";
const END: &str = "<!-- fleet-setup:end -->";

impl Status {
    pub fn show(&self) {
        if let Some(release) = &self.deployed {
            println!("deployed: {} ({})", release.release, release.profile);
        }
        if self.drift.is_empty() {
            println!("no drift.");
        }
        for item in &self.drift {
            println!("drift: {item}");
        }
    }

    fn table(&self, bundle: &Bundle) -> Result<String> {
        let mut out =
            format!("{BEGIN}\n| Setup | Version or release | Profile or path |\n|---|---|---|\n");
        writeln!(out, "| Desired | {} | {} |", bundle.release, bundle.profile)?;
        if let Some(r) = &self.deployed {
            writeln!(
                out,
                "| Last apply | {} | {} |",
                cell(&r.release),
                cell(&r.profile)
            )?;
        } else {
            writeln!(out, "| Last apply | none | |")?;
        }
        writeln!(
            out,
            "| Selected Components | | {} |",
            bundle.modules.join(", ")
        )?;
        writeln!(
            out,
            "| Status | {} | |",
            if self.drift.is_empty() {
                "clean".into()
            } else {
                cell(&self.drift.join(", "))
            }
        )?;
        for (name, versions) in &self.tools {
            for tool in versions {
                let path = if tool.installed == Some(false) {
                    "missing"
                } else {
                    tool.install_path.as_deref().unwrap_or("unknown")
                };
                writeln!(
                    out,
                    "| mise / {} | {} | {} |",
                    cell(name),
                    cell(&tool.version),
                    cell(path)
                )?;
            }
        }
        out.push_str(END);
        Ok(out)
    }

    pub fn record(&self, root: &Path, host: &str, bundle: &Bundle) -> Result<()> {
        let dir = root.join("docs/machines");
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{host}.md"));
        ensure!(!path.is_symlink(), "refusing to replace a linked runbook");
        let old = crate::read_or_empty(&path)?;
        let newline = if old.contains("\r\n") { "\r\n" } else { "\n" };
        let table = self.table(bundle)?.replace('\n', newline);
        let updated = match (old.find(BEGIN), old.find(END)) {
            (None, None) => {
                let gap = if old.is_empty() {
                    String::new()
                } else if old.ends_with('\n') {
                    newline.into()
                } else {
                    newline.repeat(2)
                };
                format!("{old}{gap}{table}{newline}")
            }
            (Some(start), Some(end))
                if start < end
                    && old.rfind(BEGIN) == Some(start)
                    && old.rfind(END) == Some(end) =>
            {
                format!("{}{table}{}", &old[..start], &old[end + END.len()..])
            }
            _ => anyhow::bail!("ambiguous fleet-setup markers in {}", path.display()),
        };
        if updated != old {
            fs::write(&path, updated)?;
        }
        Ok(())
    }
}

fn cell(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
        .replace('|', "&#124;")
        .replace('<', "&lt;")
}
