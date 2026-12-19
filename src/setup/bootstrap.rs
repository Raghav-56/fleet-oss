use std::fs::File;
use std::io::{Read, Seek};
use std::path::Path;
use std::process::Stdio;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use super::{Remote, host_platform, source};

impl Remote<'_> {
    pub(super) fn bootstrap(
        &self,
        url: &str,
        release: &str,
        apply: bool,
        binary: Option<&Path>,
    ) -> Result<()> {
        ensure!(
            self.host.spec.os.as_deref() == Some("linux") && !self.is_local(),
            "bootstrap requires a remote Linux Host"
        );
        let probe = self.ssh_command("id -un && uname -sm").output()?;
        ensure!(probe.status.success(), "bootstrap SSH probe failed");
        let output = String::from_utf8(probe.stdout)?;
        let mut lines = output.lines();
        ensure!(
            lines.next() == Some(&self.selection.account),
            "unexpected remote account"
        );
        let platform = match lines.next() {
            Some("Linux aarch64") => "linux-arm64",
            Some("Linux x86_64") => "linux-x64",
            _ => anyhow::bail!("expected Linux aarch64 or x86_64"),
        };
        ensure!(lines.next().is_none(), "unexpected SSH probe output");
        let bundle = source::assemble(url, release, self.selection, || Ok(platform.into()))?;
        println!(
            "{platform}: {} with mise {}",
            bundle.modules.join(", "),
            bundle.mise
        );
        let path = match binary {
            Some(p) => p.to_owned(),
            None => {
                ensure!(
                    host_platform()? == platform,
                    "supply --host-binary for {platform}"
                );
                std::env::current_exe()?
            }
        };
        let mut file =
            File::open(&path).with_context(|| format!("cannot open {}", path.display()))?;
        ensure!(
            file.metadata()?.is_file(),
            "expected a regular Fleet binary"
        );
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        file.rewind()?;
        let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        let script = include_str!("bootstrap.sh").replace('\'', "'\\''");
        // Only validated version numbers, platform names and hex digests enter the shell.
        let command = format!(
            "sh -c '{script}' fleet {} {platform} {} {digest}",
            if apply { "apply" } else { "plan" },
            bundle.mise
        );
        let status = self
            .ssh_command(&command)
            .stdin(if apply { file.into() } else { Stdio::null() })
            .status()?;
        ensure!(status.success(), "bootstrap failed ({status})");
        if apply {
            ensure!(
                self.platform()? == platform,
                "installed Fleet platform mismatch"
            );
            println!("Ready for fleet setup plan {}", self.host.name);
        }
        Ok(())
    }
}
