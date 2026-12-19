use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::{Host, Remote};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Routes {
    connect: bool,
    lan: u16,
    tailscale_https: u16,
    ssh: bool,
    public: Option<String>,
    public_zone: Option<String>,
    #[serde(default)]
    reserved: BTreeMap<String, u16>,
}

impl Routes {
    pub fn problems(&self, host: &Host) -> Vec<String> {
        let mut problems = Vec::new();
        let mut ports = BTreeMap::new();
        let mut claim = |port, label: &str| {
            if port == 0 {
                problems.push(format!("{}: {label} needs a nonzero port", host.name));
            } else if let Some(other) = ports.insert(port, label.to_owned()) {
                problems.push(format!(
                    "{}: port {port} claimed by {other} and {label}",
                    host.name
                ));
            }
        };
        claim(self.lan, "T3 LAN");
        claim(self.tailscale_https, "T3 HTTPS");
        if self.ssh || host.spec.ssh_port.is_some() {
            claim(host.spec.ssh_port.unwrap_or(0), "SSH");
        }
        for (service, &port) in &self.reserved {
            claim(port, service);
        }
        if host.spec.os.as_deref() == Some("windows") {
            problems.push(format!("{}: T3 Route checks require Linux", host.name));
        }
        if host.spec.ts_name.as_deref().is_none_or(str::is_empty) {
            problems.push(format!("{}: T3 HTTPS needs ts_name", host.name));
        }
        if let Some(public) = &self.public {
            let valid = public.len() <= 253
                && public.split_once('.').is_some_and(|(_, zone)| {
                    Some(zone) == self.public_zone.as_deref() && zone.contains('.')
                })
                && public.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                });
            if !valid {
                problems.push(format!("{}: invalid public T3 hostname", host.name));
            }
        }
        problems
    }

    pub(super) fn audit(&self, remote: &Remote<'_>) -> Result<Vec<String>> {
        let mut t3 = if remote.is_local() {
            let home = std::env::var_os("HOME").context("missing HOME")?;
            let mut cmd = Command::new(std::path::PathBuf::from(home).join(".local/bin/t3"));
            cmd.args(["status", "--json"]);
            cmd
        } else {
            remote.ssh_command(r#"exec "$HOME/.local/bin/t3" status --json"#)
        };
        let mut serve = if remote.is_local() {
            let mut cmd = Command::new("tailscale");
            cmd.args(["serve", "status", "--json"]);
            cmd
        } else {
            remote.ssh_command("exec tailscale serve status --json")
        };
        let t3 = probe(&mut t3, "T3 status")?;
        let serve = probe(&mut serve, "Tailscale Serve")?;
        self.compare(
            &t3,
            &serve,
            remote
                .host
                .spec
                .ts_name
                .as_deref()
                .context("missing ts_name")?,
        )
    }

    fn compare(&self, t3: &Value, serve: &Value, name: &str) -> Result<Vec<String>> {
        let mut drift = Vec::new();
        for (path, expected) in [
            ("/service/installed", true),
            ("/connect/enabled", self.connect),
            ("/lan/enabled", true),
        ] {
            let actual = t3
                .pointer(path)
                .and_then(Value::as_bool)
                .with_context(|| format!("missing T3 field {path}"))?;
            if actual != expected {
                drift.push(format!("T3 {path} expected {expected}, found {actual}"));
            }
        }
        if self.connect && t3["connect"]["revoked"] == true {
            drift.push("T3 Connect revoked".into());
        }
        ensure!(serve.is_object(), "invalid Serve status");
        let mut ports = BTreeSet::new();
        if let Some(tcp) = serve.get("TCP") {
            for key in tcp.as_object().context("invalid Serve TCP map")?.keys() {
                ports.insert(key.parse::<u16>().context("invalid Serve port")?);
            }
        }
        for (service, port) in &self.reserved {
            if !ports.remove(port) {
                drift.push(format!("Serve port {port} missing ({service})"));
            }
        }
        let port = self.tailscale_https;
        ports.remove(&port);
        for extra in ports {
            drift.push(format!("unregistered Serve port {extra}"));
        }
        let proxy = format!("http://127.0.0.1:{}", self.lan);
        let web = serve["Web"].as_object().and_then(|web| {
            web.iter().find(|(addr, _)| {
                addr.split_once('.').is_some_and(|(host, _)| host == name)
                    && addr.ends_with(&format!(":{port}"))
            })
        });
        let valid = web.is_some_and(|(addr, site)| {
            let handlers = &site["Handlers"];
            handlers.as_object().is_some_and(|h| h.len() == 1)
                && handlers["/"]["Proxy"] == proxy
                && serve["AllowFunnel"][addr] != true
        });
        if serve["TCP"][port.to_string()]["HTTPS"] != true || !valid {
            drift.push(format!(
                "expected tailnet-only HTTPS on {port} with only / routed to {proxy}"
            ));
        }
        Ok(drift)
    }
}

fn probe(command: &mut Command, label: &str) -> Result<Value> {
    let output = command
        .output()
        .with_context(|| format!("cannot run {label}"))?;
    ensure!(output.status.success(), "{label} failed: {}", output.status);
    serde_json::from_slice(&output.stdout).with_context(|| format!("invalid {label} JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reports_missing_and_unknown_ports_and_rejects_unsafe_t3_handlers() {
        let routes: Routes = toml::from_str(
            r#"
connect = true
ssh = true
lan = 3773
tailscale-https = 443
reserved = { site = 8446 }
"#,
        )
        .unwrap();
        let mut t3 =
            json!({"service":{"installed":true},"lan":{"enabled":true},"connect":{"enabled":true}});
        let addr = "box.example.ts.net:443";
        let mut serve = json!({
            "TCP":{"443":{"HTTPS":true},"8446":{"HTTPS":true}},
            "Web":{(addr):{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3773"}}}}
        });
        assert!(routes.compare(&t3, &serve, "box").unwrap().is_empty());
        for (pointer, value) in [
            (
                "/Web/box.example.ts.net:443/Handlers/~1/Proxy",
                json!("http://127.0.0.1:8317"),
            ),
            ("/TCP/443/HTTPS", json!(false)),
        ] {
            let mut changed = serve.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert_eq!(routes.compare(&t3, &changed, "box").unwrap().len(), 1);
        }
        serve["AllowFunnel"][addr] = json!(true);
        assert_eq!(routes.compare(&t3, &serve, "box").unwrap().len(), 1);
        serve["AllowFunnel"][addr] = json!(false);
        serve["Web"][addr]["Handlers"]["/v1"] = json!({"Proxy":"http://localhost:8317"});
        assert_eq!(routes.compare(&t3, &serve, "box").unwrap().len(), 1);
        serve["TCP"].as_object_mut().unwrap().remove("8446");
        serve["TCP"]["9999"] = json!({"HTTPS":true});
        t3["connect"]["revoked"] = json!(true);
        let drift = routes.compare(&t3, &serve, "box").unwrap().join("\n");
        for expected in ["revoked", "8446 missing", "unregistered Serve port 9999"] {
            assert!(drift.contains(expected), "{drift}");
        }
    }
}
