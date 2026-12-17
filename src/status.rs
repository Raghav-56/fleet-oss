//! Reachability: Tailscale peer state plus a TCP probe of each SSH port.

use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::inventory::{Host, Inventory};
use crate::table;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const TAILSCALE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy)]
struct Peer {
    online: bool,
    is_self: bool,
}

#[derive(Deserialize)]
struct TailscaleStatus {
    #[serde(rename = "Self")]
    this: Option<Node>,
    #[serde(rename = "Peer")]
    peers: Option<HashMap<String, Node>>,
}

#[derive(Deserialize)]
struct Node {
    #[serde(rename = "TailscaleIPs")]
    ips: Option<Vec<String>>,
    #[serde(rename = "Online", default)]
    online: bool,
}

pub fn run(inventory: &Inventory, all: bool) {
    let peers = tailscale_peers();
    if peers.is_empty() {
        println!("(tailscale not found or not running; showing TCP probes only)\n");
    }
    let targets = inventory.hosts.iter().filter(|host| all || managed(host));

    let rows: Vec<_> = thread::scope(|scope| {
        let handles: Vec<_> = targets
            .map(|host| {
                let peers = &peers;
                scope.spawn(move || row(host, peers))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("probe thread panicked"))
            .collect()
    });
    print!(
        "{}",
        table::render(["HOST", "TAILSCALE", "ADDRESS", "SSH ALIAS", "TCP"], &rows)
    );
}

/// Hosts with the role `shared` or `unmanaged` are listed, but `status` skips them unless `--all`.
fn managed(host: &Host) -> bool {
    !host
        .spec
        .roles
        .iter()
        .any(|r| r == "shared" || r == "unmanaged")
}

fn row(host: &Host, peers: &HashMap<String, Peer>) -> [String; 5] {
    let peer = host.spec.ts_ip.as_ref().and_then(|ip| peers.get(ip));
    let state = match peer {
        None => "-",
        Some(p) if p.is_self => "self",
        Some(p) if p.online => "online",
        Some(_) => "offline",
    };
    let tcp = match (host.spec.ssh_port.filter(|&p| p != 0), host.address()) {
        (Some(port), Some(address)) => {
            if peer.is_some_and(|p| !p.online) {
                "skipped".to_string()
            } else {
                format!(":{port} {}", probe(address, port))
            }
        }
        _ => "-".to_string(),
    };
    [
        host.name.clone(),
        state.to_string(),
        host.address().unwrap_or_default().to_string(),
        host.spec.ssh_alias.clone().unwrap_or_else(|| "-".into()),
        tcp,
    ]
}

/// `open <ms>`, `refused`, `timeout` or `unreachable`.
fn probe(host: &str, port: u16) -> String {
    let start = Instant::now();
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return "unreachable".into();
    };
    let mut failure = "unreachable";
    for address in addresses {
        match TcpStream::connect_timeout(&address, PROBE_TIMEOUT) {
            Ok(_) => return format!("open {}ms", start.elapsed().as_millis()),
            Err(err) => {
                failure = match err.kind() {
                    ErrorKind::TimedOut => "timeout",
                    ErrorKind::ConnectionRefused => "refused",
                    _ => "unreachable",
                }
            }
        }
    }
    failure.into()
}

/// Tailscale IP -> peer state. Empty if tailscale is missing or not answering.
fn tailscale_peers() -> HashMap<String, Peer> {
    tailscale_json()
        .map(|json| parse_peers(&json))
        .unwrap_or_default()
}

/// `tailscale status --json`, or None if tailscale is missing, fails or hangs.
pub fn tailscale_json() -> Option<Vec<u8>> {
    let mut child = Command::new("tailscale")
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut output = Vec::new();
        let read = stdout.read_to_end(&mut output).map(|_| output);
        // The receiver is gone if we already timed out.
        let _ = sender.send(read);
    });
    let output = receiver.recv_timeout(TAILSCALE_TIMEOUT);
    if output.is_err() {
        let _ = child.kill();
    }
    let _ = child.wait();
    output.ok()?.ok()
}

fn parse_peers(json: &[u8]) -> HashMap<String, Peer> {
    let Ok(status) = serde_json::from_slice::<TailscaleStatus>(json) else {
        return HashMap::new();
    };
    let this = status.this.map(|node| (node, true));
    let others = status
        .peers
        .unwrap_or_default()
        .into_values()
        .map(|node| (node, false));
    this.into_iter()
        .chain(others)
        .flat_map(|(node, is_self)| {
            let peer = Peer {
                online: is_self || node.online,
                is_self,
            };
            node.ips
                .unwrap_or_default()
                .into_iter()
                .map(move |ip| (ip, peer))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_self_and_peers() {
        let peers = parse_peers(
            br#"{"Self":{"TailscaleIPs":["100.0.0.1"],"Online":false},
                 "Peer":{"k":{"TailscaleIPs":["100.0.0.2"],"Online":false}}}"#,
        );
        assert!(peers["100.0.0.1"].is_self && peers["100.0.0.1"].online);
        assert!(!peers["100.0.0.2"].is_self && !peers["100.0.0.2"].online);
        assert!(parse_peers(b"not json").is_empty());
    }

    #[test]
    fn offline_peers_are_not_probed() {
        let inventory =
            Inventory::parse("[hosts.a]\nts_ip = \"100.0.0.2\"\nssh_port = 22\n").unwrap();
        let offline = Peer {
            online: false,
            is_self: false,
        };
        let peers = HashMap::from([("100.0.0.2".to_string(), offline)]);
        assert_eq!(
            row(&inventory.hosts[0], &peers),
            ["a", "offline", "100.0.0.2", "-", "skipped"]
        );
    }

    #[test]
    fn probes_an_open_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(probe("127.0.0.1", port).starts_with("open "));
    }
}
