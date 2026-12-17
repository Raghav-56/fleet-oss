//! The tailnet side of the model.
//!
//! `fleet render --tailscale`: the tailnet policy rules that the
//! `tailscale-ssh` Grants imply. Each needs a network grant to port 22 and an
//! `ssh` rule naming the login. Prints HuJSON and writes nothing. Comparing it
//! with an exported `tailscale/policy.hujson` is not built yet.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::audit::Finding;

use crate::inventory::{Host, Inventory};
use crate::model::{GrantStatus, Identity, IdentityKind, Model, Route};

/// What a rule names as its source: an Agent's tag, or anyone else's tailnet
/// login.
pub fn source(identity: &Identity) -> Option<&str> {
    match identity.kind {
        IdentityKind::Agent => identity.tag.as_deref(),
        _ => identity.tailnet_login.as_deref(),
    }
}

/// Where a rule points, as `(ssh dst, network dst)`. Tailscale SSH reaches a
/// tagged device from anyone the rules admit, but an untagged device only
/// from the login that owns it (`autogroup:self`).
pub fn destination(host: &Host, source: &str) -> Result<(String, String), String> {
    let owner = host.spec.owner.as_deref().unwrap_or_default();
    if owner.starts_with("tag:") {
        return Ok((owner.to_string(), owner.to_string()));
    }
    if owner == source {
        let ip = host.spec.ts_ip.as_deref().ok_or("it has no ts_ip")?;
        return Ok(("autogroup:self".to_string(), ip.to_string()));
    }
    Err(format!(
        "{} belongs to {}, and Tailscale SSH reaches another login's device only through a tag",
        host.name,
        if owner.is_empty() {
            "no recorded owner"
        } else {
            owner
        }
    ))
}

#[derive(Default)]
struct Rules {
    /// (src, dst) pairs that need port 22.
    network: BTreeSet<(String, String)>,
    /// (src, dst) to logins.
    ssh: BTreeMap<(String, String), BTreeSet<String>>,
}

type Granted = BTreeMap<(String, String), BTreeMap<String, BTreeSet<String>>>;

/// One `ssh` rule gives each of its users on every device behind its dst, so
/// it is exact only when every inventory host behind dst is granted the same
/// accounts from that source, a host with no Grant counting as none. Each
/// rule in `rules` is checked against `granted` and left out, with the
/// reason, when it would grant more. `label` prefixes the reason.
fn drop_widening(
    inventory: &Inventory,
    granted: &Granted,
    rules: &mut Rules,
    label: &str,
    skipped: &mut Vec<String>,
) {
    let keys: Vec<(String, String)> = rules.ssh.keys().cloned().collect();
    for key in keys {
        let empty = BTreeMap::new();
        let by_host = granted.get(&key).unwrap_or(&empty);
        let (src, dst) = &key;
        let behind: Vec<(&str, BTreeSet<String>)> = inventory
            .hosts
            .iter()
            .filter(|h| {
                // autogroup:self also reaches a tailnet device recorded under
                // the short login, which `destination` turns away.
                destination(h, src).is_ok_and(|(ssh_dst, _)| &ssh_dst == dst)
                    || (dst == "autogroup:self"
                        && h.spec.ts_ip.is_some()
                        && h.spec
                            .owner
                            .as_deref()
                            .is_some_and(|owner| same_login(owner, src)))
            })
            .map(|h| {
                (
                    h.name.as_str(),
                    by_host.get(&h.name).cloned().unwrap_or_default(),
                )
            })
            .collect();
        let mut sets = behind.iter().map(|(_, accounts)| accounts);
        let first = sets.next();
        if sets.all(|set| Some(set) == first) {
            continue;
        }
        rules.ssh.remove(&key);
        let listed: Vec<String> = behind
            .iter()
            .map(|(host, accounts)| {
                let accounts: Vec<&str> = accounts.iter().map(String::as_str).collect();
                format!(
                    "{host}: {}",
                    if accounts.is_empty() {
                        "none".to_string()
                    } else {
                        accounts.join(", ")
                    }
                )
            })
            .collect();
        skipped.push(format!(
            "{label}{src} -> {dst}: its hosts are granted different accounts ({}), and one rule would \
             allow every account on every host; tag each host separately",
            listed.join("; ")
        ));
    }
}

/// The `grants` and `ssh` sections for every `tailscale-ssh` Grant. Active
/// Grants are rules, `unverified` ones are commented out, and `planned` ones
/// are left out, as in the authorized_keys block.
pub fn render(inventory: &Inventory, model: &Model) -> String {
    let mut active = Rules::default();
    let mut unverified = Rules::default();
    let mut skipped = Vec::new();
    // (src, ssh dst) to the accounts granted on each host behind it: by
    // active Grants, and by active and unverified ones together.
    let mut granted_active = Granted::new();
    let mut granted_any = Granted::new();
    for grant in &model.grants {
        if grant.route != Route::TailscaleSsh || grant.status == GrantStatus::Planned {
            continue;
        }
        let at = format!("{} -> {}:{}", grant.identity, grant.host, grant.account);
        // `fleet check` reports unknown names.
        let (Some(identity), Some(host)) =
            (model.identity(&grant.identity), inventory.get(&grant.host))
        else {
            continue;
        };
        let Some(src) = source(identity) else {
            skipped.push(format!("{at}: no tailnet login or tag recorded"));
            continue;
        };
        let (ssh_dst, network_dst) = match destination(host, src) {
            Ok(dst) => dst,
            Err(why) => {
                skipped.push(format!("{at}: {why}"));
                continue;
            }
        };
        let rules = if grant.status == GrantStatus::Active {
            &mut active
        } else {
            &mut unverified
        };
        rules.network.insert((src.to_string(), network_dst));
        let key = (src.to_string(), ssh_dst);
        let tiers = if grant.status == GrantStatus::Active {
            vec![&mut granted_active, &mut granted_any]
        } else {
            vec![&mut granted_any]
        };
        for granted in tiers {
            granted
                .entry(key.clone())
                .or_default()
                .entry(host.name.clone())
                .or_default()
                .insert(grant.account.clone());
        }
        rules
            .ssh
            .entry(key)
            .or_default()
            .insert(grant.account.clone());
    }
    // A live rule rests on active Grants alone. An unverified rule, once
    // uncommented, joins the active one, so it is checked against both.
    drop_widening(inventory, &granted_active, &mut active, "", &mut skipped);
    drop_widening(
        inventory,
        &granted_any,
        &mut unverified,
        "unverified: ",
        &mut skipped,
    );

    let mut out = String::from(
        "// Tailnet policy rules for the tailscale-ssh grants (fleet render --tailscale).\n\
         // Every rule is \"accept\": the tailnet login and device keys already authenticate the source.\n\
         {\n  \"grants\": [\n",
    );
    for (src, dst) in &active.network {
        let _ = writeln!(out, "    {},", network_rule(src, dst));
    }
    for pair in unverified.network.difference(&active.network) {
        let _ = writeln!(
            out,
            "    // unverified: {},",
            network_rule(&pair.0, &pair.1)
        );
    }
    out.push_str("  ],\n  \"ssh\": [\n");
    for (key, users) in &active.ssh {
        let _ = writeln!(out, "    {},", ssh_rule(key, users));
    }
    for (key, users) in &unverified.ssh {
        let _ = writeln!(out, "    // unverified: {},", ssh_rule(key, users));
    }
    out.push_str("  ],\n}\n");
    let selfish = |rules: &Rules| rules.ssh.keys().any(|(_, dst)| dst == "autogroup:self");
    if selfish(&active) || selfish(&unverified) {
        out.push_str(
            "// autogroup:self reaches every device that login owns and that runs Tailscale SSH,\n\
             // not one host. Tag the host to narrow it.\n",
        );
    }
    if !skipped.is_empty() {
        out.push_str("// Not rendered:\n");
        for line in &skipped {
            // Host and account names are free text; keep each inside its comment.
            let _ = writeln!(out, "//   {}", line.replace(char::is_control, "?"));
        }
    }
    out
}

fn network_rule(src: &str, dst: &str) -> String {
    format!(
        "{{\"src\": [{}], \"dst\": [{}], \"ip\": [\"tcp:22\"]}}",
        quote(src),
        quote(dst)
    )
}

fn ssh_rule((src, dst): &(String, String), users: &BTreeSet<String>) -> String {
    let users: Vec<String> = users.iter().map(|u| quote(u)).collect();
    format!(
        "{{\"action\": \"accept\", \"src\": [{}], \"dst\": [{}], \"users\": [{}]}}",
        quote(src),
        quote(dst),
        users.join(", ")
    )
}

fn quote(value: &str) -> String {
    serde_json::to_string(value).expect("a string always serializes")
}

#[derive(Deserialize)]
struct Status {
    #[serde(rename = "Self")]
    this: Option<Node>,
    #[serde(rename = "Peer", default)]
    peers: BTreeMap<String, Node>,
    #[serde(rename = "User", default)]
    users: BTreeMap<String, User>,
    #[serde(rename = "BackendState", default)]
    backend_state: Option<String>,
}

#[derive(Deserialize)]
struct Node {
    #[serde(rename = "TailscaleIPs", default)]
    ips: Vec<String>,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(rename = "UserID", default)]
    user: u64,
    #[serde(rename = "Tags", default)]
    tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct User {
    #[serde(rename = "LoginName", default)]
    login: String,
}

/// Each tailnet device against the inventory host with its Tailscale IP:
/// owner (tag or login), MagicDNS name and OS. Devices the inventory lacks and
/// inventory hosts the tailnet lacks are drift too.
pub fn audit(inventory: &Inventory, status_json: &[u8]) -> Result<Vec<Finding>> {
    let status: Status =
        serde_json::from_slice(status_json).context("can't read `tailscale status --json`")?;
    // Stopped or logged out, tailscale lists no peers, and every host would
    // look gone.
    if let Some(state) = status.backend_state.as_deref()
        && state != "Running"
    {
        bail!("tailscale is {state}, not Running, so the tailnet can't be compared");
    }
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for node in status.this.into_iter().chain(status.peers.into_values()) {
        let name = node.dns_name.split('.').next().unwrap_or_default();
        let tags = node.tags.unwrap_or_default();
        let login = status
            .users
            .get(&node.user.to_string())
            .map_or("", |u| u.login.as_str());
        let owner = if tags.is_empty() {
            login.to_string()
        } else {
            tags.join(",")
        };
        let host = inventory.hosts.iter().find(|h| {
            h.spec
                .ts_ip
                .as_deref()
                .is_some_and(|ip| node.ips.iter().any(|n| n == ip))
        });
        let Some(host) = host else {
            findings.push(Finding::Drift(clean(&format!(
                "unknown device {name} ({}, {owner}, {}): record it in hosts.toml",
                node.ips.first().map_or("no address", String::as_str),
                node.os
            ))));
            continue;
        };
        seen.insert(host.name.as_str());
        let mut differences = Vec::new();
        let recorded = host.spec.owner.as_deref().unwrap_or_default();
        let owner_matches = if recorded.is_empty() || owner.is_empty() {
            false
        } else if tags.is_empty() {
            same_login(recorded, login)
        } else {
            // Every tag carries its own policy, so an unrecorded extra one is drift.
            tags.len() == 1 && tags[0] == recorded
        };
        if !owner_matches {
            differences.push(format!("owner is {owner}, hosts.toml says {recorded:?}"));
        }
        if let Some(ts_name) = &host.spec.ts_name
            && ts_name != name
        {
            differences.push(format!(
                "MagicDNS name is {name}, hosts.toml says {ts_name}"
            ));
        }
        if let Some(os) = &host.spec.os
            && !os.eq_ignore_ascii_case(&node.os)
        {
            differences.push(format!("OS is {}, hosts.toml says {os}", node.os));
        }
        findings.push(if differences.is_empty() {
            Finding::Ok(host.name.clone())
        } else {
            Finding::Drift(clean(&format!("{}: {}", host.name, differences.join("; "))))
        });
    }
    for host in &inventory.hosts {
        if let Some(ip) = &host.spec.ts_ip
            && !seen.contains(host.name.as_str())
        {
            findings.push(Finding::Drift(format!(
                "{}: {ip} isn't in the tailnet; remove ts_ip or the host",
                host.name
            )));
        }
    }
    findings.sort_by_key(ToString::to_string);
    Ok(findings)
}

/// A recorded owner without `@` names only the login's local part, so the
/// repo needn't hold someone's email address.
fn same_login(recorded: &str, login: &str) -> bool {
    recorded == login
        || (!recorded.contains('@')
            && login
                .split_once('@')
                .is_some_and(|(local, _)| local == recorded))
}

/// Device names come from other people's machines: keep each on one line and
/// drop the invisible characters that could reorder or hide text.
fn clean(line: &str) -> String {
    line.replace(
        |c: char| {
            c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        },
        "?",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTS: &str = r#"
[hosts.srv]
owner = "tag:srv"
os = "linux"
ts_ip = "100.64.0.1"
accounts = ["ubuntu", "deploy", "guest"]
[hosts.box]
owner = "me@github"
os = "linux"
ts_ip = "100.64.0.2"
accounts = ["me"]
[hosts.theirs]
owner = "them@github"
os = "linux"
ts_ip = "100.64.0.3"
accounts = ["x"]
"#;

    const IDENTITIES: &str = r#"
[identities.me]
kind = "person"
tailnet_login = "me@github"
[identities.ci]
kind = "agent"
external = "GitHub Actions"
tag = "tag:ci"
[identities.guest]
kind = "person"
"#;

    fn grant(identity: &str, host: &str, account: &str, extra: &str) -> String {
        format!(
            "[[grants]]\nidentity = \"{identity}\"\nhost = \"{host}\"\naccount = \"{account}\"\nroute = \"tailscale-ssh\"\nreason = \"r\"\n{extra}"
        )
    }

    fn rendered(grants: &[String]) -> String {
        let model = Model::parse(IDENTITIES, "", &grants.concat()).unwrap();
        render(&Inventory::parse(HOSTS).unwrap(), &model)
    }

    #[test]
    fn renders_one_rule_per_source_and_destination() {
        let out = rendered(&[
            grant("me", "srv", "ubuntu", ""),
            grant("me", "srv", "deploy", ""),
            grant("me", "box", "me", ""),
            grant("ci", "srv", "deploy", ""),
            grant("me", "srv", "guest", "status = \"unverified\"\n"),
            grant("ci", "box", "me", "status = \"planned\"\n"),
            grant("guest", "srv", "guest", ""),
            grant("me", "theirs", "x", ""),
        ]);
        assert_eq!(
            out,
            r#"// Tailnet policy rules for the tailscale-ssh grants (fleet render --tailscale).
// Every rule is "accept": the tailnet login and device keys already authenticate the source.
{
  "grants": [
    {"src": ["me@github"], "dst": ["100.64.0.2"], "ip": ["tcp:22"]},
    {"src": ["me@github"], "dst": ["tag:srv"], "ip": ["tcp:22"]},
    {"src": ["tag:ci"], "dst": ["tag:srv"], "ip": ["tcp:22"]},
  ],
  "ssh": [
    {"action": "accept", "src": ["me@github"], "dst": ["autogroup:self"], "users": ["me"]},
    {"action": "accept", "src": ["me@github"], "dst": ["tag:srv"], "users": ["deploy", "ubuntu"]},
    {"action": "accept", "src": ["tag:ci"], "dst": ["tag:srv"], "users": ["deploy"]},
    // unverified: {"action": "accept", "src": ["me@github"], "dst": ["tag:srv"], "users": ["guest"]},
  ],
}
// autogroup:self reaches every device that login owns and that runs Tailscale SSH,
// not one host. Tag the host to narrow it.
// Not rendered:
//   guest -> srv:guest: no tailnet login or tag recorded
//   me -> theirs:x: theirs belongs to them@github, and Tailscale SSH reaches another login's device only through a tag
"#
        );
    }

    /// Hosts behind one destination with different accounts can't share a
    /// rule: it would allow each account on each host.
    #[test]
    fn hosts_sharing_a_destination_keep_their_own_accounts() {
        let hosts = format!(
            "{HOSTS}[hosts.srv2]\nowner = \"tag:srv\"\nos = \"linux\"\nts_ip = \"100.64.0.4\"\naccounts = [\"root\"]\n\
             [hosts.box2]\nowner = \"me@github\"\nos = \"linux\"\nts_ip = \"100.64.0.5\"\naccounts = [\"root\"]\n"
        );
        let grants = [
            grant("me", "srv", "ubuntu", ""),
            grant("me", "srv2", "root", ""),
            grant("me", "box", "me", ""),
            grant("me", "box2", "root", ""),
            grant("ci", "srv", "deploy", ""),
            grant("ci", "srv2", "deploy", ""),
        ];
        let model = Model::parse(IDENTITIES, "", &grants.concat()).unwrap();
        let out = render(&Inventory::parse(&hosts).unwrap(), &model);
        assert!(!out.contains("\"users\": [\"root\", \"ubuntu\"]"), "{out}");
        assert!(!out.contains("\"users\": [\"me\", \"root\"]"), "{out}");
        assert!(
            out.contains("//   me@github -> tag:srv: its hosts are granted different accounts (srv: ubuntu; srv2: root)"),
            "{out}"
        );
        assert!(
            out.contains("//   me@github -> autogroup:self: its hosts are granted different accounts (box: me; box2: root)"),
            "{out}"
        );
        // The same accounts on every host behind the tag are one exact rule.
        assert!(
            out.contains("{\"action\": \"accept\", \"src\": [\"tag:ci\"], \"dst\": [\"tag:srv\"], \"users\": [\"deploy\"]}"),
            "{out}"
        );
    }

    /// An unverified Grant, or a host behind the tag with no Grant at all,
    /// counts too: the rule reaches it either way.
    #[test]
    fn every_host_behind_a_destination_counts() {
        let hosts = format!(
            "{HOSTS}[hosts.srv2]\nowner = \"tag:srv\"\nos = \"linux\"\nts_ip = \"100.64.0.4\"\naccounts = [\"root\", \"ubuntu\"]\n"
        );
        let render_with = |grants: &[String]| {
            let model = Model::parse(IDENTITIES, "", &grants.concat()).unwrap();
            render(&Inventory::parse(&hosts).unwrap(), &model)
        };
        let mixed = render_with(&[
            grant("me", "srv", "ubuntu", ""),
            grant("me", "srv2", "root", "status = \"unverified\"\n"),
        ]);
        assert!(
            !mixed.contains("\"dst\": [\"tag:srv\"], \"users\""),
            "{mixed}"
        );
        assert!(mixed.contains("(srv: ubuntu; srv2: root)"), "{mixed}");
        let alone = render_with(&[grant("me", "srv", "ubuntu", "")]);
        assert!(
            !alone.contains("\"dst\": [\"tag:srv\"], \"users\""),
            "{alone}"
        );
        assert!(alone.contains("(srv: ubuntu; srv2: none)"), "{alone}");
        // An unverified grant neither turns a live rule on nor takes a correct one away.
        let unconfirmed = render_with(&[
            grant("me", "srv", "ubuntu", ""),
            grant("me", "srv2", "ubuntu", "status = \"unverified\"\n"),
        ]);
        assert!(
            !unconfirmed.contains(
                "    {\"action\": \"accept\", \"src\": [\"me@github\"], \"dst\": [\"tag:srv\"]"
            ),
            "{unconfirmed}"
        );
        let extra = render_with(&[
            grant("me", "srv", "ubuntu", ""),
            grant("me", "srv2", "ubuntu", ""),
            grant("me", "srv2", "root", "status = \"unverified\"\n"),
        ]);
        assert!(
            extra.contains("    {\"action\": \"accept\", \"src\": [\"me@github\"], \"dst\": [\"tag:srv\"], \"users\": [\"ubuntu\"]}"),
            "{extra}"
        );
        assert!(
            extra.contains("//   unverified: me@github -> tag:srv: its hosts are granted different accounts (srv: ubuntu; srv2: root, ubuntu)"),
            "{extra}"
        );
        let both = render_with(&[
            grant("me", "srv", "ubuntu", ""),
            grant("me", "srv2", "ubuntu", ""),
        ]);
        assert!(
            both.contains("\"dst\": [\"tag:srv\"], \"users\": [\"ubuntu\"]"),
            "{both}"
        );
    }

    /// autogroup:self also reaches a tailnet device recorded under the
    /// short login, though no rule can name it.
    #[test]
    fn a_device_owned_under_a_short_login_counts_for_autogroup_self() {
        let hosts = format!(
            "{HOSTS}[hosts.box2]\nowner = \"me\"\nos = \"linux\"\nts_ip = \"100.64.0.5\"\naccounts = [\"me\"]\n"
        );
        for status in ["", "status = \"unverified\"\n"] {
            let model = Model::parse(IDENTITIES, "", &grant("me", "box", "me", status)).unwrap();
            let out = render(&Inventory::parse(&hosts).unwrap(), &model);
            assert!(
                !out.contains("\"dst\": [\"autogroup:self\"], \"users\""),
                "{out}"
            );
            assert!(out.contains("(box: me; box2: none)"), "{out}");
        }
    }

    #[test]
    fn an_unrecorded_extra_tag_is_drift() {
        let status = STATUS.replace(
            "\"Tags\": [\"tag:srv\"]",
            "\"Tags\": [\"tag:srv\", \"tag:ci\"]",
        );
        let out: Vec<String> = audit(&Inventory::parse(HOSTS).unwrap(), status.as_bytes())
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            out.contains(
                &"drift: srv: owner is tag:srv,tag:ci, hosts.toml says \"tag:srv\"".to_string()
            ),
            "{out:?}"
        );
    }

    #[test]
    fn skipped_reasons_stay_inside_their_comment() {
        let hosts = HOSTS.replace("owner = \"them@github\"", "owner = \"a\\n}\"");
        let model = Model::parse(IDENTITIES, "", &grant("me", "theirs", "x", "")).unwrap();
        let out = render(&Inventory::parse(&hosts).unwrap(), &model);
        assert!(out.ends_with("//   me -> theirs:x: theirs belongs to a?}, and Tailscale SSH reaches another login's device only through a tag\n"), "{out}");
    }

    #[test]
    fn unverified_network_rules_are_listed_once() {
        let out = rendered(&[grant("me", "srv", "guest", "status = \"unverified\"\n")]);
        assert!(
            out.contains(
                "    // unverified: {\"src\": [\"me@github\"], \"dst\": [\"tag:srv\"], \"ip\": [\"tcp:22\"]},\n"
            ),
            "{out}"
        );
        let empty = rendered(&[]);
        assert!(
            empty.contains("\"grants\": [\n  ],\n  \"ssh\": [\n  ],"),
            "{empty}"
        );
        assert!(!empty.contains("Not rendered"), "{empty}");
    }

    const STATUS: &str = r#"{
      "Self": {"TailscaleIPs": ["100.64.0.1"], "DNSName": "srv.tail.ts.net.", "OS": "linux", "UserID": 1, "Tags": ["tag:srv"]},
      "Peer": {
        "a": {"TailscaleIPs": ["100.64.0.2"], "DNSName": "box.tail.ts.net.", "OS": "linux", "UserID": 2, "Tags": null},
        "b": {"TailscaleIPs": ["100.64.0.3"], "DNSName": "theirs.tail.ts.net.", "OS": "macOS", "UserID": 3},
        "c": {"TailscaleIPs": ["100.64.0.9"], "DNSName": "new\nthing.tail.ts.net.", "OS": "android", "UserID": 3}
      },
      "User": {"1": {"LoginName": "tagged-devices"}, "2": {"LoginName": "me@github"}, "3": {"LoginName": "them@example.com"}}
    }"#;

    fn audited(hosts: &str) -> Vec<String> {
        audit(&Inventory::parse(hosts).unwrap(), STATUS.as_bytes())
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn audits_the_inventory_against_the_tailnet() {
        let hosts = HOSTS.replace(
            "owner = \"them@github\"\nos = \"linux\"",
            "owner = \"them\"\nos = \"macos\"",
        ) + "[hosts.gone]\nts_ip = \"100.64.0.7\"\n";
        assert_eq!(
            audited(&hosts),
            [
                "drift: gone: 100.64.0.7 isn't in the tailnet; remove ts_ip or the host",
                "drift: unknown device new?thing (100.64.0.9, them@example.com, android): record it in hosts.toml",
                "ok: box",
                "ok: srv",
                "ok: theirs",
            ]
        );
    }

    #[test]
    fn reports_each_difference() {
        let hosts = HOSTS
            .replace(
                "owner = \"tag:srv\"",
                "owner = \"tag:other\"\nts_name = \"server\"",
            )
            .replace(
                "owner = \"me@github\"\nos = \"linux\"",
                "owner = \"me@gitlab\"\nos = \"windows\"",
            );
        let out = audited(&hosts);
        assert!(out.contains(&"drift: srv: owner is tag:srv, hosts.toml says \"tag:other\"; MagicDNS name is srv, hosts.toml says server".to_string()), "{out:?}");
        assert!(out.contains(&"drift: box: owner is me@github, hosts.toml says \"me@gitlab\"; OS is linux, hosts.toml says windows".to_string()), "{out:?}");
        assert!(out.contains(&"drift: theirs: owner is them@example.com, hosts.toml says \"them@github\"; OS is macOS, hosts.toml says linux".to_string()), "{out:?}");
        assert!(audit(&Inventory::parse(HOSTS).unwrap(), b"not json").is_err());
        let unowned = audited(&HOSTS.replace("owner = \"me@github\"\n", ""));
        assert!(
            unowned.contains(&"drift: box: owner is me@github, hosts.toml says \"\"".to_string()),
            "{unowned:?}"
        );
    }

    #[test]
    fn refuses_a_tailnet_that_is_not_running() {
        let stopped = STATUS.replacen('{', "{\"BackendState\": \"Stopped\", ", 1);
        let err = audit(&Inventory::parse(HOSTS).unwrap(), stopped.as_bytes()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tailscale is Stopped, not Running, so the tailnet can't be compared"
        );
        let running = STATUS.replacen('{', "{\"BackendState\": \"Running\", ", 1);
        assert!(audit(&Inventory::parse(HOSTS).unwrap(), running.as_bytes()).is_ok());
        assert_eq!(clean("a\u{202e}b\nc"), "a?b?c");
    }
}
