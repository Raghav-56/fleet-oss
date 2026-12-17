//! `fleet audit`: compare one authorized_keys file with the Grants for its
//! Host and Account, by fingerprint, and report Drift. Read-only.
//!
//! Keys are matched by fingerprint, so keys whose public half is not in the
//! repo (other people's) are still recognized.

use std::collections::BTreeMap;

use crate::fingerprint;
use crate::model::{Credential, CredentialStatus, Grant, GrantStatus, Model};
use crate::render;

#[derive(Debug, PartialEq, Eq)]
pub enum Finding {
    /// Present as granted.
    Ok(String),
    /// Present, and confirms a Grant recorded as unverified.
    Confirms(String),
    /// A difference between the Grants and the file.
    Drift(String),
}

impl Finding {
    pub fn is_drift(&self) -> bool {
        matches!(self, Finding::Drift(_))
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Finding::Ok(s) => write!(f, "ok: {s}"),
            Finding::Confirms(s) => write!(f, "confirms: {s}"),
            Finding::Drift(s) => write!(f, "drift: {s}"),
        }
    }
}

/// Findings for the authorized_keys `text` of `account` on `host`.
pub fn authorized_keys(model: &Model, host: &str, account: &str, text: &str) -> Vec<Finding> {
    // Key grants to this account, by credential. Planned ones aren't expected yet.
    let mut expected = BTreeMap::<&str, Vec<&Grant>>::new();
    for grant in &model.grants {
        if grant.host == host
            && grant.account == account
            && grant.route.uses_key()
            && grant.status != GrantStatus::Planned
            && let Some(credential) = &grant.credential
        {
            expected.entry(credential).or_default().push(grant);
        }
    }
    let by_fingerprint: BTreeMap<&str, (&str, &Credential)> = model
        .credentials
        .iter()
        .filter_map(|(name, c)| Some((c.fingerprint.as_deref()?, (name.as_str(), c))))
        .collect();

    let mut findings = Vec::new();
    // Each credential's first line, the one sshd tries first.
    let mut seen = BTreeMap::<&str, usize>::new();
    for (number, line) in text.lines().enumerate() {
        let bom = line.starts_with('\u{feff}');
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = format!("line {}", number + 1);
        let fp = match fingerprint::of_public_key(line) {
            Ok(fp) => fp,
            Err(err) => {
                findings.push(Finding::Drift(format!("{at}: not a key line ({err})")));
                continue;
            }
        };
        // sshd reads a byte-order mark as part of the line, so the line
        // grants nothing. Editors on Windows often save one. Deleting just
        // the mark can turn the line on as written, which may give more than
        // the grants (an unknown key, an unverified grant, wider options),
        // so this only says what is wrong; the other findings say what to do.
        if bom {
            let key = by_fingerprint
                .get(fp.as_str())
                .map_or(format!("key {fp}"), |(name, _)| name.to_string());
            findings.push(Finding::Drift(format!(
                "{at}: {key} never matches: the line starts with a byte-order mark, \
                 which sshd reads as part of it. Deleting just the mark can turn the line on \
                 as written"
            )));
            continue;
        }
        let Some(&(name, credential)) = by_fingerprint.get(fp.as_str()) else {
            findings.push(Finding::Drift(format!(
                "{at}: unknown key {fp}; record it in credentials.toml or remove it"
            )));
            continue;
        };
        if let Some(first) = seen.get(name) {
            // sshd moves on to this copy when an earlier line refuses the
            // connection (a from= that doesn't match, say), so its options
            // can allow what the first line doesn't. Which copy should stay
            // depends on the grants and on which copies sshd refuses, so the
            // finding only describes; the option findings below say how this
            // copy differs from the grants.
            findings.push(Finding::Drift(format!(
                "{at}: {name} appears again (first on line {first}); sshd tries this copy \
                 when an earlier one refuses a connection"
            )));
            if let Some(grants) = expected.get(name) {
                let (options, _) = fingerprint::split_options(line);
                for difference in option_drift(options, &render::effective(grants)) {
                    findings.push(Finding::Drift(format!("{at}: {name} {difference}")));
                }
            }
            continue;
        }
        seen.insert(name, number + 1);
        let Some(grants) = expected.get(name) else {
            let why = if credential.status == CredentialStatus::Retired {
                "is retired but still present"
            } else {
                "is present without a grant in force for this account"
            };
            findings.push(Finding::Drift(format!("{at}: {name} {why}")));
            continue;
        };
        let (options, _) = fingerprint::split_options(line);
        let differences = option_drift(options, &render::effective(grants));
        if !differences.is_empty() {
            for difference in differences {
                findings.push(Finding::Drift(format!("{at}: {name} {difference}")));
            }
        } else if grants.iter().all(|g| g.status == GrantStatus::Unverified) {
            findings.push(Finding::Confirms(format!(
                "{at}: {name}; set its grant's status to active"
            )));
        } else {
            findings.push(Finding::Ok(format!("{at}: {name}")));
        }
    }
    for (name, grants) in &expected {
        let only_unverified = grants.iter().all(|g| g.status == GrantStatus::Unverified);
        if !seen.contains_key(name) {
            findings.push(Finding::Drift(if only_unverified {
                format!("{name} is not here; its unverified grant is wrong, so remove it")
            } else {
                format!("{name} is granted but missing")
            }));
        }
    }
    findings
}

/// Options that only narrow what a key can do. Anything else on a line
/// (`cert-authority`, `environment=`, `permitopen=`, `no-touch-required`, ...)
/// gives more than the grants describe.
const NARROWING: [&str; 9] = [
    "restrict",
    "no-pty",
    "no-port-forwarding",
    "no-agent-forwarding",
    "no-x11-forwarding",
    "no-user-rc",
    "verify-required",
    "expiry-time",
    // Compared against the grants below.
    "from",
];

/// How a key line's options differ from its grants: `from=` and `command=`
/// must match, and every other option must only narrow access.
fn option_drift(options: &str, grants: &[&Grant]) -> Vec<String> {
    let parsed = match fingerprint::parse_options(options) {
        Ok(parsed) => parsed,
        Err(why) => {
            return vec![format!(
                "has options sshd refuses ({why}), so the line grants nothing"
            )];
        }
    };
    let value = |name: &str| {
        parsed
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone().unwrap_or_default())
    };
    let mut drift = Vec::new();
    let mut names: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    // sshd refuses a line that repeats from= or command=. A repeated
    // narrowing option is harmless, and any other option is flagged below.
    for pair in names.windows(2) {
        if pair[0] == pair[1] && matches!(pair[0], "from" | "command") {
            drift.push(format!("repeats option {}", pair[0]));
        }
    }

    let actual_from = value("from").map(|v| sorted(v.split(',').map(str::to_string).collect()));
    let wanted_from = render::expected_from(grants);
    if actual_from != wanted_from {
        drift.push(format!(
            "allows from {}, the grants say {}",
            sources(&actual_from),
            sources(&wanted_from)
        ));
    }

    let mut wanted: Vec<Option<&str>> = grants.iter().map(|g| g.command.as_deref()).collect();
    wanted.dedup();
    let actual_command = value("command");
    match wanted.as_slice() {
        [wanted] if actual_command.as_deref() == *wanted => {}
        [wanted] => drift.push(format!(
            "runs {}, the grants say {}",
            command(actual_command.as_deref()),
            command(*wanted)
        )),
        _ => drift.push("has grants that disagree on command".to_string()),
    }

    for (name, value) in &parsed {
        if name != "command" && !NARROWING.contains(&name.as_str()) {
            drift.push(format!("has option {name}, which the grants don't give"));
        } else if value.is_some() != matches!(name.as_str(), "command" | "from" | "expiry-time") {
            // `no-pty="x"` or a bare `from`: sshd refuses the line.
            drift.push(format!("has option {name} in a form sshd refuses"));
        }
    }
    drift
}

fn command(value: Option<&str>) -> String {
    value.map_or("any command".to_string(), |c| format!("{c:?}"))
}

fn sorted(mut items: Vec<String>) -> Vec<String> {
    items.sort_unstable();
    items.dedup();
    items
}

fn sources(from: &Option<Vec<String>>) -> String {
    match from {
        Some(list) => list.join(","),
        None => "anywhere".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOT: &str = include_str!("../tests/keys/bot.pub");
    const LAPTOP: &str = include_str!("../tests/keys/laptop.pub");
    const OLD: &str = include_str!("../tests/keys/old.pub");
    const STRANGER: &str = include_str!("../tests/keys/stranger.pub");

    const IDENTITIES: &str =
        "[identities.me]\nkind = \"person\"\n[identities.bot]\nkind = \"agent\"\nruns_on = \"h\"\n";
    const CREDENTIALS: &str = r#"
[credentials.bot-key]
kind = "ssh-key"
identity = "bot"
holder = "h"
fingerprint = "SHA256:GeFckfYlcmfNLAgcYlAa2UPEMEWiHnm5BHri4xz1Og0"
purpose = "p"
[credentials.me-key]
kind = "ssh-key"
identity = "me"
external = "laptop"
fingerprint = "SHA256:V6UEKVhZk0Rv58bibvtO3LdhLylHTptIQR6icKhZM0A"
purpose = "p"
[credentials.old]
kind = "ssh-key"
identity = "me"
external = "laptop"
fingerprint = "SHA256:DikYEg3s9XkYXssC11Y5ekVtlgqQeCOp8Qv1wgGRKnY"
purpose = "p"
status = "retired"
"#;
    const GRANTS: &str = r#"
[[grants]]
identity = "bot"
host = "h"
account = "a"
route = "key-tailnet"
credential = "bot-key"
from = ["100.64.0.9"]
reason = "r"
[[grants]]
identity = "me"
host = "h"
account = "a"
route = "key-public"
credential = "me-key"
reason = "r"
[[grants]]
identity = "me"
host = "h"
account = "a"
route = "tailscale-ssh"
reason = "r"
"#;

    fn audit(grants: &str, file: &str) -> Vec<String> {
        let model = Model::parse(IDENTITIES, CREDENTIALS, grants).unwrap();
        authorized_keys(&model, "h", "a", file)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn a_matching_file_has_no_drift() {
        let file = format!("# comment\n\nfrom=\"100.64.0.9\" {BOT}{LAPTOP}");
        assert_eq!(
            audit(GRANTS, &file),
            ["ok: line 3: bot-key", "ok: line 4: me-key"]
        );
    }

    #[test]
    fn reports_every_kind_of_drift() {
        let file = format!("{BOT}{OLD}{STRANGER}not a key\n{BOT}");
        assert_eq!(
            audit(GRANTS, &file),
            [
                "drift: line 1: bot-key allows from anywhere, the grants say 100.64.0.9",
                "drift: line 2: old is retired but still present",
                "drift: line 3: unknown key SHA256:nP13dlcK9Y2cmi4aAnnzW21yL0EAEuNQ5f2QGUIGO3U; record it in credentials.toml or remove it",
                "drift: line 4: not a key line (\"a\" is not an SSH key type)",
                "drift: line 5: bot-key appears again (first on line 1); sshd tries this copy when an earlier one refuses a connection",
                "drift: line 5: bot-key allows from anywhere, the grants say 100.64.0.9",
                "drift: me-key is granted but missing",
            ]
        );
    }

    #[test]
    fn a_key_granted_elsewhere_is_drift_here() {
        let grants = GRANTS.replace(
            "account = \"a\"\nroute = \"key-public\"",
            "account = \"b\"\nroute = \"key-public\"",
        );
        let out = audit(&grants, LAPTOP);
        assert_eq!(
            out[0],
            "drift: line 1: me-key is present without a grant in force for this account"
        );
    }

    #[test]
    fn unverified_grants_are_confirmed_or_refuted() {
        let grants = GRANTS.replace("reason = \"r\"", "status = \"unverified\"\nreason = \"r\"");
        let present = audit(&grants, &format!("from=\"100.64.0.9\" {BOT}"));
        assert_eq!(
            present,
            [
                "confirms: line 1: bot-key; set its grant's status to active",
                "drift: me-key is not here; its unverified grant is wrong, so remove it",
            ]
        );
    }

    #[test]
    fn options_must_match_or_narrow() {
        let grants = GRANTS.replace(
            "from = [\"100.64.0.9\"]",
            "from = [\"100.64.0.9\"]\ncommand = \"/bin/job\"",
        );
        let line = |options: &str| format!("{options} {BOT}{LAPTOP}");
        // Exact, plus options that only narrow.
        let ok = audit(
            &grants,
            &line(r#"restrict,from="100.64.0.9",command="/bin/job",no-pty"#),
        );
        assert_eq!(ok[0], "ok: line 1: bot-key");
        // The granted command is missing: a full shell.
        let shell = audit(&grants, &line(r#"from="100.64.0.9""#));
        assert_eq!(
            shell[0],
            "drift: line 1: bot-key runs any command, the grants say \"/bin/job\""
        );
        // A from= hidden inside the command doesn't count as a source limit.
        let hidden = audit(&grants, &line(r#"command="/bin/job from=\"100.64.0.9\"""#));
        assert!(hidden[0].contains("allows from anywhere"), "{hidden:?}");
        // Options that widen access.
        let wide = audit(
            &grants,
            &line(r#"cert-authority,from="100.64.0.9",command="/bin/job",permitopen="host:22""#),
        );
        assert_eq!(
            wide[..2],
            [
                "drift: line 1: bot-key has option cert-authority, which the grants don't give",
                "drift: line 1: bot-key has option permitopen, which the grants don't give",
            ]
        );
    }

    #[test]
    fn option_names_are_case_insensitive_and_unique() {
        let upper = audit(GRANTS, &format!("FROM=\"100.64.0.9\" {BOT}{LAPTOP}"));
        assert_eq!(upper[0], "ok: line 1: bot-key");
        let twice = audit(
            GRANTS,
            &format!("from=\"100.64.0.9\",from=\"0.0.0.0/0\" {BOT}{LAPTOP}"),
        );
        assert_eq!(twice[0], "drift: line 1: bot-key repeats option from");
        let narrow = audit(
            GRANTS,
            &format!("no-pty,from=\"100.64.0.9\",NO-PTY {BOT}{LAPTOP}"),
        );
        assert_eq!(narrow[0], "ok: line 1: bot-key");
        let refused = audit(GRANTS, &format!("from=100.64.0.9 {BOT}{LAPTOP}"));
        assert_eq!(
            refused[0],
            "drift: line 1: bot-key has options sshd refuses (from= has an unquoted value), so the line grants nothing"
        );
        let flag = audit(
            GRANTS,
            &format!("no-pty=\"1\",from=\"100.64.0.9\" {BOT}{LAPTOP}"),
        );
        assert_eq!(
            flag[0],
            "drift: line 1: bot-key has option no-pty in a form sshd refuses"
        );
    }

    /// sshd reads a byte-order mark as part of the line, so the key on it
    /// is never used, and the credential counts as missing.
    #[test]
    fn a_key_behind_a_byte_order_mark_never_matches() {
        let bom = audit(
            GRANTS,
            &format!("\u{feff}from=\"100.64.0.9\" {BOT}{LAPTOP}"),
        );
        assert_eq!(
            bom,
            [
                "drift: line 1: bot-key never matches: the line starts with a byte-order mark, which sshd reads as part of it. Deleting just the mark can turn the line on as written",
                "ok: line 2: me-key",
                "drift: bot-key is granted but missing",
            ]
        );
        // A later clean copy is the one sshd uses.
        let later = audit(
            GRANTS,
            &format!("\u{feff}{STRANGER}from=\"100.64.0.9\" {BOT}{LAPTOP}"),
        );
        assert_eq!(
            later,
            [
                "drift: line 1: key SHA256:nP13dlcK9Y2cmi4aAnnzW21yL0EAEuNQ5f2QGUIGO3U never matches: the line starts with a byte-order mark, which sshd reads as part of it. Deleting just the mark can turn the line on as written",
                "ok: line 2: bot-key",
                "ok: line 3: me-key",
            ]
        );
        // The same credential on a clean later line is the copy sshd uses.
        let copy = audit(
            GRANTS,
            &format!("\u{feff}from=\"100.64.0.9\" {BOT}from=\"100.64.0.9\" {BOT}{LAPTOP}"),
        );
        assert_eq!(
            copy,
            [
                "drift: line 1: bot-key never matches: the line starts with a byte-order mark, which sshd reads as part of it. Deleting just the mark can turn the line on as written",
                "ok: line 2: bot-key",
                "ok: line 3: me-key",
            ]
        );
        // The finding never tells the operator to delete just the mark: that
        // would turn on a retired key or an unverified grant as written.
        let retired = audit(GRANTS, &format!("\u{feff}{OLD}"));
        assert!(
            retired[0].starts_with("drift: line 1: old never matches"),
            "{retired:?}"
        );
        let unverified =
            GRANTS.replace("reason = \"r\"", "status = \"unverified\"\nreason = \"r\"");
        let out = audit(&unverified, &format!("\u{feff}from=\"100.64.0.9\" {BOT}"));
        assert!(
            out.contains(
                &"drift: bot-key is not here; its unverified grant is wrong, so remove it"
                    .to_string()
            ),
            "{out:?}"
        );
        assert!(
            !out.iter().any(|f| f.contains("without the mark")),
            "{out:?}"
        );
        // A mark on a comment or blank line changes nothing sshd uses.
        let comment = audit(
            GRANTS,
            &format!("\u{feff}# keys\nfrom=\"100.64.0.9\" {BOT}{LAPTOP}"),
        );
        assert_eq!(comment, ["ok: line 2: bot-key", "ok: line 3: me-key"]);
    }

    /// A first copy sshd refuses outright leaves the later one in use, so
    /// the repeat finding describes the copies and prescribes nothing.
    #[test]
    fn a_repeat_after_a_refused_line_does_not_pick_a_copy() {
        let file = format!("from=100.64.0.9 {BOT}from=\"100.64.0.9\" {BOT}{LAPTOP}");
        let out = audit(GRANTS, &file);
        assert_eq!(
            out[..2],
            [
                "drift: line 1: bot-key has options sshd refuses (from= has an unquoted value), so the line grants nothing",
                "drift: line 2: bot-key appears again (first on line 1); sshd tries this copy when an earlier one refuses a connection",
            ]
        );
        assert!(
            !out.iter()
                .any(|f| f.contains("remove it") || f.contains("keep")),
            "{out:?}"
        );
    }

    /// A later copy is reached when the first refuses, so what it allows counts.
    #[test]
    fn a_repeated_key_reports_what_the_copy_allows() {
        let file = format!("from=\"100.64.0.9\" {BOT}{LAPTOP}from=\"100.64.0.9\" {BOT}{BOT}");
        assert_eq!(
            audit(GRANTS, &file),
            [
                "ok: line 1: bot-key",
                "ok: line 2: me-key",
                "drift: line 3: bot-key appears again (first on line 1); sshd tries this copy when an earlier one refuses a connection",
                "drift: line 4: bot-key appears again (first on line 1); sshd tries this copy when an earlier one refuses a connection",
                "drift: line 4: bot-key allows from anywhere, the grants say 100.64.0.9",
            ]
        );
    }

    #[test]
    fn planned_grants_are_not_expected_yet() {
        let grants = GRANTS.replace("reason = \"r\"", "status = \"planned\"\nreason = \"r\"");
        assert_eq!(audit(&grants, ""), Vec::<String>::new());
    }
}
