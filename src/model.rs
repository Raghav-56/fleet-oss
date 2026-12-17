//! The access model: Identities, Credentials and Grants (GLOSSARY.md), read from
//! `inventory/{identities,credentials,grants}.toml` and checked against the hosts.
//!
//! A missing file is an empty one, so a repo without the model still works.
//! Unknown fields are errors: a misspelt `expires` must not silently drop a limit.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::NaiveDate;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::fingerprint;
use crate::inventory::{Host, Inventory};
use crate::table;
use crate::tailnet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityKind {
    Person,
    Agent,
    Device,
}

impl fmt::Display for IdentityKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Person => "person",
            Self::Agent => "agent",
            Self::Device => "device",
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub kind: IdentityKind,
    /// The Host an Agent runs on.
    pub runs_on: Option<String>,
    /// Where an Agent runs when it is not on a Host, e.g. a GitHub-hosted runner.
    pub external: Option<String>,
    /// The Identity's own tailnet tag, which an Agent needs for Tailscale SSH.
    pub tag: Option<String>,
    /// The tailnet login of a Person, e.g. `alice@github`.
    pub tailnet_login: Option<String>,
    #[serde(default)]
    #[allow(dead_code)] // Record for people.
    pub notes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialKind {
    SshKey,
    ApiToken,
    /// A tailnet device's node key, held in tailscaled's state.
    TailnetNodeKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialStatus {
    #[default]
    Active,
    /// Purpose not yet established.
    Unknown,
    /// Removed from every Enforcement point; kept on record.
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GithubUse {
    /// Authentication key: git over SSH.
    Auth,
    /// Commit and tag signing key.
    Signing,
}

impl fmt::Display for GithubUse {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Auth => "auth",
            Self::Signing => "signing",
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub kind: CredentialKind,
    pub identity: String,
    /// The Host holding the private half.
    pub holder: Option<String>,
    /// Where the private half lives when not on a Host (another Person's
    /// device, a CI secret).
    pub external: Option<String>,
    pub fingerprint: Option<String>,
    /// Repo path of the public half, e.g. `ssh/pubkeys/server/x.pub`.
    pub public_key: Option<String>,
    pub purpose: String,
    #[serde(default)]
    pub status: CredentialStatus,
    /// How the key is registered on the owner's GitHub account, if at all.
    pub github: Option<GithubUse>,
    #[allow(dead_code)] // Record for people.
    pub created: Option<toml::value::Datetime>,
    pub rotate_by: Option<toml::value::Datetime>,
    #[serde(default)]
    #[allow(dead_code)] // Record for people.
    pub notes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Route {
    TailscaleSsh,
    KeyTailnet,
    KeyPublic,
    Console,
}

impl Route {
    pub fn uses_key(self) -> bool {
        matches!(self, Self::KeyTailnet | Self::KeyPublic)
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::TailscaleSsh => "tailscale-ssh",
            Self::KeyTailnet => "key-tailnet",
            Self::KeyPublic => "key-public",
            Self::Console => "console",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantStatus {
    #[default]
    Active,
    /// Decided but not yet in any Enforcement point.
    Planned,
    /// Believed to exist from indirect evidence (SSH config, a log line), not
    /// confirmed at the Enforcement point.
    Unverified,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub identity: String,
    pub host: String,
    pub account: String,
    pub route: Route,
    pub credential: Option<String>,
    /// Source addresses (authorized_keys `from=`).
    #[serde(default)]
    pub from: Vec<String>,
    /// Forced command (authorized_keys `command=`).
    pub command: Option<String>,
    pub expires: Option<toml::value::Datetime>,
    #[serde(default)]
    pub status: GrantStatus,
    pub reason: String,
    /// Where this Grant was observed or decided.
    #[allow(dead_code)] // Record for people.
    pub evidence: Option<String>,
}

impl Grant {
    /// Whether `expires` is before `today`. A value with no date counts as
    /// expired; `fleet check` reports it as a problem.
    pub fn expired(&self, today: NaiveDate) -> bool {
        self.expires.as_ref().is_some_and(|value| {
            value
                .date
                .and_then(|d| NaiveDate::from_ymd_opt(d.year.into(), d.month.into(), d.day.into()))
                .is_none_or(|date| date < today)
        })
    }

    /// `from=`, `command=` and expiry, for display.
    pub fn limits(&self) -> String {
        let mut parts = Vec::new();
        if !self.from.is_empty() {
            parts.push(format!("from={}", self.from.join(",")));
        }
        if self.command.is_some() {
            parts.push("command".to_string());
        }
        if let Some(expires) = &self.expires {
            parts.push(format!("expires {expires}"));
        }
        parts.join(" ")
    }
}

/// Entries in file order.
#[derive(Debug, Default)]
pub struct Model {
    pub identities: Vec<(String, Identity)>,
    pub credentials: Vec<(String, Credential)>,
    pub grants: Vec<Grant>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Report {
    /// Inconsistencies: `fleet check` fails on these.
    pub problems: Vec<String>,
    /// Hygiene findings: shown, but don't fail.
    pub warnings: Vec<String>,
}

const IDENTITIES: &str = "identities.toml";
const CREDENTIALS: &str = "credentials.toml";
const GRANTS: &str = "grants.toml";

pub fn path(root: &Path, file: &str) -> PathBuf {
    root.join("inventory").join(file)
}

impl Model {
    pub fn load(root: &Path) -> Result<Self> {
        let load = |file: &str| -> Result<String> { Ok(read(root, file)?.unwrap_or_default()) };
        let context = |file: &str| format!("invalid {}", path(root, file).display());
        Ok(Self {
            identities: parse_table(&load(IDENTITIES)?, "identities")
                .with_context(|| context(IDENTITIES))?,
            credentials: parse_table(&load(CREDENTIALS)?, "credentials")
                .with_context(|| context(CREDENTIALS))?,
            grants: parse_array(&load(GRANTS)?, "grants").with_context(|| context(GRANTS))?,
        })
    }

    /// From the three files' text, for tests.
    #[cfg(test)]
    pub fn parse(identities: &str, credentials: &str, grants: &str) -> Result<Self> {
        Ok(Self {
            identities: parse_table(identities, "identities")?,
            credentials: parse_table(credentials, "credentials")?,
            grants: parse_array(grants, "grants")?,
        })
    }

    /// The Grants an Enforcement point should hold on `today`. Expired Grants
    /// and key Grants of retired credentials grant nothing, so render leaves
    /// them out and audit reports a key they would cover as drift.
    pub fn in_force(mut self, today: NaiveDate) -> Self {
        let retired: BTreeSet<String> = self
            .credentials
            .iter()
            .filter(|(_, c)| c.status == CredentialStatus::Retired)
            .map(|(name, _)| name.clone())
            .collect();
        self.grants.retain(|g| {
            !g.expired(today)
                && !(g.route.uses_key()
                    && g.credential.as_ref().is_some_and(|c| retired.contains(c)))
        });
        self
    }

    pub fn identity(&self, name: &str) -> Option<&Identity> {
        self.identities
            .iter()
            .find(|(id, _)| id == name)
            .map(|(_, i)| i)
    }

    pub fn credential(&self, name: &str) -> Option<&Credential> {
        self.credentials
            .iter()
            .find(|(id, _)| id == name)
            .map(|(_, c)| c)
    }

    /// Cross-checks the model against itself, the hosts and the repo's public keys.
    pub fn validate(&self, inventory: &Inventory, root: &Path, today: NaiveDate) -> Report {
        let mut report = Report::default();
        self.check_hosts(inventory, &mut report);
        self.check_identities(inventory, &mut report);
        self.check_credentials(inventory, root, today, &mut report);
        self.check_grants(inventory, today, &mut report);
        let has_model =
            !(self.identities.is_empty() && self.credentials.is_empty() && self.grants.is_empty());
        if has_model {
            report
                .warnings
                .extend(crate::fragments::check(inventory, self, root));
        }
        report
    }

    fn check_hosts(&self, inventory: &Inventory, report: &mut Report) {
        for host in &inventory.hosts {
            if let (Some(user), Some(accounts)) = (&host.spec.ssh_user, &host.spec.accounts)
                && !accounts.contains(user)
            {
                report.problems.push(format!(
                    "host {}: ssh_user {user} is not in its accounts",
                    host.name
                ));
            }
        }
    }

    fn check_identities(&self, inventory: &Inventory, report: &mut Report) {
        let problems = &mut report.problems;
        for (name, identity) in &self.identities {
            let at = format!("identity {name}");
            check_name(&at, name, problems);
            match identity.kind {
                IdentityKind::Agent => {
                    one_of(
                        &at,
                        "runs_on",
                        &identity.runs_on,
                        &identity.external,
                        problems,
                    );
                }
                _ if identity.runs_on.is_some() => {
                    problems.push(format!("{at}: only an agent has runs_on"));
                }
                _ => {}
            }
            if let Some(host) = &identity.runs_on
                && inventory.get(host).is_none()
            {
                problems.push(format!("{at}: runs_on unknown host {host}"));
            }
            if let Some(tag) = &identity.tag
                && !tag.starts_with("tag:")
            {
                problems.push(format!("{at}: tag {tag:?} must start with tag:"));
            }
        }
    }

    fn check_credentials(
        &self,
        inventory: &Inventory,
        root: &Path,
        today: NaiveDate,
        report: &mut Report,
    ) {
        let Report { problems, warnings } = report;
        let mut fingerprints = BTreeMap::<&str, Vec<&str>>::new();
        for (name, cred) in &self.credentials {
            let at = format!("credential {name}");
            check_name(&at, name, problems);
            if self.identity(&cred.identity).is_none() {
                problems.push(format!("{at}: unknown identity {}", cred.identity));
            }
            one_of(&at, "holder", &cred.holder, &cred.external, problems);
            if let Some(holder) = &cred.holder
                && inventory.get(holder).is_none()
            {
                problems.push(format!("{at}: holder is unknown host {holder}"));
            }
            if cred.github.is_some() && cred.kind != CredentialKind::SshKey {
                problems.push(format!("{at}: only an ssh-key can be registered on GitHub"));
            }
            if cred.purpose.trim().is_empty() {
                problems.push(format!("{at}: purpose is empty"));
            }
            match (cred.kind, &cred.fingerprint) {
                (CredentialKind::SshKey, None) => {
                    problems.push(format!("{at}: an ssh-key needs a fingerprint"));
                }
                (_, Some(fp)) => {
                    if let Err(err) = fingerprint::validate(fp) {
                        problems.push(format!("{at}: {err}"));
                    }
                    fingerprints.entry(fp).or_default().push(name);
                }
                (_, None) => {}
            }
            if let Some(file) = &cred.public_key {
                match public_key_fingerprint(root, file) {
                    Ok(actual) if Some(&actual) != cred.fingerprint.as_ref() => {
                        problems.push(format!(
                            "{at}: {file} has fingerprint {actual}, not {}",
                            cred.fingerprint.as_deref().unwrap_or("(none)")
                        ));
                    }
                    Ok(_) => {}
                    Err(err) => problems.push(format!("{at}: {err:#}")),
                }
            }
            if let (Some(holder), Some(runs_on)) = (
                &cred.holder,
                self.identity(&cred.identity)
                    .and_then(|i| i.runs_on.as_ref()),
            ) && holder != runs_on
                && cred.status != CredentialStatus::Retired
            {
                warnings.push(format!(
                    "{at}: held on {holder}, but {} runs on {runs_on}",
                    cred.identity
                ));
            }
            if cred.status == CredentialStatus::Unknown {
                warnings.push(format!("{at}: purpose unknown; classify or retire it"));
            }
            let rotate_by = cred
                .rotate_by
                .as_ref()
                .and_then(|value| date(&at, "rotate_by", value, problems));
            if cred.status != CredentialStatus::Retired
                && let Some(date) = rotate_by
                && date < today
            {
                warnings.push(format!("{at}: past its rotate_by date {date}"));
            }
        }
        for (fp, names) in fingerprints {
            if names.len() > 1 {
                problems.push(format!("duplicate fingerprint {fp}: {}", names.join(", ")));
            }
        }
        // Every public key in the repo belongs to a recorded Credential.
        let recorded: BTreeSet<String> = self
            .credentials
            .iter()
            .filter_map(|(_, c)| c.public_key.as_deref().map(normalize))
            .collect();
        let has_model =
            !(self.identities.is_empty() && self.credentials.is_empty() && self.grants.is_empty());
        if has_model {
            for file in pubkey_files(root) {
                if !recorded.contains(&file) {
                    problems.push(format!("{file}: not the public_key of any credential"));
                }
            }
        }
    }

    fn check_grants(&self, inventory: &Inventory, today: NaiveDate, report: &mut Report) {
        let Report { problems, warnings } = report;
        let mut seen = BTreeSet::new();
        for (index, grant) in self.grants.iter().enumerate() {
            let at = format!(
                "grant {} {} -> {}:{} ({})",
                index + 1,
                grant.identity,
                grant.host,
                grant.account,
                grant.route
            );
            let key = (
                &grant.identity,
                &grant.host,
                &grant.account,
                grant.route,
                &grant.credential,
            );
            if !seen.insert(key) {
                problems.push(format!("{at}: duplicate grant"));
            }
            if grant.reason.trim().is_empty() {
                problems.push(format!("{at}: reason is empty"));
            }
            let identity = self.identity(&grant.identity);
            if identity.is_none() {
                problems.push(format!("{at}: unknown identity"));
            }
            match inventory.get(&grant.host) {
                None => problems.push(format!("{at}: unknown host")),
                Some(host) => check_host_side(&at, grant, host, problems),
            }
            match (&grant.credential, grant.route.uses_key()) {
                (None, true) => problems.push(format!("{at}: a key route needs a credential")),
                (Some(_), false) => {
                    problems.push(format!("{at}: only key routes name a credential"));
                }
                (Some(name), true) => match self.credential(name) {
                    None => problems.push(format!("{at}: unknown credential {name}")),
                    Some(cred) => {
                        if cred.identity != grant.identity {
                            problems.push(format!(
                                "{at}: credential {name} belongs to {}, not {}",
                                cred.identity, grant.identity
                            ));
                        }
                        if cred.kind != CredentialKind::SshKey {
                            problems.push(format!("{at}: credential {name} is not an ssh-key"));
                        }
                        if cred.status == CredentialStatus::Retired {
                            problems.push(format!("{at}: credential {name} is retired"));
                        }
                    }
                },
                (None, false) => {}
            }
            for source in grant.from.iter().filter(|s| !is_source(s)) {
                problems.push(format!(
                    "{at}: from entry {source:?} is not an address or pattern"
                ));
            }
            if let Some(command) = &grant.command
                && !is_safe_command(command)
            {
                problems.push(format!(
                    "{at}: command has a quote, backslash or control character"
                ));
            }
            if !grant.route.uses_key() && (!grant.from.is_empty() || grant.command.is_some()) {
                problems.push(format!("{at}: from and command apply only to key routes"));
            }
            if let Some(identity) = identity
                && identity.kind == IdentityKind::Agent
            {
                if grant.route == Route::TailscaleSsh && identity.tag.is_none() {
                    problems.push(format!(
                        "{at}: an agent on Tailscale SSH needs its own tag, not a person's login"
                    ));
                }
                if grant.route.uses_key() && grant.from.is_empty() && grant.command.is_none() {
                    warnings.push(format!("{at}: agent key has neither from= nor command="));
                }
            }
            if grant.route == Route::TailscaleSsh
                && let (Some(identity), Some(host)) = (identity, inventory.get(&grant.host))
            {
                match tailnet::source(identity) {
                    Some(src) => {
                        if let Err(why) = tailnet::destination(host, src) {
                            problems.push(format!("{at}: {why}"));
                        }
                    }
                    // An Agent without a tag is a problem above.
                    None if identity.kind != IdentityKind::Agent => warnings.push(format!(
                        "{at}: no tailnet_login, so no Tailscale SSH rule can be rendered"
                    )),
                    None => {}
                }
            }
            if let Some(date) = grant
                .expires
                .as_ref()
                .and_then(|value| date(&at, "expires", value, problems))
                && date < today
            {
                warnings.push(format!("{at}: expired {date}"));
            }
        }
    }

    /// The access matrix, optionally only rows whose identity or host is `filter`.
    pub fn access_table(&self, filter: Option<&str>) -> Result<String> {
        if let Some(name) = filter
            && !self
                .grants
                .iter()
                .any(|g| g.identity == name || g.host == name)
        {
            bail!("no grants for identity or host {name}");
        }
        let mut grants: Vec<&Grant> = self
            .grants
            .iter()
            .filter(|g| filter.is_none_or(|name| g.identity == name || g.host == name))
            .collect();
        grants.sort_by(|a, b| {
            (&a.host, &a.account, &a.identity).cmp(&(&b.host, &b.account, &b.identity))
        });
        let rows: Vec<_> = grants
            .into_iter()
            .map(|g| {
                let kind = self
                    .identity(&g.identity)
                    .map_or("?".to_string(), |i| i.kind.to_string());
                let status = match g.status {
                    GrantStatus::Active => "active",
                    GrantStatus::Planned => "planned",
                    GrantStatus::Unverified => "unverified",
                };
                [
                    g.host.clone(),
                    g.account.clone(),
                    g.identity.clone(),
                    kind,
                    g.route.to_string(),
                    g.credential.clone().unwrap_or_else(|| "-".into()),
                    status.to_string(),
                    or_dash(g.limits()),
                ]
            })
            .collect();
        Ok(table::render(
            [
                "HOST",
                "ACCOUNT",
                "IDENTITY",
                "KIND",
                "ROUTE",
                "CREDENTIAL",
                "STATUS",
                "LIMITS",
            ],
            &rows,
        ))
    }
}

fn check_host_side(at: &str, grant: &Grant, host: &Host, problems: &mut Vec<String>) {
    match &host.spec.accounts {
        None => problems.push(format!("{at}: host {} lists no accounts", host.name)),
        Some(accounts) if !accounts.contains(&grant.account) => {
            problems.push(format!(
                "{at}: {} is not an account on {}",
                grant.account, host.name
            ));
        }
        Some(_) => {}
    }
    let os = host.spec.os.as_deref().unwrap_or_default();
    let missing = match grant.route {
        Route::TailscaleSsh if !matches!(os, "linux" | "macos") => {
            Some(format!("Tailscale SSH does not serve {os:?} hosts"))
        }
        Route::TailscaleSsh | Route::KeyTailnet if host.spec.ts_ip.is_none() => {
            Some("the host has no ts_ip".to_string())
        }
        Route::KeyPublic if host.spec.public_ip.is_none() => {
            Some("the host has no public_ip".to_string())
        }
        _ => None,
    };
    if let Some(why) = missing {
        problems.push(format!("{at}: {why}"));
    }
}

/// A `from=` entry: an address, CIDR or sshd pattern. Anything else could
/// break out of the quoted option when rendered.
pub fn is_source(entry: &str) -> bool {
    !entry.is_empty()
        && entry
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".:/*?!-_".contains(c))
}

/// A `command=` that renders inside double quotes unchanged, on one line.
pub fn is_safe_command(command: &str) -> bool {
    !command.is_empty()
        && !command
            .chars()
            .any(|c| c == '"' || c == '\\' || c.is_control())
}

/// Names end up in rendered authorized_keys lines (`fleet:<credential>`) and
/// in messages, so a quoted TOML key can't smuggle in spaces or newlines.
fn check_name(at: &str, name: &str, problems: &mut Vec<String>) {
    let ok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if name.is_empty() || !name.chars().all(ok) {
        problems.push(format!(
            "{}: name may only use letters, digits, '.', '_' and '-'",
            at.escape_debug()
        ));
    }
}

/// Exactly one of two fields that say where something is.
fn one_of(
    at: &str,
    field: &str,
    host: &Option<String>,
    external: &Option<String>,
    problems: &mut Vec<String>,
) {
    match (host, external) {
        (Some(_), Some(_)) => problems.push(format!("{at}: set {field} or external, not both")),
        (None, None) => problems.push(format!("{at}: set {field} or external")),
        _ => {}
    }
}

/// The date part of a TOML date or datetime. A bare time is a problem: it
/// would otherwise drop the limit silently.
fn date(
    at: &str,
    field: &str,
    value: &toml::value::Datetime,
    problems: &mut Vec<String>,
) -> Option<NaiveDate> {
    let parsed = value
        .date
        .and_then(|d| NaiveDate::from_ymd_opt(d.year.into(), d.month.into(), d.day.into()));
    if parsed.is_none() {
        problems.push(format!("{at}: {field} {value} is not a date"));
    }
    parsed
}

fn or_dash(s: String) -> String {
    if s.is_empty() { "-".into() } else { s }
}

/// Forward slashes, so Windows and Unix paths compare.
fn normalize(path: &str) -> String {
    path.replace('\\', "/")
}

/// The fingerprint of a `.pub` file under `ssh/pubkeys/` holding exactly one key.
fn public_key_fingerprint(root: &Path, file: &str) -> Result<String> {
    let relative = Path::new(file);
    let inside = normalize(file).starts_with("ssh/pubkeys/")
        && relative
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
    if !inside {
        bail!("public_key {file} must be a path under ssh/pubkeys/");
    }
    let path = root.join(relative);
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("can't read {}", path.display()))?;
    let keys: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let [key] = keys.as_slice() else {
        bail!("{file} must hold exactly one key, not {}", keys.len());
    };
    fingerprint::of_public_key(key).with_context(|| format!("bad public key {file}"))
}

/// `ssh/pubkeys/**/*.pub`, relative to the root with forward slashes.
fn pubkey_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.join("ssh").join("pubkeys")];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // file_type() doesn't follow symlinks, so a link loop can't spin.
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "pub")
                && let Ok(rel) = path.strip_prefix(root)
            {
                out.push(normalize(&rel.to_string_lossy()));
            }
        }
    }
    out.sort();
    out
}

fn read(root: &Path, file: &str) -> Result<Option<String>> {
    let path = path(root, file);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("can't read {}", path.display())),
    }
}

/// `[key.<name>]` tables, in file order.
fn parse_table<T: DeserializeOwned>(text: &str, key: &str) -> Result<Vec<(String, T)>> {
    let tables = match top_level(text, key)? {
        None => toml::Table::new(),
        Some(toml::Value::Table(t)) => t,
        Some(_) => bail!("{key} must be tables [{key}.<name>]"),
    };
    tables
        .into_iter()
        .map(|(name, value)| {
            let item = T::deserialize(value).with_context(|| format!("{key}.{name}"))?;
            Ok((name, item))
        })
        .collect()
}

/// `[[key]]` entries, in file order.
fn parse_array<T: DeserializeOwned>(text: &str, key: &str) -> Result<Vec<T>> {
    let items = match top_level(text, key)? {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => items,
        Some(_) => bail!("{key} must be [[{key}]] entries"),
    };
    items
        .into_iter()
        .enumerate()
        .map(|(i, value)| T::deserialize(value).with_context(|| format!("{key} entry {}", i + 1)))
        .collect()
}

/// The one top-level key a model file may have.
fn top_level(text: &str, key: &str) -> Result<Option<toml::Value>> {
    let mut doc: toml::Table = toml::from_str(text)?;
    let value = doc.remove(key);
    if let Some(other) = doc.keys().next() {
        bail!("unexpected top-level key {other}");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const HOSTS: &str = r#"
[hosts.lin]
owner = "tag:lin"
os = "linux"
ts_ip = "100.64.0.1"
public_ip = "198.51.100.1"
ssh_user = "u"
accounts = ["u", "v"]
[hosts.win]
os = "windows"
ts_ip = "100.64.0.2"
accounts = ["w"]
[hosts.bare]
os = "linux"
"#;

    const IDENTITIES: &str = r#"
[identities.me]
kind = "person"
tailnet_login = "me@github"
[identities.bot]
kind = "agent"
runs_on = "lin"
[identities.ci]
kind = "agent"
external = "GitHub Actions"
tag = "tag:ci"
"#;

    const BOT_FP: &str = "SHA256:GeFckfYlcmfNLAgcYlAa2UPEMEWiHnm5BHri4xz1Og0";

    fn credentials() -> String {
        format!(
            r#"
[credentials.me-key]
kind = "ssh-key"
identity = "me"
holder = "win"
fingerprint = "SHA256:JFpTFO2xXeTynMWyt7b6rgNf9IoClqvUd7i3W9PsJSU"
purpose = "admin"
[credentials.bot-key]
kind = "ssh-key"
identity = "bot"
holder = "lin"
fingerprint = "{BOT_FP}"
public_key = "ssh/pubkeys/lin/bot.pub"
purpose = "bot to win"
rotate_by = 2030-01-01
"#
        )
    }

    const GRANTS: &str = r#"
[[grants]]
identity = "me"
host = "lin"
account = "u"
route = "tailscale-ssh"
reason = "admin"
[[grants]]
identity = "me"
host = "lin"
account = "u"
route = "key-public"
credential = "me-key"
reason = "fallback"
[[grants]]
identity = "bot"
host = "win"
account = "w"
route = "key-tailnet"
credential = "bot-key"
from = ["100.64.0.1"]
reason = "automation"
expires = 2030-01-01
[[grants]]
identity = "ci"
host = "lin"
account = "v"
route = "tailscale-ssh"
status = "planned"
reason = "deploys"
"#;

    struct Repo {
        dir: tempfile::TempDir,
    }

    impl Repo {
        /// A repo holding the bot's public key, so `public_key` can be verified.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let pubkeys = dir.path().join("ssh/pubkeys/lin");
            fs::create_dir_all(&pubkeys).unwrap();
            fs::write(
                pubkeys.join("bot.pub"),
                include_str!("../tests/keys/bot.pub"),
            )
            .unwrap();
            Repo { dir }
        }

        fn report(&self, hosts: &str, identities: &str, credentials: &str, grants: &str) -> Report {
            let model = Model {
                identities: parse_table(identities, "identities").unwrap(),
                credentials: parse_table(credentials, "credentials").unwrap(),
                grants: parse_array(grants, "grants").unwrap(),
            };
            let inventory = Inventory::parse(hosts).unwrap();
            model.validate(&inventory, self.dir.path(), today())
        }
    }

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, 9).unwrap()
    }

    fn valid() -> Report {
        Repo::new().report(HOSTS, IDENTITIES, &credentials(), GRANTS)
    }

    /// Problems after replacing `from` with `to` in one of the four inputs.
    fn problems_with(input: usize, from: &str, to: &str) -> String {
        let mut inputs = [
            HOSTS.to_string(),
            IDENTITIES.to_string(),
            credentials(),
            GRANTS.to_string(),
        ];
        assert!(inputs[input].contains(from), "fixture has no {from:?}");
        inputs[input] = inputs[input].replacen(from, to, 1);
        let [h, i, c, g] = &inputs;
        Repo::new().report(h, i, c, g).problems.join("\n")
    }

    #[test]
    fn a_consistent_model_has_no_findings() {
        assert_eq!(valid(), Report::default());
    }

    #[test]
    fn grants_must_point_at_known_things() {
        let p = problems_with(3, "identity = \"me\"", "identity = \"nobody\"");
        assert!(
            p.contains("grant 1 nobody -> lin:u (tailscale-ssh): unknown identity"),
            "{p}"
        );
        let p = problems_with(3, "host = \"lin\"", "host = \"gone\"");
        assert!(p.contains("unknown host"), "{p}");
        let p = problems_with(3, "account = \"u\"", "account = \"root\"");
        assert!(p.contains("root is not an account on lin"), "{p}");
        let p = problems_with(3, "credential = \"me-key\"", "credential = \"nope\"");
        assert!(p.contains("unknown credential nope"), "{p}");
        let p = problems_with(0, "accounts = [\"w\"]", "");
        assert!(p.contains("host win lists no accounts"), "{p}");
    }

    #[test]
    fn an_identity_never_uses_another_identitys_credential() {
        // The agent borrowing the person's key: the rule from AGENTS.md.
        let p = problems_with(3, "credential = \"bot-key\"", "credential = \"me-key\"");
        assert!(
            p.contains("credential me-key belongs to me, not bot"),
            "{p}"
        );
    }

    #[test]
    fn routes_match_credentials_and_hosts() {
        let p = problems_with(
            3,
            "route = \"key-public\"\ncredential = \"me-key\"\n",
            "route = \"key-public\"\n",
        );
        assert!(p.contains("a key route needs a credential"), "{p}");
        let p = problems_with(
            3,
            "route = \"tailscale-ssh\"\n",
            "route = \"tailscale-ssh\"\ncredential = \"me-key\"\n",
        );
        assert!(p.contains("only key routes name a credential"), "{p}");
        let p = problems_with(
            3,
            "host = \"win\"\naccount = \"w\"\nroute = \"key-tailnet\"",
            "host = \"win\"\naccount = \"w\"\nroute = \"tailscale-ssh\"",
        );
        assert!(
            p.contains("Tailscale SSH does not serve \"windows\" hosts"),
            "{p}"
        );
        let p = problems_with(0, "public_ip = \"198.51.100.1\"\n", "");
        assert!(p.contains("the host has no public_ip"), "{p}");
        let p = problems_with(
            3,
            "route = \"tailscale-ssh\"\nreason = \"admin\"",
            "route = \"console\"\nfrom = [\"1.2.3.4\"]\nreason = \"admin\"",
        );
        assert!(
            p.contains("from and command apply only to key routes"),
            "{p}"
        );
    }

    #[test]
    fn agents_need_their_own_tailnet_identity() {
        let p = problems_with(1, "tag = \"tag:ci\"\n", "");
        assert!(
            p.contains("an agent on Tailscale SSH needs its own tag"),
            "{p}"
        );
        let p = problems_with(1, "tag = \"tag:ci\"", "tag = \"ci\"");
        assert!(p.contains("must start with tag:"), "{p}");
    }

    #[test]
    fn names_are_plain() {
        let p = problems_with(1, "[identities.me]", "[identities.\"me too\"]");
        assert!(
            p.contains("identity me too: name may only use letters"),
            "{p}"
        );
        let p = problems_with(2, "[credentials.bot-key]", "[credentials.\"bot\\nkey\"]");
        assert!(
            p.contains(r"credential bot\nkey: name may only use letters"),
            "{p}"
        );
    }

    #[test]
    fn tailscale_ssh_grants_must_be_expressible() {
        let p = problems_with(0, "owner = \"tag:lin\"", "owner = \"them@github\"");
        assert!(
            p.contains("lin belongs to them@github, and Tailscale SSH reaches another login's device only through a tag"),
            "{p}"
        );
        let r = Repo::new().report(
            HOSTS,
            &IDENTITIES.replace("tailnet_login = \"me@github\"\n", ""),
            &credentials(),
            GRANTS,
        );
        assert!(r.problems.is_empty(), "{r:?}");
        assert_eq!(
            r.warnings,
            [
                "grant 1 me -> lin:u (tailscale-ssh): no tailnet_login, so no Tailscale SSH rule can be rendered"
            ]
        );
    }

    #[test]
    fn agents_say_where_they_run() {
        let p = problems_with(1, "runs_on = \"lin\"\n", "");
        assert!(p.contains("identity bot: set runs_on or external"), "{p}");
        let p = problems_with(
            1,
            "runs_on = \"lin\"",
            "runs_on = \"lin\"\nexternal = \"x\"",
        );
        assert!(p.contains("not both"), "{p}");
        let p = problems_with(1, "runs_on = \"lin\"", "runs_on = \"mars\"");
        assert!(p.contains("runs_on unknown host mars"), "{p}");
        let p = problems_with(
            1,
            "kind = \"person\"",
            "kind = \"person\"\nruns_on = \"lin\"",
        );
        assert!(p.contains("only an agent has runs_on"), "{p}");
    }

    #[test]
    fn credentials_are_checked_against_their_public_keys() {
        let wrong = "SHA256:JFpTFO2xXeTynMWyt7b6rgNf9IoClqvUd7i3W9PsJSU";
        let p = problems_with(
            2,
            &format!("fingerprint = \"{BOT_FP}\""),
            &format!("fingerprint = \"{wrong}\""),
        );
        assert!(
            p.contains(&format!("has fingerprint {BOT_FP}, not {wrong}")),
            "{p}"
        );
        assert!(p.contains("duplicate fingerprint"), "{p}");
        let p = problems_with(2, "public_key = \"ssh/pubkeys/lin/bot.pub\"\n", "");
        assert!(
            p.contains("ssh/pubkeys/lin/bot.pub: not the public_key of any credential"),
            "{p}"
        );
        let p = problems_with(2, "bot.pub", "missing.pub");
        assert!(p.contains("can't read"), "{p}");
        let p = problems_with(
            2,
            "SHA256:JFpTFO2xXeTynMWyt7b6rgNf9IoClqvUd7i3W9PsJSU",
            "MD5:ab",
        );
        assert!(p.contains("does not start with SHA256:"), "{p}");
    }

    #[test]
    fn credentials_have_one_holder_and_a_purpose() {
        let p = problems_with(2, "holder = \"win\"", "holder = \"win\"\nexternal = \"x\"");
        assert!(
            p.contains("credential me-key: set holder or external, not both"),
            "{p}"
        );
        let p = problems_with(2, "holder = \"win\"", "holder = \"nowhere\"");
        assert!(p.contains("holder is unknown host nowhere"), "{p}");
        let p = problems_with(2, "purpose = \"admin\"", "purpose = \" \"");
        assert!(p.contains("purpose is empty"), "{p}");
        let p = problems_with(2, "identity = \"me\"", "identity = \"ghost\"");
        assert!(
            p.contains("credential me-key: unknown identity ghost"),
            "{p}"
        );
    }

    #[test]
    fn only_ssh_keys_are_registered_on_github() {
        let p = problems_with(
            2,
            "kind = \"ssh-key\"\nidentity = \"me\"",
            "kind = \"api-token\"\ngithub = \"auth\"\nidentity = \"me\"",
        );
        assert!(
            p.contains("credential me-key: only an ssh-key can be registered on GitHub"),
            "{p}"
        );
    }

    #[test]
    fn retired_credentials_grant_nothing() {
        let p = problems_with(
            2,
            "purpose = \"admin\"",
            "purpose = \"admin\"\nstatus = \"retired\"",
        );
        assert!(p.contains("credential me-key is retired"), "{p}");
    }

    #[test]
    fn sources_and_commands_render_safely() {
        let p = problems_with(
            3,
            "from = [\"100.64.0.1\"]",
            "from = [\"10.0.0.0/8\", \"1.2.3.4\\\" x\"]",
        );
        assert!(
            p.contains("from entry \"1.2.3.4\\\" x\" is not an address"),
            "{p}"
        );
        let p = problems_with(
            3,
            "from = [\"100.64.0.1\"]",
            "from = [\"100.64.0.1\"]\ncommand = \"a\\nb\"",
        );
        assert!(
            p.contains("command has a quote, backslash or control character"),
            "{p}"
        );
        assert!(is_source("*.example.com") && is_source("!10.0.0.1") && is_source("fe80::1/64"));
        assert!(is_safe_command("/usr/local/bin/job --once"));
        assert!(!is_safe_command("job\\") && !is_safe_command(""));
    }

    #[test]
    fn host_login_user_must_be_an_account() {
        let p = problems_with(0, "ssh_user = \"u\"", "ssh_user = \"x\"");
        assert!(
            p.contains("host lin: ssh_user x is not in its accounts"),
            "{p}"
        );
    }

    #[test]
    fn duplicate_grants_are_problems() {
        let again = "[[grants]]\nidentity = \"me\"\nhost = \"lin\"\naccount = \"u\"\nroute = \"tailscale-ssh\"\nreason = \"again\"\n";
        let grants = format!("{GRANTS}{again}");
        let r = Repo::new().report(HOSTS, IDENTITIES, &credentials(), &grants);
        assert!(
            r.problems
                .iter()
                .any(|p| p.contains("grant 5") && p.contains("duplicate grant")),
            "{r:?}"
        );
    }

    #[test]
    fn key_routes_need_ssh_keys_with_fingerprints() {
        let p = problems_with(
            2,
            "fingerprint = \"SHA256:JFpTFO2xXeTynMWyt7b6rgNf9IoClqvUd7i3W9PsJSU\"\n",
            "",
        );
        assert!(
            p.contains("credential me-key: an ssh-key needs a fingerprint"),
            "{p}"
        );
        let p = problems_with(
            2,
            "kind = \"ssh-key\"\nidentity = \"me\"",
            "kind = \"api-token\"\nidentity = \"me\"",
        );
        assert!(p.contains("credential me-key is not an ssh-key"), "{p}");
        let p = problems_with(
            2,
            "kind = \"ssh-key\"\nidentity = \"me\"",
            "kind = \"tailnet-node-key\"\nidentity = \"me\"",
        );
        assert!(p.contains("credential me-key is not an ssh-key"), "{p}");
    }

    #[test]
    fn retired_credentials_are_refused_even_in_planned_grants() {
        let grants = GRANTS.replace(
            "reason = \"fallback\"",
            "status = \"planned\"\nreason = \"fallback\"",
        );
        let creds = credentials().replace(
            "purpose = \"admin\"",
            "purpose = \"admin\"\nstatus = \"retired\"\nrotate_by = 2020-01-01",
        );
        let r = Repo::new().report(HOSTS, IDENTITIES, &creds, &grants);
        assert!(
            r.problems.iter().any(|p| p.contains("me-key is retired")),
            "{r:?}"
        );
        // A retired key's rotate_by no longer matters.
        assert!(!r.warnings.iter().any(|w| w.contains("rotate_by")), "{r:?}");
    }

    #[test]
    fn a_time_is_not_a_date() {
        let p = problems_with(3, "expires = 2030-01-01", "expires = 12:00:00");
        assert!(p.contains("expires 12:00:00 is not a date"), "{p}");
        let p = problems_with(
            2,
            "rotate_by = 2030-01-01",
            "rotate_by = 2030-01-01T10:00:00Z",
        );
        assert_eq!(p, "");
    }

    #[test]
    fn public_key_files_hold_one_key_under_ssh_pubkeys() {
        let p = problems_with(2, "ssh/pubkeys/lin/bot.pub", "../outside.pub");
        assert!(p.contains("must be a path under ssh/pubkeys/"), "{p}");
        let p = problems_with(2, "ssh/pubkeys/lin/bot.pub", "ssh/pubkeys/../../x.pub");
        assert!(p.contains("must be a path under ssh/pubkeys/"), "{p}");

        let repo = Repo::new();
        let file = repo.dir.path().join("ssh/pubkeys/lin/bot.pub");
        let one = fs::read_to_string(&file).unwrap();
        fs::write(&file, format!("# comment ssh-ed25519 AAAA\n{one}")).unwrap();
        let r = repo.report(HOSTS, IDENTITIES, &credentials(), GRANTS);
        assert_eq!(
            r.problems,
            Vec::<String>::new(),
            "comment lines are skipped"
        );
        fs::write(&file, format!("{one}{one}")).unwrap();
        let r = repo.report(HOSTS, IDENTITIES, &credentials(), GRANTS);
        assert!(
            r.problems
                .iter()
                .any(|p| p.contains("exactly one key, not 2")),
            "{r:?}"
        );
    }

    #[test]
    fn unrecorded_public_keys_are_found_whenever_a_model_exists() {
        // Only identities, no credentials: the .pub still has to be recorded.
        let r = Repo::new().report(HOSTS, IDENTITIES, "", "");
        assert!(
            r.problems
                .iter()
                .any(|p| p.contains("not the public_key of any credential")),
            "{r:?}"
        );
        // No model at all (only hosts.toml): nothing to compare against.
        assert_eq!(Repo::new().report(HOSTS, "", "", ""), Report::default());
    }

    #[test]
    fn an_agents_key_is_held_where_it_runs() {
        let creds = credentials().replace("holder = \"lin\"", "holder = \"win\"");
        let r = Repo::new().report(HOSTS, IDENTITIES, &creds, GRANTS);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("credential bot-key: held on win, but bot runs on lin")),
            "{r:?}"
        );
    }

    #[test]
    fn hygiene_findings_are_warnings() {
        let mut inputs = (credentials(), GRANTS.to_string());
        inputs.0 = inputs
            .0
            .replace("rotate_by = 2030-01-01", "rotate_by = 2026-01-01");
        inputs.0 = inputs.0.replace(
            "purpose = \"admin\"",
            "purpose = \"admin\"\nstatus = \"unknown\"",
        );
        inputs.1 = inputs
            .1
            .replace("expires = 2030-01-01", "expires = 2026-12-08");
        inputs.1 = inputs.1.replace("from = [\"100.64.0.1\"]\n", "");
        let r = Repo::new().report(HOSTS, IDENTITIES, &inputs.0, &inputs.1);
        // me-key is now "unknown" but still active enough to grant; only a warning.
        assert_eq!(r.problems, Vec::<String>::new());
        let w = r.warnings.join("\n");
        assert!(w.contains("credential me-key: purpose unknown"), "{w}");
        assert!(
            w.contains("credential bot-key: past its rotate_by date 2026-01-01"),
            "{w}"
        );
        assert!(
            w.contains("grant 3 bot -> win:w (key-tailnet): expired 2026-12-08"),
            "{w}"
        );
        assert!(
            w.contains("agent key has neither from= nor command="),
            "{w}"
        );
    }

    #[test]
    fn rejects_unknown_fields_and_bad_values() {
        let err = parse_array::<Grant>("[[grants]]\nidentity=\"a\"\nhost=\"h\"\naccount=\"x\"\nroute=\"key-public\"\nreason=\"r\"\nexpire=2027-01-01\n", "grants").unwrap_err();
        assert!(
            format!("{err:#}").contains("unknown field `expire`"),
            "{err:#}"
        );
        let err = parse_table::<Identity>("[identities.a]\nkind = \"robot\"\n", "identities")
            .unwrap_err();
        assert!(format!("{err:#}").contains("identities.a"), "{err:#}");
        assert!(parse_table::<Identity>("[other]\n", "identities").is_err());
        assert!(parse_array::<Grant>("grants = 1\n", "grants").is_err());
    }

    #[test]
    fn missing_files_are_an_empty_model() {
        let dir = tempfile::tempdir().unwrap();
        let model = Model::load(dir.path()).unwrap();
        assert!(
            model.identities.is_empty() && model.credentials.is_empty() && model.grants.is_empty()
        );
    }

    #[test]
    fn access_table_sorts_and_filters() {
        let model = Model {
            identities: parse_table(IDENTITIES, "identities").unwrap(),
            credentials: parse_table(&credentials(), "credentials").unwrap(),
            grants: parse_array(GRANTS, "grants").unwrap(),
        };
        let all = model.access_table(None).unwrap();
        let lines: Vec<_> = all.lines().collect();
        assert!(lines[0].starts_with("HOST  ACCOUNT  IDENTITY"), "{all}");
        assert!(lines[1].starts_with("lin   u        me"), "{all}");
        assert!(
            lines[3].starts_with("lin   v        ci") && lines[3].contains("planned"),
            "{all}"
        );
        assert!(
            lines[4].ends_with("from=100.64.0.1 expires 2030-01-01"),
            "{all}"
        );
        let bot = model.access_table(Some("bot")).unwrap();
        assert_eq!(bot.lines().count(), 2, "{bot}");
        assert_eq!(model.access_table(Some("lin")).unwrap().lines().count(), 4);
        assert!(model.access_table(Some("nobody")).is_err());
    }
}
