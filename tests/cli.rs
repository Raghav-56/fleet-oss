//! End-to-end tests of every command, run against a temporary repo and a
//! temporary HOME. Test names start with the command they cover.

mod common;

use std::fs;
use std::net::TcpListener;

use common::*;

const LIST: &str = "\
HOST    OWNER         OS       ADDRESS       SSH   WORKLOAD  ROLES
alpha   me            linux    100.64.0.1    al    heavy     vps,24x7
beta    me            windows  198.51.100.7  beta  light     laptop
gpu     lab           linux    10.0.0.9      G     -         gpu,unmanaged
friend  someone-else  macos    100.64.0.9    -     -         shared
";

#[test]
fn list_prints_every_host_in_file_order() {
    assert_eq!(Fixture::new().fleet(&["list"]).ok(), LIST);
}

#[test]
fn list_reports_an_unreadable_inventory() {
    let fx = Fixture::with_inventory("[hosts.a]\nssh_port = \"22\"\n");
    let err = fx.fleet(&["list"]).fails().to_string();
    assert!(
        err.contains("hosts.toml") && err.contains("hosts.a"),
        "{err}"
    );
}

#[test]
fn show_prints_fields_in_file_order_with_runbook_path() {
    let fx = Fixture::new();
    let runbook = fx.repo.join("docs").join("machines").join("alpha.md");
    let expected = format!(
        "\
owner      me
os         linux
ts_name    alpha-ts
ts_ip      100.64.0.1
ssh_alias  al
ssh_user   ubuntu
ssh_port   22
roles      vps, 24x7
workload   heavy
runbook    alpha.md
ssh_fragments one, two
notes      first host
runbook    {}
",
        runbook.display()
    );
    assert_eq!(fx.fleet(&["show", "alpha"]).ok(), expected);
    // By SSH alias too.
    assert_eq!(fx.fleet(&["show", "al"]).ok(), expected);
}

#[test]
fn show_unknown_host_fails() {
    let run = Fixture::new().fleet(&["show", "nope"]);
    assert_eq!(run.fails(), "unknown host: nope\n");
    assert_eq!(run.stdout, "");
}

/// Hosts on 127.0.0.1: one port listening, one closed, one with no port, plus
/// an unmanaged and a shared host that only `--all` shows.
fn status_fixture() -> (Fixture, TcpListener) {
    let listening = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listening.local_addr().unwrap().port();
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let inventory = format!(
        r#"
[hosts.up]
lan_ip = "127.0.0.1"
ssh_alias = "u"
ssh_port = {open}
[hosts.down]
lan_ip = "127.0.0.1"
ssh_port = {closed}
[hosts.noport]
lan_ip = "127.0.0.1"
[hosts.campus]
roles = ["unmanaged"]
lan_ip = "127.0.0.1"
ssh_port = {open}
[hosts.theirs]
roles = ["shared"]
ts_ip = "100.64.0.9"
"#
    );
    (Fixture::with_inventory(&inventory), listening)
}

#[test]
fn status_probes_managed_hosts_without_tailscale() {
    let (fx, _listening) = status_fixture();
    let out = normalize_status(fx.fleet(&["status"]).ok());
    let lines: Vec<_> = out
        .lines()
        .map(str::split_whitespace)
        .map(Vec::from_iter)
        .collect();
    assert_eq!(
        out.lines().next().unwrap(),
        "(tailscale not found or not running; showing TCP probes only)"
    );
    assert_eq!(
        lines[2],
        ["HOST", "TAILSCALE", "ADDRESS", "SSH", "ALIAS", "TCP"]
    );
    assert_eq!(lines[3][..4], ["up", "-", "127.0.0.1", "u"]);
    assert_eq!(lines[3][5], "open");
    assert!(lines[3][4].starts_with(':'));
    assert_eq!(lines[4][..3], ["down", "-", "127.0.0.1"]);
    assert_eq!(lines[4].last(), Some(&"refused"));
    assert_eq!(lines[5], ["noport", "-", "127.0.0.1", "-", "-"]);
    assert_eq!(
        lines.len(),
        6,
        "unmanaged and shared hosts are hidden: {out}"
    );
}

#[test]
fn status_all_includes_unmanaged_and_shared_hosts() {
    let (fx, _listening) = status_fixture();
    let out = normalize_status(fx.fleet(&["status", "--all"]).ok());
    let rows: Vec<_> = out.lines().skip(3).collect();
    assert_eq!(rows.len(), 5, "{out}");
    assert!(
        rows[3].starts_with("campus") && rows[3].ends_with("open"),
        "{out}"
    );
    // No address-less probe and no Tailscale state for the shared host.
    assert_eq!(
        rows[4].split_whitespace().collect::<Vec<_>>(),
        ["theirs", "-", "100.64.0.9", "-", "-"]
    );
}

/// `fleet status` with a fake `tailscale`: this machine is `self`; an online
/// peer is `online` and its port is probed (the peer answers on `localhost`,
/// so the probe stays on this machine); an offline peer is `offline` and its
/// port is `skipped` rather than probed; a host the tailnet lacks shows `-`.
/// Every Tailscale IP of a node counts, not just the first.
#[cfg(unix)]
#[test]
fn status_shows_tailscale_state_and_skips_offline_peers() {
    let listening = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listening.local_addr().unwrap().port();
    let fx = Fixture::with_inventory(&format!(
        r#"
[hosts.me]
ts_ip = "127.0.0.1"
ssh_alias = "m"
ssh_port = {open}
[hosts.me6]
ts_ip = "fd7a::1"
[hosts.near]
# A name, not an IP: hosts.toml doesn't check ts_ip's form, and a second
# loopback IP such as 127.0.0.2 isn't routed on macOS.
ts_ip = "localhost"
ssh_port = {open}
[hosts.away]
ts_ip = "100.64.0.2"
ssh_port = 22
[hosts.gone]
ts_ip = "100.64.0.3"
"#
    ));
    fake_tailscale(
        &fx,
        r#"{"Self": {"TailscaleIPs": ["127.0.0.1", "fd7a::1"], "Online": false}, "Peer": {"a": {"TailscaleIPs": ["100.64.0.2"], "Online": false}, "n": {"TailscaleIPs": ["localhost"], "Online": true}}}"#,
    );
    let out = normalize_status(fx.fleet(&["status"]).ok());
    let port = format!(":{open}");
    let rows: Vec<Vec<_>> = out
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(
        rows,
        [
            vec!["HOST", "TAILSCALE", "ADDRESS", "SSH", "ALIAS", "TCP"],
            vec!["me", "self", "127.0.0.1", "m", port.as_str(), "open"],
            vec!["me6", "self", "fd7a::1", "-", "-"],
            vec!["near", "online", "localhost", "-", port.as_str(), "open"],
            vec!["away", "offline", "100.64.0.2", "-", "skipped"],
            vec!["gone", "-", "100.64.0.3", "-", "-"],
        ],
        "no banner while tailscale answers; got:\n{out}"
    );
}

/// `tailscale status --json` can print status and still exit non-zero; as in
/// fleet.py, the exit code is ignored and the JSON is used. Its stderr
/// warning is discarded, not passed through.
#[cfg(unix)]
#[test]
fn status_uses_tailscale_json_even_when_tailscale_exits_non_zero() {
    let fx = Fixture::with_inventory("[hosts.away]\nts_ip = \"100.64.0.2\"\nssh_port = 22\n");
    fake_tailscale_exiting(
        &fx,
        r#"{"Peer": {"a": {"TailscaleIPs": ["100.64.0.2"], "Online": false}}}"#,
        1,
    );
    let run = fx.fleet(&["status"]);
    let out = run.ok().to_string();
    assert_eq!(run.stderr, "", "tailscale's stderr leaked: {run:?}");
    let rows: Vec<Vec<_>> = out
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(
        rows,
        [
            vec!["HOST", "TAILSCALE", "ADDRESS", "SSH", "ALIAS", "TCP"],
            vec!["away", "offline", "100.64.0.2", "-", "skipped"],
        ],
        "no banner, and the offline peer is not probed; got:\n{out}"
    );
}

/// A `tailscale` that answers with something other than status JSON counts
/// as no tailscale: the banner shows and every managed host with a port is
/// probed.
#[cfg(unix)]
#[test]
fn status_falls_back_to_probes_when_tailscale_output_is_unreadable() {
    let (fx, _listening) = status_fixture();
    let tailscale = fake_tailscale(&fx, "not json");
    let out = normalize_status(fx.fleet(&["status"]).ok());
    assert!(
        tailscale.with_file_name("tailscale.ran").exists(),
        "fake never ran"
    );
    assert!(
        out.starts_with("(tailscale not found or not running; showing TCP probes only)\n"),
        "{out}"
    );
    let rows: Vec<[&str; 3]> = out
        .lines()
        .skip(3)
        .map(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            [words[0], words[1], words[words.len() - 1]]
        })
        .collect();
    assert_eq!(
        rows,
        [
            ["up", "-", "open"],
            ["down", "-", "refused"],
            ["noport", "-", "-"]
        ],
        "{out}"
    );
}

#[test]
fn sync_ssh_dry_run_writes_nothing() {
    let fx = Fixture::new();
    let out = fx.fleet(&["sync-ssh", "--host", "alpha"]).ok().to_string();
    let expected = format!(
        "host alpha: fragments one, two\nadd    {}\nadd    {}\n\nDry run. Re-run with --apply to write (existing files get a .bak-<timestamp> copy).\n",
        fx.deployed("one").display(),
        fx.deployed("two").display()
    );
    assert_eq!(out, expected);
    assert!(!fx.deployed("one").exists());
}

#[test]
fn sync_ssh_apply_writes_then_reports_up_to_date() {
    let fx = Fixture::new();
    let out = fx
        .fleet(&["sync-ssh", "--apply", "--host", "alpha"])
        .ok()
        .to_string();
    assert!(
        out.ends_with(
            "\nNote: ~/.ssh/config has no `Include ~/.ssh/config.d/*.sshconfig`; add it.\ndone.\n"
        ),
        "{out}"
    );
    assert_eq!(
        fs::read_to_string(fx.deployed("one")).unwrap(),
        FRAGMENT_ONE
    );
    assert_eq!(
        fs::read_to_string(fx.deployed("two")).unwrap(),
        FRAGMENT_TWO
    );

    let again = fx.fleet(&["sync-ssh", "--host", "alpha"]);
    assert_eq!(
        again.ok(),
        "host alpha: fragments one, two\n~/.ssh/config.d already matches the repo.\n"
    );
}

#[test]
fn sync_ssh_apply_backs_up_a_changed_fragment_and_leaves_others_alone() {
    let fx = Fixture::new();
    write(
        &fx.home.join(".ssh/config"),
        "Include ~/.ssh/config.d/*.sshconfig\n",
    );
    write(&fx.deployed("one"), "Host one\n    HostName old\n");
    write(&fx.deployed("two"), FRAGMENT_TWO);
    write(&fx.deployed("unrelated"), "Host mine\n");

    let out = fx.fleet(&["sync-ssh", "--apply", "--host", "al"]);
    // `--host` takes an inventory name, not an alias.
    assert!(out.fails().contains("pass --host <name>"));

    let out = fx
        .fleet(&["sync-ssh", "--apply", "--host", "alpha"])
        .ok()
        .to_string();
    assert_eq!(
        out,
        format!(
            "host alpha: fragments one, two\nupdate {}\ndone.\n",
            fx.deployed("one").display()
        )
    );
    assert_eq!(
        fs::read_to_string(fx.deployed("one")).unwrap(),
        FRAGMENT_ONE
    );
    let backups: Vec<_> = fs::read_dir(fx.deployed("one").parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("one.sshconfig.bak-"))
        .collect();
    assert_eq!(backups.len(), 1, "{backups:?}");
    let backup = fx.deployed("one").with_file_name(&backups[0]);
    assert_eq!(
        fs::read_to_string(backup).unwrap(),
        "Host one\n    HostName old\n"
    );
    assert_eq!(
        fs::read_to_string(fx.deployed("unrelated")).unwrap(),
        "Host mine\n"
    );
}

#[test]
fn sync_ssh_refuses_hosts_it_cannot_sync() {
    let fx = Fixture::new();
    assert_eq!(
        fx.fleet(&["sync-ssh", "--host", "beta"]).fails(),
        "beta has no ssh_fragments in inventory/hosts.toml\n"
    );
    assert!(
        fx.fleet(&["sync-ssh"])
            .fails()
            .contains("pass --host <name>")
    );

    write(
        &fx.repo.join("inventory/hosts.toml"),
        "[hosts.a]\nssh_fragments = [\"gone\"]\n",
    );
    let err = fx.fleet(&["sync-ssh", "--host", "a"]).fails().to_string();
    assert!(
        err.starts_with("missing fragment ") && err.contains("gone.sshconfig"),
        "{err}"
    );
}

#[test]
fn update_pulls_then_applies_the_new_fragments() {
    let fx = Fixture::new();
    fx.git_init();
    let (origin, clone) = origin_and_clone(&fx, "u");
    let changed = "Host one\n    HostName 100.64.0.2\n";
    push_change(&origin, "ssh/config.d/one.sshconfig", changed);

    let out = fx
        .fleet_git(&clone, &["update", "--host", "alpha"])
        .ok()
        .to_string();
    assert!(
        out.starts_with("host alpha: fragments one, two\nadd"),
        "{out}"
    );
    assert_eq!(fs::read_to_string(fx.deployed("one")).unwrap(), changed);
    assert_eq!(
        fs::read_to_string(clone.join("ssh/config.d/one.sshconfig")).unwrap(),
        changed
    );
}

#[test]
fn update_uses_the_pulled_inventory() {
    let fx = Fixture::new();
    fx.git_init();
    let (origin, clone) = origin_and_clone(&fx, "u");
    // beta gains fragments upstream; the local inventory says it has none.
    let inventory = INVENTORY.replace(
        "workload = \"light\"",
        "workload = \"light\"\nssh_fragments = [\"two\"]",
    );
    push_change(&origin, "inventory/hosts.toml", &inventory);
    fx.fleet_git(&clone, &["update", "--host", "beta"]).ok();
    assert_eq!(
        fs::read_to_string(fx.deployed("two")).unwrap(),
        FRAGMENT_TWO
    );
}

#[test]
fn update_stops_when_the_pull_fails() {
    let fx = Fixture::new();
    fx.git_init();
    let (origin, clone) = origin_and_clone(&fx, "u");
    push_change(&origin, "README", "upstream\n");
    write(&clone.join("README"), "local\n");
    commit_all(&clone, "diverge");

    let run = fx.fleet_git(&clone, &["update", "--host", "alpha"]);
    assert!(
        run.fails()
            .ends_with("git pull failed; resolve it, then re-run.\n"),
        "{run:?}"
    );
    assert!(!fx.deployed("one").exists());
}

#[test]
fn check_passes_a_clean_repo() {
    let fx = Fixture::new();
    fx.git_init();
    write(&fx.repo.join("untracked.txt"), "fine\n");
    assert_eq!(
        fx.fleet_git(&fx.repo, &["check"]).ok(),
        "ok: 4 files, no private key material.\n"
    );
}

#[test]
fn check_finds_private_keys_in_tracked_and_untracked_files() {
    let fx = Fixture::new();
    fx.git_init();
    let marker = concat!("-----BEGIN OPENSSH PRIVATE ", "KEY-----\n");
    write(&fx.repo.join("ssh/pubkeys/leaked file"), marker);
    write(&fx.repo.join(".gitignore"), "ignored\n");
    write(&fx.repo.join("ignored"), marker);
    assert_eq!(
        fx.fleet_git(&fx.repo, &["check"]).fails(),
        "Private key material found, do not commit:\n  ssh/pubkeys/leaked file\n"
    );
}

#[test]
fn check_rejects_an_inconsistent_inventory() {
    let fx =
        Fixture::with_inventory("[hosts.a]\nworkload = \"medium\"\nssh_fragments = [\"gone\"]\n");
    fx.git_init();
    let err = fx.fleet_git(&fx.repo, &["check"]).fails().to_string();
    assert!(err.starts_with("Inventory problems:\n"), "{err}");
    assert!(err.contains("a: missing fragment") && err.contains("workload must be light or heavy"));
}

#[test]
fn check_fails_outside_a_git_repo() {
    let fx = Fixture::new();
    let err = fx.fleet_git(&fx.repo, &["check"]).fails().to_string();
    assert!(err.starts_with("git ls-files failed"), "{err}");
}

const IDENTITIES: &str = "[identities.me]\nkind = \"person\"\ntailnet_login = \"me\"\n[identities.bot]\nkind = \"agent\"\nruns_on = \"alpha\"\n";
const CREDENTIALS: &str = "[credentials.bot-key]\nkind = \"ssh-key\"\nidentity = \"bot\"\nholder = \"alpha\"\nfingerprint = \"SHA256:GeFckfYlcmfNLAgcYlAa2UPEMEWiHnm5BHri4xz1Og0\"\npurpose = \"automation\"\n";
const GRANTS: &str = "[[grants]]\nidentity = \"me\"\nhost = \"alpha\"\naccount = \"ubuntu\"\nroute = \"tailscale-ssh\"\nreason = \"admin\"\n\
[[grants]]\nidentity = \"bot\"\nhost = \"alpha\"\naccount = \"ubuntu\"\nroute = \"key-tailnet\"\ncredential = \"bot-key\"\nreason = \"jobs\"\n";

fn model_fixture(grants: &str) -> Fixture {
    let fx = Fixture::new();
    let inventory = INVENTORY.replace(
        "ssh_user = \"ubuntu\"\n",
        "ssh_user = \"ubuntu\"\naccounts = [\"ubuntu\"]\n",
    );
    write(&fx.repo.join("inventory/hosts.toml"), &inventory);
    write(&fx.repo.join("inventory/identities.toml"), IDENTITIES);
    write(&fx.repo.join("inventory/credentials.toml"), CREDENTIALS);
    write(&fx.repo.join("inventory/grants.toml"), grants);
    fx
}

#[test]
fn access_prints_the_matrix() {
    let fx = model_fixture(GRANTS);
    assert_eq!(
        fx.fleet(&["access"]).ok(),
        "\
HOST   ACCOUNT  IDENTITY  KIND    ROUTE          CREDENTIAL  STATUS  LIMITS
alpha  ubuntu   bot       agent   key-tailnet    bot-key     active  -
alpha  ubuntu   me        person  tailscale-ssh  -           active  -
"
    );
    assert_eq!(fx.fleet(&["access", "me"]).ok().lines().count(), 2);
    assert_eq!(
        fx.fleet(&["access", "beta"]).fails(),
        "no grants for identity or host beta\n"
    );
}

#[test]
fn access_without_a_model_is_empty() {
    let out = Fixture::new().fleet(&["access"]).ok().to_string();
    assert_eq!(out.lines().count(), 1, "{out}");
}

#[test]
fn check_warns_about_hygiene_but_passes() {
    let fx = model_fixture(GRANTS);
    fx.git_init();
    let out = fx.fleet_git(&fx.repo, &["check"]).ok().to_string();
    assert_eq!(
        out,
        "warning: grant 2 bot -> alpha:ubuntu (key-tailnet): agent key has neither from= nor command=\n\
         ok: 6 files, no private key material.\n"
    );
}

#[test]
fn check_rejects_an_inconsistent_access_model() {
    let fx = model_fixture(&GRANTS.replace("credential = \"bot-key\"", "credential = \"me-key\""));
    fx.git_init();
    let err = fx.fleet_git(&fx.repo, &["check"]).fails().to_string();
    assert!(err.starts_with("Access model problems:\n  grant 2 bot -> alpha:ubuntu (key-tailnet): unknown credential me-key"), "{err}");

    write(
        &fx.repo.join("inventory/grants.toml"),
        "[[grants]]\nidentity = \"me\"\nwhen = 1\n",
    );
    let err = fx.fleet_git(&fx.repo, &["check"]).fails().to_string();
    assert!(
        err.contains("grants.toml") && err.contains("unknown field `when`"),
        "{err}"
    );
}

const BOT_PUB: &str = include_str!("keys/bot.pub");

#[test]
fn render_prints_blocks_and_writes_nothing() {
    let fx = model_fixture(GRANTS);
    let out = fx.fleet(&["render", "--host", "alpha"]).ok().to_string();
    assert!(
        out.starts_with("## alpha\n\n# ubuntu@alpha: ~/.ssh/authorized_keys\n# BEGIN fleet"),
        "{out}"
    );
    assert!(
        out.contains("# bot-key: public half not in this repo"),
        "{out}"
    );
    assert!(out.contains("#   me -> ubuntu"), "{out}");
    assert!(!fx.home.join(".ssh").exists(), "render must not write");
    assert_eq!(
        fx.fleet(&["render", "--host", "nope"]).fails(),
        "unknown host: nope\n"
    );
}

#[test]
fn audit_compares_a_file_with_the_grants() {
    let fx = model_fixture(GRANTS);
    let file = fx.home.join("keys");
    write(&file, BOT_PUB);
    let path = file.to_str().unwrap().to_string();
    let run = || {
        fx.fleet(&[
            "audit",
            "--host",
            "alpha",
            "--account",
            "ubuntu",
            "--file",
            &path,
        ])
    };
    assert_eq!(
        run().ok(),
        format!(
            "ubuntu@alpha: {}\nok: line 1: bot-key\nno drift.\n",
            file.display()
        )
    );

    write(
        &file,
        &format!("{BOT_PUB}{}", include_str!("keys/stranger.pub")),
    );
    let drift = run();
    assert_eq!(drift.fails(), "1 drift finding(s)\n");
    assert!(
        drift.stdout.contains("drift: line 2: unknown key SHA256:"),
        "{drift:?}"
    );
}

#[test]
fn audit_defaults_to_the_homes_authorized_keys() {
    let fx = model_fixture(GRANTS);
    let run = fx.fleet(&["audit", "--host", "alpha", "--account", "ubuntu"]);
    let keys = fx.home.join(".ssh").join("authorized_keys");
    assert!(
        run.stdout
            .starts_with(&format!("ubuntu@alpha: {}\n", keys.display())),
        "{run:?}"
    );
    assert!(
        run.stdout.contains("drift: bot-key is granted but missing"),
        "{run:?}"
    );
    assert_eq!(run.fails(), "1 drift finding(s)\n");
    assert!(!keys.exists());
}

/// What render prints, pasted into authorized_keys, audits clean.
#[test]
fn rendered_blocks_audit_clean() {
    let fx = model_fixture(GRANTS);
    write(&fx.repo.join("ssh/pubkeys/alpha/bot.pub"), BOT_PUB);
    let creds = format!("{CREDENTIALS}public_key = \"ssh/pubkeys/alpha/bot.pub\"\n");
    write(&fx.repo.join("inventory/credentials.toml"), &creds);
    let grants = GRANTS.replace(
        "credential = \"bot-key\"\n",
        "credential = \"bot-key\"\nfrom = [\"100.64.0.7\", \"10.1.0.0/16\"]\ncommand = \"/usr/local/bin/job --once\"\n",
    );
    write(&fx.repo.join("inventory/grants.toml"), &grants);

    let rendered = fx.fleet(&["render", "--host", "alpha"]).ok().to_string();
    let block: String = rendered
        .lines()
        .skip_while(|l| !l.starts_with("# BEGIN fleet"))
        .take_while(|l| !l.starts_with("# Tailscale"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(
        block.contains(
            "from=\"10.1.0.0/16,100.64.0.7\",command=\"/usr/local/bin/job --once\" ssh-ed25519 "
        ),
        "{block}"
    );
    let file = fx.home.join("authorized_keys");
    write(&file, &block);
    let audit = fx.fleet(&[
        "audit",
        "--host",
        "alpha",
        "--account",
        "ubuntu",
        "--file",
        file.to_str().unwrap(),
    ]);
    assert!(
        audit.ok().ends_with("ok: line 2: bot-key\nno drift.\n"),
        "{audit:?}"
    );
}

#[test]
fn audit_github_excludes_file_options() {
    let run = Fixture::new().fleet(&["audit", "--github", "someone", "--account", "a"]);
    assert_eq!(run.code, 2, "{run:?}");
    assert!(run.stderr.contains("cannot be used with"), "{run:?}");
}

/// `fleet audit --github` against a fake `gh` that lists one auth key and no
/// signing key: the recorded key is `ok`, and an unrecorded one is drift.
#[cfg(unix)]
#[test]
fn audit_github_reads_keys_through_gh() {
    use std::os::unix::fs::PermissionsExt;
    let fx = model_fixture(GRANTS);
    let bot = include_str!("keys/bot.pub").trim();
    let gh = fx.empty_path.join("gh");
    let fake = |keys: &str| {
        write(
            &gh,
            &format!(
                "#!/bin/sh\ncase \"$*\" in\n  \"api --paginate users/me/keys --jq .[].key\") printf '%s\\n' {keys} ;;\n  \"api --paginate users/me/ssh_signing_keys --jq .[].key\") ;;\n  *) echo \"unexpected: $*\" >&2; exit 1 ;;\nesac\n"
            ),
        );
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    fake(&format!("'{bot}'"));
    write(
        &fx.repo.join("inventory/credentials.toml"),
        &format!("{CREDENTIALS}github = \"auth\"\n"),
    );
    assert_eq!(
        fx.fleet(&["audit", "--github", "me"]).ok(),
        "github.com/me\nok: auth: bot-key\nno drift.\n"
    );

    let laptop = include_str!("keys/laptop.pub").trim();
    fake(&format!("'{bot}' '{laptop}'"));
    let run = fx.fleet(&["audit", "--github", "me"]);
    assert_eq!(run.code, 1, "{run:?}");
    assert!(
        run.stdout.contains(
            "drift: auth: unknown key SHA256:V6UEKVhZk0Rv58bibvtO3LdhLylHTptIQR6icKhZM0A"
        ),
        "{run:?}"
    );
    assert!(run.stderr.contains("1 drift finding(s)"), "{run:?}");

    let bad = fx.fleet(&["audit", "--github", "x/../zen"]);
    assert_eq!(bad.code, 1, "{bad:?}");
    assert!(bad.stderr.contains("is not a GitHub user name"), "{bad:?}");
}

/// render --file shows how the block would change a file, and never changes it.
#[test]
fn render_file_previews_the_block_and_writes_nothing() {
    let fx = model_fixture(GRANTS);
    write(&fx.repo.join("ssh/pubkeys/alpha/bot.pub"), BOT_PUB);
    let creds = format!("{CREDENTIALS}public_key = \"ssh/pubkeys/alpha/bot.pub\"\n");
    write(&fx.repo.join("inventory/credentials.toml"), &creds);
    let file = fx.home.join("authorized_keys");
    let other = include_str!("keys/stranger.pub");
    let original = format!("{other}{BOT_PUB}");
    write(&file, &original);
    let path = file.to_str().unwrap().to_string();
    let run = |account: &str| {
        fx.fleet(&[
            "render",
            "--host",
            "alpha",
            "--account",
            account,
            "--file",
            &path,
        ])
    };

    let out = run("ubuntu").ok().to_string();
    let key: Vec<&str> = BOT_PUB.split_whitespace().take(2).collect();
    assert!(
        out.starts_with(&format!(
            "ubuntu@alpha: {}\n@@ line 3: append the managed block @@\n+# BEGIN fleet",
            file.display()
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "\n+{} fleet:bot-key\n+# END fleet\n",
            key.join(" ")
        )),
        "{out}"
    );
    assert!(
        out.contains("note: line 2: bot-key also appears before the managed block"),
        "{out}"
    );
    assert!(
        out.contains("note: 1 other key line(s) outside the block"),
        "{out}"
    );
    assert!(out.ends_with("nothing was written.\n"), "{out}");
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    // Pasting the block in makes it up to date.
    let block: String = out
        .lines()
        .filter_map(|l| l.strip_prefix('+'))
        .map(|l| format!("{l}\n"))
        .collect();
    write(&file, &format!("{other}{block}"));
    let out = run("ubuntu").ok().to_string();
    assert!(
        out.contains("\nno change: the managed block is up to date.\n"),
        "{out}"
    );

    // An account without key grants gets an empty block; an unknown one is refused.
    assert_eq!(
        run("root").fails(),
        "root is not an account of alpha in hosts.toml (ubuntu)\n"
    );
    let hosts = fs::read_to_string(fx.repo.join("inventory/hosts.toml")).unwrap();
    write(
        &fx.repo.join("inventory/hosts.toml"),
        &hosts.replace(
            "accounts = [\"ubuntu\"]",
            "accounts = [\"ubuntu\", \"spare\"]",
        ),
    );
    let out = run("spare").ok().to_string();
    assert!(out.contains("-ssh-ed25519"), "{out}");
    assert!(out.contains("+# END fleet\n"), "{out}");

    // Broken markers are refused, and the flags need each other.
    write(&file, "# BEGIN fleet\n");
    assert!(
        run("ubuntu")
            .fails()
            .contains("`# BEGIN fleet` without `# END fleet`")
    );
    // Windows shares one key file between administrators; a host without
    // `accounts` can't vouch for the account name.
    let other_host = |host: &str| {
        fx.fleet(&[
            "render",
            "--host",
            host,
            "--account",
            "ubuntu",
            "--file",
            &path,
        ])
        .fails()
        .to_string()
    };
    assert!(other_host("beta").contains("beta runs Windows"));
    assert_eq!(
        other_host("gpu"),
        "ubuntu is not an account of gpu in hosts.toml (it lists none)\n"
    );
    let alone = fx.fleet(&["render", "--host", "alpha", "--file", &path]);
    assert_eq!(alone.code, 2, "{alone:?}");
}

#[test]
fn render_tailscale_prints_policy_rules() {
    let fx = model_fixture(GRANTS);
    let out = fx.fleet(&["render", "--tailscale"]).ok().to_string();
    assert!(
        out.contains("    {\"src\": [\"me\"], \"dst\": [\"100.64.0.1\"], \"ip\": [\"tcp:22\"]},\n"),
        "{out}"
    );
    assert!(
        out.contains("    {\"action\": \"accept\", \"src\": [\"me\"], \"dst\": [\"autogroup:self\"], \"users\": [\"ubuntu\"]},\n"),
        "{out}"
    );
    let both = fx.fleet(&["render", "--tailscale", "--host", "alpha"]);
    assert_eq!(both.code, 2, "{both:?}");
}

/// `fleet audit --tailnet` against a fake `tailscale` that reports alpha and one
/// device the inventory lacks.
#[cfg(unix)]
#[test]
fn audit_tailnet_compares_hosts_with_tailscale_status() {
    let fx = Fixture::new();
    let tailscale = fake_tailscale(
        &fx,
        r#"{"Self": {"TailscaleIPs": ["100.64.0.1"], "DNSName": "alpha-ts.t.ts.net.", "OS": "linux", "UserID": 1}, "Peer": {"x": {"TailscaleIPs": ["100.64.0.5"], "DNSName": "stray.t.ts.net.", "OS": "android", "UserID": 1}}, "User": {"1": {"LoginName": "me@github"}}}"#,
    );
    let run = fx.fleet(&["audit", "--tailnet"]);
    assert_eq!(run.code, 1, "{run:?}");
    assert_eq!(
        run.stdout,
        "drift: friend: 100.64.0.9 isn't in the tailnet; remove ts_ip or the host\n\
         drift: unknown device stray (100.64.0.5, me@github, android): record it in hosts.toml\n\
         ok: alpha\n"
    );
    assert!(run.stderr.contains("2 drift finding(s)"), "{run:?}");

    std::fs::remove_file(&tailscale).unwrap();
    let missing = fx.fleet(&["audit", "--tailnet"]);
    assert_eq!(missing.code, 1, "{missing:?}");
    assert!(
        missing
            .stderr
            .contains("is tailscale installed and running?"),
        "{missing:?}"
    );
    assert_eq!(fx.fleet(&["audit", "--tailnet", "--file", "x"]).code, 2);
}

/// An expired Grant, or a key Grant of a retired credential, grants nothing:
/// render leaves it out and audit reports its key as drift.
#[test]
fn expired_grants_and_retired_keys_grant_nothing() {
    let expired = GRANTS.replace(
        "credential = \"bot-key\"\n",
        "credential = \"bot-key\"\ncommand = \"/bin/true\"\nexpires = 2020-01-01\n",
    );
    let expired = expired.replacen(
        "route = \"tailscale-ssh\"\n",
        "route = \"tailscale-ssh\"\nexpires = 2020-01-01\n",
        1,
    );
    let retired = CREDENTIALS.replace(
        "purpose = \"automation\"\n",
        "purpose = \"automation\"\nstatus = \"retired\"\n",
    );
    for (grants, credentials) in [(expired.as_str(), CREDENTIALS), (GRANTS, retired.as_str())] {
        let fx = model_fixture(grants);
        write(&fx.repo.join("ssh/pubkeys/alpha/bot.pub"), BOT_PUB);
        let creds = format!("{credentials}public_key = \"ssh/pubkeys/alpha/bot.pub\"\n");
        write(&fx.repo.join("inventory/credentials.toml"), &creds);

        let rendered = fx.fleet(&["render", "--host", "alpha"]).ok().to_string();
        assert!(!rendered.contains("ssh-ed25519"), "{rendered}");
        assert!(rendered.contains("# No key grants"), "{rendered}");

        let file = fx.home.join("authorized_keys");
        write(&file, BOT_PUB);
        let audit = fx.fleet(&[
            "audit",
            "--host",
            "alpha",
            "--account",
            "ubuntu",
            "--file",
            file.to_str().unwrap(),
        ]);
        assert!(audit.stdout.contains("drift: line 1: bot-key"), "{audit:?}");
        assert_eq!(audit.fails(), "1 drift finding(s)\n");
    }
    let fx = model_fixture(&expired);
    let policy = fx.fleet(&["render", "--tailscale"]).ok().to_string();
    assert!(!policy.contains("\"users\""), "{policy}");
}
