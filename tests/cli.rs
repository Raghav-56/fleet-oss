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

const SETUP_HOST: &str = r#"
[hosts.alpha]
os = "linux"
ssh_alias = "al"
accounts = ["ubuntu"]
setup = { account = "ubuntu", profile = "trial", overlay = "alphaDev" }
[hosts.unmanaged]
os = "linux"
"#;

fn setup_pins(commit: &str) -> String {
    format!("[loadout]\nurl = 'https://example.invalid/loadout'\ncommit = '{commit}'\n")
}

#[test]
fn check_validates_setup_while_hosts_without_it_stay_optional() {
    let fx = Fixture::with_inventory(SETUP_HOST);
    fx.git_init();
    let check = || fx.fleet_git(&fx.repo, &["check"]);
    assert!(check().fails().contains("inventory/setup.toml"));
    let path = fx.repo.join("inventory/setup.toml");
    let sha = "a".repeat(40);
    let valid = setup_pins(&sha);
    for (bad, message) in [
        (setup_pins(&"g".repeat(40)), "40 hex"),
        (setup_pins("abc"), "40 hex"),
        (format!("{valid}typo = true"), "unknown field"),
        (
            format!("{valid}[trial]\nhost='unknown'\ncommit='{sha}'"),
            "unknown trial host",
        ),
        (
            format!("{valid}[trial]\nhost='alpha'\ncommit='short'"),
            "40 hex",
        ),
        (
            format!("{valid}[trial]\nhost='alpha'\ncommit='{sha}'\nextra=1"),
            "unknown field",
        ),
        (valid.replace("https:", "ssh:"), "HTTPS"),
    ] {
        write(&path, &bad);
        let result = check();
        assert!(result.fails().contains(message), "{result:?}");
    }
    write(&path, &valid);
    check().ok();
    for (bad, message) in [
        (
            SETUP_HOST.replace("account = \"ubuntu\"", "account = \"other\""),
            "setup account",
        ),
        (SETUP_HOST.replace("trial", "../trial"), "profile"),
        (SETUP_HOST.replace("alphaDev", "a\\\\b"), "overlay"),
        (
            SETUP_HOST.replace("overlay =", "typo = 1, overlay ="),
            "unknown field",
        ),
    ] {
        write(&fx.repo.join("inventory/hosts.toml"), &bad);
        let result = check();
        assert!(result.fails().contains(message), "{result:?}");
    }
}

#[test]
fn setup_rejects_bulk_trials_unmanaged_hosts_and_ambiguous_targets_before_transport() {
    let fx = Fixture::with_inventory(SETUP_HOST);
    let sha = "a".repeat(40);
    write(
        &fx.repo.join("inventory/setup.toml"),
        &format!("{}[trial]\nhost='alpha'\ncommit='{sha}'", setup_pins(&sha)),
    );
    for mode in ["plan", "apply", "status"] {
        let run = fx.fleet(&["setup", mode, "--all"]);
        assert_eq!(run.code, 2);
        assert!(run.stderr.contains("trial pin blocks --all"), "{run:?}");
        assert_eq!(fx.fleet(&["setup", mode, "--all", "alpha"]).code, 2);
        assert_eq!(fx.fleet(&["setup", mode]).code, 2);
    }
    assert!(
        fx.fleet(&["setup", "status", "unmanaged"])
            .stderr
            .contains("has no setup")
    );
    assert_eq!(fx.fleet(&["setup", "status", "--record", "--all"]).code, 2);
}

#[cfg(unix)]
mod setup {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;

    fn script(fx: &Fixture, name: &str, body: &str) {
        let path = fx.empty_path.join(name);
        write(&path, &format!("#!/bin/sh\nset -eu\n{body}\n"));
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Only fixture executables are on PATH. Git reads the pins from local repositories,
    // and the fake SSH launches the actual Host verb with no checkout or --root.
    fn fixture(locked: bool) -> Fixture {
        let fx = Fixture::with_inventory(SETUP_HOST);
        let components = fx.home.join("components");
        let loadout = fx.home.join("loadout");
        write(
            &components.join("starship/mise.starship.toml"),
            "[bootstrap.packages]\n'apt:foo'='latest'\n[bootstrap.settings.git]\npull.ff='only'\n",
        );
        write(
            &components.join("starship/sub/file with spaces"),
            "reviewed",
        );
        write(&components.join("other/mise.other.toml"), "");
        write(&components.join("starship/bin/tool"), "#!/bin/sh\n");
        fs::set_permissions(
            components.join("starship/bin/tool"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        git(&components, &["init", "-q"]);
        commit_all(&components, "components");
        let pin = git(&components, &["rev-parse", "HEAD"]);
        write(
            &components.join("starship/sub/file with spaces"),
            "unreviewed",
        );
        commit_all(&components, "later changes");

        write(
            &loadout.join("loadout.toml"),
            &format!(
                r#"[mise]
version = "2026.12.10"
[repos.dotfiles]
url = "https://example.invalid/components"
commit = "{}"
[components]
starship = "dotfiles"
other = "dotfiles"
"#,
                pin.trim()
            ),
        );
        write(
            &loadout.join("miserc.toml"),
            "[env_sets]\ntrial=['starship']\nfull=['other']\n",
        );
        write(
            &loadout.join("hosts/alphaDev/mise.host-alphaDev.toml"),
            "# empty",
        );
        write(&loadout.join("hosts/alphaDev/host.bash"), "overlay");
        write(&loadout.join("hosts/other/secret"), "unselected");
        write(
            &loadout.join("locks/trial-windows-x64/mise.starship.lock"),
            "wrong platform",
        );
        if locked {
            write(
                &loadout.join("locks/trial-linux-x64/mise.host-alphaDev.lock"),
                "overlay lock",
            );
            write(
                &loadout.join("locks/trial-linux-x64/mise.other.lock"),
                "ignored",
            );
            write(
                &loadout.join("locks/trial-linux-x64/mise.starship.lock"),
                "locked",
            );
        }
        git(&loadout, &["init", "-q"]);
        commit_all(&loadout, "trial");
        pin_loadout(&fx);
        let git_path = Command::new("/bin/sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap();
        let git_path = std::str::from_utf8(&git_path.stdout).unwrap().trim();
        script(
            &fx,
            "git",
            &format!(
                r#"
[ "$GIT_ALLOW_PROTOCOL" = https ]
export GIT_ALLOW_PROTOCOL=file
exec "{git_path}" -c "url.file://$HOME/.insteadOf=https://example.invalid/" "$@"
"#
            ),
        );
        fs::create_dir_all(fx.home.join(".local/bin")).unwrap();
        symlink(
            env!("CARGO_BIN_EXE_fleet"),
            fx.home.join(".local/bin/fleet"),
        )
        .unwrap();
        script(
            &fx,
            "ssh",
            r#"
echo "$*" >> "$HOME/ssh.log"
[ "$1 $2 $3 $4 $5 $6 $7 $8" = "-T -oBatchMode=yes -oForwardAgent=no -oIdentitiesOnly=yes -l ubuntu -- al" ]
cd "$HOME"
case "$9" in
  *host-platform) echo linux-x64 ;;
  *host-run*) exec /bin/sh -c "$9" ;;
  *) exit 255 ;;
esac
"#,
        );
        script(
            &fx,
            "mise",
            r#"
[ "$PWD" = "$MISE_CONFIG_DIR" ]
[ "$PWD" = "$MISE_CEILING_PATHS" ]
[ -z "${MISE_ENV-}" ]
echo "$*" >> "$HOME/mise.log"
case "$*" in
  --version) echo "${VERSION-2026.12.10} linux-x64" ;;
  'config --json')
    printf '[{"path":"%s/conf.d/starship/mise.starship.toml"},{"path":"%s/conf.d/host-alphaDev/mise.host-alphaDev.toml"}%s]\n' "$PWD" "$PWD" "${EXTRA-}" ;;
  'bootstrap --dry-run')
    case "${TAMPER-}" in
      link) /bin/ln -s "$HOME" "$PWD/bad" ;;
      file) echo 'changed' > "$PWD/miserc.toml" ;;
    esac ;;
  'install'|'install --locked') exit "${INSTALL_EXIT-0}" ;;
  'dot apply --yes')
    [ "${DOT_EXIT-0}" = 0 ] || exit "$DOT_EXIT"
    # mise rewrites its own locks; anything else in the config dir is not its to add.
    case "${TOUCH-}" in
      lock) echo rewritten > "$PWD/mise.starship.lock"; echo new > "$PWD/mise.host-alphaDev.lock" ;;
      stray) echo state > "$PWD/.mise-state" ;;
    esac
    # Like symlink-each: a link outside the mise directory into the live tree.
    if [ -n "${LINK-}" ]; then
        /bin/mkdir -p "$HOME/.config/shell"
        /bin/ln -sfn "$PWD/conf.d/starship/sub/file with spaces" "$HOME/.config/shell/each"
    fi ;;
  'lock --global --check --platform '*|'bootstrap packages apply'|'bootstrap repos apply'|'bootstrap settings apply git'|'bootstrap status --missing') ;;
  'bootstrap status --missing --json') echo "${BOOTSTRAP-{\}}" ; exit "${MISSING-0}" ;;
  'bootstrap settings status --missing --json')
    if [ -n "${SETTINGS-}" ]; then
        echo "$SETTINGS"
        exit 1
    fi
    echo '[{"plugin":"git","key":"pull.ff","state":"set","current":"only","value":"only"}]' ;;
  'ls --json') echo '{"node":[{"version":"22.1.0","install_path":"/tools/node","installed":true,"unused":"private"}]}' ;;
  *) echo "unexpected: $*" >&2; exit 3 ;;
esac
"#,
        );
        fx
    }

    fn pin_loadout(fx: &Fixture) {
        let sha = git(&fx.home.join("loadout"), &["rev-parse", "HEAD"]);
        write(
            &fx.repo.join("inventory/setup.toml"),
            &setup_pins(sha.trim()),
        );
    }

    fn run(fx: &Fixture, args: &[&str], vars: &[(&str, &str)]) -> Run {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fleet"));
        fx.isolate(&mut cmd, true);
        cmd.current_dir(&fx.repo)
            .arg("setup")
            .args(args)
            .env_remove("XDG_CACHE_HOME")
            .env("MISE_ENV", "poison");
        for (k, v) in vars {
            cmd.env(k, v);
        }
        Run::from(cmd.output().unwrap())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bootstrap_previews_then_fails_closed_on_bad_assets_and_existing_files() {
        let fx = fixture(false);
        let bin = fx.home.join(".local/bin");
        fs::remove_file(bin.join("fleet")).unwrap();
        script(
            &fx,
            "ssh",
            r#"
case "$9" in
  "id -un && uname -sm") printf '%s\n' "${ACCOUNT-ubuntu}"; /bin/uname -sm ;;
  *) export PATH="$PATH:/usr/bin:/bin"; exec /bin/sh -c "$9" ;;
esac"#,
        );
        script(
            &fx,
            "curl",
            r#"
while [ "$1" != -o ]; do shift; done
echo corrupt > "$2"
"#,
        );
        let path = fx.home.join("test-binary");
        write(
            &path,
            "#!/bin/sh\necho linux-$(case $(uname -m) in aarch64) echo arm64;; *) echo x64;; esac)\n",
        );
        let args = [
            "bootstrap",
            "al",
            "--host-binary",
            path.to_str().unwrap(),
            "--apply",
        ];
        let preview = run(&fx, &args[..4], &[]);
        assert!(preview.ok().contains("fleet: missing"));
        assert!(!bin.join("fleet").exists());
        let wrong = run(&fx, &args, &[("ACCOUNT", "other")]);
        assert_eq!(wrong.code, 2);
        assert!(wrong.stderr.contains("unexpected remote account"));
        let bad = run(&fx, &args, &[]);
        assert_eq!(bad.code, 2);
        assert!(bad.stderr.contains("mise checksum mismatch"), "{bad:?}");
        assert_eq!(fs::read_dir(&bin).unwrap().count(), 0);
        write(&bin.join("fleet"), "user-owned");
        let conflict = run(&fx, &args, &[]);
        assert_eq!(conflict.code, 2);
        assert!(conflict.stderr.contains("left untouched"));
        assert_eq!(fs::read_to_string(bin.join("fleet")).unwrap(), "user-owned");
        symlink(&path, bin.join("mise")).unwrap();
        fs::remove_file(bin.join("fleet")).unwrap();
        assert!(run(&fx, &args, &[]).stderr.contains("refusing linked"));
    }

    #[test]
    fn concurrent_plans_share_the_source_cache() {
        let fx = fixture(false);
        let children: Vec<_> = (0..6)
            .map(|_| {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_fleet"));
                fx.isolate(&mut cmd, true);
                cmd.current_dir(&fx.repo)
                    .args(["setup", "plan", "alpha"])
                    .env_remove("XDG_CACHE_HOME")
                    .env("MISE_ENV", "poison")
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for child in children {
            Run::from(child.wait_with_output().unwrap()).ok();
        }
    }

    #[test]
    fn nested_module_lock_is_deployed_beside_the_module_and_at_the_mise_root() {
        let fx = fixture(false);
        let loadout = fx.home.join("loadout");
        let locks = loadout.join("locks/trial-linux-x64");
        write(&locks.join("starship/mise.starship.lock"), "pinned");
        commit_all(&loadout, "module locks");
        pin_loadout(&fx);
        run(&fx, &["apply", "alpha", "--yes"], &[]).ok();
        let live = fx.home.join(".config/mise");
        for path in ["mise.starship.lock", "conf.d/starship/mise.starship.lock"] {
            assert_eq!(fs::read_to_string(live.join(path)).unwrap(), "pinned");
        }
        run(&fx, &["status", "alpha"], &[]).ok();
        write(&live.join("conf.d/starship/mise.starship.lock"), "changed");
        assert_eq!(run(&fx, &["status", "alpha"], &[]).code, 1);
        write(&locks.join("mise.starship.lock"), "other");
        commit_all(&loadout, "conflicting lock");
        pin_loadout(&fx);
        assert!(
            run(&fx, &["plan", "alpha"], &[])
                .stderr
                .contains("duplicate lock")
        );
        write(&locks.join("abc/mise.xyz.lock"), "wrong module");
        commit_all(&loadout, "bad path");
        pin_loadout(&fx);
        assert!(
            run(&fx, &["plan", "alpha"], &[])
                .stderr
                .contains("unexpected lock path")
        );
    }

    #[test]
    fn pinned_tree_apply_order_and_recovery() {
        let fx = fixture(true);
        let live = fx.home.join(".config/mise");
        write(&live.join("old"), "initial");
        run(&fx, &["plan", "--all"], &[]).ok();
        assert!(live.join("old").exists());
        assert!(run(&fx, &["apply", "alpha"], &[]).stderr.contains("--yes"));
        fs::remove_file(fx.home.join("mise.log")).unwrap();
        let args = &["apply", "--yes", "alpha"];
        run(&fx, args, &[]).ok();
        assert_eq!(
            fs::read_to_string(fx.home.join("mise.log")).unwrap(),
            format!(
                "--version\nconfig --json\nlock --global --check --platform {}\nbootstrap --dry-run\nbootstrap packages apply\ninstall --locked\n--version\nconfig --json\nbootstrap repos apply\ndot apply --yes\nbootstrap settings apply git\nbootstrap status --missing\n",
                fx.fleet(&["setup", "host-platform"]).ok().trim()
            )
        );
        assert_eq!(
            fs::read_to_string(live.join("mise.starship.lock")).unwrap(),
            "locked"
        );
        assert_eq!(
            fs::read_to_string(live.join("conf.d/starship/sub/file with spaces")).unwrap(),
            "reviewed"
        );
        assert_eq!(
            fs::read_to_string(live.join("conf.d/host-alphaDev/host.bash")).unwrap(),
            "overlay"
        );
        assert_eq!(live.join("conf.d").read_dir().unwrap().count(), 2);
        let parse = |name| {
            toml::from_str::<toml::Table>(&fs::read_to_string(live.join(name)).unwrap()).unwrap()
        };
        assert_eq!(
            parse("miserc.toml")["env_sets"].as_table().unwrap().len(),
            1
        );
        assert_eq!(
            parse("miserc.toml")["env_sets"]["trial"][0].as_str(),
            Some("starship")
        );
        assert_eq!(
            parse("miserc.local.toml")["env"].as_array().unwrap(),
            &["trial".into(), "host-alphaDev".into()] as &[toml::Value]
        );
        assert_eq!(
            fs::read_to_string(live.join("mise.host-alphaDev.lock")).unwrap(),
            "overlay lock"
        );
        assert!(!live.join("mise.lock").exists());
        assert!(!live.join("old").exists());
        assert!(
            fx.home.join(".config").read_dir().unwrap().any(|e| e
                .unwrap()
                .path()
                .join("old")
                .is_file())
        );
        assert!(!fx.home.join(".config/fleet-setup.unfinished").exists());
        let record = fx.home.join(".config/fleet-setup.json");
        let before = fs::read(&record).unwrap();
        assert!(run(&fx, args, &[]).ok().contains("No drift"));
        assert_eq!(fs::read(record).unwrap(), before);
        write(&live.join("old"), "keep");
        // A failure before the swap changes nothing and leaves no marker.
        assert_eq!(run(&fx, args, &[("INSTALL_EXIT", "4")]).code, 2);
        assert_eq!(fs::read_to_string(live.join("old")).unwrap(), "keep");
        assert!(!fx.home.join(".config/fleet-setup.unfinished").exists());
        assert_eq!(names(&fx.home.join(".config"), ".fleet-").len(), 0);
        run(&fx, args, &[]).ok();
    }

    fn names(dir: &std::path::Path, prefix: &str) -> Vec<std::path::PathBuf> {
        let mut found: Vec<_> = dir
            .read_dir()
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with(prefix))
            .collect();
        found.sort();
        found
    }

    const MARKER: &str = ".config/fleet-setup.unfinished";

    #[test]
    fn mise_failure_after_the_swap_restores_the_old_tree() {
        let fx = fixture(false);
        let args = &["apply", "--yes", "alpha"];
        let config = fx.home.join(".config");
        let live = config.join("mise");
        write(&live.join("old"), "initial");
        write(&live.join("deep/er/file"), "nested");
        fs::set_permissions(live.join("deep"), fs::Permissions::from_mode(0o700)).unwrap();
        let failed = run(&fx, args, &[("DOT_EXIT", "1")]);
        assert_eq!(failed.code, 2, "{failed:?}");
        assert!(failed.stderr.contains("rolled back"), "{failed:?}");
        assert_eq!(fs::read_to_string(live.join("old")).unwrap(), "initial");
        assert_eq!(
            fs::read_to_string(live.join("deep/er/file")).unwrap(),
            "nested"
        );
        assert_eq!(
            live.join("deep").metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(!fx.home.join(MARKER).exists());
        assert!(!config.join("fleet-setup.json").exists());
        let kept = names(&config, "mise.failed-");
        assert_eq!(kept.len(), 1);
        assert!(kept[0].join("conf.d/starship").is_dir());
        assert!(names(&config, "mise.backup-").is_empty());
        // The next apply works and keeps the old tree as the backup.
        run(&fx, args, &[]).ok();
        let backups = names(&config, "mise.backup-");
        assert_eq!(backups.len(), 1);
        assert_eq!(
            fs::read_to_string(backups[0].join("old")).unwrap(),
            "initial"
        );
    }

    #[test]
    fn mise_failure_after_the_swap_without_a_previous_tree_leaves_no_live_tree() {
        let fx = fixture(false);
        let failed = run(&fx, &["apply", "--yes", "alpha"], &[("DOT_EXIT", "1")]);
        assert_eq!(failed.code, 2, "{failed:?}");
        let config = fx.home.join(".config");
        assert!(!config.join("mise").exists());
        assert!(!fx.home.join(MARKER).exists());
        assert_eq!(names(&config, "mise.failed-").len(), 1);
    }

    #[test]
    fn a_symlinked_live_dir_is_refused_before_any_marker_or_change() {
        let fx = fixture(false);
        let config = fx.home.join(".config");
        let target = fx.home.join("dotfiles-mise");
        write(&target.join("mine"), "kept");
        fs::create_dir_all(&config).unwrap();
        symlink(&target, config.join("mise")).unwrap();
        for args in [&["plan", "alpha"][..], &["apply", "--yes", "alpha"][..]] {
            let result = run(&fx, args, &[]);
            assert_eq!(result.code, 2, "{result:?}");
            assert!(result.stderr.contains("is a link"), "{result:?}");
        }
        assert!(!fx.home.join(MARKER).exists());
        assert_eq!(fs::read_link(config.join("mise")).unwrap(), target);
        assert_eq!(fs::read_to_string(target.join("mine")).unwrap(), "kept");
        assert!(!fx.home.join("mise.log").exists());
        assert!(names(&config, ".fleet-").is_empty());
        assert!(names(&config, "mise").len() == 1);
    }

    #[test]
    fn an_unfinished_marker_blocks_plan_and_apply_before_any_work() {
        let fx = fixture(false);
        write(
            &fx.home.join(MARKER),
            "release profile\nold tree /somewhere\n",
        );
        for args in [&["plan", "alpha"][..], &["apply", "--yes", "alpha"][..]] {
            let result = run(&fx, args, &[]);
            assert_eq!(result.code, 2, "{result:?}");
            assert!(result.stderr.contains("unfinished apply"), "{result:?}");
            assert!(result.stderr.contains("/somewhere"), "{result:?}");
        }
        // Without --yes the controller plans first, so the prompt is never reached.
        let asked = run(&fx, &["apply", "alpha"], &[]);
        assert_ne!(asked.code, 0);
        assert!(!fx.home.join("mise.log").exists());
        assert!(!fx.home.join(".config/mise").exists());
        assert_eq!(run(&fx, &["status", "alpha"], &[]).code, 1);
    }

    #[test]
    fn exec_bits_are_applied_and_a_chmod_is_drift() {
        let fx = fixture(false);
        run(&fx, &["apply", "--yes", "alpha"], &[]).ok();
        let tool = fx.home.join(".config/mise/conf.d/starship/bin/tool");
        let plain = fx
            .home
            .join(".config/mise/conf.d/starship/sub/file with spaces");
        let mode = |p: &std::path::Path| p.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&tool), 0o755);
        run(&fx, &["status", "alpha"], &[]).ok();
        for (path, wrong) in [(&tool, 0o644), (&plain, 0o755)] {
            let right = mode(path);
            fs::set_permissions(path, fs::Permissions::from_mode(wrong)).unwrap();
            assert_eq!(run(&fx, &["status", "alpha"], &[]).code, 1);
            fs::set_permissions(path, fs::Permissions::from_mode(right)).unwrap();
        }
        run(&fx, &["status", "alpha"], &[]).ok();
    }

    #[test]
    fn locks_that_mise_rewrites_are_tolerated_but_stray_files_are_not() {
        let fx = fixture(true);
        let args = &["apply", "--yes", "alpha"];
        let config = fx.home.join(".config");
        run(&fx, args, &[("TOUCH", "lock")]).ok();
        assert_eq!(
            fs::read_to_string(config.join("mise/mise.starship.lock"))
                .unwrap()
                .trim(),
            "rewritten"
        );
        // Rewritten locks are not drift.
        run(&fx, &["status", "alpha"], &[]).ok();
        // A stray file is: the apply rolls back and the old tree returns.
        write(&config.join("mise/old"), "keep");
        let stray = run(&fx, args, &[("TOUCH", "stray")]);
        assert_eq!(stray.code, 2, "{stray:?}");
        assert!(stray.stderr.contains("unexpected file"), "{stray:?}");
        assert_eq!(fs::read_to_string(config.join("mise/old")).unwrap(), "keep");
        assert!(!fx.home.join(MARKER).exists());
        // A missing lock the bundle lists is drift.
        fs::remove_file(config.join("mise/mise.starship.lock")).unwrap();
        assert_eq!(run(&fx, &["status", "alpha"], &[]).code, 1);
    }

    #[test]
    fn only_the_newest_three_backups_are_kept() {
        let fx = fixture(false);
        let config = fx.home.join(".config");
        let args = &["apply", "--yes", "alpha"];
        write(
            &config.join("mise.backup-legacyA1/file"),
            "from an old version",
        );
        for n in 0..5 {
            write(&config.join("mise/extra"), &n.to_string());
            run(&fx, args, &[]).ok();
            // Names carry seconds, so make each backup distinct.
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }
        let backups = names(&config, "mise.backup-2");
        assert_eq!(backups.len(), 3, "{backups:?}");
        let newest = fs::read_to_string(backups[2].join("extra")).unwrap();
        assert_eq!(newest, "4");
        assert!(config.join("mise.backup-legacyA1/file").exists());
    }

    #[test]
    fn windows_reserved_names_and_trailing_dots_are_rejected_in_staged_paths() {
        for bad in [
            "CON.txt",
            "aux",
            "Nul.toml",
            "com1",
            "dir/LPT9.log",
            "trail.",
        ] {
            let fx = fixture(false);
            let loadout = fx.home.join("loadout");
            write(&loadout.join("hosts/alphaDev").join(bad), "x");
            commit_all(&loadout, "bad name");
            pin_loadout(&fx);
            let result = run(&fx, &["plan", "alpha"], &[]);
            assert_eq!(result.code, 2, "{bad}: {result:?}");
            assert!(
                result.stderr.contains("unsafe module path"),
                "{bad}: {result:?}"
            );
        }
    }

    #[test]
    fn links_into_the_config_survive_a_swap_and_backup() {
        let fx = fixture(false);
        let args = &["apply", "--yes", "alpha"];
        let link = fx.home.join(".config/shell/each");
        run(&fx, args, &[("LINK", "1")]).ok();
        assert_eq!(fs::read_to_string(&link).unwrap(), "reviewed");
        // A modified deployment forces a second swap onto the same path.
        write(&fx.home.join(".config/mise/extra"), "local");
        run(&fx, args, &[("LINK", "1")]).ok();
        assert_eq!(fs::read_to_string(&link).unwrap(), "reviewed");
        assert_eq!(
            fs::read_link(&link).unwrap(),
            fx.home
                .join(".config/mise/conf.d/starship/sub/file with spaces")
        );
        let backup = fx
            .home
            .join(".config")
            .read_dir()
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.join("extra").is_file())
            .expect("backup keeps the modified tree");
        // Restoring a backup by rename keeps the link working.
        let live = fx.home.join(".config/mise");
        fs::remove_dir_all(&live).unwrap();
        fs::rename(backup, &live).unwrap();
        assert_eq!(fs::read_to_string(&link).unwrap(), "reviewed");
    }

    #[test]
    fn status_checks_drift_errors_and_records_only_safe_fields_on_change() {
        let fx = fixture(false);
        let args = &["status", "--record", "al"];
        let book = fx.repo.join("docs/machines/alpha.md");
        write(&book, "# Alpha\n");
        assert_eq!(run(&fx, args, &[]).code, 1);
        run(&fx, &["apply", "alpha", "--yes"], &[]).ok();
        assert!(
            fs::read_to_string(fx.home.join("mise.log"))
                .unwrap()
                .contains("\ninstall\n")
        );
        run(&fx, args, &[]).ok();
        let text = fs::read_to_string(&book).unwrap();
        assert!(text.starts_with("# Alpha\n"));
        assert!(text.contains("22.1.0") && text.contains("/tools/node"));
        assert!(!text.contains("private"));
        assert_eq!(text.matches("<!-- fleet-setup:begin -->").count(), 1);
        let stamp = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000000);
        fs::File::options()
            .write(true)
            .open(&book)
            .unwrap()
            .set_modified(stamp)
            .unwrap();
        run(&fx, args, &[]).ok();
        assert_eq!(book.metadata().unwrap().modified().unwrap(), stamp);
        assert_eq!(
            run(
                &fx,
                args,
                &[
                    ("MISSING", "1"),
                    ("BOOTSTRAP", r#"{"files":[{"state":"missing"}]}"#)
                ]
            )
            .code,
            1
        );
        assert_eq!(
            run(
                &fx,
                args,
                &[(
                    "SETTINGS",
                    r#"[{"state":"differs","value":"do not record"}]"#
                )]
            )
            .code,
            1
        );
        assert!(!fs::read_to_string(&book).unwrap().contains("do not record"));
        assert_eq!(
            run(&fx, args, &[("MISSING", "1"), ("BOOTSTRAP", "invalid")]).code,
            2
        );
        assert_eq!(run(&fx, args, &[("MISSING", "2")]).code, 2);
        assert_eq!(run(&fx, args, &[("VERSION", "2026.12.100")]).code, 2);
        write(&fx.home.join(".config/mise/unexpected"), "tampered");
        assert_eq!(run(&fx, args, &[]).code, 1);
        write(&book, "<!-- fleet-setup:begin -->\nmanual notes");
        assert_eq!(run(&fx, args, &[]).code, 2);
        assert!(fs::read_to_string(&book).unwrap().ends_with("manual notes"));
    }

    #[test]
    fn refuses_extra_configs_links_tree_changes_and_nested_profiles() {
        let fx = fixture(false);
        for (var, value) in [
            ("EXTRA", r#",{"path":"/unexpected.toml"}"#),
            ("TAMPER", "link"),
            ("TAMPER", "file"),
        ] {
            let result = run(&fx, &["apply", "--yes", "alpha"], &[(var, value)]);
            assert_eq!(result.code, 2, "{result:?}");
            assert!(!fx.home.join(".config/mise").exists());
        }
        let loadout = fx.home.join("loadout");
        write(
            &loadout.join("miserc.toml"),
            "[env_sets]\ntrial=['full']\nfull=['starship']",
        );
        commit_all(&loadout, "nested");
        pin_loadout(&fx);
        let result = run(&fx, &["plan", "alpha"], &[]);
        assert!(result.stderr.contains("one level"), "{result:?}");
    }

    #[test]
    fn trial_overrides_the_pin_for_one_host_and_all_stops_at_first_failure() {
        let fx = fixture(false);
        let pin = git(&fx.home.join("loadout"), &["rev-parse", "HEAD"]);
        let path = fx.repo.join("inventory/setup.toml");
        write(
            &path,
            &format!(
                "{}[trial]\nhost='alpha'\ncommit='{}'",
                setup_pins(&"0".repeat(40)),
                pin.trim()
            ),
        );
        run(&fx, &["plan", "alpha"], &[]).ok();
        pin_loadout(&fx);
        write(
            &fx.repo.join("inventory/hosts.toml"),
            &format!(
                "{SETUP_HOST}\n[hosts.second]\nos='linux'\nssh_alias='second'\naccounts=['ubuntu']\nsetup={{account='ubuntu',profile='trial',overlay='alphaDev'}}"
            ),
        );
        let failed = run(&fx, &["apply", "--all", "--yes"], &[("INSTALL_EXIT", "1")]);
        assert_eq!(failed.code, 2);
        assert!(
            !fs::read_to_string(fx.home.join("ssh.log"))
                .unwrap()
                .contains("second")
        );
    }

    #[test]
    fn windows_command_uses_the_real_powershell_path_and_fixed_verbs() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let fx = fixture(false);
        write(
            &fx.repo.join("inventory/hosts.toml"),
            &SETUP_HOST.replace("linux", "windows"),
        );
        script(
            &fx,
            "ssh",
            r#"
printf '%s\n' "$9" >> "$HOME/commands"
if [ ! -e "$HOME/probed" ]; then
    : > "$HOME/probed"
    echo windows-x64
else
    /bin/cat > "$HOME/bundle"
fi
"#,
        );
        run(&fx, &["plan", "alpha"], &[]).ok();
        let commands = fs::read_to_string(fx.home.join("commands")).unwrap();
        assert_eq!(commands.lines().count(), 2);
        for (command, verb) in commands
            .lines()
            .zip(["host-platform", "host-run --mode plan"])
        {
            let encoded = command
                .strip_prefix("powershell.exe -NoProfile -NonInteractive -EncodedCommand ")
                .unwrap();
            let bytes = STANDARD.decode(encoded).unwrap();
            let script = String::from_utf16(
                &bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|b| u16::from_le_bytes(*b))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            assert!(
                script.starts_with("$ProgressPreference='SilentlyContinue';"),
                "{script}"
            );
            assert!(
                script.contains(&format!(
                    r#""$env:USERPROFILE\.local\bin\fleet.exe" setup {verb}; exit $LASTEXITCODE"#
                )),
                "{script}"
            );
            assert!(!script.contains("alphaDev"));
        }
        let bundle: serde_json::Value =
            serde_json::from_slice(&fs::read(fx.home.join("bundle")).unwrap()).unwrap();
        assert_eq!(
            bundle["files"]["mise.starship.lock"],
            STANDARD.encode("wrong platform")
        );
    }

    #[test]
    fn loadout_rejects_unknown_fields_and_git_links() {
        let fx = fixture(false);
        let loadout = fx.home.join("loadout");
        let manifest = loadout.join("loadout.toml");
        let original = fs::read_to_string(&manifest).unwrap();
        write(&manifest, &format!("typo=true\n{original}"));
        commit_all(&loadout, "unknown key");
        pin_loadout(&fx);
        assert!(
            run(&fx, &["plan", "alpha"], &[])
                .stderr
                .contains("unknown field")
        );
        write(&manifest, &original);
        symlink("../other", loadout.join("hosts/alphaDev/escape")).unwrap();
        commit_all(&loadout, "unsafe link");
        pin_loadout(&fx);
        assert!(
            run(&fx, &["plan", "alpha"], &[])
                .stderr
                .contains("refusing link")
        );
        assert!(!fx.home.join("ssh.log").exists());
    }
}

#[test]
fn check_scopes_route_ports_to_each_host_and_names_both_claimants() {
    let hosts = r#"
[hosts.one]
ts_name = "one"
ssh_port = 22
[hosts.one.routes]
connect = true
ssh = true
lan = 3773
tailscale-https = 443
reserved = { example-site = 8446 }
[hosts.two]
ts_name = "two"
ssh_port = 22
[hosts.two.routes]
connect = true
ssh = true
lan = 3773
tailscale-https = 443
"#;
    let fx = Fixture::with_inventory(hosts);
    fx.git_init();
    fx.fleet_git(&fx.repo, &["check"]).ok();
    for (port, reason) in [
        (8446, "example-site"),
        (3773, "T3 LAN"),
        (22, "SSH"),
        (0, "nonzero"),
    ] {
        write(
            &fx.repo.join("inventory/hosts.toml"),
            &hosts.replacen("= 443", &format!("= {port}"), 1),
        );
        let result = fx.fleet_git(&fx.repo, &["check"]);
        let error = result.fails();
        assert!(
            error.contains("one:") && error.contains(reason) && error.contains("T3 HTTPS"),
            "{error}"
        );
    }
}

#[test]
fn check_limits_public_routes_to_one_label_in_the_declared_zone() {
    for (host, valid) in [
        ("dev.example.org", true),
        ("dev.other.org", false),
        ("dev.badexample.org", false),
        ("dev.sub.example.org", false),
        ("-dev.example.org", false),
        ("dev.example.org/path", false),
    ] {
        let fx = Fixture::with_inventory(&format!(
            r#"
[hosts.box]
ts_name="box"
[hosts.box.routes]
connect=true
ssh=false
lan=3773
tailscale-https=443
public-zone="example.org"
public="{host}"
"#
        ));
        fx.git_init();
        let result = fx.fleet_git(&fx.repo, &["check"]);
        if valid {
            result.ok();
        } else {
            assert!(result.fails().contains("invalid public T3 hostname"));
        }
    }
}
