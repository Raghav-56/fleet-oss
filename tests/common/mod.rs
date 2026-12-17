//! Fixtures for the end-to-end tests: a throwaway fleet repo and a throwaway HOME,
//! so nothing here can touch the real `~/.ssh`.

#![allow(dead_code)] // Each test binary uses a different subset.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub const INVENTORY: &str = r#"# test inventory
[hosts.alpha]
owner = "me"
os = "linux"
ts_name = "alpha-ts"
ts_ip = "100.64.0.1"
ssh_alias = "al"
ssh_user = "ubuntu"
ssh_port = 22
roles = ["vps", "24x7"]
workload = "heavy"
runbook = "alpha.md"
ssh_fragments = ["one", "two"]
notes = "first host"

[hosts.beta]
owner = "me"
os = "windows"
public_ip = "198.51.100.7"
ssh_alias = "beta"
roles = ["laptop"]
workload = "light"

[hosts.gpu]
owner = "lab"
os = "linux"
lan_ip = "10.0.0.9"
ssh_alias = "G"
roles = ["gpu", "unmanaged"]

[hosts.friend]
owner = "someone-else"
os = "macos"
ts_ip = "100.64.0.9"
roles = ["shared"]
"#;

pub const FRAGMENT_ONE: &str = "Host one\n    HostName 100.64.0.1\n";
pub const FRAGMENT_TWO: &str = "Host two\n    HostName 198.51.100.7\n";

pub struct Fixture {
    _dir: tempfile::TempDir,
    pub repo: PathBuf,
    pub home: PathBuf,
    /// Directory used as PATH: empty, so `tailscale` is not found, unless a
    /// test puts a fake there with [`fake_tailscale`].
    pub empty_path: PathBuf,
}

impl Fixture {
    /// A repo (not a git repo) with [`INVENTORY`] and two fragments.
    pub fn new() -> Self {
        Self::with_inventory(INVENTORY)
    }

    pub fn with_inventory(inventory: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = canonical(dir.path());
        let repo = base.join("repo");
        let home = base.join("home");
        let empty_path = base.join("empty-path");
        for d in [&repo, &home, &empty_path] {
            fs::create_dir_all(d).unwrap();
        }
        write(&repo.join("inventory/hosts.toml"), inventory);
        write(&repo.join("ssh/config.d/one.sshconfig"), FRAGMENT_ONE);
        write(&repo.join("ssh/config.d/two.sshconfig"), FRAGMENT_TWO);
        Fixture {
            _dir: dir,
            repo,
            home,
            empty_path,
        }
    }

    /// Make `repo` a git repository with one commit.
    pub fn git_init(&self) {
        git(&self.repo, &["init", "-q", "-b", "main"]);
        commit_all(&self.repo, "initial");
    }

    pub fn deployed(&self, fragment: &str) -> PathBuf {
        self.home
            .join(".ssh")
            .join("config.d")
            .join(format!("{fragment}.sshconfig"))
    }

    /// The Rust binary with this fixture's HOME and an empty PATH.
    pub fn fleet(&self, args: &[&str]) -> Run {
        self.fleet_in(&self.repo, args)
    }

    pub fn fleet_in(&self, root: &Path, args: &[&str]) -> Run {
        self.run_fleet(root, args, true)
    }

    /// Like [`Fixture::fleet_in`], but with the real PATH so `git` is found.
    pub fn fleet_git(&self, root: &Path, args: &[&str]) -> Run {
        self.run_fleet(root, args, false)
    }

    fn run_fleet(&self, root: &Path, args: &[&str], empty_path: bool) -> Run {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fleet"));
        cmd.arg("--root").arg(root).args(args);
        self.isolate(&mut cmd, empty_path);
        Run::from(cmd.output().unwrap())
    }

    /// HOME/USERPROFILE point at the fixture. `empty_path` puts PATH on the
    /// fixture's own directory, so the real tailscale is never found; it is
    /// false where the command has to find `git`.
    pub fn isolate(&self, cmd: &mut Command, empty_path: bool) {
        cmd.env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env_remove("FLEET_ROOT")
            // Never walk up from a fixture into a real repo.
            .env("GIT_CEILING_DIRECTORIES", self.repo.parent().unwrap());
        git_env(cmd);
        if empty_path {
            cmd.env("PATH", &self.empty_path);
        }
    }
}

/// Put a fake `tailscale` on the fixture's PATH that prints `status` for
/// `tailscale status --json` (with a warning on stderr) and fails for
/// anything else. Returns its path.
/// Each run, whatever its arguments, leaves `tailscale.ran` beside it, which
/// proves the fake was found. `status` sits in single quotes, so it must not
/// contain `'`.
#[cfg(unix)]
pub fn fake_tailscale(fx: &Fixture, status: &str) -> PathBuf {
    fake_tailscale_exiting(fx, status, 0)
}

/// [`fake_tailscale`] that exits with `code` after printing `status`. It
/// also writes a warning to stderr, as the real one can.
#[cfg(unix)]
pub fn fake_tailscale_exiting(fx: &Fixture, status: &str, code: u8) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let tailscale = fx.empty_path.join("tailscale");
    write(
        &tailscale,
        &format!(
            "#!/bin/sh\n: > \"$0.ran\"\n[ \"$*\" = \"status --json\" ] || exit 1\necho 'fake tailscale: warning' >&2\nprintf '%s\\n' '{status}'\nexit {code}\n"
        ),
    );
    fs::set_permissions(&tailscale, fs::Permissions::from_mode(0o755)).unwrap();
    tailscale
}

#[derive(Debug)]
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl From<Output> for Run {
    fn from(out: Output) -> Self {
        Run {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
            stderr: String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n"),
        }
    }
}

impl Run {
    #[track_caller]
    pub fn ok(&self) -> &str {
        assert_eq!(self.code, 0, "expected success: {self:#?}");
        &self.stdout
    }

    #[track_caller]
    pub fn fails(&self) -> &str {
        assert_eq!(self.code, 1, "expected exit 1: {self:#?}");
        &self.stderr
    }
}

/// Canonical, so paths compare equal, but without the `\\?\` prefix Windows
/// adds, which git doesn't print.
fn canonical(path: &Path) -> PathBuf {
    let path = path.canonicalize().unwrap();
    match path.to_str().and_then(|p| p.strip_prefix(r"\\?\")) {
        Some(plain) => PathBuf::from(plain),
        None => path,
    }
}

pub fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// Keep git off the real repo and the user's config, even when the tests run
/// from a git hook (which exports GIT_DIR and GIT_INDEX_FILE).
fn git_env(cmd: &mut Command) {
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
    ] {
        cmd.env_remove(var);
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null)
        .env("GIT_TERMINAL_PROMPT", "0");
}

/// `fleet status` output with `open <n>ms` reduced to `open`. A closed port on
/// localhost can show as `timeout` on Windows, where refusals arrive after SYN
/// retries, so that counts as `refused`.
pub fn normalize_status(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut words: Vec<&str> = line.split(' ').collect();
        let n = words.len();
        if n >= 2
            && words[n - 2] == "open"
            && words[n - 1]
                .strip_suffix("ms")
                .is_some_and(|ms| !ms.is_empty() && ms.bytes().all(|b| b.is_ascii_digit()))
        {
            words.pop();
        } else if words[n - 1] == "timeout" {
            words[n - 1] = "refused";
        }
        out.push(words.join(" "));
    }
    out.join("\n")
}

#[track_caller]
pub fn git(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    git_env(&mut cmd);
    let out = cmd
        .args([
            "-c",
            "user.name=fleet-test",
            "-c",
            "user.email=fleet-test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn commit_all(dir: &Path, message: &str) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", message]);
}

/// A bare `origin` with the fixture repo pushed to it, and a fresh clone of it.
/// Returns (origin, clone).
pub fn origin_and_clone(fx: &Fixture, name: &str) -> (PathBuf, PathBuf) {
    let base = fx.repo.parent().unwrap();
    let origin = base.join(format!("{name}-origin.git"));
    if !origin.exists() {
        git(
            base,
            &[
                "init",
                "-q",
                "--bare",
                "-b",
                "main",
                origin.to_str().unwrap(),
            ],
        );
        git(&fx.repo, &["push", "-q", origin.to_str().unwrap(), "main"]);
    }
    let clone = base.join(format!("{name}-clone"));
    git(
        base,
        &[
            "clone",
            "-q",
            origin.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    (origin, clone)
}

/// Push a change to `origin` from a scratch clone.
pub fn push_change(origin: &Path, file: &str, content: &str) {
    let scratch = tempfile::tempdir().unwrap();
    let work = scratch.path().join("w");
    git(
        scratch.path(),
        &[
            "clone",
            "-q",
            origin.to_str().unwrap(),
            work.to_str().unwrap(),
        ],
    );
    write(&work.join(file), content);
    commit_all(&work, "change");
    git(&work, &["push", "-q", "origin", "main"]);
}
