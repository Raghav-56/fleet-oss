//! Records the target triple and the GitHub repo, so `self-update` knows which
//! release asset is its own.

fn main() {
    let target = std::env::var("TARGET").expect("cargo sets TARGET for build scripts");
    println!("cargo:rustc-env=FLEET_TARGET={target}");
    let url = std::env::var("CARGO_PKG_REPOSITORY").expect("cargo sets CARGO_PKG_REPOSITORY");
    let repo = url
        .strip_prefix("https://github.com/")
        .expect("`repository` in Cargo.toml must be a https://github.com/ URL");
    println!("cargo:rustc-env=FLEET_REPO={repo}");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
}
