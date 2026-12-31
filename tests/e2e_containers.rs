//! End-to-end tests that run **inside a testcontainers OCI instance**.
//!
//! These verify the whole product the way a user would see it, on a clean
//! guest filesystem: package build from source, sha256 verification, machine
//! settings, git pull, bin linking, and the p2p serve/pull transfer with an
//! out-of-band PSK.
//!
//! They are skipped (not failed) whenever no Docker-API daemon is reachable,
//! so `cargo test` stays green on hosts without containers (e.g. the dev Pi).
//!
//! Runtime cost: the first run pulls `debian:trixie` and installs gcc/make —
//! a few minutes on slow machines. The binary under test is the repo's own
//! release build (`target/release/minit`), bind-mounted into the container.

#![cfg(target_os = "linux")]

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::result::Result as StdResult;
use std::thread;
use std::time::{Duration, Instant};

use testcontainers::runners::SyncRunner;
use testcontainers::{
	core::{ExecCommand, Mount},
	Container, GenericImage, ImageExt,
};

const IMAGE: &str = "debian:trixie";
const PSK: &str = "e2e-container-psk";
const PORT: u16 = 14414;

/// The repo root, from the test's own location.
fn repo_root() -> PathBuf {
	let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
	manifest.to_path_buf()
}

/// The release binary under test; built by the e2e helper before the run.
fn minit_bin() -> PathBuf {
	let bin = repo_root().join("target/release/minit");
	assert!(
		bin.exists(),
		"missing {bin:?} — build with `cargo build --release` first"
	);
	bin
}

fn docker_daemon_available() -> bool {
	// `docker info` alone can lie behind wrappers; require an actual daemon
	// endpoint: a local socket or an explicit DOCKER_HOST.
	let socket_ok = Path::new("/var/run/docker.sock").exists();
	let host_set = env::var("DOCKER_HOST").is_ok_and(|h| !h.is_empty());
	if !socket_ok && !host_set {
		return false;
	}
	let mut cmd = Command::new("docker");
	cmd.arg("info").arg("--format").arg("ok");
	if host_set {
		cmd.env("DOCKER_HOST", env::var("DOCKER_HOST").unwrap());
	}
	let out = cmd
		.output()
		.expect("docker CLI must be installed to run e2e tests");
	out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "ok"
}

fn wait_container_exec(
	container: &Container<GenericImage>,
	cmd: &[&str],
	timeout: Duration,
) -> StdResult<(), String> {
	let deadline = Instant::now() + timeout;
	loop {
		let exec = container
			.exec(ExecCommand::new(cmd.to_vec()))
			.map_err(|e| format!("exec {cmd:?}: {e}"))?;
		match exec.exit_code() {
			Ok(Some(0)) => return Ok(()),
			Ok(Some(code)) => return Err(format!("exec {cmd:?} exited with {code}")),
			Ok(None) => {} // still running — poll again
			Err(e) => return Err(format!("exec {cmd:?} exit code: {e}")),
		}
		if Instant::now() > deadline {
			return Err(format!("exec {cmd:?} timed out after {timeout:?}"));
		}
		thread::sleep(Duration::from_millis(300));
	}
}

/// One full e2e pass inside the container. Skips silently without a daemon.
#[test]
fn e2e_inside_container() {
	if !docker_daemon_available() {
		eprintln!("e2e_inside_container: SKIPPED — no Docker-API daemon reachable");
		return;
	}

	let root = repo_root();
	let target = root.join("target");
	minit_bin(); // assert the release binary exists before starting anything

	let request = GenericImage::new("debian", IMAGE.rsplit_once(':').unwrap().1)
		.with_entrypoint("sleep")
		.with_cmd(vec!["infinity"])
		// real paths are bind-mounted so build_dir/prefix stay valid
		.with_mount(Mount::bind_mount(root.display().to_string(), "/work"))
		.with_mount(Mount::bind_mount(
			target.display().to_string(),
			"/work/target",
		));
	// No --network restriction here (the build needs to fetch sources), and
	// no published ports: serve/pull happen inside the guest.
	let container = SyncRunner::start(request).expect("starting e2e container");

	// 0. toolchain for the from-source build (real e2e: gcc, make)
	wait_container_exec(
		&container,
		&[
			"bash",
			"-c",
			"apt-get update -qq && apt-get install -y --no-install-recommends gcc libc6-dev make curl >/dev/null 2>&1 || apt-get update -qq && apt-get install -y --no-install-recommends gcc libc6-dev make curl",
		],
		Duration::from_secs(15 * 60),
	)
	.expect("installing build tools");

	// 1. full package build from source + APIs, per the e2e config
	wait_container_exec(
		&container,
		&[
			"bash",
			"-c",
			"export HOME=/home/e2e && mkdir -p $HOME && \
			 /work/target/release/minit build --allow-shell /work/examples/e2e-container.lua && \
			 test -x $HOME/.local/bin/hello && \
			 $HOME/.local/bin/hello && \
			 grep -q '\"e2e\"' $HOME/.local/share/minit/machine.json",
		],
		Duration::from_secs(20 * 60),
	)
	.expect("minit build inside container");

	// 2. p2p transfer: serve the freshly built package, pull it back
	wait_container_exec(
		&container,
		&[
			"bash",
			"-c",
			&format!(
				"export HOME=/home/e2e && \
			 /work/target/release/minit serve --port {PORT} --psk {PSK} --foreground & \
			 SERVER=$!; sleep 3; \
			 rm -rf $HOME/.local/share/minit/hello; \
			 /work/target/release/minit pull hello --from 127.0.0.1:{PORT} --psk {PSK} && \
			 test -x $HOME/.local/bin/hello && \
			 kill $SERVER"
			),
		],
		Duration::from_secs(120),
	)
	.expect("serve/pull inside container");

	// sanity: the container really is isolated from the host store
	let out = container
		.exec(ExecCommand::new([
			"bash",
			"-c",
			"grep -q '\"e2e\"' /home/e2e/.local/share/minit/machine.json",
		]))
		.expect("final check exec");
	let code = out.exit_code().expect("final check exit code");
	assert_eq!(code, Some(0), "machine.json survived the transfer");
}
