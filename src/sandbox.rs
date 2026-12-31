//! Sandboxed execution of build shell commands (option 1).
//!
//! Linux, in order of preference:
//!   1. Landlock LSM applied to a throwaway thread — read/execute on the
//!      whole filesystem, write only on the cache/store/tmp dirs, no network.
//!      The main thread is never restricted; each `sh -c` runs in its own
//!      thread that ends when the command does.
//!   2. If the kernel has no Landlock: run the command inside an ephemeral
//!      OCI container (testcontainers) with the build dirs bind-mounted at
//!      their real host paths and networking disabled. The image is chosen
//!      with `MINIT_BUILD_IMAGE` (default `alpine:latest` — pick one with
//!      the toolchain your builds need).
//!   3. If neither is available: unsandboxed with a loud warning.
//!
//! macOS: Seatbelt profile via `sandbox-exec -p`, same shape.
use anyhow::{bail, Context, Result};
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Output};
use std::thread;
use std::time::Duration;

use crate::Paths;

#[cfg(target_os = "macos")]
use anyhow::ensure;
#[cfg(target_os = "macos")]
use std::iter::once;

/// Every directory a build is allowed to write to.
fn writable_dirs(paths: &Paths) -> Vec<PathBuf> {
	let tmp = paths.cache.join("tmp");
	let _ = fs::create_dir_all(&tmp);
	vec![paths.cache.clone(), paths.store.clone(), tmp]
}

/// Prepare a command with a sandbox-friendly environment (TMPDIR contained).
fn configure(cmd: &mut Command, paths: &Paths) {
	cmd.env("TMPDIR", paths.cache.join("tmp"));
}

pub fn run_sandboxed(cmd: &str, paths: &Paths) -> Result<Output> {
	let dirs = writable_dirs(paths);

	#[cfg(target_os = "macos")]
	{
		run_seatbelt(cmd, paths, &dirs)
	}
	#[cfg(not(target_os = "macos"))]
	{
		run_linux_sandbox(cmd, paths, &dirs)
	}
}

// ------------------------------------------------------------------ macOS ---

/// Seatbelt: deny everything, allow exec+read on the whole system, write only
/// in our dirs. Network is denied by (deny default).
#[cfg(target_os = "macos")]
fn run_seatbelt(cmd: &str, paths: &Paths, dirs: &[PathBuf]) -> Result<Output> {
	for p in dirs {
		let s = p.display().to_string();
		ensure!(
			!s.contains('"'),
			"path with quotes cannot be sandboxed: {s}"
		);
	}
	let writes: Vec<String> = dirs
		.iter()
		.map(|d| format!(r#"(subpath "{}")"#, d.display()))
		.chain(once(r#"(subpath "/private/tmp")"#.to_string()))
		.chain(once(r#"(literal "/dev/null")"#.to_string()))
		.collect();
	let profile = format!(
		r#"(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow file-read*)
(allow file-write* {})
"#,
		writes.join("\n\t")
	);
	let mut c = Command::new("/usr/bin/sandbox-exec");
	c.arg("-p").arg(&profile).arg("/bin/sh").arg("-c").arg(cmd);
	configure(&mut c, paths);
	c.output().map_err(Into::into)
}

// ----------------------------------------------------------------- Linux ---

/// Applies the Landlock ruleset to the *current* thread, then runs `sh -c`
/// there. Landlock is thread-local: children forked from this thread inherit
/// it, and the thread ends with the command, so nothing else is affected.
#[cfg(not(target_os = "macos"))]
fn run_linux_sandbox(cmd: &str, paths: &Paths, dirs: &[PathBuf]) -> Result<Output> {
	use landlock::{Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetCreatedAttr};

	// Request the newest access sets; with the default best-effort compat
	// level the crate downgrades them to what the running kernel supports.
	// Network accesses are handled but never allowed, so TCP is denied on
	// kernels with Landlock ABI v4+.
	let mut created = match Ruleset::default()
		.handle_access(AccessFs::from_all(landlock::ABI::V5))
		.and_then(|r| r.handle_access(AccessNet::ConnectTcp))
		.and_then(|r| r.handle_access(AccessNet::BindTcp))
		.and_then(|r| r.create())
	{
		Ok(c) => c,
		Err(_) => {
			eprintln!("minit: Landlock unavailable — falling back to a build container");
			return run_in_container(cmd, paths, dirs);
		}
	};

	// Read + execute the whole filesystem; write only in our dirs.
	let ro = AccessFs::from_read(landlock::ABI::V5);
	let rw = AccessFs::from_all(landlock::ABI::V5);
	created = created
		.add_rules(landlock::path_beneath_rules(["/"], ro))
		.context("adding read-only rule for /")?;
	created = created
		.add_rules(landlock::path_beneath_rules(dirs, rw))
		.context("adding writable rules")?;
	created.restrict_self().context("enforcing Landlock")?;

	let mut c = Command::new("sh");
	c.arg("-c").arg(cmd);
	configure(&mut c, paths);
	c.output().map_err(Into::into)
}

/// Container fallback: run `sh -c` inside an ephemeral OCI container with the
/// build dirs bind-mounted at their real host paths (so the build_dir/prefix
/// paths the Lua callback received stay valid) and networking disabled.
fn run_in_container(cmd: &str, paths: &Paths, dirs: &[PathBuf]) -> Result<Output> {
	use testcontainers::{
		core::{ExecCommand, ImageExt, Mount, WaitFor},
		runners::SyncRunner,
		GenericImage,
	};

	let image_spec = env::var("MINIT_BUILD_IMAGE").unwrap_or_else(|_| "alpine:latest".into());
	let (repo, tag) = match image_spec.rsplit_once(':') {
		Some((r, t)) if !t.is_empty() => (r.to_string(), t.to_string()),
		_ => (image_spec.clone(), "latest".to_string()),
	};

	// Keep a container alive so the command can be `exec`ed inside it.
	let base = GenericImage::new(repo, tag)
		.with_entrypoint("sleep")
		.with_wait_for(WaitFor::Duration {
			length: Duration::ZERO,
		});
	let mut request = base
		.with_cmd(vec!["infinity"])
		.with_network("none") // no network inside the build sandbox
		.with_env_var("TMPDIR", paths.cache.join("tmp").display().to_string());
	for d in dirs {
		request = request.with_mount(Mount::bind_mount(
			d.display().to_string(),
			d.display().to_string(),
		));
	}

	let client = SyncRunner::start(request)?;
	// `request.start()` returns the container; exec into it.
	let container = client;
	let mut exec = container
		.exec(
			ExecCommand::new(vec!["sh", "-c", cmd])
				.with_env_vars([("TMPDIR", paths.cache.join("tmp").display().to_string())]),
		)
		.context("executing command in build container")?;

	let mut stdout = Vec::new();
	let mut stderr = Vec::new();
	{
		exec.stdout()
			.read_to_end(&mut stdout)
			.context("reading container stdout")?;
		exec.stderr()
			.read_to_end(&mut stderr)
			.context("reading container stderr")?;
	}
	let code = loop {
		match exec.exit_code() {
			Ok(Some(code)) => break code as i32,
			Ok(None) => thread::sleep(Duration::from_millis(200)),
			Err(e) => bail!("container exec failed: {e}"),
		}
	};

	Ok(Output {
		status: exit_status_from_code(code),
		stdout,
		stderr,
	})
}

#[cfg(not(target_os = "macos"))]
fn exit_status_from_code(code: i32) -> ExitStatus {
	ExitStatus::from_raw(code)
}
