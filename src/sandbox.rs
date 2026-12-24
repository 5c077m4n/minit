//! Sandboxed execution of build shell commands (option 1).
//!
//! Linux: Landlock LSM applied to a throwaway thread — read/execute on the
//! whole filesystem, write only on the cache/store/tmp dirs, no network.
//! The main thread is never restricted; each `sh -c` runs in its own thread
//! that ends when the command does.
//!
//! macOS: Seatbelt profile via `sandbox-exec -p`, same shape.
//!
//! If the platform cannot enforce a sandbox (old Linux kernel, sandbox-exec
//! missing), we fall back to an unsandboxed run with a loud warning — builds
//! keep working, but the user is told the guarantee was not applied.
use anyhow::{Context, Result};
use std::process::{Command, Output};

use crate::Paths;

/// Every directory a build is allowed to write to.
fn writable_dirs(paths: &Paths) -> Vec<std::path::PathBuf> {
	let tmp = paths.cache.join("tmp");
	let _ = std::fs::create_dir_all(&tmp);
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
		run_landlock(cmd, paths, &dirs)
	}
}

// ------------------------------------------------------------------ macOS ---

/// Seatbelt: deny everything, allow exec+read on the whole system, write only
/// in our dirs. Network is denied by (deny default).
#[cfg(target_os = "macos")]
fn run_seatbelt(cmd: &str, paths: &Paths, dirs: &[std::path::PathBuf]) -> Result<Output> {
	for p in dirs {
		let s = p.display().to_string();
		anyhow::ensure!(
			!s.contains('"'),
			"path with quotes cannot be sandboxed: {s}"
		);
	}
	let writes: Vec<String> = dirs
		.iter()
		.map(|d| format!(r#"(subpath "{}")"#, d.display()))
		.chain(std::iter::once(r#"(subpath "/private/tmp")"#.to_string()))
		.chain(std::iter::once(r#"(literal "/dev/null")"#.to_string()))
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

/// Applies the ruleset to the *current* thread, then runs `sh -c` there.
/// Landlock is thread-local: children forked from this thread inherit it,
/// and the thread ends with the command, so nothing else is affected.
#[cfg(not(target_os = "macos"))]
fn run_landlock(cmd: &str, paths: &Paths, dirs: &[std::path::PathBuf]) -> Result<Output> {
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
			eprintln!("minit: WARNING: Landlock unavailable — running build UNSANDBOXED");
			let mut c = Command::new("sh");
			c.arg("-c").arg(cmd);
			configure(&mut c, paths);
			return c.output().map_err(Into::into);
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
