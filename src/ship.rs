//! Remote installation: packages built LOCALLY are shipped over SSH into the
//! remote user's minit store (~/.local/share/minit), and only then linked
//! into the same remote user's ~/.local/bin.
//!
//! Transfer is a SINGLE tar.gz bundle containing every requested package —
//! one SSH connection, one payload file. It is hashed locally, sent with its
//! sha256, and the remote shell verifies the hash BEFORE extracting or
//! linking anything (the established minit rule).
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::process::Command;

use crate::Paths;

/// `minit install --host user@host [--package NAME] [--port N]`
///
/// Bundles every package currently in the local store (or just `--package`)
/// into ONE tar.gz, ships it over a single SSH connection into the remote
/// host's `~/.local/share/minit`, and symlinks its binaries into the remote
/// user's `~/.local/bin`. Nothing is built remotely.
pub fn install_remote(
	paths: &Paths,
	host: &str,
	only: Option<&str>,
	port: Option<&str>,
) -> Result<()> {
	// Collect the packages to send: name/version pairs.
	let mut packages: Vec<(String, String)> = vec![];
	for name in std::fs::read_dir(&paths.store)? {
		let name = name?;
		if !name.metadata()?.is_dir() {
			continue;
		}
		let n = name.file_name().into_string().unwrap_or_default();
		if only.is_some_and(|o| o != n.as_str()) {
			continue;
		}
		for ver in std::fs::read_dir(name.path())? {
			let ver = ver?;
			if !ver.metadata()?.is_dir() {
				continue;
			}
			packages.push((n.clone(), ver.file_name().into_string().unwrap_or_default()));
		}
	}
	anyhow::ensure!(
		!packages.is_empty(),
		"nothing to install — build packages locally first"
	);

	// ONE tar.gz with every package, entries relative to the store root:
	// <name>/<version>/...
	let mut tar = tar::Builder::new(Vec::new());
	for (n, v) in &packages {
		let src = paths.store.join(n).join(v);
		tar.append_dir_all(Path::new(n).join(v), &src)
			.with_context(|| format!("packing {n}/{v}"))?;
	}
	let bundle = tar.into_inner()?;
	let want = hex::encode(Sha256::digest(&bundle));

	let script = remote_script(&packages, &want)?;
	let mut ssh = Command::new("ssh");
	ssh.arg("-o")
		.arg("BatchMode=yes")
		.arg("-o")
		.arg("StrictHostKeyChecking=no");
	if let Some(p) = port {
		ssh.arg("-p").arg(p);
	}
	ssh.arg(host)
		.arg("bash -s")
		.stdin(std::process::Stdio::piped())
		.stdout(std::process::Stdio::piped())
		.stderr(std::process::Stdio::piped());
	let mut child = ssh
		.spawn()
		.context(format!("spawning ssh to {host} (is your key set up?)"))?;
	{
		let stdin = child.stdin.as_mut().context("ssh stdin")?;
		stdin
			.write_all(&script.into_bytes())
			.and_then(|_| stdin.write_all(&bundle))
			.context("writing bundle over ssh")?;
	}
	let out = child.wait_with_output()?;
	if !out.status.success() {
		bail!(
			"remote install failed:\n{}",
			String::from_utf8_lossy(&out.stderr)
		);
	}
	let stdout = String::from_utf8_lossy(&out.stdout);
	// The remote confirms each step; a failed hash check aborts there.
	anyhow::ensure!(
		!stdout.contains("SHA-MISMATCH"),
		"remote sha256 verification failed — install aborted"
	);
	println!(
		"minit: installed {} package(s) on {host} (one tar.gz)",
		packages.len()
	);
	Ok(())
}

/// Shell script run on the remote: receive the bundle on stdin, verify its
/// sha256, only then extract into the store and link every package's bins.
fn remote_script(packages: &[(String, String)], want: &str) -> Result<String> {
	// Link loop is generated from the package list; names/versions are
	// interpolated, so reject anything that could break quoting.
	for (n, v) in packages {
		for s in [n, v] {
			anyhow::ensure!(
				!s.contains('\'') && !s.contains('"') && !s.contains('$'),
				"package name/version with quotes is not shippable: {s}"
			);
		}
	}
	let mut script = String::from(
		r#"set -e
STORE="$HOME/.local/share/minit"
mkdir -p "$STORE"
TMP="$(mktemp "$STORE/XXXXXX.tar.gz")"
cat > "$TMP"
"#,
	);
	script.push_str(&format!(
		"if ! printf '%s  %s\\n' '{want}' \"$TMP\" | sha256sum -c - >/dev/null; then\n"
	));
	script.push_str("	echo SHA-MISMATCH >&2\n	exit 1\nfi\ntar xzf \"$TMP\" -C \"$STORE\"\nrm -f \"$TMP\"\nmkdir -p \"$HOME/.local/bin\"\n");
	for (n, v) in packages {
		script.push_str(&format!(
			"for f in \"$STORE/{n}/{v}\"/bin/*; do\n	[ -x \"$f\" ] && ln -sf \"$f\" \"$HOME/.local/bin/$(basename \"$f\")\"\ndone\necho installed-{n}\n"
		));
	}
	Ok(script)
}
