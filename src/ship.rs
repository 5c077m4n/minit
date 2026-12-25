//! Remote installation: packages built LOCALLY are shipped over SSH into the
//! remote user's minit store (~/.local/share/minit), and only then linked
//! into the same remote user's ~/.local/bin.
//!
//! Transfer is integrity-checked end to end: the tar.gz is hashed locally,
//! sent with its sha256, and the remote shell verifies the hash BEFORE
//! extracting or linking anything (the established minit rule).
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::Command;

use crate::serve;
use crate::Paths;

/// `minit install --host user@host [--package NAME]`
///
/// Ships every package currently in the local store (or just `--package`)
/// to the remote host's `~/.local/share/minit` and symlinks its binaries
/// into the remote user's `~/.local/bin`. Nothing is built remotely.
pub fn install_remote(
	paths: &Paths,
	host: &str,
	only: Option<&str>,
	port: Option<&str>,
) -> Result<()> {
	let mut shipped = 0;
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
			let v = ver.file_name().into_string().unwrap_or_default();
			ship_one(paths, host, port, &n, &v)?;
			shipped += 1;
		}
	}
	anyhow::ensure!(
		shipped > 0,
		"nothing to install — build packages locally first"
	);
	println!("minit: installed {shipped} package(s) on {host}");
	Ok(())
}

fn ship_one(
	paths: &Paths,
	host: &str,
	port: Option<&str>,
	name: &str,
	version: &str,
) -> Result<()> {
	println!("minit: shipping {name}/{version} to {host}");
	let (tar, _) = serve::package_tar(paths, name, version)?;
	let want = hex::encode(Sha256::digest(&tar));

	let script = remote_script(name, version, &want);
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
			.and_then(|_| stdin.write_all(&tar))
			.context("writing package payload over ssh")?;
	}
	let out = child.wait_with_output()?;
	if !out.status.success() {
		bail!(
			"remote install of {name}/{version} failed:\n{}",
			String::from_utf8_lossy(&out.stderr)
		);
	}
	let stdout = String::from_utf8_lossy(&out.stdout);
	// The remote confirms each step; a failed hash check aborts there.
	anyhow::ensure!(
		!stdout.contains("SHA-MISMATCH"),
		"remote sha256 verification failed for {name}/{version} — install aborted"
	);
	println!("minit: installed {name}/{version} on {host}");
	Ok(())
}

/// Shell script run on the remote: receive payload on stdin, verify sha256,
/// only then extract into the store and link the bins.
fn remote_script(name: &str, version: &str, want: &str) -> String {
	format!(
		r#"set -e
STORE="$HOME/.local/share/minit"
DEST="$STORE/{name}/{version}"
mkdir -p "$STORE"
TMP="$(mktemp "$STORE/XXXXXX.tar.gz")"
cat > "$TMP"
if ! printf '%s  %s\n' '{want}' "$TMP" | sha256sum -c - >/dev/null; then
	echo SHA-MISMATCH >&2
	exit 1
fi
mkdir -p "$DEST"
tar xzf "$TMP" -C "$DEST"
rm -f "$TMP"
mkdir -p "$HOME/.local/bin"
for f in "$DEST"/bin/*; do
	[ -x "$f" ] && ln -sf "$f" "$HOME/.local/bin/$(basename "$f")"
done
echo installed-{name}
"#
	)
}
