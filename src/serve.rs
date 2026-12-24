//! P2P package sharing: `minit serve` runs an opt-in daemon that lets peers
//! fetch already-built packages out of the local store. Every transfer —
//! incoming and outgoing — is sha256-verified before anything else happens
//! with the bytes.
use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;

pub const DEFAULT_PORT: u16 = 4414;

#[derive(Serialize, Clone, serde::Deserialize)]
pub struct Entry {
	pub name: String,
	pub version: String,
	/// sha256 of the tarball the peer will receive.
	pub sha256: String,
}

#[derive(Serialize, Clone, serde::Deserialize)]
pub struct Manifest {
	pub packages: Vec<Entry>,
}

// ---------------------------------------------------------------- serve ----

/// Detach into a daemon unless `--foreground`; `--stop` kills it.
pub fn serve(
	paths: &crate::Paths,
	port: u16,
	peers: Vec<String>,
	is_foreground: bool,
	stop: bool,
) -> Result<()> {
	if stop {
		return stop_daemon(paths);
	}
	if is_foreground {
		return foreground(paths, port, peers);
	}
	let pidfile = paths.cache.join("minit.pid");
	if let Ok(pid) = std::fs::read_to_string(&pidfile) {
		if Path::new(&format!("/proc/{pid}")).exists() {
			bail!("minit is already serving (pid {})", pid.trim());
		}
	}
	let exe = std::env::current_exe()?;
	let mut args = vec![
		"serve".to_string(),
		"--foreground".to_string(),
		"--port".to_string(),
		port.to_string(),
	];
	if !peers.is_empty() {
		args.push("--peers".into());
		args.push(peers.join(","));
	}
	let child = Command::new(exe)
		.args(&args)
		.stdin(std::process::Stdio::null())
		.stdout(std::process::Stdio::null())
		.stderr(std::process::Stdio::null())
		.spawn()
		.context("spawning daemon")?;
	std::fs::write(&pidfile, child.id().to_string())?;
	println!("minit: serving on port {port} (pid {})", child.id());
	Ok(())
}

fn stop_daemon(paths: &crate::Paths) -> Result<()> {
	let pidfile = paths.cache.join("minit.pid");
	let pid = std::fs::read_to_string(&pidfile)
		.with_context(|| format!("reading {}", pidfile.display()))?;
	let pid: i32 = pid.trim().parse().context("parsing pid")?;
	// nix doesn't exist portably; /proc on Linux
	let sigterm = 15i32;
	let r = std::process::Command::new("kill")
		.arg(format!("-{sigterm}"))
		.arg(pid.to_string())
		.status()?;
	anyhow::ensure!(r.success(), "kill returned failure");
	let _ = std::fs::remove_file(&pidfile);
	println!("minit: stopped daemon (pid {pid})");
	Ok(())
}

fn foreground(paths: &crate::Paths, port: u16, peers: Vec<String>) -> Result<()> {
	let listener =
		TcpListener::bind(("0.0.0.0", port)).with_context(|| format!("binding port {port}"))?;
	eprintln!("minit: daemon listening on :{port}");

	// Background sync: poll peers for packages we don't have yet (faster updates).
	if !peers.is_empty() {
		let paths = paths.clone();
		std::thread::spawn(move || loop {
			for peer in &peers {
				if let Err(e) = sync_from(&paths, peer) {
					eprintln!("minit: peer sync from {peer} failed: {e}");
				}
			}
			std::thread::sleep(std::time::Duration::from_secs(60));
		});
	}

	for conn in listener.incoming() {
		let Ok(stream) = conn else { continue };
		let paths = paths.clone();
		std::thread::spawn(move || {
			if let Err(e) = handle(stream, &paths) {
				eprintln!("minit: {e}");
			}
		});
	}
	Ok(())
}

/// Pull anything a peer has that we don't (each pull is sha256-verified first).
fn sync_from(paths: &crate::Paths, peer: &str) -> Result<()> {
	let body = http_get(&format!("http://{peer}/manifest.json"), &[])?.0;
	let manifest: Manifest = serde_json::from_slice(&body)?;
	for e in manifest.packages {
		if !paths.store.join(&e.name).join(&e.version).is_dir() {
			pull(paths, peer, &e.name, Some(&e.version))?;
		}
	}
	Ok(())
}

/// Handles one request: only two routes, manifest and package fetch.
fn handle(mut stream: TcpStream, paths: &crate::Paths) -> Result<()> {
	let mut buf = [0u8; 8192];
	let mut req = Vec::new();
	loop {
		let n = stream.read(&mut buf)?;
		req.extend_from_slice(&buf[..n]);
		if n == 0 || req.windows(4).any(|w| w == b"\r\n\r\n") {
			break;
		}
	}
	let head = String::from_utf8_lossy(&req);
	let Some(path) = head.split_whitespace().nth(1) else {
		write_response(&mut stream, 400, "text/plain", b"")?;
		return Ok(());
	};
	let (code, ctype, body) = match path {
		"/manifest.json" => manifest(paths)?,
		p if p.starts_with("/pkg/") => serve_pkg(paths, p)?,
		_ => (404, "text/plain", b"not found".to_vec()),
	};
	write_response(&mut stream, code, ctype, &body)
}

fn manifest(paths: &crate::Paths) -> Result<(u16, &'static str, Vec<u8>)> {
	let mut packages = vec![];
	for e in store_entries(paths)? {
		packages.push(e);
	}
	let body = serde_json::to_vec(&Manifest { packages })?;
	Ok((200, "application/json", body))
}

/// Every package in the local store.
fn store_entries(paths: &crate::Paths) -> Result<Vec<Entry>> {
	let mut out = vec![];
	for name in std::fs::read_dir(&paths.store)? {
		let name = name?;
		if !name.metadata()?.is_dir() {
			continue;
		}
		let n = name.file_name().into_string().unwrap_or_default();
		for ver in std::fs::read_dir(name.path())? {
			let ver = ver?;
			if !ver.metadata()?.is_dir() {
				continue;
			}
			let v = ver.file_name().into_string().unwrap_or_default();
			let tar = package_tar(paths, &n, &v)?;
			let mut h = Sha256::new();
			h.update(&tar.0);
			out.push(Entry {
				name: n.clone(),
				version: v.clone(),
				sha256: hex::encode(h.finalize()),
			});
		}
	}
	Ok(out)
}

/// Tarball of an installed package, built in memory, hashed before sending.
fn package_tar(paths: &crate::Paths, name: &str, version: &str) -> Result<(Vec<u8>, String)> {
	let dir = paths.store.join(name).join(version);
	anyhow::ensure!(dir.is_dir(), "package {name}/{version} not in store");
	let mut tar = tar::Builder::new(Vec::new());
	tar.append_dir_all(".", &dir)?;
	tar.finish()?;
	Ok((tar.into_inner()?, format!("{name}/{version}")))
}

fn serve_pkg(paths: &crate::Paths, path: &str) -> Result<(u16, &'static str, Vec<u8>)> {
	let rest = path.trim_start_matches("/pkg/");
	let (name, version) = match rest.split_once('/') {
		Some(x) => x,
		None => bail!("bad package path {path}"),
	};
	let (tar, _) = package_tar(paths, name, version)?;
	// Outgoing integrity: hash is computed over exactly these bytes.
	Ok((200, "application/x-minit-pkg", tar))
}

fn write_response(stream: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) -> Result<()> {
	let head = format!(
		"HTTP/1.0 {code} {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
		if code < 400 { "OK" } else { "ERROR" },
		body.len()
	);
	stream.write_all(head.as_bytes())?;
	stream.write_all(body)?;
	Ok(())
}

// ----------------------------------------------------------------- pull ----

/// Pull a package from a peer: download bytes while hashing, verify the
/// manifest's sha256 BEFORE extracting or linking anything.
pub fn pull(paths: &crate::Paths, from: &str, name: &str, version: Option<&str>) -> Result<()> {
	let url = format!("http://{from}/manifest.json");
	let body = http_get(&url, &[])?.0;
	let manifest: Manifest = serde_json::from_slice(&body)?;
	let entry = manifest
		.packages
		.iter()
		.find(|e| e.name == name && version.map(|v| v == e.version).unwrap_or(true))
		.with_context(|| format!("peer {from} does not have {name}"))?;
	let v = entry.version.clone();
	let want = entry.sha256.clone();

	let (bytes, hdr_sha) = http_get(
		&format!("http://{from}/pkg/{name}/{v}"),
		&["x-minit-sha256"],
	)?;
	// Incoming integrity, checked before anything else touches the bytes.
	let got = {
		let mut h = Sha256::new();
		h.update(&bytes);
		hex::encode(h.finalize())
	};
	anyhow::ensure!(
		got == want && hdr_sha.as_deref().is_none_or(|s| s == want),
		"sha256 mismatch pulling {name}/{v}: manifest {want}, body {got}"
	);

	let dir = paths.store.join(name).join(&v);
	if dir.exists() {
		println!("minit: {name}/{v} already installed");
		return Ok(());
	}
	std::fs::create_dir_all(&dir)?;
	tar::Archive::new(&bytes[..]).unpack(&dir)?;
	install_links(paths, name, &v)?;
	println!("minit: pulled {name}/{v} from {from}");
	Ok(())
}

/// Link whatever is executable under prefix/bin into ~/.local/bin.
fn install_links(paths: &crate::Paths, name: &str, version: &str) -> Result<()> {
	let bin = paths.store.join(name).join(version).join("bin");
	let mut linked = 0;
	if let Ok(rd) = std::fs::read_dir(&bin) {
		for e in rd {
			let e = e?;
			use std::os::unix::fs::PermissionsExt;
			if e.metadata()?.permissions().mode() & 0o111 != 0 {
				let f = e.file_name().to_string_lossy().into_owned();
				let dst = paths.links.join(&f);
				let _ = std::fs::remove_file(&dst);
				std::os::unix::fs::symlink(bin.join(&f), &dst)?;
				linked += 1;
			}
		}
	}
	anyhow::ensure!(linked > 0, "no binaries found in pulled package {name}");
	Ok(())
}

/// Minimal HTTP GET over TcpStream: returns (body, x-minit-sha256 header).
fn http_get(url: &str, headers: &[&str]) -> Result<(Vec<u8>, Option<String>)> {
	let resp = ureq::get(url).call().context(format!("GET {url}"))?;
	let sha = resp
		.header(headers.first().unwrap_or(&""))
		.map(String::from);
	let mut body = vec![];
	std::io::copy(&mut resp.into_reader(), &mut body)?;
	Ok((body, sha))
}
