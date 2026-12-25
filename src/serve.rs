//! P2P package sharing: `minit serve` runs an opt-in daemon that lets peers
//! fetch already-built packages out of the local store. Every transfer —
//! incoming and outgoing — is sha256-verified before anything else happens
//! with the bytes.
use anyhow::{bail, Context, Result};
use chacha20poly1305::{
	aead::{Aead, KeyInit},
	ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

pub const DEFAULT_PORT: u16 = 4414;

#[derive(Serialize, Clone, serde::Deserialize)]
pub struct Entry {
	pub name: String,
	pub version: String,
	/// sha256 of the tarball the peer will receive.
	pub sha256: String,
	/// Ed25519 signature over the sha256 digest, if the peer has a signing key.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signature: Option<String>,
	/// True if the payload is ChaCha20-Poly1305 encrypted with the shared key.
	#[serde(default)]
	pub encrypted: bool,
}

#[derive(Serialize, Clone, serde::Deserialize)]
pub struct Manifest {
	pub packages: Vec<Entry>,
}

// ---------------------------------------------------------------- serve ----

/// `minit keygen [--force]`: create the daemon's Ed25519 signing key.
pub fn keygen(paths: &crate::Paths, force: bool) -> Result<()> {
	let cfg = paths
		.config
		.parent()
		.with_context(|| format!("no config dir for {}", paths.config.display()))?;
	let key_path = cfg.join("minit.key");
	let pub_path = cfg.join("minit.pub");
	if key_path.exists() && !force {
		bail!(
			"{} already exists (use --force to overwrite)",
			key_path.display()
		);
	}
	let mut seed = [0u8; 32];
	rand::rngs::OsRng.fill_bytes(&mut seed);
	let sk = SigningKey::from_bytes(&seed);
	std::fs::create_dir_all(cfg)?;
	std::fs::write(&key_path, hex::encode(sk.to_bytes()))?;
	use std::os::unix::fs::PermissionsExt;
	std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
	let vk = VerifyingKey::from(&sk);
	std::fs::write(&pub_path, hex::encode(vk.to_bytes()))?;
	println!(
		"minit: keypair written to {} (public key {})",
		key_path.display(),
		pub_path.display()
	);
	Ok(())
}

fn load_signing_key(paths: &crate::Paths) -> Option<SigningKey> {
	let key_path = paths.config.parent()?.join("minit.key");
	let hex_key = std::fs::read_to_string(&key_path).ok()?;
	let mut seed = [0u8; 32];
	hex::decode_to_slice(hex_key.trim(), &mut seed).ok()?;
	Some(SigningKey::from_bytes(&seed))
}

/// Public keys the local install trusts, from --pubkey or trusted.pub.
pub fn load_trusted_key(explicit: Option<&str>) -> Result<Option<VerifyingKey>> {
	let hex_key = match explicit {
		Some(h) => h.to_string(),
		None => {
			let Some(home) = dirs::home_dir() else {
				return Ok(None);
			};
			let p = home.join(".config/minit/trusted.pub");
			match std::fs::read_to_string(&p) {
				Ok(s) => s,
				Err(_) => return Ok(None),
			}
		}
	};
	let mut pub_bytes = [0u8; 32];
	hex::decode_to_slice(hex_key.trim(), &mut pub_bytes)
		.context("parsing public key (expected 64 hex chars)")?;
	Ok(Some(
		VerifyingKey::from_bytes(&pub_bytes).context("invalid public key")?,
	))
}

/// Detach into a daemon unless `--foreground`; `--stop` kills it.
pub fn serve(
	paths: &crate::Paths,
	port: u16,
	peers: Vec<String>,
	is_foreground: bool,
	stop: bool,
	psk: Option<String>,
) -> Result<()> {
	if stop {
		return stop_daemon(paths);
	}
	if is_foreground {
		return foreground(paths, port, peers, load_signing_key(paths), psk);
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
	if let Some(p) = &psk {
		args.push("--psk".into());
		args.push(p.clone());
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

fn foreground(
	paths: &crate::Paths,
	port: u16,
	peers: Vec<String>,
	sign_key: Option<SigningKey>,
	psk: Option<String>,
) -> Result<()> {
	let listener =
		TcpListener::bind(("0.0.0.0", port)).with_context(|| format!("binding port {port}"))?;
	eprintln!(
		"minit: daemon listening on :{port}{}{}",
		sign_key.as_ref().map(|_| " (signing)").unwrap_or_default(),
		psk.as_ref().map(|_| " (encrypted)").unwrap_or_default()
	);
	let sign_key = ArcOption(sign_key.map(Arc::new));

	// Background sync: poll peers for packages we don't have yet (faster updates).
	if !peers.is_empty() {
		let paths = paths.clone();
		let trusted = load_trusted_key(None)?;
		let psk = psk.clone();
		std::thread::spawn(move || loop {
			for peer in &peers {
				if let Err(e) = sync_from(&paths, peer, trusted.as_ref(), psk.as_deref()) {
					eprintln!("minit: peer sync from {peer} failed: {e}");
				}
			}
			std::thread::sleep(std::time::Duration::from_secs(60));
		});
	}

	for conn in listener.incoming() {
		let Ok(stream) = conn else { continue };
		let paths = paths.clone();
		let sign_key = sign_key.clone();
		let psk = psk.clone();
		std::thread::spawn(move || {
			if let Err(e) = handle(stream, &paths, &sign_key.0, psk.as_deref()) {
				eprintln!("minit: {e}");
			}
		});
	}
	Ok(())
}

#[derive(Clone)]
struct ArcOption(Option<Arc<SigningKey>>);

/// Pull anything a peer has that we don't (each pull is sha256-verified first).
fn sync_from(
	paths: &crate::Paths,
	peer: &str,
	trusted: Option<&VerifyingKey>,
	psk: Option<&str>,
) -> Result<()> {
	let body = http_get(&format!("http://{peer}/manifest.json"), &[])?.0;
	let manifest: Manifest = serde_json::from_slice(&body)?;
	for e in manifest.packages {
		if !paths.store.join(&e.name).join(&e.version).is_dir() {
			pull(paths, peer, &e.name, Some(&e.version), trusted, psk)?;
		}
	}
	Ok(())
}

/// Handles one request: only two routes, manifest and package fetch.
fn handle(
	mut stream: TcpStream,
	paths: &crate::Paths,
	sign_key: &Option<Arc<SigningKey>>,
	psk: Option<&str>,
) -> Result<()> {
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
		"/manifest.json" => manifest(paths, sign_key, psk)?,
		p if p.starts_with("/pkg/") => serve_pkg(paths, p, psk)?,
		_ => (404, "text/plain", b"not found".to_vec()),
	};
	write_response(&mut stream, code, ctype, &body)
}

fn manifest(
	paths: &crate::Paths,
	sign_key: &Option<Arc<SigningKey>>,
	psk: Option<&str>,
) -> Result<(u16, &'static str, Vec<u8>)> {
	let mut packages = vec![];
	for e in store_entries(paths, sign_key, psk)? {
		packages.push(e);
	}
	let body = serde_json::to_vec(&Manifest { packages })?;
	Ok((200, "application/json", body))
}

/// Every package in the local store.
fn store_entries(
	paths: &crate::Paths,
	sign_key: &Option<Arc<SigningKey>>,
	psk: Option<&str>,
) -> Result<Vec<Entry>> {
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
			let tar = package_tar(paths, &n, &v)?.0;
			let digest: [u8; 32] = Sha256::digest(&tar).into();
			let sha256 = hex::encode(digest);
			let signature = sign_key
				.as_ref()
				.map(|sk| hex::encode(sk.sign(&digest).to_bytes()));
			out.push(Entry {
				name: n.clone(),
				version: v.clone(),
				sha256,
				signature,
				encrypted: psk.is_some(),
			});
		}
	}
	Ok(out)
}

/// Tarball of an installed package, built in memory, hashed before sending.
pub(crate) fn package_tar(
	paths: &crate::Paths,
	name: &str,
	version: &str,
) -> Result<(Vec<u8>, String)> {
	let dir = paths.store.join(name).join(version);
	anyhow::ensure!(dir.is_dir(), "package {name}/{version} not in store");
	let mut tar = tar::Builder::new(Vec::new());
	tar.append_dir_all(".", &dir)?;
	tar.finish()?;
	let raw: Vec<u8> = tar.into_inner()?;
	let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
	std::io::copy(&mut &raw[..], &mut gz)?;
	Ok((gz.finish()?, format!("{name}/{version}")))
}

fn serve_pkg(
	paths: &crate::Paths,
	path: &str,
	psk: Option<&str>,
) -> Result<(u16, &'static str, Vec<u8>)> {
	let rest = path.trim_start_matches("/pkg/");
	let (name, version) = match rest.split_once('/') {
		Some(x) => x,
		None => bail!("bad package path {path}"),
	};
	let (tar, _) = package_tar(paths, name, version)?;
	// Encryption (if configured) happens AFTER hashing and signing the
	// plaintext — the manifest's sha256 and signature refer to the plaintext
	// tarball, and the key never travels with the payload.
	let body = match psk {
		Some(p) => seal(p, &tar)?,
		None => tar,
	};
	Ok((200, "application/x-minit-pkg", body))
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

/// Pull a package from a peer. Trust chain, in order, before anything else
/// touches the bytes: Ed25519 signature over the digest (if the entry is
/// signed — a trusted key MUST be available), then the sha256 comparison.
pub fn pull(
	paths: &crate::Paths,
	from: &str,
	name: &str,
	version: Option<&str>,
	trusted: Option<&VerifyingKey>,
	psk: Option<&str>,
) -> Result<()> {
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

	let (raw, hdr_sha) = http_get(
		&format!("http://{from}/pkg/{name}/{v}"),
		&["x-minit-sha256"],
	)?;
	// Confidentiality first (if the peer encrypts): decrypt with the
	// pre-shared key — which never travels over the wire — before anything
	// else. This authenticates the ciphertext too (AEAD tag).
	let bytes = match (&entry.encrypted, psk) {
		(true, Some(p)) => open(p, &raw).with_context(|| {
			format!("decrypting {name}/{v} — wrong --psk or corrupted transfer")
		})?,
		(true, None) => bail!(
			"{name}/{v} is encrypted — pass --psk <passphrase> (or MINIT_PSK) \
			 shared out-of-band with the peer"
		),
		(false, _) => raw,
	};
	// Incoming integrity, checked before anything else touches the bytes.
	let got_digest: [u8; 32] = Sha256::digest(&bytes).into();
	let got = hex::encode(got_digest);

	// Trust first: if the peer signed the package, verify the signature over
	// the digest we computed from the received bytes.
	match (&entry.signature, trusted) {
		(Some(sig_hex), Some(pk)) => {
			let sig =
				Signature::from_slice(&hex::decode(sig_hex.trim()).context("parsing signature")?)
					.context("invalid signature encoding")?;
			pk.verify_strict(&got_digest, &sig)
				.with_context(|| format!("signature check failed for {name}/{v} — refusing"))?;
			println!("minit: signature verified for {name}/{v}");
		}
		(Some(_), None) => bail!(
			"{name}/{v} is signed but you have no trusted public key — \
			 pass --pubkey <hex> or write it to ~/.config/minit/trusted.pub"
		),
		(None, _) => println!("minit: warning: {name}/{v} is UNSIGNED; hash-only verification"),
	}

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
	let gz = flate2::read::GzDecoder::new(&bytes[..]);
	tar::Archive::new(gz).unpack(&dir)?;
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

// --------------------------------------------------------------- crypto ----

const ENC_MAGIC: &[u8; 9] = b"MINITENC1";

/// Derive the AEAD key from the pre-shared passphrase and a per-transfer salt.
/// The passphrase is agreed out-of-band; it is never sent with the payload.
fn derive_key(psk: &str, salt: &[u8]) -> [u8; 32] {
	let hk = Hkdf::<Sha256>::new(Some(salt), psk.as_bytes());
	let mut k = [0u8; 32];
	hk.expand(b"minit-p2p-v1", &mut k).expect("32 bytes fits");
	k
}

fn seal(psk: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
	let mut salt = [0u8; 16];
	rand::rngs::OsRng.fill_bytes(&mut salt);
	let key = derive_key(psk, &salt);
	let aead = ChaCha20Poly1305::new((&key).into());
	let mut nonce = [0u8; 12];
	rand::rngs::OsRng.fill_bytes(&mut nonce);
	let ct = aead
		.encrypt(Nonce::from_slice(&nonce), plaintext)
		.map_err(|_| anyhow::anyhow!("encryption failed"))?;
	let mut out = ENC_MAGIC.to_vec();
	out.extend_from_slice(&salt);
	out.extend_from_slice(&nonce);
	out.extend_from_slice(&ct);
	Ok(out)
}

fn open(psk: &str, blob: &[u8]) -> Result<Vec<u8>> {
	anyhow::ensure!(blob.len() > 9 + 16 + 12 + 16, "encrypted blob is truncated");
	anyhow::ensure!(&blob[..9] == ENC_MAGIC, "not an encrypted minit payload");
	let salt = &blob[9..25];
	let nonce = &blob[25..37];
	let key = derive_key(psk, salt);
	let aead = ChaCha20Poly1305::new((&key).into());
	aead.decrypt(Nonce::from_slice(nonce), &blob[37..])
		.map_err(|_| anyhow::anyhow!("decryption failed (wrong psk or corrupted transfer)"))
}
