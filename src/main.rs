use anyhow::{Context, Result};

mod api;
mod build;
mod manage;
mod sandbox;
mod serve;
mod shell;
mod ship;

/// XDG paths (all user-local, never root, never a daemon).
#[derive(Clone)]
pub struct Paths {
	pub cache: std::path::PathBuf,  // sources, builds, downloaded pkgs
	pub store: std::path::PathBuf,  // installed files (binaries)
	pub links: std::path::PathBuf,  // ~/.local/bin
	pub config: std::path::PathBuf, // ~/.config/minit/config.lua
}

impl Paths {
	pub fn new() -> Result<Self> {
		let home = dirs::home_dir().context("cannot find home directory")?;
		let cache = dirs::cache_dir()
			.unwrap_or(home.join(".cache"))
			.join("minit");
		let store = dirs::data_dir()
			.unwrap_or(home.join(".local/share"))
			.join("minit");
		let links = home.join(".local/bin");
		let config = dirs::config_dir()
			.unwrap_or(home.join(".config"))
			.join("minit/config.lua");
		Ok(Self {
			cache,
			store,
			links,
			config,
		})
	}

	pub fn ensure(&self) -> Result<()> {
		for d in [&self.cache, &self.store, &self.links] {
			std::fs::create_dir_all(d)?;
		}
		Ok(())
	}
}

fn main() -> Result<()> {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let paths = Paths::new()?;
	paths.ensure()?;

	match args.first().map(String::as_str) {
		Some("build") => {
			let mut cfg_path: Option<String> = None;
			let mut allow_shell =
				std::env::var("MINIT_ALLOW_SHELL").is_ok_and(|v| v == "1" || v == "true");
			for a in &args[1..] {
				match a.as_str() {
					"--allow-shell" => allow_shell = true,
					other if other == "-c" || other == "--config" => {}
					other if other.starts_with('-') => {
						anyhow::bail!("unexpected arg `{other}`")
					}
					other => cfg_path = Some(other.to_string()),
				}
			}
			api::set_allow_shell(allow_shell);
			let cfg_path = cfg_path.unwrap_or_else(|| paths.config.display().to_string());
			let code = std::fs::read_to_string(&cfg_path)
				.with_context(|| format!("reading config {}", cfg_path))?;
			build::run(&paths, &code)
		}
		Some("list") => {
			for p in std::fs::read_dir(&paths.links)? {
				let p = p?;
				println!("{}", p.path().display());
			}
			Ok(())
		}
		Some("run") => remote_run(&args, &paths),
		Some("serve") => {
			let mut port = serve::DEFAULT_PORT;
			let mut peers: Vec<String> = vec![];
			let mut foreground = false;
			let mut stop = false;
			let mut psk = std::env::var("MINIT_PSK").ok();
			let mut i = 1;
			while i < args.len() {
				match args[i].as_str() {
					"--port" => {
						port = args[i + 1].parse()?;
						i += 2;
					}
					"--peers" => {
						peers = args[i + 1].split(',').map(String::from).collect();
						i += 2;
					}
					"--psk" => {
						psk = Some(args[i + 1].clone());
						i += 2;
					}
					"--foreground" => {
						foreground = true;
						i += 1;
					}
					"--stop" => {
						stop = true;
						i += 1;
					}
					other => anyhow::bail!("unexpected arg `{other}`"),
				}
			}
			serve::serve(&paths, port, peers, foreground, stop, psk)
		}
		Some("pull") => {
			let mut from = None;
			let mut psk = std::env::var("MINIT_PSK").ok();
			let mut positional: Vec<String> = vec![];
			let mut i = 1;
			while i < args.len() {
				match args[i].as_str() {
					"--from" => {
						from = Some(args[i + 1].clone());
						i += 2;
					}
					"--psk" => {
						psk = Some(args[i + 1].clone());
						i += 2;
					}
					other => {
						positional.push(other.into());
						i += 1;
					}
				}
			}
			let trusted = serve::load_trusted_key(None)?;
			let name = positional.first().context("pull which package?")?.clone();
			serve::pull(
				&paths,
				from.context("--from peer (host:port) is required")?
					.as_str(),
				&name,
				positional.get(2).map(|s| s.as_str()),
				trusted.as_ref(),
				psk.as_deref(),
			)
		}
		Some("keygen") => serve::keygen(&paths, args.iter().any(|a| a == "--force")),
		Some("remove") => {
			let mut name = None;
			let mut version = None;
			let mut i = 1;
			while i < args.len() {
				match args[i].as_str() {
					"--version" => {
						version = Some(args[i + 1].clone());
						i += 2;
					}
					other if name.is_none() && !other.starts_with('-') => {
						name = Some(other.to_string());
						i += 1;
					}
					other => anyhow::bail!("unexpected arg `{other}`"),
				}
			}
			manage::remove(
				&paths,
				name.context("package NAME is required")?.as_str(),
				version.as_deref(),
			)
		}
		Some("search") => {
			let mut term = None;
			let mut from = None;
			let mut i = 1;
			while i < args.len() {
				match args[i].as_str() {
					"--from" => {
						from = Some(args[i + 1].clone());
						i += 2;
					}
					other if term.is_none() && !other.starts_with('-') => {
						term = Some(other.to_string());
						i += 1;
					}
					other => anyhow::bail!("unexpected arg `{other}`"),
				}
			}
			manage::search(
				&paths,
				term.context("a search TERM is required")?.as_str(),
				from.as_deref(),
			)
		}
		Some("env") => {
			manage::env_script(&paths);
			Ok(())
		}
		Some("install") => {
			let mut host = None;
			let mut package = None;
			let mut port = None;
			let mut i = 1;
			while i < args.len() {
				match args[i].as_str() {
					"--host" => {
						host = Some(args[i + 1].clone());
						i += 2;
					}
					"--package" => {
						package = Some(args[i + 1].clone());
						i += 2;
					}
					"--port" => {
						port = Some(args[i + 1].clone());
						i += 2;
					}
					other => anyhow::bail!("unexpected arg `{other}`"),
				}
			}
			ship::install_remote(
				&paths,
				host.context("--host user@host is required")?.as_str(),
				package.as_deref(),
				port.as_deref(),
			)
		}
		Some("help") | None => {
			println!("minit — agentless, daemonless, rootless package builder\n\nUSAGE:\n  minit build [--allow-shell] [config.lua]  build the config's packages —
                            shell.run / os.execute / io.popen are opt-in via
                            --allow-shell (or MINIT_ALLOW_SHELL=1)\n  minit list                list linked binaries\n  minit remove NAME [--version V]  uninstall: drop its versions and the\n                            ~/.local/bin links that point into them\n  minit search TERM [--from host:port]  search the local store (or a peer's\n                            manifest) for packages by name\n  minit env                 print a shell snippet (eval it) that puts\n                            ~/.local/bin on PATH — idempotent\n  minit run --host user@host [--config f.lua]  build on a remote host over SSH\n  minit serve [--port N] [--peers a:4414,b:4414]  share built packages (daemon)\n  minit serve --stop        stop the daemon\n  minit pull NAME [VERSION] --from host:port  fetch a built package from a peer\n  minit keygen [--force]    create the Ed25519 signing keypair (signs served packages)\n  minit install --host user@host [--package NAME]  build locally, ship over SSH,\n                            sha256-verify remotely, link into remote ~/.local/bin\n\nOPTIONS:\n  serve/pull --psk P    encrypt transfers with a pre-shared passphrase\n                        (agreed out-of-band — the key NEVER travels with the payload;\n                         also read from $MINIT_PSK)\n  pull --pubkey HEX / ~/.config/minit/trusted.pub   required to verify signed packages\n");
			Ok(())
		}
		Some(other) => {
			anyhow::bail!("unknown command `{other}` (see `minit help`)");
		}
	}
}

/// Remote mode: no agent/daemon on the host — we copy the config over SSH and
/// invoke minit there. SSH does all the work.
fn remote_run(args: &[String], paths: &Paths) -> Result<()> {
	let mut host: Option<String> = None;
	let mut cfg: Option<String> = None;
	let mut allow_shell = false;
	let mut i = 1;
	while i < args.len() {
		match args[i].as_str() {
			"--host" => {
				host = Some(args[i + 1].clone());
				i += 2;
			}
			"--config" => {
				cfg = Some(args[i + 1].clone());
				i += 2;
			}
			"--allow-shell" => {
				allow_shell = true;
				i += 1;
			}
			other => anyhow::bail!("unexpected arg `{other}`"),
		}
	}
	let host = host.context("--host is required")?;
	let cfg_path = cfg.unwrap_or_else(|| paths.config.display().to_string());
	let code = std::fs::read_to_string(&cfg_path)
		.with_context(|| format!("reading config {}", cfg_path))?;

	// Propagate the local opt-in to the remote build.
	let shell_flag = if allow_shell
		|| std::env::var("MINIT_ALLOW_SHELL").is_ok_and(|v| v == "1" || v == "true")
	{
		" --allow-shell"
	} else {
		""
	};

	let status = std::process::Command::new("ssh")
			.args([
			&host,
			&format!(
				"mkdir -p ~/.config/minit && cat > ~/.config/minit/config.lua && command -v minit >/dev/null 2>&1 && minit build{shell_flag} || echo 'minit not installed on {host}' >&2"
			),
			])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(code.as_bytes())?;
            child.wait_with_output()
        })
        .context("running ssh")?;
	anyhow::ensure!(status.status.success(), "remote build failed on {host}");
	println!("remote build on {host} done");
	Ok(())
}
