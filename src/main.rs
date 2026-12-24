use anyhow::{Context, Result};

mod api;
mod build;
mod shell;

/// XDG paths (all user-local, never root, never a daemon).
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
			let cfg_path = args
				.get(1)
				.map(String::from)
				.unwrap_or_else(|| paths.config.display().to_string());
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
		Some("help") | None => {
			println!("minit — agentless, daemonless, rootless package builder\n\nUSAGE:\n  minit build [config.lua]  build every package the config requests\n  minit list                list linked binaries\n  minit run --host user@host [--config f.lua]  build on a remote host over SSH\n");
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
			other => anyhow::bail!("unexpected arg `{other}`"),
		}
	}
	let host = host.context("--host is required")?;
	let cfg_path = cfg.unwrap_or_else(|| paths.config.display().to_string());
	let code = std::fs::read_to_string(&cfg_path)
		.with_context(|| format!("reading config {}", cfg_path))?;

	let status = std::process::Command::new("ssh")
        .args([
            &host,
            &format!(
                "mkdir -p ~/.config/minit && cat > ~/.config/minit/config.lua && command -v minit >/dev/null 2>&1 && minit build || echo 'minit not installed on {host}' >&2"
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
