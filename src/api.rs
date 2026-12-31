//! The Lua API exposed to configs, via mlua.
use anyhow::{Context, Result};
use mlua::{Lua, Table, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::path::Path;
use std::process::Command;
use std::rc::Rc;

/// A package the config asked for.
#[derive(Debug, Clone)]
pub struct BuildSpec {
	pub name: String,
	pub version: String,
	pub source: String,
	pub sha256: String,
	/// Lua callback(build_dir, prefix) that builds from source.
	pub lua_build: mlua::Function,
	/// Explicit binaries to link (optional: found in prefix/bin otherwise).
	pub bins: Vec<String>,
}

pub struct Builder {
	pub lua: Lua,
	/// Collected `minit.build{...}` specs. Shared with the Lua closure that
	/// populates it (single-threaded, so `Rc<RefCell<_>>` — no `unsafe`).
	pub specs: Rc<RefCell<Vec<BuildSpec>>>,
}

pub fn new(lua: Lua) -> Builder {
	Builder {
		lua,
		specs: Rc::new(RefCell::new(vec![])),
	}
}

/// Opt-in flag for general shell execution (`minit.shell.run`). Process-level:
/// one config per invocation, no threads touch it concurrently.
static ALLOW_SHELL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_allow_shell(on: bool) {
	ALLOW_SHELL.store(on, std::sync::atomic::Ordering::SeqCst);
}

pub fn allow_shell() -> bool {
	ALLOW_SHELL.load(std::sync::atomic::Ordering::SeqCst)
}

pub fn register(b: &mut Builder, paths: &crate::Paths) -> Result<()> {
	let lua = &b.lua;
	let minit = lua.create_table()?;

	// Close the config-code sandbox bypasses: with general shell execution
	// off, Lua must not be able to spawn processes either.
	if !allow_shell() {
		let globals = lua.globals();
		if let Value::Table(os) = globals.get("os")? {
			os.set("execute", Value::Nil)?;
			os.set("getenv", Value::Nil)?; // no environment sniffing either
		}
		if let Value::Table(io) = globals.get("io")? {
			io.set("popen", Value::Nil)?;
		}
	}

	// ---- package declaration ------------------------------------------------
	{
		let specs = Rc::clone(&b.specs);
		let build_fn = lua.create_function(move |_, args: Table| {
			let missing = |e: mlua::Error, f: &str| {
				mlua::Error::RuntimeError(format!("minit.build: missing `{f}` ({e})"))
			};
			let name: String = args.get("name").map_err(|e| missing(e, "name"))?;
			let version: String = args.get("version").unwrap_or_else(|_| "latest".into());
			let source: String = args.get("source").map_err(|e| missing(e, "source"))?;
			let sha256: String = args.get("sha256").map_err(|e| missing(e, "sha256"))?;
			let bins: Vec<String> = match args.get("bins")? {
				Value::Nil => vec![],
				Value::Table(t) => t
					.sequence_values::<String>()
					.collect::<std::result::Result<Vec<_>, _>>()?,
				_ => {
					return Err(mlua::Error::RuntimeError(
						"bins must be a list of strings".into(),
					))
				}
			};
			let build: mlua::Function = match args.get("build")? {
				Value::Function(f) => f,
				_ => {
					return Err(mlua::Error::RuntimeError(
						"minit.build: missing `build` callback".into(),
					))
				}
			};
			specs.borrow_mut().push(BuildSpec {
				name,
				version,
				source,
				sha256,
				lua_build: build,
				bins,
			});
			Ok(())
		})?;
		minit.set("build", build_fn)?;
	}

	// ---- fs ----------------------------------------------------------------
	// All Lua functions take ONE table argument with named fields so calls
	// are self-documenting: minit.fs.write{ path = "...", contents = "..." }.
	let fs = lua.create_table()?;
	fs.set(
		"read",
		lua.create_function(|_, args: Table| -> mlua::Result<String> {
			let path: String = named(&args, "read", "path")?;
			std::fs::read_to_string(&path).map_err(mlua::Error::external)
		})?,
	)?;
	fs.set(
		"write",
		lua.create_function(|_, args: Table| -> mlua::Result<()> {
			let path: String = named(&args, "write", "path")?;
			let contents: String = named(&args, "write", "contents")?;
			std::fs::write(&path, contents).map_err(mlua::Error::external)
		})?,
	)?;
	fs.set(
		"exists",
		lua.create_function(|_, args: Table| -> mlua::Result<bool> {
			let path: String = named(&args, "exists", "path")?;
			Ok(Path::new(&path).exists())
		})?,
	)?;
	fs.set(
		"mkdir",
		lua.create_function(|_, args: Table| -> mlua::Result<()> {
			let path: String = named(&args, "mkdir", "path")?;
			let recursive: bool = named_or(&args, "mkdir", "recursive", true)?;
			let r = if recursive {
				std::fs::create_dir_all(&path)
			} else {
				std::fs::create_dir(&path)
			};
			r.map_err(mlua::Error::external)
		})?,
	)?;
	fs.set(
		"copy",
		lua.create_function(|_, args: Table| -> mlua::Result<()> {
			let from: String = named(&args, "copy", "from")?;
			let to: String = named(&args, "copy", "to")?;
			std::fs::copy(&from, &to)
				.map(|_| ())
				.map_err(mlua::Error::external)
		})?,
	)?;
	minit.set("fs", fs)?;

	// ---- shell (sandboxed per OS: Landlock on Linux, Seatbelt on macOS) ----
	// GENERAL shell execution is DISABLED by default: configs are code, and a
	// config must not be able to run arbitrary commands unless the user
	// explicitly opted in (`--allow-shell` / MINIT_ALLOW_SHELL=1). Builds that
	// need it say so; everyone else gets the strong APIs (fs, verify, docker…).
	let shell = lua.create_table()?;
	{
		let shell_paths = paths.clone();
		shell.set(
			"run",
			lua.create_function(
				move |_, args: Table| -> mlua::Result<(i32, String, String)> {
					if !allow_shell() {
						return Err(mlua::Error::external(anyhow::anyhow!(
							"minit.shell.run is disabled — general shell execution is opt-in: \
							 run `minit build --allow-shell` (or set MINIT_ALLOW_SHELL=1) \
							 if this config really needs it"
						)));
					}
					let cmd: String = named(&args, "shell.run", "cmd")?;
					let out = crate::sandbox::run_sandboxed(&cmd, &shell_paths)
						.map_err(mlua::Error::external)?;
					let res = (
						out.status.code().unwrap_or(1),
						String::from_utf8_lossy(&out.stdout).into_owned(),
						String::from_utf8_lossy(&out.stderr).into_owned(),
					);
					if !res.1.trim().is_empty() {
						println!("{}", res.1);
					}
					if res.0 != 0 {
						let (code, _, ref errout) = res;
						return Err(mlua::Error::external(anyhow::anyhow!(
							"command failed ({code}): {cmd}\n--- stderr ---\n{errout}"
						)));
					}
					Ok(res)
				},
			)?,
		)?;
	}
	shell.set(
		"needs",
		lua.create_function(|_, args: Table| -> mlua::Result<Vec<String>> {
			let script: String = named(&args, "shell.needs", "script")?;
			Ok(crate::shell::command_names(&script))
		})?,
	)?;
	minit.set("shell", shell)?;

	// ---- docker / docker compose ------------------------------------------
	let docker = lua.create_table()?;
	{
		docker.set(
			"run",
			lua.create_function(
				move |_, args: Table| -> mlua::Result<(i32, String, String)> {
					let image: String = named(&args, "docker.run", "image")?;
					let cmd: Option<String> = args.get("cmd").ok();
					let argv: Option<Vec<String>> = args.get("args").ok();
					let volumes: Option<Vec<String>> = args.get("volumes").ok();
					let env: Option<Vec<String>> = args.get("env").ok();
					let workdir: Option<String> = args.get("workdir").ok();
					let remove: bool = args.get("remove").unwrap_or(true);
					let spec = DockerRunSpec {
						image: image.clone(),
						cmd,
						argv,
						volumes,
						env,
						workdir,
						remove,
					};
					let out = docker_run(&spec).map_err(mlua::Error::external)?;
					let code = out.status.code().unwrap_or(1);
					let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
					let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
					if code != 0 {
						return Err(mlua::Error::external(anyhow::anyhow!(
							"docker run {image} failed ({code}):\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
						)));
					}
					Ok((code, stdout, stderr))
				},
			)?,
		)?;
		let docker_paths = paths.clone();
		docker.set(
			"pull",
			lua.create_function(move |_, args: Table| -> mlua::Result<()> {
				let image: String = named(&args, "docker.pull", "image")?;
				let out = run_tool(&["docker", "pull", &image], None, &docker_paths)
					.map_err(mlua::Error::external)?;
				if !out.status.success() {
					return Err(mlua::Error::external(anyhow::anyhow!(
						"docker pull {image} failed:\n{}",
						String::from_utf8_lossy(&out.stderr)
					)));
				}
				Ok(())
			})?,
		)?;
	}
	minit.set("docker", docker)?;

	let compose = lua.create_table()?;
	{
		let compose_paths = paths.clone();
		compose.set(
			"up",
			lua.create_function(move |_, args: Table| -> mlua::Result<()> {
				let file: String = named(&args, "compose.up", "file")?;
				let project: Option<String> = args.get("project").ok();
				let build: bool = args.get("build").unwrap_or(true);
				let out = compose_cmd(&file, &project, "up", &["-d"], build, &compose_paths)
					.map_err(mlua::Error::external)?;
				if !out.status.success() {
					return Err(mlua::Error::external(anyhow::anyhow!(
						"docker compose up failed:\n{}",
						String::from_utf8_lossy(&out.stderr)
					)));
				}
				Ok(())
			})?,
		)?;
		let compose_paths = paths.clone();
		compose.set(
			"down",
			lua.create_function(move |_, args: Table| -> mlua::Result<()> {
				let file: String = named(&args, "compose.down", "file")?;
				let project: Option<String> = args.get("project").ok();
				let out = compose_cmd(&file, &project, "down", &[], false, &compose_paths)
					.map_err(mlua::Error::external)?;
				if !out.status.success() {
					return Err(mlua::Error::external(anyhow::anyhow!(
						"docker compose down failed:\n{}",
						String::from_utf8_lossy(&out.stderr)
					)));
				}
				Ok(())
			})?,
		)?;
	}
	minit.set("compose", compose)?;

	// ---- verify (sha256) ---------------------------------------------------
	minit.set(
		"verify",
		lua.create_function(|_, args: Table| -> mlua::Result<bool> {
			let path: String = named(&args, "verify", "path")?;
			let sha256: String = named(&args, "verify", "sha256")?;
			Ok(sha256_file(&path).map_err(mlua::Error::external)? == sha256.trim().to_lowercase())
		})?,
	)?;

	// ---- machine settings (persistent key/value store) ---------------------
	let machine = lua.create_table()?;
	{
		let machine_paths = paths.clone();
		machine.set(
			"set",
			lua.create_function(move |_, args: Table| -> mlua::Result<()> {
				let key: String = named(&args, "machine.set", "key")?;
				let value: mlua::Value = named(&args, "machine.set", "value")?;
				let json = json_from_lua(&value)?;
				let mut store = machine_store(&machine_paths).map_err(mlua::Error::external)?;
				store.insert(key, json);
				write_machine_store(&machine_paths, &store).map_err(mlua::Error::external)
			})?,
		)?;
		let machine_paths = paths.clone();
		let lua_handle = lua.clone();
		machine.set(
			"get",
			lua.create_function(move |_, args: Table| -> mlua::Result<mlua::Value> {
				let key: String = named(&args, "machine.get", "key")?;
				let store = machine_store(&machine_paths).map_err(mlua::Error::external)?;
				match store.get(&key) {
					Some(json) => Ok(json_to_lua(&lua_handle, json)?),
					None => Ok(mlua::Value::Nil),
				}
			})?,
		)?;
	}
	minit.set("machine", machine)?;

	// ---- download with mandatory sha256 verification ------------------------
	{
		let dl_paths = paths.clone();
		minit.set(
			"download",
			lua.create_function(move |_, args: Table| -> mlua::Result<()> {
				let url: String = named(&args, "download", "url")?;
				let dest: String = named(&args, "download", "dest")?;
				let sha256: String = named(&args, "download", "sha256")?;
				download_to(&url, &dest, &sha256, &dl_paths).map_err(mlua::Error::external)
			})?,
		)?;
	}

	// ---- git clone/pull into the cache --------------------------------------
	{
		let git_paths = paths.clone();
		minit.set(
			"git",
			lua.create_function(move |_, args: Table| -> mlua::Result<()> {
				let url: String = named(&args, "git", "url")?;
				let dest: String = named(&args, "git", "dest")?;
				let git_ref: Option<String> = args.get("ref").ok();
				git_sync(&url, &dest, git_ref.as_deref(), &git_paths).map_err(mlua::Error::external)
			})?,
		)?;
	}

	minit.set(
		"cache_dir",
		lua.create_string(paths.cache.display().to_string())?,
	)?;
	minit.set(
		"bin_dir",
		lua.create_string(paths.links.display().to_string())?,
	)?;

	lua.globals().set("minit", minit)?;
	Ok(())
}

/// Reads a required named field off a single-table Lua argument, failing with
/// a self-describing message like `minit.verify: missing field `sha256``.
fn named<T: mlua::FromLua>(args: &Table, func: &str, field: &str) -> mlua::Result<T> {
	args.get(field).map_err(|e| {
		mlua::Error::RuntimeError(format!("minit.{func}: missing field `{field}` ({e})"))
	})
}

/// Like `named`, but for optional fields with a default value.
fn named_or<T: mlua::FromLua>(
	args: &Table,
	_func: &str,
	field: &str,
	default: T,
) -> mlua::Result<T> {
	Ok(args.get(field).unwrap_or(default))
}

pub fn sha256_file(path: &str) -> Result<String> {
	let bytes = std::fs::read(path).with_context(|| format!("reading {path}"))?;
	let mut h = Sha256::new();
	h.update(&bytes);
	Ok(hex::encode(h.finalize()))
}

// ---- machine settings --------------------------------------------------------

fn machine_store_path(paths: &crate::Paths) -> std::path::PathBuf {
	paths.store.join("machine.json")
}

/// Reads the machine settings store (empty map when missing).
fn machine_store(
	paths: &crate::Paths,
) -> Result<std::collections::BTreeMap<String, serde_json::Value>> {
	let path = machine_store_path(paths);
	if !path.exists() {
		return Ok(std::collections::BTreeMap::new());
	}
	let text =
		std::fs::read_to_string(&path).with_context(|| "reading machine settings".to_string())?;
	serde_json::from_str(&text).with_context(|| "parsing machine settings".to_string())
}

fn write_machine_store(
	paths: &crate::Paths,
	store: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<()> {
	let path = machine_store_path(paths);
	std::fs::create_dir_all(path.parent().context("store parent")?)?;
	std::fs::write(&path, serde_json::to_string_pretty(store)?)
		.with_context(|| "writing machine settings".to_string())?;
	Ok(())
}

fn json_from_lua(value: &mlua::Value) -> mlua::Result<serde_json::Value> {
	Ok(match value {
		mlua::Value::Nil => serde_json::Value::Null,
		mlua::Value::Boolean(b) => serde_json::Value::Bool(*b),
		mlua::Value::Integer(i) => serde_json::Value::from(*i),
		mlua::Value::Number(n) => serde_json::Value::from(*n),
		mlua::Value::String(s) => serde_json::Value::String(s.to_str()?.to_owned()),
		mlua::Value::Table(t) => {
			let mut map = serde_json::Map::new();
			for pair in t.clone().pairs::<mlua::Value, mlua::Value>() {
				let (k, v) = pair?;
				let key = match k {
					mlua::Value::String(s) => s.to_str()?.to_owned(),
					mlua::Value::Integer(i) => i.to_string(),
					other => {
						return Err(mlua::Error::RuntimeError(format!(
							"unsupported setting key {other:?}"
						)))
					}
				};
				map.insert(key, json_from_lua(&v)?);
			}
			serde_json::Value::Object(map)
		}
		other => {
			return Err(mlua::Error::RuntimeError(format!(
				"unsupported setting value {other:?}"
			)))
		}
	})
}

fn json_to_lua(lua: &Lua, json: &serde_json::Value) -> mlua::Result<mlua::Value> {
	Ok(match json {
		serde_json::Value::Null => mlua::Value::Nil,
		serde_json::Value::Bool(b) => mlua::Value::Boolean(*b),
		serde_json::Value::Number(n) => {
			if let Some(i) = n.as_i64() {
				mlua::Value::Integer(i)
			} else {
				mlua::Value::Number(n.as_f64().unwrap_or(0.0))
			}
		}
		serde_json::Value::String(s) => mlua::Value::String(lua.create_string(s)?),
		serde_json::Value::Object(map) => {
			let t = lua.create_table()?;
			for (k, v) in map {
				t.set(k.as_str(), json_to_lua(lua, v)?)?;
			}
			mlua::Value::Table(t)
		}
		serde_json::Value::Array(items) => {
			let t = lua.create_table()?;
			for (i, v) in items.iter().enumerate() {
				t.set(i + 1, json_to_lua(lua, v)?)?;
			}
			mlua::Value::Table(t)
		}
	})
}

// ---- download -----------------------------------------------------------------

/// Streams `url` into the cache tmp dir, sha256-verifies the bytes, and only
/// then moves the file to `dest`. The verified file is what lands on disk.
fn download_to(url: &str, dest: &str, expect: &str, paths: &crate::Paths) -> Result<()> {
	let resp = ureq::get(url).call().context(format!("GET {url}"))?;
	let mut reader = resp.into_reader();
	let mut tmp = paths.cache.clone();
	std::fs::create_dir_all(&tmp)?;
	tmp.push(format!("download-{}", std::process::id()));
	{
		let mut out = std::fs::File::create(&tmp).context("creating download temp")?;
		std::io::copy(&mut reader, &mut out).context("streaming download")?;
	}
	// Verify the file that was WRITTEN, not the stream (full-file hash).
	let got = sha256_file(tmp.to_str().context("tmp path")?)?;
	anyhow::ensure!(
		got == expect.trim().to_lowercase(),
		"sha256 mismatch for {url}: want {expect}, got {got}"
	);
	if let Some(parent) = Path::new(dest).parent() {
		std::fs::create_dir_all(parent)?;
	}
	std::fs::rename(&tmp, dest).with_context(|| format!("moving into {dest}"))?;
	Ok(())
}

// ---- docker / docker compose --------------------------------------------------

/// Shared runner for external tools (git, docker, docker compose).
/// Captures output; the caller decides what stderr text to report.
fn run_tool(
	args: &[&str],
	cwd: Option<&Path>,
	_paths: &crate::Paths,
) -> Result<std::process::Output> {
	let mut cmd = Command::new(args.first().context("empty command")?);
	if let Some(d) = cwd {
		cmd.current_dir(d);
	}
	let out = cmd
		.args(&args[1..])
		.output()
		.with_context(|| format!("running {} (is it installed?)", args.first().unwrap_or(&"")))?;
	Ok(out)
}

/// Everything `minit.docker.run{...}` accepts, read from the Lua table.
struct DockerRunSpec {
	image: String,
	cmd: Option<String>,
	argv: Option<Vec<String>>,
	volumes: Option<Vec<String>>,
	env: Option<Vec<String>>,
	workdir: Option<String>,
	remove: bool,
}

fn docker_run(spec: &DockerRunSpec) -> Result<std::process::Output> {
	// Build `docker run [flags] image [sh -c CMD] [ARG...]` with a full
	// Vec<String> so every flag is explicit, then execute without argv[0].
	let mut args: Vec<String> = vec!["run".into()];
	if spec.remove {
		args.push("--rm".into());
	}
	if let Some(vols) = &spec.volumes {
		for v in vols {
			args.push("--volume".into());
			args.push(v.clone());
		}
	}
	if let Some(vars) = &spec.env {
		for v in vars {
			args.push("--env".into());
			args.push(v.clone());
		}
	}
	if let Some(w) = &spec.workdir {
		args.push("--workdir".into());
		args.push(w.clone());
	}
	args.push(spec.image.clone());
	if let Some(c) = &spec.cmd {
		args.extend(["sh".into(), "-c".into(), c.clone()]);
	}
	if let Some(a) = &spec.argv {
		args.extend(a.iter().cloned());
	}
	let out = Command::new("docker")
		.args(&args)
		.output()
		.context("running docker (is it installed and is the daemon up?)")?;
	Ok(out)
}

fn compose_cmd(
	file: &str,
	project: &Option<String>,
	sub: &str,
	extra: &[&str],
	build: bool,
	paths: &crate::Paths,
) -> Result<std::process::Output> {
	let mut args: Vec<&str> = vec!["compose", "-f", file];
	if let Some(p) = project {
		args.extend(["-p", p]);
	}
	args.push(sub);
	args.extend(extra);
	if build && sub == "up" {
		args.push("--build");
	}
	run_tool(&args, None, paths)
}

/// Shallow-clones `url` into `dest`, or updates an existing checkout:
/// `git fetch` + hard reset to the requested ref (default: origin's HEAD).
fn git_sync(url: &str, dest: &str, git_ref: Option<&str>, paths: &crate::Paths) -> Result<()> {
	let run = |args: &[&str], cwd: Option<&Path>| -> Result<std::process::Output> {
		let mut cmd = Command::new("git");
		cmd.arg("-c").arg("advice.detachedHead=false");
		if let Some(d) = cwd {
			cmd.current_dir(d);
		}
		let out = cmd
			.args(args)
			.env("GIT_TERMINAL_PROMPT", "0")
			.output()
			.context("running git (is it installed?)")?;
		anyhow::ensure!(
			out.status.success(),
			"git {} failed:\n{}",
			args.first().unwrap_or(&""),
			String::from_utf8_lossy(&out.stderr)
		);
		Ok(out)
	};
	let d = Path::new(dest);
	if d.join(".git").exists() {
		if let Some(r) = git_ref {
			run(&["fetch", "--force", "--depth", "1", "origin", r], Some(d))?;
		} else {
			run(&["fetch", "--all", "--force"], Some(d))?;
		}
		run(&["checkout", "--force", "FETCH_HEAD"], Some(d))?;
	} else {
		std::fs::create_dir_all(d.parent().context("git clone destination parent")?)?;
		let mut args = vec!["clone", "--depth", "1"];
		if let Some(r) = git_ref {
			args.extend(["--branch", r]);
		}
		args.push(url);
		args.push(dest);
		run(&args, None)?;
	}
	let _ = paths; // reserved: future cache bookkeeping
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	fn test_paths() -> crate::Paths {
		let base = std::env::temp_dir().join(format!("minit-api-{}", std::process::id()));
		crate::Paths {
			cache: base.clone(),
			store: base.join("store"),
			links: base.join("bin"),
			config: base.join("cfg"),
		}
	}

	#[test]
	fn machine_store_roundtrip() {
		let paths = test_paths();
		let key = "brightness";
		let mut store = machine_store(&paths).unwrap();
		store.insert(key.into(), serde_json::json!({"level": 70, "mode": "auto"}));
		write_machine_store(&paths, &store).unwrap();
		let loaded = machine_store(&paths).unwrap();
		assert_eq!(loaded[key]["level"], 70);
		assert_eq!(loaded[key]["mode"], "auto");
		let _ = std::fs::remove_dir_all(&paths.cache);
	}

	#[test]
	fn json_lua_conversion() {
		let lua = Lua::new();
		let json = serde_json::json!({"name": "gpu", "n": 2, "on": true});
		let value = json_to_lua(&lua, &json).unwrap();
		let back = json_from_lua(&value).unwrap();
		assert_eq!(back, json);
	}

	#[test]
	fn general_shell_execution_optin() {
		let paths = test_paths();

		// OFF by default: os.execute / io.popen are gone (no sandbox bypass),
		// and minit.shell.run refuses.
		set_allow_shell(false);
		let mut b = new(Lua::new());
		register(&mut b, &paths).unwrap();
		assert!(b
			.lua
			.load("return os.execute == nil")
			.eval::<bool>()
			.unwrap());
		assert!(b.lua.load("return io.popen == nil").eval::<bool>().unwrap());
		let err = b
			.lua
			.load("minit.shell.run { cmd = 'echo hi' }")
			.eval::<()>()
			.unwrap_err();
		assert!(
			err.to_string().contains("disabled"),
			"shell.run must refuse without opt-in: {err}"
		);

		// With the opt-in, shell execution works again.
		set_allow_shell(true);
		let mut b = new(Lua::new());
		register(&mut b, &paths).unwrap();
		let (code, out, _) = b
			.lua
			.load("return minit.shell.run { cmd = 'echo optin-works' }")
			.eval::<(i32, String, String)>()
			.unwrap();
		assert_eq!(code, 0);
		assert!(out.contains("optin-works"));
		set_allow_shell(false);
	}
}
