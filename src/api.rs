//! The Lua API exposed to configs, via mlua.
use anyhow::{anyhow, ensure, Context, Result};
use mlua::{
	Error as LuaError, FromLua, Function as LuaFunction, Lua, Result as LuaResult, Table,
	Value as LuaValue,
};
use serde_json::{from_str, to_string_pretty, Map as JsonMap, Value as JsonValue};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::sandbox::run_sandboxed;
use crate::shell::command_names;
use crate::Paths;

/// A package the config asked for.
#[derive(Debug, Clone)]
pub struct BuildSpec {
	pub name: String,
	pub version: String,
	pub source: String,
	pub sha256: String,
	/// Lua callback(build_dir, prefix) that builds from source.
	pub lua_build: LuaFunction,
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
static ALLOW_SHELL: AtomicBool = AtomicBool::new(false);

pub fn set_allow_shell(on: bool) {
	ALLOW_SHELL.store(on, Ordering::SeqCst);
}

pub fn allow_shell() -> bool {
	ALLOW_SHELL.load(Ordering::SeqCst)
}

pub fn register(b: &mut Builder, paths: &Paths) -> Result<()> {
	let lua = &b.lua;
	let minit = lua.create_table()?;

	// Close the config-code sandbox bypasses: with general shell execution
	// off, Lua must not be able to spawn processes either.
	if !allow_shell() {
		let globals = lua.globals();
		if let LuaValue::Table(os) = globals.get("os")? {
			os.set("execute", LuaValue::Nil)?;
			os.set("getenv", LuaValue::Nil)?; // no environment sniffing either
		}
		if let LuaValue::Table(io) = globals.get("io")? {
			io.set("popen", LuaValue::Nil)?;
		}
	}

	// ---- package declaration ------------------------------------------------
	{
		let specs = Rc::clone(&b.specs);
		let build_fn = lua.create_function(move |_, args: Table| {
			let missing = |e: LuaError, f: &str| {
				LuaError::RuntimeError(format!("minit.build: missing `{f}` ({e})"))
			};
			let name: String = args.get("name").map_err(|e| missing(e, "name"))?;
			let version: String = args.get("version").unwrap_or_else(|_| "latest".into());
			let source: String = args.get("source").map_err(|e| missing(e, "source"))?;
			let sha256: String = args.get("sha256").map_err(|e| missing(e, "sha256"))?;
			let bins: Vec<String> = match args.get("bins")? {
				LuaValue::Nil => vec![],
				LuaValue::Table(t) => t
					.sequence_values::<String>()
					.collect::<LuaResult<Vec<_>>>()?,
				_ => {
					return Err(LuaError::RuntimeError(
						"bins must be a list of strings".into(),
					))
				}
			};
			let build: LuaFunction = match args.get("build")? {
				LuaValue::Function(f) => f,
				_ => {
					return Err(LuaError::RuntimeError(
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
		lua.create_function(|_, args: Table| -> LuaResult<String> {
			let path: String = named(&args, "read", "path")?;
			fs::read_to_string(&path).map_err(LuaError::external)
		})?,
	)?;
	fs.set(
		"write",
		lua.create_function(|_, args: Table| -> LuaResult<()> {
			let path: String = named(&args, "write", "path")?;
			let contents: String = named(&args, "write", "contents")?;
			fs::write(&path, contents).map_err(LuaError::external)
		})?,
	)?;
	fs.set(
		"exists",
		lua.create_function(|_, args: Table| -> LuaResult<bool> {
			let path: String = named(&args, "exists", "path")?;
			Ok(Path::new(&path).exists())
		})?,
	)?;
	fs.set(
		"mkdir",
		lua.create_function(|_, args: Table| -> LuaResult<()> {
			let path: String = named(&args, "mkdir", "path")?;
			let recursive: bool = named_or(&args, "mkdir", "recursive", true)?;
			let r = if recursive {
				fs::create_dir_all(&path)
			} else {
				fs::create_dir(&path)
			};
			r.map_err(LuaError::external)
		})?,
	)?;
	fs.set(
		"copy",
		lua.create_function(|_, args: Table| -> LuaResult<()> {
			let from: String = named(&args, "copy", "from")?;
			let to: String = named(&args, "copy", "to")?;
			fs::copy(&from, &to).map(|_| ()).map_err(LuaError::external)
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
			lua.create_function(move |_, args: Table| -> LuaResult<(i32, String, String)> {
				if !allow_shell() {
					return Err(LuaError::external(anyhow!(
						"minit.shell.run is disabled — general shell execution is opt-in: \
						 run `minit build --allow-shell` (or set MINIT_ALLOW_SHELL=1) \
						 if this config really needs it"
					)));
				}
				let cmd: String = named(&args, "shell.run", "cmd")?;
				let out = run_sandboxed(&cmd, &shell_paths).map_err(LuaError::external)?;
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
					return Err(LuaError::external(anyhow!(
						"command failed ({code}): {cmd}\n--- stderr ---\n{errout}"
					)));
				}
				Ok(res)
			})?,
		)?;
	}
	shell.set(
		"needs",
		lua.create_function(|_, args: Table| -> LuaResult<Vec<String>> {
			let script: String = named(&args, "shell.needs", "script")?;
			Ok(command_names(&script))
		})?,
	)?;
	minit.set("shell", shell)?;

	// ---- docker / docker compose ------------------------------------------
	let docker = lua.create_table()?;
	{
		docker.set(
			"run",
			lua.create_function(move |_, args: Table| -> LuaResult<(i32, String, String)> {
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
				let out = docker_run(&spec).map_err(LuaError::external)?;
				let code = out.status.code().unwrap_or(1);
				let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
				let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
				if code != 0 {
					return Err(LuaError::external(anyhow!(
							"docker run {image} failed ({code}):\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
						)));
				}
				Ok((code, stdout, stderr))
			})?,
		)?;
		let docker_paths = paths.clone();
		docker.set(
			"pull",
			lua.create_function(move |_, args: Table| -> LuaResult<()> {
				let image: String = named(&args, "docker.pull", "image")?;
				let out = run_tool(&["docker", "pull", &image], None, &docker_paths)
					.map_err(LuaError::external)?;
				if !out.status.success() {
					return Err(LuaError::external(anyhow!(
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
			lua.create_function(move |_, args: Table| -> LuaResult<()> {
				let file: String = named(&args, "compose.up", "file")?;
				let project: Option<String> = args.get("project").ok();
				let build: bool = args.get("build").unwrap_or(true);
				let out = compose_cmd(&file, &project, "up", &["-d"], build, &compose_paths)
					.map_err(LuaError::external)?;
				if !out.status.success() {
					return Err(LuaError::external(anyhow!(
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
			lua.create_function(move |_, args: Table| -> LuaResult<()> {
				let file: String = named(&args, "compose.down", "file")?;
				let project: Option<String> = args.get("project").ok();
				let out = compose_cmd(&file, &project, "down", &[], false, &compose_paths)
					.map_err(LuaError::external)?;
				if !out.status.success() {
					return Err(LuaError::external(anyhow!(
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
		lua.create_function(|_, args: Table| -> LuaResult<bool> {
			let path: String = named(&args, "verify", "path")?;
			let sha256: String = named(&args, "verify", "sha256")?;
			Ok(sha256_file(&path).map_err(LuaError::external)? == sha256.trim().to_lowercase())
		})?,
	)?;

	// ---- machine settings (persistent key/value store) ---------------------
	let machine = lua.create_table()?;
	{
		let machine_paths = paths.clone();
		machine.set(
			"set",
			lua.create_function(move |_, args: Table| -> LuaResult<()> {
				let key: String = named(&args, "machine.set", "key")?;
				let value: LuaValue = named(&args, "machine.set", "value")?;
				let json = json_from_lua(&value)?;
				let mut store = machine_store(&machine_paths).map_err(LuaError::external)?;
				store.insert(key, json);
				write_machine_store(&machine_paths, &store).map_err(LuaError::external)
			})?,
		)?;
		let machine_paths = paths.clone();
		let lua_handle = lua.clone();
		machine.set(
			"get",
			lua.create_function(move |_, args: Table| -> LuaResult<LuaValue> {
				let key: String = named(&args, "machine.get", "key")?;
				let store = machine_store(&machine_paths).map_err(LuaError::external)?;
				match store.get(&key) {
					Some(json) => Ok(json_to_lua(&lua_handle, json)?),
					None => Ok(LuaValue::Nil),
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
			lua.create_function(move |_, args: Table| -> LuaResult<()> {
				let url: String = named(&args, "download", "url")?;
				let dest: String = named(&args, "download", "dest")?;
				let sha256: String = named(&args, "download", "sha256")?;
				download_to(&url, &dest, &sha256, &dl_paths).map_err(LuaError::external)
			})?,
		)?;
	}

	// ---- git clone/pull into the cache --------------------------------------
	{
		let git_paths = paths.clone();
		minit.set(
			"git",
			lua.create_function(move |_, args: Table| -> LuaResult<()> {
				let url: String = named(&args, "git", "url")?;
				let dest: String = named(&args, "git", "dest")?;
				let git_ref: Option<String> = args.get("ref").ok();
				git_sync(&url, &dest, git_ref.as_deref(), &git_paths).map_err(LuaError::external)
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
fn named<T: FromLua>(args: &Table, func: &str, field: &str) -> LuaResult<T> {
	args.get(field)
		.map_err(|e| LuaError::RuntimeError(format!("minit.{func}: missing field `{field}` ({e})")))
}

/// Like `named`, but for optional fields with a default value.
fn named_or<T: FromLua>(args: &Table, _func: &str, field: &str, default: T) -> LuaResult<T> {
	Ok(args.get(field).unwrap_or(default))
}

pub fn sha256_file(path: &str) -> Result<String> {
	let bytes = fs::read(path).with_context(|| format!("reading {path}"))?;
	let mut h = Sha256::new();
	h.update(&bytes);
	Ok(hex::encode(h.finalize()))
}

// ---- machine settings --------------------------------------------------------

fn machine_store_path(paths: &Paths) -> PathBuf {
	paths.store.join("machine.json")
}

/// Reads the machine settings store (empty map when missing).
fn machine_store(paths: &Paths) -> Result<BTreeMap<String, JsonValue>> {
	let path = machine_store_path(paths);
	if !path.exists() {
		return Ok(BTreeMap::new());
	}
	let text = fs::read_to_string(&path).with_context(|| "reading machine settings".to_string())?;
	from_str(&text).with_context(|| "parsing machine settings".to_string())
}

fn write_machine_store(paths: &Paths, store: &BTreeMap<String, JsonValue>) -> Result<()> {
	let path = machine_store_path(paths);
	fs::create_dir_all(path.parent().context("store parent")?)?;
	fs::write(&path, to_string_pretty(store)?)
		.with_context(|| "writing machine settings".to_string())?;
	Ok(())
}

fn json_from_lua(value: &LuaValue) -> LuaResult<JsonValue> {
	Ok(match value {
		LuaValue::Nil => JsonValue::Null,
		LuaValue::Boolean(b) => JsonValue::Bool(*b),
		LuaValue::Integer(i) => JsonValue::from(*i),
		LuaValue::Number(n) => JsonValue::from(*n),
		LuaValue::String(s) => JsonValue::String(s.to_str()?.to_owned()),
		LuaValue::Table(t) => {
			let mut map = JsonMap::new();
			for pair in t.clone().pairs::<LuaValue, LuaValue>() {
				let (k, v) = pair?;
				let key = match k {
					LuaValue::String(s) => s.to_str()?.to_owned(),
					LuaValue::Integer(i) => i.to_string(),
					other => {
						return Err(LuaError::RuntimeError(format!(
							"unsupported setting key {other:?}"
						)))
					}
				};
				map.insert(key, json_from_lua(&v)?);
			}
			JsonValue::Object(map)
		}
		other => {
			return Err(LuaError::RuntimeError(format!(
				"unsupported setting value {other:?}"
			)))
		}
	})
}

fn json_to_lua(lua: &Lua, json: &JsonValue) -> LuaResult<LuaValue> {
	Ok(match json {
		JsonValue::Null => LuaValue::Nil,
		JsonValue::Bool(b) => LuaValue::Boolean(*b),
		JsonValue::Number(n) => {
			if let Some(i) = n.as_i64() {
				LuaValue::Integer(i)
			} else {
				LuaValue::Number(n.as_f64().unwrap_or(0.0))
			}
		}
		JsonValue::String(s) => LuaValue::String(lua.create_string(s)?),
		JsonValue::Object(map) => {
			let t = lua.create_table()?;
			for (k, v) in map {
				t.set(k.as_str(), json_to_lua(lua, v)?)?;
			}
			LuaValue::Table(t)
		}
		JsonValue::Array(items) => {
			let t = lua.create_table()?;
			for (i, v) in items.iter().enumerate() {
				t.set(i + 1, json_to_lua(lua, v)?)?;
			}
			LuaValue::Table(t)
		}
	})
}

// ---- download -----------------------------------------------------------------

/// Streams `url` into the cache tmp dir, sha256-verifies the bytes, and only
/// then moves the file to `dest`. The verified file is what lands on disk.
fn download_to(url: &str, dest: &str, expect: &str, paths: &Paths) -> Result<()> {
	let resp = ureq::get(url).call().context(format!("GET {url}"))?;
	let mut reader = resp.into_reader();
	let mut tmp = paths.cache.clone();
	fs::create_dir_all(&tmp)?;
	tmp.push(format!("download-{}", process::id()));
	{
		let mut out = fs::File::create(&tmp).context("creating download temp")?;
		io::copy(&mut reader, &mut out).context("streaming download")?;
	}
	// Verify the file that was WRITTEN, not the stream (full-file hash).
	let got = sha256_file(tmp.to_str().context("tmp path")?)?;
	ensure!(
		got == expect.trim().to_lowercase(),
		"sha256 mismatch for {url}: want {expect}, got {got}"
	);
	if let Some(parent) = Path::new(dest).parent() {
		fs::create_dir_all(parent)?;
	}
	fs::rename(&tmp, dest).with_context(|| format!("moving into {dest}"))?;
	Ok(())
}

// ---- docker / docker compose --------------------------------------------------

/// Shared runner for external tools (git, docker, docker compose).
/// Captures output; the caller decides what stderr text to report.
fn run_tool(args: &[&str], cwd: Option<&Path>, _paths: &Paths) -> Result<process::Output> {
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

fn docker_run(spec: &DockerRunSpec) -> Result<process::Output> {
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
	paths: &Paths,
) -> Result<process::Output> {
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
fn git_sync(url: &str, dest: &str, git_ref: Option<&str>, paths: &Paths) -> Result<()> {
	let run = |args: &[&str], cwd: Option<&Path>| -> Result<process::Output> {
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
		ensure!(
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
		fs::create_dir_all(d.parent().context("git clone destination parent")?)?;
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
	use serde_json::json;
	use std::env;

	fn test_paths() -> Paths {
		let base = env::temp_dir().join(format!("minit-api-{}", process::id()));
		Paths {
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
		store.insert(key.into(), json!({"level": 70, "mode": "auto"}));
		write_machine_store(&paths, &store).unwrap();
		let loaded = machine_store(&paths).unwrap();
		assert_eq!(loaded[key]["level"], 70);
		assert_eq!(loaded[key]["mode"], "auto");
		let _ = fs::remove_dir_all(&paths.cache);
	}

	#[test]
	fn json_lua_conversion() {
		let lua = Lua::new();
		let json = json!({"name": "gpu", "n": 2, "on": true});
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
