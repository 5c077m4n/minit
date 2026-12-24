//! The Lua API exposed to configs, via mlua.
use anyhow::{Context, Result};
use mlua::{Lua, Table, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::path::Path;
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

pub fn register(b: &mut Builder, paths: &crate::Paths) -> Result<()> {
	let lua = &b.lua;
	let minit = lua.create_table()?;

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
	let fs = lua.create_table()?;
	fs.set(
		"read",
		lua.create_function(|_, p: String| -> mlua::Result<String> {
			std::fs::read_to_string(&p).map_err(mlua::Error::external)
		})?,
	)?;
	fs.set(
		"write",
		lua.create_function(|_, (p, s): (String, String)| -> mlua::Result<()> {
			std::fs::write(&p, &s).map_err(mlua::Error::external)
		})?,
	)?;
	fs.set(
		"exists",
		lua.create_function(|_, p: String| -> mlua::Result<bool> { Ok(Path::new(&p).exists()) })?,
	)?;
	fs.set(
		"mkdir",
		lua.create_function(|_, (p, all): (String, Option<bool>)| -> mlua::Result<()> {
			let r = if all.unwrap_or(true) {
				std::fs::create_dir_all(&p)
			} else {
				std::fs::create_dir(&p)
			};
			r.map_err(mlua::Error::external)
		})?,
	)?;
	fs.set(
		"copy",
		lua.create_function(|_, (from, to): (String, String)| -> mlua::Result<()> {
			std::fs::copy(&from, &to)
				.map(|_| ())
				.map_err(mlua::Error::external)
		})?,
	)?;
	minit.set("fs", fs)?;

	// ---- shell (sandboxed per OS: Landlock on Linux, Seatbelt on macOS) ----
	let shell = lua.create_table()?;
	{
		let shell_paths = paths.clone();
		shell.set(
			"run",
			lua.create_function(
				move |_, cmd: String| -> mlua::Result<(i32, String, String)> {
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
		lua.create_function(|_, script: String| -> mlua::Result<Vec<String>> {
			Ok(crate::shell::command_names(&script))
		})?,
	)?;
	minit.set("shell", shell)?;

	// ---- verify (sha256) ---------------------------------------------------
	minit.set(
		"verify",
		lua.create_function(
			|_, (path, expect): (String, String)| -> mlua::Result<bool> {
				Ok(sha256_file(&path).map_err(mlua::Error::external)?
					== expect.trim().to_lowercase())
			},
		)?,
	)?;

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

pub fn sha256_file(path: &str) -> Result<String> {
	let bytes = std::fs::read(path).with_context(|| format!("reading {path}"))?;
	let mut h = Sha256::new();
	h.update(&bytes);
	Ok(hex::encode(h.finalize()))
}
