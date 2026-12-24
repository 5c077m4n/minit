//! Build pipeline: fetch → verify sha256 → extract → run the Lua build
//! callback → link requested binaries into ~/.local/bin.
use anyhow::{bail, Context, Result};
use std::path::Path;

use crate::api::{self, BuildSpec};
use crate::Paths;

pub fn run(paths: &Paths, code: &str) -> Result<()> {
	let mut builder = api::new(mlua::Lua::new());
	api::register(&mut builder, paths)?;
	builder.lua.load(code).exec()?;

	for spec in builder.specs.borrow_mut().drain(..) {
		install(paths, &spec)?;
	}
	Ok(())
}

fn install(paths: &Paths, spec: &BuildSpec) -> Result<()> {
	println!("minit: building {}-{}", spec.name, spec.version);

	let url = url::Url::parse(spec.source.trim())?;
	let fname = url
		.path_segments()
		.and_then(|mut s| s.next_back().map(String::from))
		.unwrap_or_else(|| "source".into());
	let artifact = paths.cache.join(&spec.name).join(&fname);
	std::fs::create_dir_all(artifact.parent().unwrap())?;

	if !artifact.exists() {
		println!("minit: fetching {}", spec.source);
		let resp = ureq::get(spec.source.trim())
			.call()
			.with_context(|| format!("fetching {}", spec.source))?;
		let mut reader = resp.into_reader();
		let mut f = std::fs::File::create(&artifact)?;
		std::io::copy(&mut reader, &mut f)?;
	}

	// Everything we touch is hash-verified — sources included.
	let got = api::sha256_file(&artifact.display().to_string())?;
	anyhow::ensure!(
		got == spec.sha256.trim().to_lowercase(),
		"sha256 mismatch for {}: expected {}, got {}",
		fname,
		spec.sha256,
		got
	);

	let build_dir = paths
		.cache
		.join(&spec.name)
		.join(format!("build-{}", spec.version));
	if build_dir.exists() {
		std::fs::remove_dir_all(&build_dir)?;
	}
	std::fs::create_dir_all(&build_dir)?;
	extract(&artifact, &build_dir)?;
	// Tarballs usually nest everything in <name>-<version>/: use that as build dir.
	let build_dir = match std::fs::read_dir(&build_dir) {
		Ok(mut rd) => {
			let entries: Vec<_> = rd.by_ref().filter_map(|e| e.ok()).collect();
			if entries.len() == 1 && entries[0].path().is_dir() {
				entries[0].path()
			} else {
				build_dir
			}
		}
		Err(_) => build_dir,
	};

	let store = paths.store.join(&spec.name).join(&spec.version);
	std::fs::create_dir_all(store.join("bin"))?;

	// Run the config's build callback: (build_dir, prefix)
	let bd = build_dir.display().to_string();
	let pf = store.display().to_string();
	spec.lua_build
		.call::<()>((bd, pf))
		.map_err(|e| anyhow::anyhow!("lua build failed: {e}"))?;

	// Link the requested binaries (or whatever was built into bin/).
	let bins = if spec.bins.is_empty() {
		find_bins(&store)?
	} else {
		spec.bins.clone()
	};
	anyhow::ensure!(
		!bins.is_empty(),
		"no binaries provided by {} — pass bins={{...}} or install to prefix/bin",
		spec.name
	);
	for bin in bins {
		let src = if store.join("bin").join(&bin).exists() {
			store.join("bin").join(&bin)
		} else if store.join(&bin).exists() {
			store.join(&bin)
		} else {
			bail!("built binary `{bin}` not found under {}", store.display());
		};
		let dst = paths.links.join(&bin);
		let _ = std::fs::remove_file(&dst);
		std::os::unix::fs::symlink(&src, &dst)
			.with_context(|| format!("linking {} -> {}", src.display(), dst.display()))?;
		println!("minit: linked {} -> {}", bin, dst.display());
	}

	Ok(())
}

fn extract(archive: &Path, dest: &Path) -> Result<()> {
	let f = std::fs::File::open(archive)?;
	let gz = flate2::read::GzDecoder::new(f);
	let mut tar = tar::Archive::new(gz);
	tar.unpack(dest)?;
	Ok(())
}

/// Fallback: any executable file under bin/ counts as a provided binary.
fn find_bins(store: &Path) -> Result<Vec<String>> {
	let mut out = vec![];
	let bin = store.join("bin");
	if let Ok(rd) = std::fs::read_dir(&bin) {
		for e in rd {
			let e = e?;
			use std::os::unix::fs::PermissionsExt;
			if e.metadata()?.permissions().mode() & 0o111 != 0 {
				out.push(e.file_name().into_string().unwrap_or_default());
			}
		}
	}
	Ok(out)
}
