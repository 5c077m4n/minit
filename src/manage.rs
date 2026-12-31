//! Store management: `minit remove`, `minit search`, `minit env`.
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

use crate::Paths;

/// `minit remove NAME [--version V]`
///
/// Removes one version (or all versions) of a package from the store and
/// drops the `~/.local/bin` symlinks that point into the removed tree — but
/// ONLY links that resolve into that tree, so packages sharing a bin are
/// left alone.
pub fn remove(paths: &Paths, name: &str, version: Option<&str>) -> Result<()> {
	let pkg_dir = paths.store.join(name);
	if !pkg_dir.is_dir() {
		bail!("not installed: {name}");
	}
	let versions: Vec<PathBuf> = match version {
		Some(v) => vec![pkg_dir.join(v)],
		None => std::fs::read_dir(&pkg_dir)?
			.filter_map(|e| e.ok())
			.filter(|e| e.path().is_dir())
			.map(|e| e.path())
			.collect(),
	};
	anyhow::ensure!(!versions.is_empty(), "no versions found for {name}");

	for vdir in &versions {
		let bin_dir = vdir.join("bin");
		let removed =
			std::fs::remove_dir_all(vdir).with_context(|| format!("removing {}", vdir.display()));
		if removed.is_ok() {
			if let Ok(links) = std::fs::read_dir(&paths.links) {
				for link in links.filter_map(|e| e.ok()) {
					let path = link.path();
					if Path::new(&path).symlink_metadata().is_err() {
						continue;
					}
					// Drop the link if it pointed into the removed tree.
					if let Ok(target) = std::fs::read_link(&path) {
						let target = if target.is_absolute() {
							target
						} else {
							paths.links.join(target)
						};
						if target.starts_with(vdir) {
							let _ = std::fs::remove_file(&path);
						}
					}
				}
			}
			println!(
				"minit: removed {} {} (bin dir: {})",
				name,
				vdir.file_name().and_then(|s| s.to_str()).unwrap_or("?"),
				bin_dir.display()
			);
		} else {
			removed?;
		}
	}
	// Drop the (now possibly empty) package dir and any dangling links.
	let _ = std::fs::remove_dir(&pkg_dir);
	prune_dangling_links(&paths.links);
	Ok(())
}

/// Removes symlinks in `~/.local/bin` whose targets no longer exist.
pub fn prune_dangling_links(links_dir: &Path) {
	let Ok(entries) = std::fs::read_dir(links_dir) else {
		return;
	};
	for entry in entries.filter_map(|e| e.ok()) {
		let path = entry.path();
		let Ok(meta) = path.symlink_metadata() else {
			continue;
		};
		if meta.is_symlink()
			&& std::fs::read_link(&path)
				.map(|t| !t.exists())
				.unwrap_or(false)
		{
			let _ = std::fs::remove_file(&path);
		}
	}
}

/// `minit search TERM [--from host:port]`
///
/// With `--from`, queries a peer's manifest.json; otherwise searches the
/// local store. Prints `name  versions…` lines matching the term
/// (case-insensitive substring).
pub fn search(paths: &Paths, term: &str, from: Option<&str>) -> Result<()> {
	let term = term.to_lowercase();
	let mut found = 0;
	if let Some(host) = from {
		let url = format!("http://{host}/manifest.json");
		let resp = ureq::get(&url).call().context(format!("GET {url}"))?;
		let body: serde_json::Value = serde_json::from_reader(resp.into_reader())?;
		for pkg in body["packages"].as_array().cloned().unwrap_or_default() {
			let name = pkg["name"].as_str().unwrap_or("");
			if name.to_lowercase().contains(&term) {
				println!("{name}\t{}", pkg["version"].as_str().unwrap_or("?"));
				found += 1;
			}
		}
	} else {
		for name in std::fs::read_dir(&paths.store)?.filter_map(|e| e.ok()) {
			let n = name.file_name().into_string().unwrap_or_default();
			if !name.path().is_dir() || !n.to_lowercase().contains(&term) {
				continue;
			}
			let mut versions: Vec<String> = std::fs::read_dir(name.path())?
				.filter_map(|v| v.ok())
				.filter(|v| v.path().is_dir())
				.filter_map(|v| v.file_name().into_string().ok())
				.collect();
			versions.sort();
			println!("{n}\t{}", versions.join(", "));
			found += 1;
		}
	}
	anyhow::ensure!(found > 0, "no matches for `{term}`");
	Ok(())
}

/// `minit env` — shell snippet that puts the package bin dir on PATH.
/// Usage: `eval "$(minit env)"`.
pub fn env_script(paths: &Paths) {
	let links = paths.links.display();
	// Idempotent: prepend only when missing (works in POSIX sh).
	println!("case \":$PATH:\" in *\":{links}:\"*) ;; *) export PATH=\"{links}:$PATH\" ;; esac");
}

#[cfg(test)]
mod tests {
	use crate::Paths;

	fn test_paths(label: &str) -> Paths {
		let base =
			std::env::temp_dir().join(format!("minit-manage-{}-{label}", std::process::id()));
		crate::Paths {
			cache: base.clone(),
			store: base.join("store"),
			links: base.join("bin"),
			config: base.join("cfg"),
		}
	}

	fn fake_install(paths: &crate::Paths, name: &str, version: &str, bin: &str) {
		let dir = paths.store.join(name).join(version).join("bin");
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(bin), "#!/bin/sh\necho x\n").unwrap();
		std::fs::create_dir_all(&paths.links).unwrap();
		std::os::unix::fs::symlink(dir.join(bin), paths.links.join(bin)).unwrap();
	}

	#[test]
	fn remove_drops_version_and_links_only() {
		let paths = test_paths("remove");
		fake_install(&paths, "hello", "2.12.2", "hello");
		fake_install(&paths, "other", "1", "otherbin");
		// unrelated link that shares nothing
		std::os::unix::fs::symlink(
			paths.store.join("other/1/bin/otherbin"),
			paths.links.join("unrelated"),
		)
		.unwrap();

		super::remove(&paths, "hello", Some("2.12.2")).unwrap();
		assert!(!paths.store.join("hello/2.12.2").exists());
		assert!(!paths.links.join("hello").exists()); // link into removed tree
		assert!(paths.links.join("otherbin").exists()); // other package intact
		assert!(paths.links.join("unrelated").exists());

		super::remove(&paths, "other", None).unwrap();
		assert!(!paths.store.join("other").exists());
		assert!(!paths.links.join("otherbin").exists());
		let _ = std::fs::remove_dir_all(&paths.cache);
	}

	#[test]
	fn prune_dangling_links_removes_broken() {
		let paths = test_paths("prune");
		std::fs::create_dir_all(&paths.links).unwrap();
		std::os::unix::fs::symlink("/nonexistent/target", paths.links.join("broken")).unwrap();
		super::prune_dangling_links(&paths.links);
		assert!(!paths.links.join("broken").exists());
	}

	#[test]
	fn search_lists_installed() {
		let paths = test_paths("search");
		fake_install(&paths, "hello", "2.12.2", "hello");
		assert!(super::search(&paths, "hell", None).is_ok());
		assert!(
			super::search(&paths, "zzz", None).is_err(),
			"no match errors"
		);
		let _ = std::fs::remove_dir_all(&paths.cache);
	}
}
