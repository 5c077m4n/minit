# AGENTS.md — minit

Instructions for AI agents (and humans) working on this repository.

**minit** is a Nix-like, daemonless/rootless package builder: packages are
declared in **Lua** (`~/.config/minit/config.lua`), built **from source**
locally with **no root privileges and no daemon**, stored in XDG directories,
and symlinked into `~/.local/bin`. It also ships packages p2p over HTTP and
installs to remote hosts over SSH.

## Commands

Toolchain is at `~/.cargo/bin` — **not on PATH**; use `~/.cargo/bin/cargo`
(or prefix PATH). Cargo release builds are slow on the Pi — run long builds
as tracked background processes and wait, never re-run them.

```sh
~/.cargo/bin/cargo fmt && ~/.cargo/bin/cargo check   # types
~/.cargo/bin/cargo test                               # behavior
~/.cargo/bin/cargo clippy -- -D warnings              # lint gate
~/.cargo/bin/cargo build --release                    # artifact
```

**Commits are blocked** by `.githooks/pre-commit` (active via
`git config core.hooksPath .githooks`): it runs `cargo fmt --check` and
`cargo clippy -- -D warnings`. Fix violations before committing; do not
bypass the hook.

End-to-end verification (the real acceptance test):

```sh
./target/release/minit build examples/config.lua   # fetch → sha256 → build → link
~/.local/bin/hello                                  # → "Hello, world!"
```

Re-run this after any change to the build pipeline, sandbox, or linking.

## Architecture

```
src/main.rs    CLI: build, list, run (SSH), serve, pull, install (SSH ship),
               keygen; Paths (XDG dirs)
src/api.rs     Lua API via mlua — every function takes ONE table argument with
               named fields (self-documenting calls): minit.build{...},
               minit.fs.{read,write,exists,mkdir,copy}{path,...},
               minit.shell.run{cmd}, minit.shell.needs{script},
               minit.verify{path, sha256}, minit.machine.get{key} /
               minit.machine.set{key, value} (JSON key/value store in
               $XDG_DATA_HOME/minit/machine.json), minit.download{url, dest,
               sha256} — verify-then-land, minit.git{url, dest, ref?} —
               shallow clone or fetch+checkout FETCH_HEAD update,
               minit.docker.run{image, cmd?, argv?, volumes?, env?, workdir?,
               remove?} / minit.docker.pull{image}, and
               minit.compose.up{file, project?, build?} /
               minit.compose.down{file, project?} (both need a docker daemon)
src/build.rs   pipeline: fetch → sha256 verify → extract → Lua build callback
               (build_dir, prefix) → symlink bins into ~/.local/bin
src/shell.rs   tree-sitter-bash extraction of command names from snippets
src/sandbox.rs build-command sandbox: trait BuildSandbox, tier chain
src/serve.rs   p2p: `minit serve` daemon (manifest.json + /pkg/... over HTTP),
               `minit pull`, Ed25519 signing (keygen), PSK encryption
src/ship.rs    `minit install --host` — locally built packages bundled into ONE
               tar.gz, shipped over SSH, sha256-verified remotely, linked on
               the remote
```

### Sandbox tiers (src/sandbox.rs)

`trait BuildSandbox { name, run(cmd, paths) }`; tiers are tried in order and
return `Err` when unusable so the next tier runs:

1. **microsandbox microVM** — only with cargo feature `sandbox-msb`; requires
   `msb server` + KVM/Hypervisor.framework; `MINIT_MSB_IMAGE` selects the image.
2. **Landlock** (Linux ≥5.13) — read/exec on `/`, write only in
   cache/store/tmp, network denied (ABI v4+). Thread-local: `restrict_self()`
   is applied inside a throwaway thread that then `exec`s `sh -c`.
3. **OCI build container** — testcontainers crate (feature `blocking`);
   build dirs bind-mounted at their REAL host paths; `--network none`;
   image from `MINIT_BUILD_IMAGE` (default `alpine:latest`); requires any
   Docker-API daemon (`DOCKER_HOST`).
4. **Seatbelt** (macOS) — `sandbox-exec -p` profile: deny default, allow
   exec/read everywhere, write only our dirs.
5. **Unsandboxed** — loud WARNING, builds still work.

## Invariants (do not break)

- **`unsafe_code = "forbid"`** (Cargo `[lints]`): no `unsafe`, no raw
  pointers. Share state with mlua closures via `Rc<RefCell<...>>`.
- **Every artifact is sha256-verified before it is unpacked, executed, or
  linked** — sources, p2p transfers, SSH installs, `minit.download`. Transfer
  digests are computed over the exact bytes sent (tar.gz built in memory,
  hashed, sent); downloads are hashed from the temp file and only moved to
  their destination when the hash matches.
- **Ed25519 signatures** sign the plaintext digest; clients refuse signed
  packages when no trusted key (`~/.config/minit/trusted.pub` / `--pubkey`).
- **PSK encryption (ChaCha20-Poly1305, HKDF-SHA256)** never sends the key
  with the payload — it is agreed out of band, full stop.
- Rustfmt `hard_tabs = true`; all of `std::os::unix` is fine but means the
  codebase is POSIX-only (Linux + macOS by design).
- mlua 0.10 API takes ONE generic: `args.get::<V>()`, `call::<R>()`; the
  `anyhow` feature is required for `?` on LuaError.

## Layout on disk (user machine, not the repo)

- `$XDG_CACHE_HOME/minit` — sources, build trees
- `$XDG_DATA_HOME/minit/<name>/<version>/bin` — installed binaries
- `~/.local/bin/<bin>` — symlinks for exactly the bins requested in config
- `~/.config/minit/config.lua` — package declarations (see `examples/`)
- `~/.config/minit/minit.key` / `minit.pub` — Ed25519 keypair (`minit keygen`)

## Platform notes (verified limits on the dev host)

- Dev host is a Raspberry Pi (aarch64, Debian trixie, no sudo):
  - Landlock LSM is **not enabled** (create_ruleset → ENOSYS) — the Landlock
    tier cannot be *exercised* here; container tier or fallback runs instead.
  - No `/dev/kvm` → the microsandbox tier cannot run here.
  - No Docker/Podman daemon → container tier needs a daemon elsewhere or the
    unprivileged podman install (trixie debs: podman 5.4.2 + conmon + crun +
    libsubid5 + libgpgme11t64 via `dpkg -x ~/.local`; sid debs need newer
    glibc — do not mix suites).
- macOS: `sandbox-exec` tier is cross-check-only (see below); Apple Silicon
  requires ad-hoc `codesign -s -` on installed binaries — not yet implemented.
- Cross-checking macOS code paths: `rustup target add aarch64-apple-darwin`
  then check the platform code in an isolated scratch crate — full-crate
  `cargo check --target` fails on `ring`'s build script (needs Apple
  toolchain), which is unrelated to our code.
- sshd on the dev container is not ours; for SSH testing use a user-run
  dropbear on port 2222 (dropbear debs unpack to `~/.local/opt2`,
  `LD_LIBRARY_PATH` needed for libtomcrypt/libtommath).

## Test recipes

- p2p serve/pull: start a peer daemon with a separate store
  `XDG_DATA_HOME=/tmp/minit-peer-store minit serve --port 14414 --psk ... --foreground`
  as a tracked background process, then `minit pull NAME --from
  127.0.0.1:14414 --psk ...`. Exercise: no psk (must fail), wrong psk (must
  fail at AEAD), correct psk (must succeed). Kill stale daemons with
  `pgrep -x minit` — `pgrep -f "minit serve"` matches your own shell.
- SSH install: user-run dropbear on port 2222 (`~/.local/opt2/usr/sbin/dropbear
  -r <hostkey> -p 2222`), then `minit install --host localhost --port 2222`.
- Adding a new sandbox test: config that tries to write outside the allowed
  dirs or reach the network must fail loudly with captured stderr.

## Commit style

Conventional commits, one logical change per commit; the pre-commit hook is
part of the review — treat clippy warnings as release blockers.
