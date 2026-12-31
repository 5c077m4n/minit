# minit

Nix-like, but **agentless, daemonless and rootless**: no `nix-daemon`, no
`/nix` on the root filesystem, no profiles — just a single Rust binary that
your **Lua config** drives over the `minit` API.

## What it does

1. Reads `~/.config/minit/config.lua` (local) or streams it over SSH (`minit run --host`).
2. For every `minit.build{...}` in the config:
   - fetches the source into the XDG cache (`$XDG_CACHE_HOME/minit`),
   - **verifies it by sha256** before anything else touches it,
   - unpacks it and runs the Lua `build` callback with `(build_dir, prefix)`,
   - symlinks only the binaries your config lists into `~/.local/bin`.
3. `minit.shell.needs` parses shell snippets with **tree-sitter (bash grammar)**
   so you can see which external commands a build actually requires.
4. Configs can also use: `minit.machine` (persistent settings),
   `minit.download` (sha256-verified), `minit.git` (clone/pull),
   `minit.docker` / `minit.compose` — every call is one table of named
   fields, e.g. `minit.docker.run{ image = "alpine", cmd = "uname -a" }`.

Everything runs as your user, locally or on any host you can SSH into —
no agent is installed on the remote side beyond `minit` itself.

## Config example

```lua
-- ~/.config/minit/config.lua
minit.build{
  name = "hello",
  version = "2.12.2",
  source = "https://ftp.gnu.org/gnu/hello/hello-2.12.2.tar.gz",
  sha256 = "<sha256 of that tarball>",
  bins = { "hello" },
  build = function(build_dir, prefix)
    minit.shell.run({ cmd = ("cd %s && ./configure --prefix=%s"):format(build_dir, prefix) })
    minit.shell.run({ cmd = ("cd %s && make && make install"):format(build_dir) })
  end,
}
```

> **Note:** general shell execution is **opt-in** — run
> `minit build --allow-shell <config.lua>` (or `MINIT_ALLOW_SHELL=1`) for
> configs that use `minit.shell.run`; without it `shell.run`, `os.execute`
> and `io.popen` are disabled.

## Commands

| command | what it does |
|---|---|
| `minit build [--allow-shell] [config.lua]` | build everything the config asks for (`--allow-shell` enables `minit.shell.run`) |
| `minit list` | list linked binaries |
| `minit run --host user@host [--config f.lua]` | copy the config over SSH and build remotely |

## Layout

- `$XDG_CACHE_HOME/minit/` — sources, build trees
- `$XDG_DATA_HOME/minit/<name>/<version>/bin/` — installed binaries
- `~/.local/bin/<bin>` — symlinks for exactly the bins your config requests

## Verification

Every artifact fetched is checked against the `sha256` field in your config
before it is unpacked or executed. Nothing runs unverified.

## License

MIT
