-- e2e config: everything a real install exercises, run inside a container
-- by tests/e2e_containers.rs (and runnable standalone).

minit.machine.set({ key = "e2e", value = "ok" })
assert(minit.machine.get({ key = "e2e" }) == "ok", "machine.set/get round-trip")

local d = minit.cache_dir .. "/e2e"
minit.git({ url = "https://github.com/octocat/Hello-World.git", dest = d .. "/hw" })
assert(minit.fs.exists({ path = d .. "/hw/README" }), "git clone into cache")

local tar = "https://ftp.gnu.org/gnu/hello/hello-2.12.2.tar.gz"
local sha = "5a9a996dc292cc24dcf411cee87e92f6aae5b8d13bd9c6819b4c7a9dce0818ab"
local ok = pcall(
	function() minit.download({ url = tar, dest = d .. "/bad.tar.gz", sha256 = "00" }) end
)
assert(not ok, "download with wrong sha must fail")

minit.build({
	name = "hello",
	version = "2.12.2",
	source = tar,
	sha256 = sha,
	bins = { "hello" },
	build = function(build_dir, prefix)
		print("building hello from", build_dir)
		minit.shell.run({ cmd = ("cd %s && ./configure --prefix=%s"):format(build_dir, prefix) })
		minit.shell.run({ cmd = ("cd %s && make -j2 && make install"):format(build_dir) })
	end,
})
