-- Example minit config: builds GNU hello from source and links it.

minit.build {
  name = "hello",
  version = "2.12.2",
  source = "https://ftp.gnu.org/gnu/hello/hello-2.12.2.tar.gz",
  -- sha256 of hello-2.12.2.tar.gz:
  sha256 = "5a9a996dc292cc24dcf411cee87e92f6aae5b8d13bd9c6819b4c7a9dce0818ab",
  bins = { "hello" },
  build = function(build_dir, prefix)
    print("building hello from", build_dir)
    minit.shell.run { cmd = ("cd %s && ./configure --prefix=%s"):format(build_dir, prefix) }
    minit.shell.run { cmd = ("cd %s && make -j2 && make install"):format(build_dir) }
  end,
}
