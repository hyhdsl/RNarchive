# RNarchive fuzz targets

These targets exercise the untrusted-archive parsers without writing files:

- `zip`: open and test ZIP archives.
- `sevenz`: open and test 7z archives.
- `tar`: test tar, tar.gz, tar.bz2 and tar.xz input.
- `xz`: exercise the project XZ container reader directly (all check/filter paths).

The targets use smaller limits than the CLI defaults to keep fuzzing bounded.
They require a nightly toolchain and `cargo-fuzz`; they are a release-hardening
tool, not a blocking normal CI gate.

On Windows, `cargo fuzz` also needs the LLVM/ASAN runtime matching the
toolchain (for example `clang_rt.asan_dynamic_runtime_thunk-x86_64.lib`);
without it the target still checks with `cargo check`, but the sanitizer build
fails at link time.

```sh
cargo install cargo-fuzz --version 0.13.2 --locked
cargo +nightly fuzz run zip -- -max_total_time=30
cargo +nightly fuzz run sevenz -- -max_total_time=30
cargo +nightly fuzz run tar -- -max_total_time=30
cargo +nightly fuzz run xz -- -max_total_time=30
```
