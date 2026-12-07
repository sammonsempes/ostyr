# deploy/rd-endpoint

Reproducible Linux build of the RustDesk 1.5.3 device endpoint (RD3B slice S2a). One patch (`patches/0001-build-date-from-source-date-epoch.patch`) and no `flutter` feature: `--features linux-pkg-config`.

## Build

On the `rd-build` lab VM (`LAB_PROFILE=rd-build lab/up.sh <task>`, which leaves the pinned tree in `~/rustdesk` and the crates in `~/.cargo`), as the lab user:

    deploy/rd-endpoint/tests/live.sh <task> good

`build.sh <source-tree> <out-dir> <rd-build-pins.env> <SHA256SUMS>` checks the tree (pinned commit, `hbb_common` at its gitlink, nothing modified or untracked), checks the SHA-256 of the patch against `SHA256SUMS` (refused before any build), drops the build user's egress with nftables, builds twice in turn in the one path `~/b` (each time `rm -rf ~/b`, a fresh copy of the tree, the patch applied with `git apply --check` then `git apply` inside `libs/hbb_common`, a cold target directory, `cargo build --release --locked --offline`), requires the counter of the drop rule to stay 0 after each build, the two `rustdesk` digests to be equal and equal to the one pinned in `SHA256SUMS`, then writes `rustdesk`, `licences.tsv` and `source.tar` (tree, `hbb_common` and `cargo vendor --offline`: the AGPL corresponding source) into the out directory. It fails if any `libsciter*` file exists or the binary needs one. No binary is committed.

The patch makes `hbb_common`'s `gen_version` (called by the build script) take `BUILD_DATE` from `SOURCE_DATE_EPOCH` (UTC, minute resolution, as before) and fail the build when it is unset or not an integer; upstream used `chrono::Local::now()`. The tree is checked pristine before the patch is applied, to a copy only.

Reproducibility inputs: `SOURCE_DATE_EPOCH` is the pinned commit time, `RUSTFLAGS` and `CFLAGS`/`CXXFLAGS` remap the source root, `~/.cargo/registry` and `~/.cargo/git`, the build runs under `env -i` with `LC_ALL=C TZ=UTC`.

## Named residuals

- The digest is reproducible for that build path only (`~/b`): the vendored `openssl-src` embeds the absolute build directory in its `ENGINESDIR`, `MODULESDIR` and `compiler:` configure strings, which neither `-ffile-prefix-map` nor `--remap-path-prefix` reach. The binary carries the path `/home/ubuntu/b/...`, so only the lab user `ubuntu` reproduces it.

- The transitive apt dependencies of the pinned packages are unpinned, and the 15 pins break when Ubuntu publishes the next `-updates` release (the lab script then dies naming the package).
- The `linux-pkg-config` binary links the Ubuntu 24.04 sonames (libvpx9, libaom3, libyuv0): the S4 packaging must install or bundle them.
- The ten -dev packages added in cycle 1b (GStreamer, GTK 3, xcb, xfixes, alsa, pam, ssl) were measured as a sufficient set, not a minimal one: which are strictly required is unmeasured. `scrap` pulls GStreamer on Linux unconditionally.
- Ubuntu's `libyuv-dev` ships no `.pc` file, which `libs/scrap/build.rs` probes: `pkgconfig/libyuv.pc` (committed) supplies it, `build.sh` puts that directory first in `PKG_CONFIG_PATH`.
- `tests/static-test.sh` is a static presence check of `build.sh` (it cannot prove behaviour); behaviour is proved by the live mutants of `tests/live.sh`.
- Sources under `~/.cargo/registry/src` are not re-verified by cargo after the fetch: a changed dependency is caught by the pinned digest, not by cargo.
- The nft counter counts new outbound connections of the build user only; traffic of other users of the VM is not judged.
- Pinning a new upstream version means re-running the build and replacing the digest in `SHA256SUMS` in the same commit.
- The Sciter file check ignores `*.rmeta`, `*.rlib` and `*.d` names: the Rust binding crate `sciter-rs` leaves `libsciter-<hash>.rmeta` in `target/` (not the proprietary library); a planted `libsciter-gtk.so` is refused, and the binary's `DT_NEEDED` is checked separately.
