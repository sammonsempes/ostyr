# deploy/rd-endpoint

Reproducible Linux build of the RustDesk 1.5.3 device endpoint (RD3B slice S2a). One patch (`patches/0001-build-date-from-source-date-epoch.patch`) and no `flutter` feature: `--features linux-pkg-config`.

## Build

On the `rd-build` lab VM (`LAB_PROFILE=rd-build lab/up.sh <task>`, which leaves the pinned tree in `~/rustdesk`, the crates in `~/.cargo` and the build user `rdbuild`), as the lab user:

    deploy/rd-endpoint/tests/live.sh <task> good

`build.sh <source-tree> <out-dir> <rd-build-pins.env> <SHA256SUMS>` checks the tree (pinned commit, `hbb_common` at its gitlink, nothing modified or untracked), checks the SHA-256 of the patch against `SHA256SUMS` (refused before any build), and checks the build user before each run (`rdbuild` exists, no supplementary group, no sudo, no linger, home mode 0700, `fs.protected_hardlinks=1`, and `rdbuild` cannot write the out directory, its parent, the script directory or the staging directory). It drops every packet of `rdbuild` with nftables (loopback included) and builds twice in turn. Each build is one transient unit (`sudo systemd-run --wait --pipe --collect --uid=rdbuild -p KillMode=control-group -p RuntimeMaxSec=... -p NoNewPrivileges=yes -p PrivateTmp=yes`) whose tree, registry, git checkouts and script directory are read-only bind mounts under an empty read-only `TemporaryFileSystem` over the lab user's home. Inside it `unit-build.sh` (as `rdbuild`) cleans `/home/rdbuild`, copies the tree to `~/b`, applies the patch (`git apply --check` then `git apply` in `libs/hbb_common`) and runs `cargo build --release --locked --offline` with a cold target directory and a fresh `CARGO_HOME` whose `registry` and `git` are links to the read-only mounts. When the unit's main process exits, systemd kills every process left in its control group. After each unit `pgrep -u rdbuild` must find nothing, the nft counter must read 0, and the binary is copied out as the lab user (`sudo -u rdbuild cat | tee`) and hashed. Then the two digests must be equal and equal to the one pinned in `SHA256SUMS`; the copy in the out directory is hashed again and every later check (Sciter `DT_NEEDED`, the final line) reads that copy, which is compared once more with the pin and both digests. `licences.tsv` (`cargo metadata`) and `source.tar` (tree, `hbb_common`, `cargo vendor --offline`, and `rd-endpoint/` with the applied patch, `build.sh`, `unit-build.sh` and `pkgconfig/libyuv.pc`: the AGPL corresponding source) are written beside it. It fails if any `libsciter*` file exists (searched as the lab user and as `rdbuild`, a `find` error fails) or the binary needs one. No binary is committed.

Anything that consumes `out/rustdesk` re-hashes it against the committed `SHA256SUMS`: the lab user has sudo, so the out directory is not trusted after the script exits (a detached process of the lab user could swap the file later; no check inside the script can stop that).

The patch makes `hbb_common`'s `gen_version` (called by the build script) take `BUILD_DATE` from `SOURCE_DATE_EPOCH` (UTC, minute resolution, as before) and fail the build when it is unset or not an integer; upstream used `chrono::Local::now()`. The tree is checked pristine before the patch is applied, to a copy only.

Reproducibility inputs: `SOURCE_DATE_EPOCH` is the pinned commit time, `RUSTFLAGS` and `CFLAGS`/`CXXFLAGS` remap the source root, the cargo home registry and git checkouts, the build runs under `env -i` with `LC_ALL=C TZ=UTC`. The build user `rdbuild` is created by `lab/rd-build-vm.sh` (a normal user, home `/home/rdbuild` mode 0700, no supplementary group, no sudoers entry, no linger); nothing else writes under it.

## Named residuals

- The digest is reproducible for that build path only (`/home/rdbuild/b`): the vendored `openssl-src` embeds the absolute build directory in its `ENGINESDIR`, `MODULESDIR` and `compiler:` configure strings, which neither `-ffile-prefix-map` nor `--remap-path-prefix` reach. The binary carries the path `/home/rdbuild/b/...`.
- The transitive apt dependencies of the pinned packages are unpinned, and the 15 pins break when Ubuntu publishes the next `-updates` release (the lab script then dies naming the package).
- The `linux-pkg-config` binary links the Ubuntu 24.04 sonames (libvpx9, libaom3, libyuv0): the S4 packaging must install or bundle them.
- The ten -dev packages added in cycle 1b (GStreamer, GTK 3, xcb, xfixes, alsa, pam, ssl) were measured as a sufficient set, not a minimal one: which are strictly required is unmeasured. `scrap` pulls GStreamer on Linux unconditionally.
- Ubuntu's `libyuv-dev` ships no `.pc` file, which `libs/scrap/build.rs` probes: `pkgconfig/libyuv.pc` (committed) supplies it, `unit-build.sh` puts that directory in `PKG_CONFIG_PATH`.
- `tests/static-test.sh` is a static presence check of `build.sh` and `unit-build.sh` (it cannot prove behaviour, except the survivor check which it runs against a stub `pgrep`); behaviour is proved by the live cases of `tests/live.sh`.
- Sources under `~/.cargo/registry/src` are not re-verified by cargo after the fetch: a changed dependency is caught by the pinned digest, not by cargo.
- Pinning a new upstream version means re-running the build and replacing the digest in `SHA256SUMS` in the same commit.
- The Sciter file check ignores `*.rmeta`, `*.rlib` and `*.d` names: the Rust binding crate `sciter-rs` leaves `libsciter-<hash>.rmeta` in `target/` (not the proprietary library); a planted `libsciter-gtk.so` is refused, and the binary's `DT_NEEDED` is checked separately.

## Named residuals (cycle 2 and 3)

- R1: the lab user has passwordless sudo, so the nft counter cannot prove "no network during the build" for the lab user's own processes (a `sudo -n curl` got HTTP 200 with the counter at 0); the counter covers `rdbuild` only. The pin of the binary digest protects the output.
- R2: the patch is hashed once (`check_patch`) and applied by path in each run (the script directory is a read-only mount for `rdbuild`; the lab user could still change it between the hash and the apply); the binary pin catches any effect.
- R3: the Sciter file check skips `$HOME/.cache/*` and the `*.rmeta`, `*.rlib` and `*.d` suffixes, is case-sensitive and needs the `lib` prefix; the delivered binary is checked separately (it must be an ELF readelf reads, with no Sciter in `DT_NEEDED`).
- R4: apt packages are pinned by version and the signed archive index, not by SHA-256; `hbb_common` is pinned by its SHA-1 gitlink.
- R5: an ignored file in the source tree (`.env`, a pre-filled `target/`) passes the clean check (`git status` does not list it) and is copied into the build tree; it is not in `source.tar`; the binary pin covers it.
- R6: a `kill -9` of `build.sh` leaves the nft table `rd_build_egress` (fail closed: it drops `rdbuild`'s packets) and the staging directory; the next run clears the table. Any other failed run removes `out/rustdesk`, the table and the staging directory (exit trap).
- R7: a truncated ELF passes `check_no_sciter_binary`; it is reachable only after the SHA-256 matched the pin.
- The `rdbuild` uid can reach `systemd-resolved` over D-Bus or varlink (AF_UNIX, not counted by the nft rule); `PrivateNetwork=yes` is not used because the counter would then always read 0. The drop rule has no loopback exception, so the resolver stub at 127.0.0.53 is dropped and counted.
- `build_one` runs in the main shell (errexit is on), every step ends in `|| die`; the digest of the copy decides.
