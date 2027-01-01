# Contributing

Ostyr is a young project (version 0.1). Open an issue to discuss a change before a large pull request.

## Build and test

```sh
cargo build
cargo test
```

The toolchain is pinned in `rust-toolchain.toml`. Formatting and coverage use `nightly-2026-11-08`, the date that `.github/workflows/gate.yml` pins, and `cargo-llvm-cov`. Run `cargo fetch` first: the gate runs offline.

## The pre-commit gate

Enable the gate once per clone:

```sh
git config core.hooksPath .githooks
```

Each commit then runs, in order, for the crates that it touches and those that depend on them (a change of a workspace file, such as the root `Cargo.toml`, `rust-toolchain.toml` or `.githooks/`, gates everything): `cargo +nightly fmt --check`, `cargo clippy --all-targets -- -D warnings`, `custom_lint`, `cargo +nightly llvm-cov --branch --fail-under-lines 100`, `coverage_gate` and `cargo test --doc`. A change is accepted only when all of them pass; never skip the hook.

## Code rules

- Keep it simple and readable; prefer an existing maintained crate to custom code.
- No `unsafe` outside `crates/sys-windows` and `crates/ebpf-probes`.
- No `unwrap`, `expect`, `panic!`, slice indexing, `println!` or `//` comments in `src/` or `tests/`. Return errors and keep their cause.
- Functions have a single exit point; no recursion, no `break` or `continue`.
- Structs and enums hold data only; logic lives in free functions.
- Tests live in `tests/`, return `Result` and use `?`. Line and branch coverage stay at 100 %.
- Everything committed is in English.

## Commits

One coherent change per commit. The title is a single line of at most eight words, with no body.

## Licence

Ostyr is AGPL-3.0-only. By contributing you agree that your contribution is licensed under the same terms.
