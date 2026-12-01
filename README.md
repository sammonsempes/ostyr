# Ostyr

Open source IT and security platform in Rust: monitoring, RMM, EDR, SIEM, response, identity, WAF, DNS. Modular, everything as code, AGPL-3.0.

## What it is

Ostyr is an IT platform, not only a cyber one: it monitors and manages the estate (Windows and Linux devices) and detects and responds to threats.

- Modular: each module runs alone or combined with the others, and none depends on another to start.
- Local, deterministic blocking: protection never depends on AI, the server or the network.
- AI under guardrails: investigation and tuning are assisted by AI, bounded by a deterministic validator, circuit breakers and a full history. The default mode is human approval.
- Everything as code: deployment, configuration, rules, policies and playbooks live in Git and roll back from Git. There is no no-code editor.

## Modules

EDR, SIEM and detection, response and cases, AI, identity provider, GRC, WAF, DNS, DHCP, NDR, RMM, CMDB, monitoring, on-call, status page, site collector, vulnerability and compliance.

No listening port is ever opened on a managed device: every flow is initiated by the device. Ostyr's own interface is the only UI; no third-party component exposes one.

## Status

Early development. Nothing is packaged or released yet. The workspace holds one crate per module or shared library in `crates/` (for example `core-api`, `core-audit`, `core-auth`, `siem-schema`, `sigma-sql`, `response-playbooks`, `agent-channel`, `site-collector`, `xdrctl`). Two services have their own run guides: [ostyr-intel](docs/ostyr-intel.md) and the [site collector](docs/site-collector.md).

`tools/` holds the development tools `custom_lint` and `coverage_gate`.

## Build and test

```sh
cargo build
cargo test
```

Before each commit, `.githooks/pre-commit` runs the full gate: `cargo +nightly fmt --check`, `cargo clippy --all-targets -- -D warnings`, `custom_lint`, `cargo +nightly llvm-cov --branch --fail-under-lines 100`, `coverage_gate` and `cargo test --doc`. Enable it with `git config core.hooksPath .githooks`.

## Licence

AGPL-3.0-only, see [LICENSE](LICENSE). The specification is in [docs/spec.md](docs/spec.md).
