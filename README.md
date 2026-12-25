<div align="center">

<img src="docs/assets/ostyr-logo.png" alt="Ostyr logo" width="200">

# Ostyr

**One self-hosted platform to monitor, manage and secure your IT.**

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![gate](https://github.com/sammonsempes/ostyr/actions/workflows/gate.yml/badge.svg)](https://github.com/sammonsempes/ostyr/actions/workflows/gate.yml)
[![windows](https://github.com/sammonsempes/ostyr/actions/workflows/windows.yml/badge.svg)](https://github.com/sammonsempes/ostyr/actions/workflows/windows.yml)
![Rust 1.99.1](https://img.shields.io/badge/rust-1.99.1-orange.svg)
![Status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-red.svg)

</div>

## What Ostyr is

Ostyr is an IT platform that you host yourself, not only a security one. From one installation and one interface it monitors the estate, manages its Windows and Linux devices and detects and responds to threats. It covers monitoring, RMM, EDR, SIEM, incident response, identity, a WAF, DNS and DHCP, as modules that install alone or together. It is written in Rust and licensed AGPL-3.0-only, agent included.

**Status: pre-alpha.** The platform is not packaged or released. Parts run end to end on a lab server, parts are libraries not yet wired into a service, parts are planned. The table below says which.

## Why Ostyr

- **No listening port on managed devices.** Every flow from a device is started by the device.
- **Local, deterministic blocking.** Protection never depends on AI, the server or the network: the agent keeps protecting with its cached policies.
- **Everything as code.** Deployment, settings, rules, policies and playbooks live in files that Git holds, are applied without restart and roll back from Git. There is no no-code editor.
- **One interface.** The only user interface is Ostyr's own; no third-party console or admin page reaches a user.
- **AI under guardrails.** Investigation and tuning are assisted by AI, bounded by a deterministic validator, circuit breakers and a full history. The default mode is human approval.

## How it fits together

```mermaid
flowchart LR
    subgraph Estate
        Agent["Endpoint agent"]
        Collector["Site collector"]
    end
    Agent -- "mTLS agent channel" --> Relay["Relay (layer 4)"]
    Collector -- "mTLS" --> Relay
    Relay --> Gateway["Event gateway"]
    Gateway --> NATS[("NATS JetStream")]
    NATS --> Ingest["SIEM and metrics ingest"]
    Ingest --> CH[("ClickHouse")]
    CH --> Detection["Detection"]
    Detection --> Response["Alerts, cases, playbooks"]
    Response --> PG[("PostgreSQL")]
    Response -- "signed commands" --> Gateway
    User(("User")) --> WAF["WAF"]
    WAF --> API["Platform API"]
    WAF --> UI["Web UI"]
    API --> PG
    API --> CH
    API --> Garage[("Garage S3")]
    UI --> API
    Zitadel["Zitadel identity"] --- UI
    Zitadel --- API
```

Garage S3 (artefacts, backups) is specified but not yet in the compose install.

## Modules and status

"Works" means a binary exists and a service in [`deploy/compose/compose.yaml`](deploy/compose/compose.yaml) runs it in the install described in the [quickstart](docs/quickstart.md); the endpoint agent installed by the quickstart also counts, since it runs on devices, not in compose, and so does a service that an install script under `deploy/` sets up on a host. "Partial" means code exists but is not wired into that install, or covers part of the specification. "Planned" means specified, not built as a running service.

| Module | What it does | Status |
| --- | --- | --- |
| Linux agent | eBPF telemetry, metrics and local response on Linux endpoints, decoy files, Docker container logs, enrolled over an mTLS channel | works |
| Agent channel, relay, event gateway | Device-initiated mTLS transport, layer-4 relay, ingestion to NATS JetStream | works |
| SIEM ingest and detection | Event ingestion to ClickHouse, Sigma rules and correlations on the event stream, alerts | works |
| Metrics and metric alerts | Host metrics in ClickHouse and threshold alerts | works |
| Alerts, cases, CMDB, risk score | Platform API and web UI: alert list, cases, asset inventory, risk | works |
| Response playbooks | Playbook engine fed by alerts | works |
| Identity | Zitadel as the only login, passkey enrolment, no local accounts | works |
| WAF | Caddy with CrowdSec AppSec in front of the web UI and API, fail-closed | works |
| GRC | Frameworks and evidence reports | works |
| Attack paths, hunting | Exposure paths and threat-hunting packs | works |
| On-call | Schedules, escalation, notification routing | works |
| Certificate inventory | Certificate expiry tracking | works |
| Service watch | Discord message when a platform service fails | works |
| Network canary | OpenCanary decoy services on a site host ([guide](deploy/site/README.md)) | works |
| Windows agent | Windows endpoint agent | partial |
| Site collector | Syslog, SNMP traps and flows from a remote site ([guide](docs/site-collector.md)) | partial |
| Status page | Public status page and SLA reports | works |
| DNS and DHCP | Filtering resolver, Kea high availability | partial |
| Remote desktop and shell | RustDesk-based sessions through a relay-only gate; remote shell | partial |
| Vulnerability matching | CVE matching on the package inventory; needs the feeds fetched by `fetch-feeds.sh` | works |
| Patches, compliance, SBOM | Patch inventory and rollout, baselines, software bills of materials | partial |
| Synthetic checks | Active checks | works |
| Traces | Trace ingestion | partial |
| Android device management | Device Owner policy client | partial |
| AI gateway and policy validator | AI triage under a deterministic validator | partial |
| Threat intelligence service | Feed service ([guide](docs/ostyr-intel.md)) | partial |
| NDR | Suricata on a Linux endpoint (`deploy/agent-linux/suricata.sh`), its alerts in the SIEM; the YARA-X scan of extracted files is a library only | partial |
| macOS agent, iOS and iPadOS management | Need external accounts held by the owner | planned (version 2) |

## Try it

You build the platform from source (`packaging/` only holds an example module). [docs/quickstart.md](docs/quickstart.md) takes two Ubuntu 24.04 VMs from nothing to a first alert on one Linux endpoint; most of its server and endpoint commands come from real runs, the rest from the scripts and the code. A lab of throwaway VMs for development lives under `lab/`.

## Quality bar

- Every commit passes a gate: `cargo fmt --check`, `clippy -D warnings`, a custom linter for the project coding rules, 100 % line and branch coverage, and doc tests.
- No `unsafe` outside two named crates, no `unwrap`, no panics, tests in `tests/` only.
- New checks come with a mutation proof that they fail on bad input.
- Behaviour is proved live on throwaway VMs, not only in unit tests.
- Code on a security boundary gets a second, separate security review.

## Roadmap

Version 1 is the first complete release, and later versions follow, but no v1 function is deferred; the full scope is in [docs/spec.md](docs/spec.md). In short:

- Windows and Linux agents with local deterministic blocking and device-initiated channels.
- Detection and SIEM: ECS normalisation, Sigma rules compiled to ClickHouse SQL, stream correlation, hunting.
- Incident response: cases, playbooks, circuit breakers, forensics, AI triage under human approval.
- RMM: scripts, patches, software deployment, remote shell and remote desktop, CMDB.
- Monitoring: metrics, logs, traces, synthetic checks, on-call and a status page.
- Network side: WAF, DNS, DHCP, NDR and a site collector.
- Identity through Zitadel, GRC reporting and Android device management.
- Deferred to version 2: the macOS agent and iOS and iPadOS management.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Licence

AGPL-3.0-only, see [LICENSE](LICENSE).
