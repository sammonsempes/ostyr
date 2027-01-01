<div align="center">

<img src="docs/assets/ostyr-logo.png" alt="Ostyr logo" width="200">

# Ostyr

**One self-hosted platform to monitor, manage and secure your IT.**

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![gate](https://github.com/sammonsempes/ostyr/actions/workflows/gate.yml/badge.svg)](https://github.com/sammonsempes/ostyr/actions/workflows/gate.yml)
[![windows](https://github.com/sammonsempes/ostyr/actions/workflows/windows.yml/badge.svg)](https://github.com/sammonsempes/ostyr/actions/workflows/windows.yml)
![Rust 1.99.1](https://img.shields.io/badge/rust-1.99.1-orange.svg)
![Release: 0.1.0](https://img.shields.io/badge/release-0.1.0-blue.svg)

</div>

## What Ostyr is

Ostyr is an IT platform that you host yourself, not only a security one. From one installation and one interface it monitors the estate, manages its Windows and Linux devices and detects and responds to threats. It covers monitoring, RMM, EDR, SIEM, incident response, identity, a WAF, DNS and DHCP, as modules that install alone or together. It is written in Rust and licensed AGPL-3.0-only, agent included.

**Status: 0.1.0 is released** (security and supervision). It is a first version, proved in a lab. You install the platform and the Linux and Windows agents from the published images; the site collector is built from source. Parts run end to end, parts are libraries not yet wired into a service, parts are planned. The table below says which.

## Why Ostyr

- **No listening port on managed devices.** Every flow from a device is started by the device.
- **Local, deterministic blocking (goal).** Protection must never depend on AI, the server or the network. In this version the agents detect and alert, and the web firewall records attacks; neither blocks an attack by itself.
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

"Works" means a binary exists and a service in [`deploy/compose/compose.yaml`](deploy/compose/compose.yaml) runs it in the install described in the [quickstart](docs/quickstart.md); the endpoint agent installed by the quickstart also counts, since it runs on devices, not in compose, and so does a service that an install script under `deploy/` sets up on a host. "Partial" means code exists but is not wired into that install, or covers part of the specification. "Not planned" means outside the current roadmap.

| Module | What it does | Status |
| --- | --- | --- |
| Linux agent | eBPF telemetry, metrics and local response on Linux endpoints, decoy files, Docker container logs, enrolled over an mTLS channel | works |
| Agent channel, relay, event gateway | Device-initiated mTLS transport, layer-4 relay, ingestion to NATS JetStream | works |
| SIEM ingest and detection | Event ingestion to ClickHouse, Sigma rules and correlations on the event stream, alerts | works |
| Metrics and metric alerts | Host metrics in ClickHouse and threshold alerts | works |
| Alerts, cases, CMDB, risk score | Platform API and web UI: alert list, cases, asset inventory, risk | works |
| Response playbooks | Playbook engine fed by alerts | works |
| Identity | Zitadel as the only login, passkey enrolment, no local accounts | works |
| WAF | Caddy with CrowdSec AppSec in front of the web UI and API, fail-closed; the shipped mode detects attacks and does not block them | works |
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
| macOS agent, iOS and iPadOS management | Need external accounts | not planned |

## Try it

You install the platform from the published images, or build it from source (`packaging/` only holds an example module). The Linux and Windows agents come with the images; the site collector is built from source. [docs/quickstart.md](docs/quickstart.md) takes two Ubuntu 24.04 VMs from nothing to a first alert on one Linux endpoint; most of its server and endpoint commands come from real runs, the rest from the scripts and the code. A lab of throwaway VMs for development lives under `lab/`.

## Known limits

Of version 0.1.1:

- Attacks seen by the web firewall are recorded by CrowdSec only; the page of alerts does not show them yet. On the server, in `deploy/compose`, `sudo docker compose exec crowdsec cscli alerts list` shows them.
- A power cut can lose the last 30 seconds or so of events, and on a slow disk it can stop the creation of alerts until [a repair](deploy/compose/README.md#after-a-power-cut-natsinit-ends-with-an-error). With Discord set up, the platform tells you within about 20 minutes.
- On Windows, a program run by a user of the PC, made for that, can still stop the agent when it restarts (the platform then says within minutes that the PC does not answer), or hold back its security events for as long as it runs (no alert today).
- A user of a Windows PC can break `C:\ProgramData`, a directory of Windows, with a mark of cloud files: the agent is then silent and the PC may not start again. [The cure](deploy/agent-windows/README.md#restarts-after-a-failure) works while the PC still runs.

## Quality bar

- Every commit passes a gate: `cargo fmt --check`, `clippy -D warnings`, a custom linter for the project coding rules, 100 % line and branch coverage, and doc tests.
- No `unsafe` outside two named crates, no `unwrap`, no panics, tests in `tests/` only.
- New checks come with a mutation proof that they fail on bad input.
- Behaviour is proved live on throwaway VMs, not only in unit tests.
- Code on a security boundary gets a second, separate security review.

## Roadmap

The work follows small versions. 0.1, security and supervision, is out. Next come 0.2 family workstations, 0.3 network, 0.4 access from the Internet, 0.8 minor defects, 1.0 a whole homelab on Ostyr. Work on the other modules waits; their code stays in the repository. The full specification is in [docs/spec.md](docs/spec.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Licence

AGPL-3.0-only, see [LICENSE](LICENSE). The images carry the licences of the third-party software they hold in `/usr/share/licenses/ostyr`.
