# StatePort

> **Archival notice:** This repository is archived and read-only. This document is preserved as a historical snapshot of the Alpha-series project contract; no further releases are planned.

## User

The primary user is a student or project owner on a fresh Windows 11 machine
with Ubuntu 24.04 under WSL2. They should not need to understand StatePort's
release machinery, container internals, or repository layout.

## Outcome

The user visits the StatePort site, reads clear and accurate documentation,
copies one installer command into fresh Ubuntu WSL, and gets a complete working
StatePort. From the product UI they can import and use the real ProjectState and
StudyState templates and any other template that satisfies the supported public
template contract. The API, worker, execution host, persistence, restart, and
template actions work together; success is not limited to a compiled frontend.

## Owner acceptance additions (2026-09-05)

The next product session must establish both UI correctness and UI completeness.
Every visible feature must work through its real backend/orchestration effect,
including durable state and failure/recovery behavior. Separately, all operations
needed for the supported product journey must be available in the UI. Inspect
container/workspace lifecycle controls, coding-agent/provider selection and
management, orchestration, approvals, execution, results and recovery explicitly.
An API or CLI capability alone does not satisfy a required UI operation. Inventory
supported and intended agents/providers; record missing implementations or controls
honestly rather than silently shrinking the supported product to what already works.

The product must run efficiently on a decent office laptop: a decent general-purpose
CPU, 16 GB total system RAM, SSD storage and integrated graphics. No discrete GPU
may be required for the supported product journey. Exact CPU and free-disk figures
are not specified. Measure the complete installed stack, including WSL/container
and browser overhead, idle and representative active workloads, CPU, memory, swap,
disk growth and responsiveness. Leave usable capacity for ordinary office work;
do not treat all 16 GB as StatePort's memory budget. Identify and remove unnecessary
services, polling, duplicate work and unbounded concurrency using measurements.
Resource reductions must preserve functionality, persistence and isolation.

A dependable anonymous installer remains a foundation of acceptance. Agent-owned
UI and efficiency checks must ultimately run against the complete installed product;
a developer environment alone does not establish readiness. Routine qualification
runs in bounded virtualization and containers; the office-laptop hardware target is
a product requirement, not a claim of measured compatibility on every laptop model.

## Scope

- Clear public documentation centered on the supported user journey.
- One anonymous, integrity-checked installer command for Windows 11 + WSL2 +
  Ubuntu 24.04 AMD64 (archived at Alpha.26 on `StatePort-Site`), plus the Linux
  source-checkout Compose path documented in `INSTALL.md`.
- A working web UI, control API, worker, execution host, persistent state, and
  reboot survival.
- A general external-template lifecycle: resolve or select source, validate,
  materialize an isolated instance, register it, expose honest capabilities and
  actions, execute approved work, persist results, and recover safely.
- Proven journeys for the actual ProjectState template, actual StudyState
  template, and an independent third valid template.
- Immutable published release artifacts across the archived Alpha series.

## Follow-on direction (historical, unbuilt)

Planned follow-on ideas recorded before archival included a mechanical
autonomous-run supervisor, quota-aware provider routing, an optional
external-companion contract, a built-in resource governor, and multi-session
supervision as optional capability-gated adapters. None of these were built
before the repository was archived.

## Non-goals

- Calling a frontend build, unit-test count, synthetic fixture, staged installer,
  or simulated WSL identity a completed product.
- Replacing the one-line public installer path for Windows 11 + WSL2 with manual
  dependency setup or a second launcher (the Linux Podman/Docker Compose path in
  `INSTALL.md` is a separate source-checkout developer option, not a replacement
  for the WSL2 one-line installer).
- Supporting WSL1, macOS, native Windows without WSL2, or arbitrary untrusted
  template behavior in the Alpha series.
- Claiming human acceptance, independent audit, stability, or production
  qualification without the corresponding evidence.
- Workflow machinery, counters, control-head rebinding, or release ceremony that
  does not reduce a user-visible uncertainty.

## Durable constraints

- ProjectState coordination files are never application runtime dependencies.
- Published versioned/signed artifacts are immutable and provenance remains
  exact from source tree through installed runtime.
- Templates never grant themselves authority. Requested capabilities must be
  intersected with explicit instance/operator grants.
- No browser or public client receives a host control socket, signing secret, or
  third-party subscription credential.
- Destructive, privileged, external, and non-idempotent effects fail closed and
  remain attributable.
- Qualification distinguishes the genuine fresh Windows 11 WSL2 Ubuntu 24.04
  path from QEMU, staged transport, prepared hosts, and local development.
- The human owns these outcome and acceptance boundaries. Agents may make them
  more observable but may not weaken them.
