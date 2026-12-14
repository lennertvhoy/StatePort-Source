# Open-Core Model

> **Historical design record (archived):** The `StatePort-Source` repository is archived and read-only. No hosted or commercial StatePort Cloud service is planned, and this repository is no longer accepting pull requests. This document preserves the licensing boundary designed during development.

## Open-source components

The following components were designed as the open-source core:

- **StateSpec specification**: the file-based state contract (legacy machine identifiers remain compatible with StateDD).
- **StatePort Runner (local)**: the headless agent runner.
- **Template validator**: schema and contract validation.
- **Template lifecycle and fixture tooling**: canonical-source descriptors,
  synthetic public-safe test fixtures, and compatibility readers. Canonical
  domain template repositories retain their own content authority.
- **Admin CLI**: local command-line interface.
- **Telegram adapter basics**: thin adapter skeleton.
- **Documentation**: architecture, security, GDPR, and deployment docs.

## Paid/hosted components (never built)

The following were planned as commercial or hosted-only extensions before the project was archived:

- **StatePort Cloud**: managed control plane.
- **Managed deployments**: Azure deployment as a service.
- **Team permissions**: multi-user instances and role-based access.
- **Cost dashboard**: quotas, usage, and budget visualisation.
- **Backups and exports**: managed backup/restore workflows.
- **Private templates**: proprietary or customer-specific templates.
- **Enterprise support**: SLAs and dedicated support.
- **Compliance packs**: pre-built DPA templates, audit reports, etc.
- **Advanced audit analytics**: search, alerting, retention management.

## Boundary principle

The open-source core was designed to be usable on its own for a single user or small team with local files and local runners, without artificially limiting local features.

## License

StatePort code and StateSpec artifacts are licensed under **AGPL-3.0-or-later**, and human-readable documentation is licensed under **CC BY 4.0**. See [`LICENSE`](../LICENSE) and [`LICENSES.md`](../LICENSES.md).

## Contribution

This repository is archived and read-only and is no longer accepting pull requests or external contributions. Public template repositories (`ProjectState_Template`, `StudyState_Template`) remain independently maintained under their own repositories and licenses.
