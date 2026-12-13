# StatePort Source (Archived)

StatePort-Source is an archived early-alpha Python local runtime for running plain-file AI templates with diff review, explicit approval steps, and change receipts. This repository remains public as a read-only archive so the AGPL-3.0-or-later source code and signed Alpha.26 release commit provenance stay verifiable alongside the public website.

## Looking for a plain-file AI workflow today?

If you want a lighter, actively taught plain-file workflow without running a local platform server, start directly with the standalone templates:

- [StudyState_Template](https://github.com/lennertvhoy/StudyState_Template): plain-file study planning, reflections, and progress tracking.
- [ProjectState_Template](https://github.com/lennertvhoy/ProjectState_Template): outcome-first project tracking (`PROJECT.md`, `STATE.yaml`, `AGENTS.md`, and an outcome checker).

For published Alpha.26 release files, measured status, documentation, and the Stateware v2.0 architecture paper, visit the public site:

- <https://lennertvhoy.github.io/StatePort-Site/>
- <https://lennertvhoy.github.io/StatePort-Site/releases/>

## Local source inspection and build

This repository contains the Python packages (`packages/`), local CLI (`./stateport`), loopback web/API/worker services (`apps/`), and container build files (`docker-compose.yml`, `images/`).

```bash
# Verify the local commit against the signed release index on StatePort-Site
git rev-parse HEAD

# Optional: build and run the local loopback stack on Linux (Podman or Docker Compose)
./scripts/install.sh
```

- Compare commit and archive digests against the signed release index on [StatePort-Site technical release files](https://lennertvhoy.github.io/StatePort-Site/download/technical-release-files.html).
- See [INSTALL.md](INSTALL.md) for prerequisites and loopback service ports (`127.0.0.1` only).
- For the container-free Python 3.10+ evaluation flow and its limits, see [docs/LOCAL_ALPHA_QUICKSTART.md](docs/LOCAL_ALPHA_QUICKSTART.md) and [docs/LOCAL_ALPHA_LIMITATIONS.md](docs/LOCAL_ALPHA_LIMITATIONS.md).

Do not use this early-alpha archive for important or sensitive data.

## Security and archive status

This repository is read-only and no longer accepts pull requests or feature requests. See [SECURITY.md](SECURITY.md) for the historical security posture and [docs/ARCHITECTURE_OVERVIEW.md](docs/ARCHITECTURE_OVERVIEW.md) for the component map.

## License

- Source code, schemas, templates, fixtures, and scripts: **AGPL-3.0-or-later** (see [LICENSE](LICENSE)).
- Human-readable documentation: **CC BY 4.0** (see [LICENSES/CC-BY-4.0.txt](LICENSES/CC-BY-4.0.txt) and [LICENSES.md](LICENSES.md)).
- Trademarks and brand assets remain reserved (see [TRADEMARKS.md](TRADEMARKS.md)).
