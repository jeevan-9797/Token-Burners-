# Analyzer isolation

Install a local Docker engine running Linux containers. The backend addresses the local Unix socket on Unix hosts and the local Docker Engine named pipe on Windows. Build the trusted image from the repository root.

```sh
docker build -f Dockerfile.analyzer -t chainproof-analyzer:local .
```

Set `CHAINPROOF_REGISTRY_WORKER_IMAGE` if using a different trusted local image. The build installs ChainProof and its locked runtime dependencies. Scanned artifacts and credentials are outside the build context. The runtime uses `--pull never` and an empty Docker client configuration. Registry mode rejects the scan if Docker or the image is unavailable. [Docker container runtime](https://docs.docker.com/engine/containers/run/)

## Mode boundaries

| Mode | Analyzer and persistence |
| --- | --- |
| Registry | Static analyzer in a local Docker worker. SQLite stores successful reports. |
| Prepared snapshot | Static analyzer runs in the backend process against operator-prepared local directories. SQLite stores successful reports. |
| Fixture | Predefined observations and process-local history. Reports identify their synthetic origin. |

The registry worker runs as UID and GID 65534, with network disabled, no inherited host environment or Docker socket, all Linux capabilities dropped, and privilege escalation disabled. The root filesystem and input mounts are read-only. A 16 MiB `/tmp` is writable with `noexec`, `nosuid`, and `nodev`. The worker has one CPU, 256 MiB memory with no extra swap, and a process limit of 64. Input is bounded JSON over stdin. Stdout is capped at 512 KiB and validated before scoring. Stderr and package source are excluded from logs.

The worker parses source with AST and Tree-sitter. It does not install or execute the dependency. The CLI copies eligible consumer sources and manifests to a private workspace before mounting them. Hidden files, linked paths, and dependency trees are skipped. Worker evidence retains artifact-relative locations and omits private consumer symbol traces.

The execution deadline is `CHAINPROOF_ANALYSIS_TIMEOUT_SECONDS`. Failed or timed-out workers are removed by name through a bounded cleanup command. Engine loss can prevent cleanup confirmation. Docker shares its Linux kernel or VM with other containers, so a trusted image, current engine, and an appropriately controlled host are prerequisites. Prepared snapshots run without Docker isolation and are intended for trusted local inputs.
