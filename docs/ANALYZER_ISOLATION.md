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

## Release verification

On a Linux Docker host with cgroup v2, run from the repository root.

```sh
docker version
docker info
docker build -f Dockerfile.analyzer -t chainproof-analyzer:local .
uv run --locked python scripts/verify_registry_isolation.py --out out/release-verification
```

The script probes the real container's network interfaces, UID and GID, read-only mounts, writable tmpfs, capability policy, and cgroup controls. It validates actual structured analyzer output on a controlled source pair, exercises timeout and container cleanup, and compares the two public updates through the API and CLI. The output contains saved report IDs, integrity, factors, evidence, coverage, per-stage durations, and all three exports. A Docker engine or image failure returns exit code 2.

Tabitha can trigger **Verify registry isolation** by pushing the verified backend commit to a dedicated verification branch.

```sh
git fetch origin backend
git push origin FETCH_HEAD:refs/heads/codex/registry-isolation-verify-phase-5-1
```

The Ubuntu job builds the worker, runs the locked checks, and uploads `chainproof-registry-verification`. Use a new branch suffix for another run of the same commit. Keep the release verification blocked until the job produces both `isolation.json` and `live-summary.json` with successful checks. [GitHub Actions branch filters](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushbranchestagsbranches-ignoretags-ignore)
