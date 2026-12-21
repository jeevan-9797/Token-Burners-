# ChainProof

ChainProof is a software supply-chain security platform from Team Token Burners. It is designed to compare npm and PyPI dependency versions and return an ALLOW, WARN, or BLOCK decision based on newly introduced capabilities, provenance, and reachability.

Phase 2 adds manifest comparison and deterministic risk policy to the backend service and its versioned contracts. The health endpoint and API documentation are live. Scan and export operations return HTTP 501 while live orchestration is pending.

## Setup and startup

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and run these commands from the repository root.

```sh
uv python install 3.11
uv sync --locked --python 3.11
uv run --locked uvicorn chainproof.main:app --host 127.0.0.1 --port 8000
```

Open [health](http://127.0.0.1:8000/health), [Swagger UI](http://127.0.0.1:8000/docs), or [OpenAPI JSON](http://127.0.0.1:8000/openapi.json).

Copy `.env.example` to `.env` to customize local settings. Process environment variables take precedence over `.env`. The defaults are `CHAINPROOF_ENVIRONMENT=development` and `CHAINPROOF_LOG_LEVEL=INFO`. Application lifecycle and exception logs are JSON lines on stderr.

## Verification and contract generation

```sh
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked chainproof generate-contracts
```

Commit regenerated contract files with changes to their source models or routes. The tests check generated schemas and OpenAPI for drift.

- [API contract and synthetic examples](docs/API_CONTRACT.md)
- [Analyzer and store interfaces and team handoff](docs/INTEGRATION_CONTRACT.md)
