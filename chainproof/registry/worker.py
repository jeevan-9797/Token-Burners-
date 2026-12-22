"""Container entrypoint. Only static analysis of the read-only inputs is allowed."""

import json
import sys
from pathlib import Path

from chainproof.analyzer import ChainProofAnalyzer
from chainproof.schemas.models import Coverage, DependencyChange
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair

ROOT = Path("/inputs")
INPUT_LIMIT = 64 * 1024


def analyze_inputs(data: bytes, root: Path = ROOT) -> str:
    if len(data) > INPUT_LIMIT:
        raise ValueError("Worker input exceeds size limit.")
    payload = json.loads(data)
    dependency = DependencyChange.model_validate(payload["dependency"])
    old_root = root / "old" if payload["has_old"] else None
    app = ApplicationContext(root / "app" if payload["has_app"] else None)
    metadata = AnalysisMetadata(
        payload["old_metadata"], payload["new_metadata"], registry_only=True
    )
    result = ChainProofAnalyzer().analyze(
        ArtifactPair(dependency, old_root, root / "new"), app, metadata
    )
    sides = (metadata.old, metadata.new) if old_root is not None else (metadata.new,)
    if any(not side or not any(side.values()) for side in sides):
        result.coverage = Coverage.PARTIAL
    # Keep evidence categories and file/line locations. Consumer symbol traces can be private.
    for item in result.evidence:
        item.message = item.message.partition(" via ")[0]
    return result.model_dump_json()


def main() -> int:
    try:
        sys.stdout.write(analyze_inputs(sys.stdin.buffer.read(INPUT_LIMIT + 1)))
    except Exception:
        # Do not expose source text or exceptions from parse failures.
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
