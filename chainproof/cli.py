import argparse
import json
from pathlib import Path

from chainproof.main import app
from chainproof.schemas.models import AnalyzerResult, ScanReport


def contract_documents() -> dict[str, dict]:
    return {
        "report.schema.json": ScanReport.model_json_schema(mode="serialization"),
        "analyzer.schema.json": AnalyzerResult.model_json_schema(mode="serialization"),
        "openapi.json": app.openapi(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="ChainProof developer commands")
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate-contracts", help="Write API and JSON schemas")
    generate.add_argument("--output", type=Path, default=Path("contracts"))
    args = parser.parse_args()

    args.output.mkdir(parents=True, exist_ok=True)
    for name, document in contract_documents().items():
        (args.output / name).write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
