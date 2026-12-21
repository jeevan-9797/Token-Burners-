import json
import logging
from datetime import UTC, datetime


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        for key in (
            "environment",
            "method",
            "status_code",
            "scan_mode",
            "scan_id",
            "stage",
            "duration_ms",
            "outcome",
            "decision",
            "synthetic",
            "dependency_count",
            "coverage",
        ):
            if key in record.__dict__:
                entry[key] = record.__dict__[key]
        return json.dumps(entry)


def configure_logging(level: str) -> None:
    logger = logging.getLogger("chainproof")
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    logger.handlers[:] = [handler]
    logger.setLevel(level)
    logger.propagate = False
