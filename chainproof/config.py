from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CHAINPROOF_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    scan_mode: Literal["real", "fixture"] = "real"
    analyzer: Literal["static", "disabled"] = "disabled"
    report_store: Literal["sqlite", "disabled"] = "sqlite"
    analysis_timeout_seconds: float = Field(default=10, gt=0, allow_inf_nan=False)
    cors_origins: list[str] = Field(default_factory=list)
    report_db_path: Path | None = None
    case_dir: Path | None = None
    demo_cases_enabled: bool = False
    registry_enabled: bool = False
    advisory_lookup_enabled: bool = False
    registry_worker_image: str = Field(
        default="chainproof-analyzer:local", pattern=r"^[A-Za-z0-9][A-Za-z0-9./:@_-]{0,254}$"
    )
    registry_timeout_seconds: float = Field(default=12, gt=0, le=60)
    registry_artifact_bytes: int = Field(default=16 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    registry_extracted_bytes: int = Field(default=64 * 1024 * 1024, ge=1024, le=256 * 1024 * 1024)
    registry_max_dependencies: int = Field(default=10, ge=1, le=25)
    registry_concurrency: int = Field(default=2, ge=1, le=4)
