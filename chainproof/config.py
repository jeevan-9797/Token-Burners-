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
