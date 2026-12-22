"""Typed input and output models for the static dependency analyzer."""

from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
from typing import Literal

from pydantic import Field, field_validator, model_validator

from chainproof.policy import Capability
from chainproof.schemas.models import (
    AnalyzerResult as SchemaAnalyzerResult,
)
from chainproof.schemas.models import (
    Change,
    Coverage,
    DependencyChange,
    Ecosystem,
    Evidence,
    NonEmpty,
    PackageId,
    Reachability,
    RiskFactors,
    Score,
)
from chainproof.services.interfaces import (
    AnalysisMetadata,
    Analyzer,
    ApplicationContext,
    ArtifactPair,
)

CAPABILITY_SCORES: frozenset[int] = frozenset({0, 30, 60, 100})
PROVENANCE_SCORES: frozenset[int] = frozenset({0, 20, 60})
REACHABILITY_SCORES: frozenset[int] = frozenset({0, 50, 100})
OBFUSCATION_SCORES: frozenset[int] = frozenset({0, 30, 100})
EXPOSURE_SCORES: frozenset[int] = frozenset({0, 100})


def validate_relative_artifact_path(value: str) -> str:
    """Ensure evidence paths are normalized, printable, artifact-relative POSIX paths."""
    if not value or value != value.strip():
        raise ValueError("evidence path must be non-empty without surrounding whitespace")
    if "\\" in value or ":" in value:
        raise ValueError("evidence path must use forward slashes without drive letters or schemes")
    if any(not char.isprintable() for char in value):
        raise ValueError("evidence path must contain only printable characters")
    if PurePosixPath(value).is_absolute() or PureWindowsPath(value).is_absolute():
        raise ValueError("evidence path must be artifact-relative, not absolute")
    if any(part in {"", ".", ".."} for part in value.split("/")):
        raise ValueError("evidence path must not contain empty, '.', or '..' segments")
    return value


def validate_evidence_message(value: str) -> str:
    """Ensure evidence messages are concise single-line descriptions without raw snippets."""
    if not value or value != value.strip():
        raise ValueError("evidence message must be non-empty without surrounding whitespace")
    if any(not char.isprintable() for char in value):
        raise ValueError("evidence message must be single-line printable text")
    return value


class EvidenceItem(Evidence):
    """Contract-aligned evidence item with strict artifact-relative path checks."""

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_relative_artifact_path(value)

    @field_validator("message")
    @classmethod
    def _validate_message(cls, value: str) -> str:
        return validate_evidence_message(value)


@dataclass(frozen=True)
class EvidenceObservation:
    """Internal structured finding that maps deterministically to a wire EvidenceItem."""

    id: str
    kind: str
    file: str
    line: int | None
    path: tuple[str, ...]
    delta: Literal["added", "changed", "removed"]
    message: str

    def __post_init__(self) -> None:
        if not self.id or not self.kind:
            raise ValueError("observation id and kind must be non-empty")
        validate_relative_artifact_path(self.file)
        if self.line is not None and (isinstance(self.line, bool) or self.line < 1):
            raise ValueError("observation line must be a positive integer or None")
        if not self.path or any(not segment for segment in self.path):
            raise ValueError("observation structural path must contain non-empty segments")
        validate_evidence_message(self.message)

    def to_evidence_item(self) -> EvidenceItem:
        """Convert this internal observation into a schema-strict wire EvidenceItem."""
        return EvidenceItem(path=self.file, line=self.line, message=self.message)


class Factors(RiskFactors):
    """V1 discrete risk factors aligned with the backend RiskFactors wire schema."""

    @field_validator("C")
    @classmethod
    def _validate_capability_score(cls, value: int) -> int:
        if value not in CAPABILITY_SCORES:
            raise ValueError(f"C must be one of {sorted(CAPABILITY_SCORES)}")
        return value

    @field_validator("P")
    @classmethod
    def _validate_provenance_score(cls, value: int) -> int:
        if value not in PROVENANCE_SCORES:
            raise ValueError(f"P must be one of {sorted(PROVENANCE_SCORES)}")
        return value

    @field_validator("R")
    @classmethod
    def _validate_reachability_score(cls, value: int) -> int:
        if value not in REACHABILITY_SCORES:
            raise ValueError(f"R must be one of {sorted(REACHABILITY_SCORES)}")
        return value

    @field_validator("O")
    @classmethod
    def _validate_obfuscation_score(cls, value: int) -> int:
        if value not in OBFUSCATION_SCORES:
            raise ValueError(f"O must be one of {sorted(OBFUSCATION_SCORES)}")
        return value

    @field_validator("E")
    @classmethod
    def _validate_exposure_score(cls, value: int) -> int:
        if value not in EXPOSURE_SCORES:
            raise ValueError(f"E must be one of {sorted(EXPOSURE_SCORES)}")
        return value


class AnalyzerResult(SchemaAnalyzerResult):
    """Analyzer output strictly matching contracts/analyzer.schema.json with required factors."""

    evidence: list[EvidenceItem]
    factors: Factors = Field(
        description="Analyzer-supplied factors required for policy evaluation."
    )

    @model_validator(mode="after")
    def _validate_unknown_coverage(self) -> "AnalyzerResult":
        if self.reachability == Reachability.UNKNOWN and self.coverage != Coverage.PARTIAL:
            raise ValueError("coverage must be 'partial' when reachability is 'unknown'")
        return self


@dataclass(frozen=True)
class AnalyzerInput:
    """Bundled inputs passed to analyze(pair, app, metadata)."""

    pair: ArtifactPair
    app: ApplicationContext
    metadata: AnalysisMetadata


__all__ = [
    "AnalysisMetadata",
    "Analyzer",
    "AnalyzerInput",
    "AnalyzerResult",
    "ApplicationContext",
    "ArtifactPair",
    "CAPABILITY_SCORES",
    "Capability",
    "Change",
    "Coverage",
    "DependencyChange",
    "EXPOSURE_SCORES",
    "Ecosystem",
    "EvidenceItem",
    "EvidenceObservation",
    "Factors",
    "NonEmpty",
    "OBFUSCATION_SCORES",
    "PROVENANCE_SCORES",
    "PackageId",
    "REACHABILITY_SCORES",
    "Reachability",
    "Score",
    "validate_evidence_message",
    "validate_relative_artifact_path",
]
