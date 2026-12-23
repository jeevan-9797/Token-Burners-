from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, StringConstraints, model_validator

NonEmpty = Annotated[str, StringConstraints(min_length=1)]
Score = Annotated[int, Field(strict=True, ge=0, le=100)]
CaseId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
PackageId = Annotated[str, StringConstraints(pattern=r"^(?:npm|pypi):[^\s]+$")]
NpmLifecycleHook = Literal[
    "preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"
]


def is_artifact_relative_path(value: str) -> bool:
    return (
        value == value.strip()
        and "\\" not in value
        and ":" not in value
        and all(char.isprintable() for char in value)
        and all(part not in {"", ".", ".."} for part in value.split("/"))
    )


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Ecosystem(StrEnum):
    NPM = "npm"
    PYPI = "pypi"


class Decision(StrEnum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class Coverage(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"


class Reachability(StrEnum):
    INSTALL = "install"
    CALL = "call"
    IMPORT = "import"
    NONE = "none"
    UNKNOWN = "unknown"


class Change(StrEnum):
    UPGRADE = "upgrade"
    DOWNGRADE = "downgrade"
    ADDED = "added"


class ScanRequest(ContractModel):
    case_id: CaseId = Field(examples=["hook", "hook_fixed"])


class DependencyChange(ContractModel):
    package_id: PackageId = Field(
        description="Stable ecosystem-qualified canonical package name, excluding install path."
    )
    package: NonEmpty
    ecosystem: Ecosystem
    install_path: NonEmpty | None = Field(
        default=None, description="Project-relative npm lockfile path for this installed copy."
    )
    change: Change
    old: NonEmpty | None
    new: NonEmpty

    @model_validator(mode="after")
    def validate_identity_and_versions(self) -> "DependencyChange":
        if not self.package_id.startswith(f"{self.ecosystem.value}:"):
            raise ValueError("package_id prefix must match ecosystem")
        if self.install_path is not None and self.ecosystem != Ecosystem.NPM:
            raise ValueError("install_path is only supported for npm")
        if (self.old is None) != (self.change == Change.ADDED):
            raise ValueError("old must be null exactly when change is added")
        if self.old == self.new:
            raise ValueError("old and new versions must differ")
        return self


class Evidence(ContractModel):
    path: NonEmpty
    line: Annotated[int, Field(strict=True, ge=1)] | None = Field(
        description="One-based source line, or null when unavailable."
    )
    message: NonEmpty
    lifecycle_hook: NpmLifecycleHook | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="The detected npm lifecycle script when this evidence describes a hook.",
    )


class RiskFactors(ContractModel):
    C: Score = Field(description="Capability")
    P: Score = Field(description="Provenance risk")
    R: Score = Field(description="Reachability")
    O: Score = Field(description="Obfuscation")  # noqa: E741 - v1 wire field
    E: Score = Field(description="Exposure")


class ApplicationLocation(ContractModel):
    path: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    line: Annotated[int, Field(strict=True, ge=1)]

    @model_validator(mode="after")
    def validate_path(self) -> "ApplicationLocation":
        if not is_artifact_relative_path(self.path):
            raise ValueError("location must use a relative path")
        return self


class ApplicationCallPath(ContractModel):
    kind: Literal["call", "import"]
    consumer: ApplicationLocation
    affected: ApplicationLocation
    affected_function: Annotated[
        str, StringConstraints(pattern=r"^(?:<module>|[A-Za-z_$][A-Za-z0-9_$.]{0,127})$")
    ]


class ApplicationReachability(ContractModel):
    status: Literal["confirmed_static", "no_detected_path", "unknown", "install"]
    coverage: Coverage
    limitations: list[Literal["bounded_static_analysis", "unresolved_or_unparsed_source"]] = Field(
        min_length=1, max_length=2
    )
    paths: list[ApplicationCallPath] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def validate_paths(self) -> "ApplicationReachability":
        if bool(self.paths) != (self.status == "confirmed_static"):
            raise ValueError("only confirmed static reachability has evidence paths")
        if self.status == "unknown" and self.coverage != Coverage.PARTIAL:
            raise ValueError("unknown reachability requires partial coverage")
        return self


class ApplicationSource(ContractModel):
    kind: Literal["zip", "github"]
    manifest: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    commit: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @model_validator(mode="after")
    def validate_source(self) -> "ApplicationSource":
        if not is_artifact_relative_path(self.manifest):
            raise ValueError("manifest must use a relative path")
        if (self.kind == "github") != (self.commit is not None):
            raise ValueError("exactly GitHub sources require a commit")
        return self


class AnalyzerResult(ContractModel):
    model_config = ConfigDict(
        json_schema_extra={
            "if": {
                "properties": {"reachability": {"const": "unknown"}},
                "required": ["reachability"],
            },
            "then": {
                "properties": {
                    "coverage": {"const": "partial"},
                    "factors": {"properties": {"R": {"const": 0}}},
                }
            },
        }
    )

    coverage: Coverage
    reachability: Reachability
    new_capabilities: list[NonEmpty]
    evidence: list[Evidence]
    factors: RiskFactors | None = Field(
        default=None, description="Analyzer-supplied factors required for policy evaluation."
    )
    application_reachability: ApplicationReachability | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @model_validator(mode="after")
    def validate_unknown_reachability(self) -> "AnalyzerResult":
        if self.reachability == Reachability.UNKNOWN:
            if self.coverage != Coverage.PARTIAL:
                raise ValueError("coverage must be partial when reachability is unknown")
            if self.factors is not None and self.factors.R != 0:
                raise ValueError("R must be 0 when reachability is unknown")
        return self


class ArtifactRecord(ContractModel):
    ecosystem: Ecosystem
    package: NonEmpty
    version: NonEmpty
    sha256: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
    integrity: Literal["verified"]
    verified_against: list[Literal["registry", "lockfile"]]
    source: Literal["registry.npmjs.org", "files.pythonhosted.org"]


class DependencyExplanation(ContractModel):
    summary: NonEmpty
    action: NonEmpty
    source: Literal["template"]


class SecurityMapping(ContractModel):
    framework: Literal["OWASP Top 10:2025", "NIST CSF 2.0", "NIST SSDF 1.1"]
    identifier: NonEmpty
    title: NonEmpty
    status: Literal["implemented", "partial"]
    justification: NonEmpty
    reference_url: HttpUrl
    evidence: list[Evidence] = Field(default_factory=list)
    supporting_signals: list[NonEmpty] = Field(min_length=1)


class CVSSSeverity(ContractModel):
    version: Literal["2.0", "3.0", "3.1", "4.0"]
    vector: NonEmpty
    score: Annotated[float, Field(ge=0, le=10)]
    score_source: Literal["calculated_from_published_vector"]


class VulnerabilityAdvisory(ContractModel):
    advisory_id: NonEmpty
    cve_ids: list[NonEmpty]
    ecosystem: Ecosystem
    package: NonEmpty
    version: NonEmpty
    reference_url: HttpUrl
    cvss: list[CVSSSeverity]


class AdvisoryLookup(ContractModel):
    source: Literal["OSV"] = "OSV"
    status: Literal["complete", "partial", "unavailable"]
    advisories: list[VulnerabilityAdvisory] = Field(default_factory=list)


class DependencyReport(ContractModel):
    dependency: DependencyChange
    coverage: Coverage
    reachability: Reachability
    factors: RiskFactors
    score: Score
    decision: Decision
    reasons: list[NonEmpty]
    evidence: list[Evidence]
    new_capabilities: list[NonEmpty] | None = Field(default=None, exclude_if=lambda v: v is None)
    artifacts: list[ArtifactRecord] | None = Field(default=None, exclude_if=lambda v: v is None)
    severity: Literal["note", "warning", "error"] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    remediation: NonEmpty | None = Field(default=None, exclude_if=lambda v: v is None)
    explanation: DependencyExplanation | None = Field(default=None, exclude_if=lambda v: v is None)
    security_mappings: list[SecurityMapping] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    advisory_lookup: AdvisoryLookup | None = Field(default=None, exclude_if=lambda v: v is None)
    application_reachability: ApplicationReachability | None = Field(
        default=None, exclude_if=lambda value: value is None
    )


class ScanReport(ContractModel):
    schema_version: Literal["1.0"]
    scan_id: NonEmpty
    case_id: CaseId
    synthetic: bool
    decision: Decision
    dependencies: list[DependencyReport]
    source_mode: Literal["registry"] | None = Field(default=None, exclude_if=lambda v: v is None)
    coverage: Coverage | None = Field(default=None, exclude_if=lambda v: v is None)
    application_source: ApplicationSource | None = Field(
        default=None, exclude_if=lambda value: value is None
    )


class HealthResponse(ContractModel):
    status: Literal["ok"]


class ErrorDetail(ContractModel):
    location: list[str | int]
    message: str


class ErrorResponse(ContractModel):
    code: NonEmpty
    message: NonEmpty
    details: list[ErrorDetail] = Field(default_factory=list)
    security_mappings: list[SecurityMapping] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
