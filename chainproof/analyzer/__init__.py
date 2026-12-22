"""Static dependency analyzer package for ChainProof."""

from chainproof.analyzer.engine import analyze as _analyze
from chainproof.analyzer.explain import (
    DEFAULT_EXPLANATION_TIMEOUT_SECONDS,
    DetailedAnalysis,
    EnvHttpExplanationAdapter,
    EvidenceRef,
    ExplanationAdapter,
    ExplanationResult,
    adapter_from_env,
    analyze_with_details,
    build_evidence_refs,
    build_explanation_payload,
    build_template_explanation,
    explain_analysis,
    generate_explanation,
    verify_llm_explanation,
)
from chainproof.analyzer.models import (
    AnalysisMetadata,
    Analyzer,
    AnalyzerInput,
    AnalyzerResult,
    ApplicationContext,
    ArtifactPair,
    Capability,
    Change,
    Coverage,
    DependencyChange,
    Ecosystem,
    EvidenceItem,
    EvidenceObservation,
    Factors,
    Reachability,
)


def analyze(
    pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
) -> AnalyzerResult:
    """Statically analyze a dependency artifact pair without executing package code."""
    return _analyze(pair, app, metadata)


class ChainProofAnalyzer:
    """Concrete Analyzer protocol entrypoint for backend ScanService wiring."""

    def analyze(
        self, pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
    ) -> AnalyzerResult:
        """Delegate dependency analysis to the module-level analyze entrypoint."""
        return analyze(pair, app, metadata)


__all__ = [
    "AnalysisMetadata",
    "Analyzer",
    "AnalyzerInput",
    "AnalyzerResult",
    "ApplicationContext",
    "ArtifactPair",
    "Capability",
    "ChainProofAnalyzer",
    "Change",
    "Coverage",
    "DEFAULT_EXPLANATION_TIMEOUT_SECONDS",
    "DependencyChange",
    "DetailedAnalysis",
    "Ecosystem",
    "EnvHttpExplanationAdapter",
    "EvidenceItem",
    "EvidenceObservation",
    "EvidenceRef",
    "ExplanationAdapter",
    "ExplanationResult",
    "Factors",
    "Reachability",
    "adapter_from_env",
    "analyze",
    "analyze_with_details",
    "build_evidence_refs",
    "build_explanation_payload",
    "build_template_explanation",
    "explain_analysis",
    "generate_explanation",
    "verify_llm_explanation",
]
