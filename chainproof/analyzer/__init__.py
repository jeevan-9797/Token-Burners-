"""Static dependency analyzer package for ChainProof."""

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
    raise NotImplementedError("Static analyzer pipeline is scheduled for Phase 2.")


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
    "DependencyChange",
    "Ecosystem",
    "EvidenceItem",
    "EvidenceObservation",
    "Factors",
    "Reachability",
    "analyze",
]
