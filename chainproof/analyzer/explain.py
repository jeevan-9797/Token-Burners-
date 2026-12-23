"""Deterministic template explanations and strictly verified optional LLM adapter."""

import json
import os
import re
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from urllib import error as urllib_error
from urllib import request as urllib_request

from chainproof.analyzer.engine import analyze_detailed
from chainproof.analyzer.models import (
    AnalysisMetadata,
    AnalyzerResult,
    ApplicationContext,
    ArtifactPair,
    Coverage,
    EvidenceItem,
    EvidenceObservation,
    validate_relative_artifact_path,
)
from chainproof.policy import Capability

DEFAULT_EXPLANATION_TIMEOUT_SECONDS: float = 1.5
MAX_LLM_SUMMARY_CHARS: int = 280
EXPLANATION_ENDPOINT_ENV: str = "CHAINPROOF_EXPLANATION_ENDPOINT"
EXPLANATION_TOKEN_ENV: str = "CHAINPROOF_EXPLANATION_API_KEY"

_EVIDENCE_ID_RE = re.compile(r"\be\d+\b", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[a-zA-Z/][^>]*>")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

_SAFETY_CLAIMS: tuple[str, ...] = (
    "safe to merge",
    "safe to deploy",
    "safe update",
    "no risk",
    "zero risk",
    "benign",
    "harmless",
    "no security issue",
    "no security risk",
    "no issues found",
    "no new capabilities",
)
_ALLOW_WORD_RE = re.compile(r"\ballow\b|\bapproved?\b", re.IGNORECASE)
_BLOCK_WORD_RE = re.compile(r"\bblock\b", re.IGNORECASE)

_CAPABILITY_CLAIM_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        (
            "install hook",
            "lifecycle hook",
            "postinstall",
            "preinstall",
            "cmdclass",
            "install step",
            "install script",
        ),
        "hook",
    ),
    (
        (
            "credential",
            "password",
            ".ssh",
            ".aws",
            ".npmrc",
            ".pypirc",
            ".netrc",
            "id_rsa",
        ),
        "credential",
    ),
    (
        (
            "process launch",
            "shell execution",
            "subprocess",
            "command execution",
            "spawns a process",
        ),
        "process",
    ),
    (
        (
            "obfuscat",
            "encoded payload",
            "encoded literal",
            "dynamic eval",
            "base64",
            "hex-encoded",
        ),
        "obfuscation",
    ),
    (
        (
            "maintainer change",
            "maintainer changed",
            "new maintainer",
            "ownership change",
        ),
        "maintainer",
    ),
    (
        (
            "repository change",
            "repository changed",
            "repo change",
        ),
        "repository",
    ),
    (
        (
            "network",
            "http request",
            "outbound call",
            "exfiltrat",
        ),
        "network",
    ),
    (
        (
            "environment",
            "env var",
            "env access",
        ),
        "env",
    ),
    (
        (
            "file write",
            "writes to disk",
        ),
        "file_write",
    ),
)


@dataclass(frozen=True)
class EvidenceRef:
    """Grounded evidence reference exposed to templates, LLM payloads, and UI."""

    id: str
    path: str
    line: int | None
    label: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "path": self.path,
            "line": self.line,
            "label": self.label,
        }


@dataclass(frozen=True)
class ExplanationResult:
    """Structured reviewer explanation produced by template or verified LLM adapter."""

    summary: str
    action: str
    path_labels: tuple[str, ...]
    evidence_refs: tuple[EvidenceRef, ...]
    source: Literal["template", "llm"]
    fallback_reason: str | None = None


@dataclass(frozen=True)
class DetailedAnalysis:
    """Bundle pairing strict AnalyzerResult with grounded evidence metadata."""

    result: AnalyzerResult
    observations: tuple[EvidenceObservation, ...]
    evidence_refs: tuple[EvidenceRef, ...]
    path_labels: tuple[str, ...]


class ExplanationAdapter(Protocol):
    """Opt-in synchronous adapter for summarizing sanitized analysis payloads."""

    def explain(self, payload: Mapping[str, object]) -> str: ...


class EnvHttpExplanationAdapter:
    """Optional stdlib HTTP adapter enabled only when explicitly constructed/configured."""

    def __init__(
        self,
        endpoint: str,
        *,
        api_key: str | None = None,
        timeout_seconds: float = DEFAULT_EXPLANATION_TIMEOUT_SECONDS,
    ) -> None:
        self.endpoint = endpoint
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds

    def explain(self, payload: Mapping[str, object]) -> str:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib_request.Request(self.endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib_request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib_error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise TimeoutError("Explanation endpoint timed out") from exc
            raise RuntimeError("Explanation endpoint request failed") from exc
        if isinstance(data, dict) and isinstance(data.get("summary"), str):
            return data["summary"]
        if isinstance(data, str):
            return data
        raise ValueError("Unexpected explanation endpoint response shape")


def adapter_from_env(
    *, timeout_seconds: float = DEFAULT_EXPLANATION_TIMEOUT_SECONDS
) -> EnvHttpExplanationAdapter | None:
    """Return an HTTP adapter only when CHAINPROOF_EXPLANATION_ENDPOINT is explicitly set."""
    endpoint = os.environ.get(EXPLANATION_ENDPOINT_ENV, "").strip()
    if not endpoint:
        return None
    api_key = os.environ.get(EXPLANATION_TOKEN_ENV, "").strip() or None
    return EnvHttpExplanationAdapter(endpoint, api_key=api_key, timeout_seconds=timeout_seconds)


def _label_from_observation(obs: EvidenceObservation, item: EvidenceItem) -> str:
    if obs.kind == "hook":
        target = obs.path[-1] if obs.path else "hook"
        if target.startswith("setup.py:"):
            target = target.split(":", 1)[1]
        return f"{obs.file} -> {target}"
    if obs.kind == "repo_change":
        return "metadata.json -> repository"
    if obs.kind == "maintainer_change":
        return "metadata.json -> maintainer"
    if " -> " in item.message:
        return item.message.split(" via ", 1)[1]
    if obs.kind == "diagnostic":
        return f"{item.path} -> {item.message}"
    if obs.path:
        return " -> ".join(obs.path)
    return f"{item.path} -> {item.message}"


def _label_from_item(item: EvidenceItem) -> str:
    if " via " in item.message:
        return item.message.split(" via ", 1)[1]
    if item.path == "package.json" and "hook" in item.message:
        return "package.json -> install"
    if item.path == "setup.py" and "hook" in item.message:
        return "setup.py -> install"
    if item.path == "metadata.json" and "repository" in item.message:
        return "metadata.json -> repository"
    if item.path == "metadata.json" and "maintainer" in item.message:
        return "metadata.json -> maintainer"
    return f"{item.path} -> {item.message}"


def build_evidence_refs(
    result: AnalyzerResult,
    observations: Sequence[EvidenceObservation] | None = None,
) -> tuple[EvidenceRef, ...]:
    """Assign deterministic sequential IDs (e1, e2, ...) and readable path labels."""
    obs_by_key: dict[tuple[str, int | None, str], EvidenceObservation] = {}
    if observations:
        for obs in observations:
            obs_by_key.setdefault((obs.file, obs.line, obs.message), obs)

    refs: list[EvidenceRef] = []
    for idx, item in enumerate(result.evidence, start=1):
        validate_relative_artifact_path(item.path)
        obs = obs_by_key.get((item.path, item.line, item.message))
        label = _label_from_observation(obs, item) if obs is not None else _label_from_item(item)
        refs.append(EvidenceRef(id=f"e{idx}", path=item.path, line=item.line, label=label))
    return tuple(refs)


def analyze_with_details(
    pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
) -> DetailedAnalysis:
    """Run static analysis and return both strict AnalyzerResult and grounded details."""
    result, observations = analyze_detailed(pair, app, metadata)
    refs = build_evidence_refs(result, observations)
    path_labels = tuple(dict.fromkeys(ref.label for ref in refs))
    return DetailedAnalysis(
        result=result,
        observations=tuple(observations),
        evidence_refs=refs,
        path_labels=path_labels,
    )


def build_template_explanation(
    result: AnalyzerResult,
    *,
    evidence_refs: Sequence[EvidenceRef] | None = None,
    observations: Sequence[EvidenceObservation] | None = None,
    fallback_reason: str | None = None,
) -> ExplanationResult:
    """Generate a deterministic, evidence-grounded explanation without any model calls."""
    refs = (
        tuple(evidence_refs)
        if evidence_refs is not None
        else build_evidence_refs(result, observations)
    )
    path_labels = tuple(dict.fromkeys(ref.label for ref in refs))
    caps = set(result.new_capabilities)
    factors = result.factors
    is_partial = result.coverage == Coverage.PARTIAL

    refs_text = ", ".join(ref.id for ref in refs)
    paths_text = "; ".join(path_labels)
    grounding = (
        f"{paths_text}; {refs_text}" if paths_text and refs_text else (paths_text or refs_text)
    )
    partial_clause = " with partial analysis coverage" if is_partial else ""

    c_val = factors.C if factors else 0
    p_val = factors.P if factors else 0
    o_val = factors.O if factors else 0

    if c_val == 0 and p_val == 0 and o_val == 0 and not caps and not is_partial and not refs:
        summary = "No new capabilities or provenance changes were detected."
        action = "No manual security review is needed before merging."
    elif Capability.NEW_HOOK in caps or Capability.MODIFIED_HOOK in caps:
        verb = "adds" if Capability.NEW_HOOK in caps else "modifies"
        prov_note = (
            " with a maintainer change"
            if p_val >= 60
            else (" with a repository change" if p_val >= 20 else "")
        )
        summary = (
            f"This update {verb} an install step{prov_note}{partial_clause} ({grounding})."
            if grounding
            else f"This update {verb} an install step{prov_note}{partial_clause}."
        )
        action = (
            "Review the new hook before merging."
            if Capability.NEW_HOOK in caps
            else "Review the modified hook before merging."
        )
    elif Capability.NEW_CREDENTIAL_PATH_ACCESS in caps:
        summary = (
            f"This update introduces credential path access{partial_clause} "
            f"({result.reachability.value}: {grounding})."
        )
        action = "Review the credential path access before merging."
    elif "NEW_PROCESS_LAUNCH" in caps:
        summary = (
            f"This update introduces process launch capability{partial_clause} "
            f"({result.reachability.value}: {grounding})."
        )
        action = "Review the new process launch path before merging."
    elif o_val >= 30:
        obf_desc = (
            "encoded payload with dynamic evaluation" if o_val >= 100 else "encoded literal payload"
        )
        summary = (
            f"This update introduces an {obf_desc}{partial_clause} "
            f"({result.reachability.value}: {grounding})."
        )
        action = "Inspect the obfuscated payload before merging."
    elif Capability.NEW_NETWORK_ACCESS in caps and Capability.NEW_ENVIRONMENT_ACCESS in caps:
        summary = (
            f"This update introduces network and environment access{partial_clause} "
            f"({result.reachability.value}: {grounding})."
        )
        action = "Review the new network and environment access before merging."
    elif Capability.NEW_NETWORK_ACCESS in caps:
        summary = (
            f"This update introduces new network access{partial_clause} "
            f"({result.reachability.value}: {grounding})."
        )
        action = "Review the new network call path before merging."
    elif Capability.NEW_ENVIRONMENT_ACCESS in caps or "NEW_FILE_WRITE" in caps:
        cap_desc = (
            "environment access"
            if Capability.NEW_ENVIRONMENT_ACCESS in caps
            else "file write capability"
        )
        summary = (
            f"This update introduces new {cap_desc}{partial_clause} "
            f"({result.reachability.value}: {grounding})."
        )
        action = "Review the new capability path before merging."
    elif p_val > 0:
        prov_desc = "maintainer change" if p_val >= 60 else "repository change"
        summary = (
            f"This update includes a {prov_desc} with no new code capabilities"
            f"{partial_clause} ({grounding})."
        )
        action = "Verify the package provenance change before merging."
    elif is_partial:
        detail = f" ({grounding})" if grounding else ""
        summary = f"Analysis coverage is partial and requires manual review{detail}."
        action = "Review the partial analysis diagnostics manually before merging."
    else:
        detail = f" ({grounding})" if grounding else ""
        summary = f"The analyzer reported additional findings for this update{detail}."
        action = "Review the findings before merging."

    app_reach = result.application_reachability
    if app_reach is not None:
        if app_reach.status == "confirmed_static":
            n_paths = len(app_reach.paths)
            summary = (
                f"{summary} Static call path confirmed from application code ({n_paths} path(s))."
            )
        elif app_reach.status == "install":
            summary = (
                f"{summary} Install-time hooks execute during installation even if the "
                "application does not import the package."
            )
        elif app_reach.status == "no_detected_path":
            summary = (
                f"{summary} No static path was detected from analyzed application entry points "
                "within bounded analysis."
            )
        elif app_reach.status == "unknown":
            summary = (
                f"{summary} Application reachability is unknown due to unresolved "
                "or unparsed source."
            )
            action = (
                "Inspect unresolved imports or unparsed application files manually before merging."
            )

    return ExplanationResult(
        summary=summary,
        action=action,
        path_labels=path_labels,
        evidence_refs=refs,
        source="template",
        fallback_reason=fallback_reason,
    )


def build_explanation_payload(
    result: AnalyzerResult,
    evidence_refs: Sequence[EvidenceRef],
    *,
    pair: ArtifactPair | None = None,
) -> dict[str, Any]:
    """Construct a strictly sanitized structured payload with zero raw code or secrets."""
    path_labels = list(dict.fromkeys(ref.label for ref in evidence_refs))
    payload: dict[str, Any] = {
        "ecosystem": pair.dependency.ecosystem.value if pair is not None else "unknown",
        "package": pair.dependency.package if pair is not None else "unknown",
        "old_version": pair.dependency.old if pair is not None else None,
        "new_version": pair.dependency.new if pair is not None else None,
        "coverage": result.coverage.value,
        "reachability": result.reachability.value,
        "factors": result.factors.model_dump(mode="json") if result.factors else None,
        "new_capabilities": list(result.new_capabilities),
        "evidence_refs": [ref.to_dict() for ref in evidence_refs],
        "path_labels": path_labels,
    }
    if result.application_reachability is not None:
        payload["application_reachability"] = {
            "status": result.application_reachability.status,
            "coverage": result.application_reachability.coverage.value,
            "limitations": list(result.application_reachability.limitations),
            "path_count": len(result.application_reachability.paths),
        }
    return payload


def _claim_supported(claim_kind: str, result: AnalyzerResult) -> bool:
    caps = set(result.new_capabilities)
    factors = result.factors
    if claim_kind == "hook":
        return Capability.NEW_HOOK in caps or Capability.MODIFIED_HOOK in caps
    if claim_kind == "credential":
        return Capability.NEW_CREDENTIAL_PATH_ACCESS in caps
    if claim_kind == "process":
        return "NEW_PROCESS_LAUNCH" in caps
    if claim_kind == "obfuscation":
        return factors is not None and factors.O > 0
    if claim_kind == "maintainer":
        return factors is not None and factors.P >= 60
    if claim_kind == "repository":
        return factors is not None and factors.P > 0
    if claim_kind == "network":
        return Capability.NEW_NETWORK_ACCESS in caps
    if claim_kind == "env":
        return Capability.NEW_ENVIRONMENT_ACCESS in caps
    if claim_kind == "file_write":
        return "NEW_FILE_WRITE" in caps
    return True


def verify_llm_explanation(
    text: object,
    result: AnalyzerResult,
    evidence_refs: Sequence[EvidenceRef],
) -> tuple[bool, str | None]:
    """Validate format, evidence ID grounding, and factual alignment of LLM output."""
    if not isinstance(text, str):
        return False, "invalid_format"
    cleaned = text.strip()
    if not cleaned or len(cleaned) > MAX_LLM_SUMMARY_CHARS:
        return False, "invalid_format"
    if "\n" in cleaned or "\r" in cleaned or "```" in cleaned or _HTML_TAG_RE.search(cleaned):
        return False, "invalid_format"
    if len(_SENTENCE_SPLIT_RE.split(cleaned)) > 1:
        return False, "invalid_format"

    cited_ids = {match.lower() for match in _EVIDENCE_ID_RE.findall(cleaned)}
    valid_ids = {ref.id.lower() for ref in evidence_refs}
    if cited_ids - valid_ids:
        return False, "invalid_evidence_id"
    if valid_ids and not cited_ids:
        return False, "invalid_evidence_id"

    lower = cleaned.lower()
    factors = result.factors
    has_risk = (
        (factors is not None and any(v > 0 for v in factors.model_dump().values()))
        or bool(result.new_capabilities)
        or result.coverage == Coverage.PARTIAL
    )
    if has_risk:
        if any(phrase in lower for phrase in _SAFETY_CLAIMS) or _ALLOW_WORD_RE.search(lower):
            return False, "unsupported_claim"
    elif _BLOCK_WORD_RE.search(lower):
        return False, "unsupported_claim"

    for phrases, claim_kind in _CAPABILITY_CLAIM_RULES:
        if any(phrase in lower for phrase in phrases) and not _claim_supported(claim_kind, result):
            return False, "unsupported_claim"

    return True, None


def generate_explanation(
    result: AnalyzerResult,
    *,
    pair: ArtifactPair | None = None,
    observations: Sequence[EvidenceObservation] | None = None,
    adapter: ExplanationAdapter | None = None,
    timeout_seconds: float = DEFAULT_EXPLANATION_TIMEOUT_SECONDS,
) -> ExplanationResult:
    """Return a deterministic explanation or a strictly verified optional LLM summary."""
    refs = build_evidence_refs(result, observations)
    template = build_template_explanation(result, evidence_refs=refs)
    if adapter is None:
        return template

    payload = build_explanation_payload(result, refs, pair=pair)
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="chainproof-explain")
    try:
        future = executor.submit(adapter.explain, payload)
        done, _ = wait((future,), timeout=max(0.0, timeout_seconds))
        if not done:
            future.cancel()
            return build_template_explanation(result, evidence_refs=refs, fallback_reason="timeout")
        try:
            candidate = future.result()
        except TimeoutError:
            return build_template_explanation(result, evidence_refs=refs, fallback_reason="timeout")
        except Exception:
            return build_template_explanation(
                result, evidence_refs=refs, fallback_reason="adapter_error"
            )
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    is_valid, reason = verify_llm_explanation(candidate, result, refs)
    if not is_valid:
        return build_template_explanation(result, evidence_refs=refs, fallback_reason=reason)

    return ExplanationResult(
        summary=candidate.strip(),
        action=template.action,
        path_labels=template.path_labels,
        evidence_refs=refs,
        source="llm",
        fallback_reason=None,
    )


def explain_analysis(
    pair: ArtifactPair,
    app: ApplicationContext,
    metadata: AnalysisMetadata,
    *,
    adapter: ExplanationAdapter | None = None,
    timeout_seconds: float = DEFAULT_EXPLANATION_TIMEOUT_SECONDS,
) -> tuple[AnalyzerResult, ExplanationResult]:
    """Run static analysis and generate an explanation without mutating AnalyzerResult."""
    details = analyze_with_details(pair, app, metadata)
    explanation = generate_explanation(
        details.result,
        pair=pair,
        observations=details.observations,
        adapter=adapter,
        timeout_seconds=timeout_seconds,
    )
    return details.result, explanation
