from __future__ import annotations

import math
import re
from datetime import UTC, datetime

from github_tool_agent.config.settings import DiscoverySettings, RankingWeights
from github_tool_agent.domain.discovery.models import (
    CandidateDecision,
    CandidateScore,
    InterfacePreference,
    RepositoryCandidate,
    ToolRequirement,
)
from github_tool_agent.domain.shared.errors import EmptyRequirementError

_FORMATS = {
    "pdf": ("application/pdf", "pdf"),
    "word": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx"),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx"),
    "csv": ("text/csv", "csv"),
    "json": ("application/json", "json"),
    "yaml": ("application/yaml", "yaml"),
    "yml": ("application/yaml", "yaml"),
    "image": ("image/*", "image"),
    "audio": ("audio/*", "audio"),
}


class DeterministicRequirementInterpreter:
    def interpret(self, request: str) -> ToolRequirement:
        original = request
        text = re.sub(r"\s+", " ", request.strip()).lower()
        if not text:
            raise EmptyRequirementError("Tool requirement must not be empty.")
        tokens = re.findall(r"[a-z0-9+#.-]+", text)
        found = [(token, _FORMATS[token]) for token in tokens if token in _FORMATS]
        inputs: tuple[str, ...] = ()
        outputs: tuple[str, ...] = ()
        capabilities: list[str] = []
        conversion = re.search(
            r"(pdf|csv|image|audio|json|ya?ml)\s+(?:to|into)\s+"
            r"(word|docx|json|ya?ml)",
            text,
        )
        keywords: tuple[str, ...]
        if conversion:
            source, target = conversion.groups()
            source = "yaml" if source == "yml" else source
            target = "yaml" if target == "yml" else target
            inputs = (_FORMATS[source][0],)
            outputs = (_FORMATS[target][0],)
            capabilities = [
                f"{source} reading",
                "document conversion",
                f"{_FORMATS[target][1]} writing",
            ]
            objective = f"Convert {source.upper()} files into {_FORMATS[target][1].upper()} files"
            keywords = (
                f"{source} to {_FORMATS[target][1]}",
                f"{source} {target} converter",
                f"{source}2{_FORMATS[target][1]}",
            )
        elif "ocr" in text:
            objective, capabilities, keywords = (
                "Extract text from images using OCR",
                ["optical character recognition"],
                ("ocr cli", "image to text", "tesseract wrapper"),
            )
        elif "screenshot" in text:
            objective, capabilities, keywords = (
                "Capture website screenshots",
                ["website screenshot"],
                ("website screenshot cli", "webpage capture"),
            )
        elif "transcri" in text:
            objective, capabilities, keywords = (
                "Transcribe audio into text",
                ["audio transcription"],
                ("audio transcription cli", "speech to text"),
            )
        elif "compress" in text and "image" in text:
            objective, capabilities, keywords = (
                "Compress image files",
                ["image compression"],
                ("image compression cli", "image optimizer"),
            )
        else:
            meaningful = tuple(
                token
                for token in tokens
                if token not in {"get", "a", "tool", "from", "github", "that"}
            )[:8]
            objective = " ".join(meaningful).capitalize()
            capabilities = [objective.lower()]
            keywords = (" ".join(meaningful),)
        runtimes = tuple(
            runtime for runtime in ("python", "go", "rust", "javascript") if runtime in text
        )
        excluded = tuple(
            word
            for word in ("gui", "cloud", "network")
            if f"no {word}" in text or f"without {word}" in text
        )
        confidence = 0.95 if conversion else 0.82 if capabilities else 0.5
        return ToolRequirement(
            original,
            objective,
            tuple(capabilities),
            excluded_capabilities=excluded,
            expected_input_types=inputs,
            expected_output_types=outputs,
            preferred_interface_type=InterfacePreference.GUI
            if "gui" in text
            else InterfacePreference.CLI,
            preferred_runtimes=runtimes,
            network_allowed=not ("offline" in text or "no network" in text),
            local_only_preference="cloud" not in text,
            extracted_keywords=tuple(dict.fromkeys(token for token, _ in found)),
            generated_search_terms=keywords,
            ambiguity_notes=() if confidence >= 0.8 else ("Request is semantically broad.",),
            interpretation_confidence=confidence,
        )


class SearchQueryBuilder:
    _SENSITIVE = re.compile(r"(?:/home/|[A-Za-z]:\\|token|password|secret|api[_-]?key)", re.I)

    def __init__(self, maximum_queries: int = 6, maximum_length: int = 180) -> None:
        self.maximum_queries, self.maximum_length = maximum_queries, maximum_length

    def build(self, requirement: ToolRequirement) -> tuple[str, ...]:
        queries: list[str] = []
        for term in (*requirement.generated_search_terms, *requirement.extracted_keywords):
            term = re.sub(r"[^A-Za-z0-9+#._ -]", " ", term).strip()
            if not term or self._SENSITIVE.search(term):
                continue
            suffix = (
                " CLI" if requirement.preferred_interface_type is InterfacePreference.CLI else ""
            )
            if requirement.preferred_runtimes:
                suffix += f" language:{requirement.preferred_runtimes[0].capitalize()}"
            query = re.sub(r"\s+", " ", f"{term}{suffix}")[: self.maximum_length]
            if query.casefold() not in {item.casefold() for item in queries}:
                queries.append(query)
        return tuple(queries[: self.maximum_queries])


class CandidateFilter:
    def __init__(self, settings: DiscoverySettings) -> None:
        self.settings = settings

    def evaluate(
        self, candidate: RepositoryCandidate, requirement: ToolRequirement
    ) -> CandidateDecision:
        reasons: list[str] = []
        if candidate.archived:
            reasons.append("ARCHIVED")
        if candidate.disabled:
            reasons.append("DISABLED")
        if candidate.visibility != "public":
            reasons.append("UNSUPPORTED_VISIBILITY")
        if candidate.repository_size_kb <= 0:
            reasons.append("EMPTY_REPOSITORY")
        if candidate.repository_size_kb > self.settings.maximum_candidate_repository_kb:
            reasons.append("REPOSITORY_TOO_LARGE")
        if candidate.license_identifier in self.settings.prohibited_licenses:
            reasons.append("PROHIBITED_LICENSE")
        # An absent SPDX identifier is useful review information, but it should not hide an
        # otherwise relevant repository before the user has had a chance to select it.
        suspicious = f"{candidate.full_name} {candidate.description}".lower()
        if any(
            word in suspicious
            for word in ("credential stealer", "exploit kit", "malware", "ransomware")
        ):
            reasons.append("DANGEROUS_PURPOSE")
        # GitHub's search ranking and our ranker handle weak relevance.  Treating a missing
        # literal keyword as a security failure discarded useful tools with different names.
        return CandidateDecision(candidate.candidate_id, not reasons, tuple(reasons))


class CandidateRanker:
    version = "metadata-v2"

    def __init__(self, weights: RankingWeights) -> None:
        self.weights = weights

    def score(
        self,
        candidate: RepositoryCandidate,
        requirement: ToolRequirement,
        now: datetime | None = None,
    ) -> CandidateScore:
        now = now or datetime.now(UTC)
        name = candidate.full_name.lower()
        description = candidate.description.lower()
        topics = " ".join(candidate.topics).lower()
        text = f"{name} {description} {topics}"
        keywords = set(requirement.extracted_keywords) | {
            word
            for term in requirement.generated_search_terms
            for word in term.split()
            if len(word) > 2
        }
        normalized_keywords = {word.lower() for word in keywords}
        matches = sum(
            1
            for word in normalized_keywords
            if re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", text)
        )
        relevance = min(1.0, matches / max(1, min(4, len(normalized_keywords))))
        conversion_terms = normalized_keywords & {
            "convert",
            "converter",
            "conversion",
            "json",
            "yaml",
            "yml",
        }
        exact_domain_matches = sum(
            1
            for word in conversion_terms
            if re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", text)
        )
        if conversion_terms:
            relevance = min(1.0, relevance + 0.12 * exact_domain_matches)
            broad_markers = ("framework", "collection", "awesome", "toolkit", "build cli")
            if exact_domain_matches < 2 and any(marker in text for marker in broad_markers):
                relevance *= 0.35
        age_days = max(0, (now - candidate.pushed_at.value).days)
        maintenance = math.exp(-age_days / 730)
        documentation = 0.7 if candidate.description else 0.2
        maturity = min(1.0, math.log10(max(1, (now - candidate.created_at.value).days) + 1) / 3)
        license_score = 1.0 if candidate.license_identifier else 0.2
        tests_ci = 0.5
        interface = 1.0 if "cli" in text else 0.6
        runtime = (
            1.0
            if not requirement.preferred_runtimes
            or (candidate.primary_language or "").lower() in requirement.preferred_runtimes
            else 0.3
        )
        adoption = min(1.0, (math.log10(candidate.stars + 1) + math.log10(candidate.forks + 1)) / 8)
        dimensions = {
            "relevance": relevance,
            "maintenance": maintenance,
            "documentation": documentation,
            "maturity": maturity,
            "license": license_score,
            "tests_ci": tests_ci,
            "interface": interface,
            "runtime": runtime,
            "adoption": adoption,
        }
        weighted = (
            sum(dimensions[name] * weight for name, weight in self.weights.model_dump().items())
            / 100
        )
        evidence = (
            f"Matched {matches} capability terms",
            f"Matched {exact_domain_matches} exact conversion/domain terms",
            f"Last push {age_days} days ago",
            f"Popularity contributes only {self.weights.adoption}%",
        )
        return CandidateScore(
            candidate.candidate_id, round(weighted, 6), dimensions, (), evidence, 0.85, self.version
        )

    def rank(
        self, candidates: list[RepositoryCandidate], requirement: ToolRequirement
    ) -> list[tuple[RepositoryCandidate, CandidateScore]]:
        ranked = [(candidate, self.score(candidate, requirement)) for candidate in candidates]
        return sorted(ranked, key=lambda item: (-item[1].total_score, item[0].full_name.casefold()))
