from collections import Counter
from pathlib import Path

_LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".cc": "C++",
    ".cs": "C#",
    ".rb": "Ruby",
    ".php": "PHP",
    ".sh": "Shell",
    ".ps1": "PowerShell",
}


class LanguageDetector:
    def detect(
        self, files: list[Path]
    ) -> tuple[str | None, tuple[str, ...], float, dict[str, int]]:
        counts: Counter[str] = Counter()
        for path in files:
            language = _LANGUAGES.get(path.suffix.lower())
            if language:
                counts[language] += path.stat().st_size
        if not counts:
            return None, (), 0.0, {}
        ordered = counts.most_common()
        total = sum(counts.values())
        return (
            ordered[0][0],
            tuple(name for name, _ in ordered[1:]),
            ordered[0][1] / max(1, total),
            dict(counts),
        )
