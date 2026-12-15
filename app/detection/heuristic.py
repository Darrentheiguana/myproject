from dataclasses import dataclass
import math
import re
from typing import Iterable

from app.config import load_settings

VOWELS = set("aeiou")
VALID_DOMAIN_RE = re.compile(r"^[a-z0-9.-]+$")


@dataclass(frozen=True)
class DetectionResult:
    domain: str
    score: float
    flagged: bool
    reasons: list[str]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def _longest_consonant_streak(label: str) -> int:
    streak = 0
    best = 0
    for ch in label:
        if ch.isalpha() and ch not in VOWELS:
            streak += 1
            if streak > best:
                best = streak
        else:
            streak = 0
    return best


def _extract_primary_label(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    parts = [p for p in cleaned.split(".") if p]
    if not parts:
        return ""
    if len(parts) >= 2:
        return parts[-2]
    return parts[0]


def score_domain(domain: str, threshold: float | None = None) -> DetectionResult:
    cfg = load_settings()
    cutoff = cfg.dga_threshold if threshold is None else threshold

    normalized = domain.strip().lower().rstrip(".")
    label = _extract_primary_label(normalized)
    reasons: list[str] = []
    score = 0.0

    if not label:
        return DetectionResult(domain=normalized, score=0.0, flagged=False, reasons=[])

    entropy = shannon_entropy(label)
    if entropy >= 3.4:
        ent_contrib = min(0.40, max(0.0, (entropy - 3.2) * 0.28))
        score += ent_contrib
        reasons.append(f"high_entropy({entropy:.2f})")

    if len(label) >= 12:
        len_contrib = min(0.25, (len(label) - 10) * 0.03)
        score += len_contrib
        reasons.append(f"long_label({len(label)})")

    digits = sum(1 for ch in label if ch.isdigit())
    digit_ratio = digits / len(label)
    if digit_ratio >= 0.25:
        dig_contrib = min(0.25, digit_ratio * 0.45)
        score += dig_contrib
        reasons.append(f"high_digit_ratio({digit_ratio:.2f})")

    streak = _longest_consonant_streak(label)
    if streak >= 4:
        con_contrib = min(0.20, (streak - 3) * 0.06)
        score += con_contrib
        reasons.append(f"consonant_streak({streak})")

    alpha_chars = [ch for ch in label if ch.isalpha()]
    if len(alpha_chars) >= 6:
        vowel_ratio = sum(1 for ch in alpha_chars if ch in VOWELS) / len(alpha_chars)
        if vowel_ratio < 0.20:
            score += 0.15
            reasons.append(f"low_vowel_ratio({vowel_ratio:.2f})")

    final_score = round(min(1.0, score), 4)
    flagged = final_score >= cutoff
    return DetectionResult(
        domain=normalized,
        score=final_score,
        flagged=flagged,
        reasons=reasons,
    )


def analyze_domains(domains: Iterable[str], threshold: float | None = None) -> list[DetectionResult]:
    return [score_domain(d, threshold=threshold) for d in domains]