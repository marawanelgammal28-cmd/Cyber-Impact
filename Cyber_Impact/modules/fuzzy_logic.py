"""Small, deterministic Mamdani fuzzy-inference engine for local SOC classification.

No network access or third-party fuzzy dependency is required. Inputs and outputs
are normalized to [0, 1]. Five overlapping linguistic membership states are used
for every input variable; rule aggregation uses min/max and centroid defuzzification.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

INPUT_TERMS: dict[str, tuple[str, ...]] = {
    "very_low": (0.00, 0.00, 0.10, 0.25),
    "low": (0.10, 0.25, 0.38, 0.53),
    "medium": (0.35, 0.50, 0.65),
    "high": (0.55, 0.68, 0.92, 0.99),
    "very_high": (0.83, 0.93, 1.00, 1.00),
}
OUTPUT_TERMS: dict[str, tuple[str, tuple[float, ...]]] = {
    "low": ("trap", (0.00, 0.00, 0.18, 0.42)),
    "medium": ("tri", (0.25, 0.50, 0.75)),
    "high": ("trap", (0.58, 0.78, 1.00, 1.00)),
}


def triangular(x: float, a: float, b: float, c: float) -> float:
    """Triangular membership with correct peak and shoulder handling."""
    x = max(0.0, min(1.0, float(x)))
    if x < a or x > c:
        return 0.0
    if x == b:
        return 1.0
    if x < b:
        return 1.0 if a == b else max(0.0, (x - a) / (b - a))
    return 1.0 if b == c else max(0.0, (c - x) / (c - b))


def trapezoidal(x: float, a: float, b: float, c: float, d: float) -> float:
    """Trapezoidal membership with left/right shoulder handling."""
    x = max(0.0, min(1.0, float(x)))
    if x < a or x > d:
        return 0.0
    if b <= x <= c:
        return 1.0
    if x < b:
        return 1.0 if a == b else max(0.0, (x - a) / (b - a))
    return 1.0 if c == d else max(0.0, (d - x) / (d - c))


def fuzzify(value: float) -> dict[str, float]:
    x = max(0.0, min(1.0, float(value)))
    result: dict[str, float] = {}
    for term, points in INPUT_TERMS.items():
        result[term] = (
            triangular(x, *points) if len(points) == 3
            else trapezoidal(x, *points)
        )
    return result


@dataclass(frozen=True)
class FuzzyRule:
    rule_id: str
    description: str
    antecedents: tuple[tuple[str, str], ...]
    consequent: str
    output_term: str = "high"


RULES: tuple[FuzzyRule, ...] = (
    FuzzyRule("TP-01", "High malicious evidence is corroborated by strong event evidence and correlation.",
              (("malicious_indicator_strength", "high"), ("evidence_strength", "high"), ("event_correlation_strength", "medium")), "True Positive"),
    FuzzyRule("TP-02", "A strong malicious indicator is supported by high behavioral anomaly and complete telemetry.",
              (("malicious_indicator_strength", "very_high"), ("behavioral_anomaly_level", "high"), ("data_quality_completeness", "very_high")), "True Positive"),
    FuzzyRule("TP-03", "A source threat-intelligence verdict is corroborated by concrete alert evidence.",
              (("threat_intelligence_verdict", "very_high"), ("evidence_strength", "high"), ("contextual_consistency", "high")), "True Positive"),
    FuzzyRule("TP-04", "Repeated anomalous behavior is supported by evidence without authorization proof.",
              (("event_frequency_repetition", "high"), ("behavioral_anomaly_level", "high"), ("evidence_strength", "medium"), ("authorization_evidence", "low")), "True Positive"),
    FuzzyRule("FP-01", "Verified authorization and a supported benign explanation are both strong.",
              (("authorization_evidence", "very_high"), ("benign_activity_confidence", "very_high"), ("data_quality_completeness", "medium")), "False Positive"),
    FuzzyRule("FP-02", "A verified benign explanation is consistent with context and lacks malicious indicators.",
              (("benign_activity_confidence", "very_high"), ("contextual_consistency", "high"), ("malicious_indicator_strength", "very_low")), "False Positive"),
    FuzzyRule("FP-03", "An incorrect or invalid detection is supported by complete source data and no malicious verdict.",
              (("benign_activity_confidence", "medium"), ("data_quality_completeness", "high"), ("threat_intelligence_verdict", "very_low"), ("authorization_evidence", "medium")), "False Positive"),
    FuzzyRule("NR-01", "A verified suspicious signal has valid supporting evidence and no supported benign explanation.",
              (("behavioral_anomaly_level", "medium"), ("evidence_strength", "medium"),
               ("benign_activity_confidence", "very_low"), ("data_quality_completeness", "very_high")), "Needs Review"),
    FuzzyRule("NR-02", "Credible malicious and benign indicators conflict, so neither outcome can be safely confirmed.",
              (("malicious_indicator_strength", "medium"), ("benign_activity_confidence", "medium"),
               ("data_quality_completeness", "medium")), "Needs Review"),
    FuzzyRule("NR-03", "A medium malicious indicator is present without a supported benign explanation or enough corroboration for confirmation.",
              (("malicious_indicator_strength", "medium"), ("evidence_strength", "medium"),
               ("benign_activity_confidence", "very_low"), ("contextual_consistency", "low")), "Needs Review"),
)


def _output_membership(value: float, kind: str, points: tuple[float, ...]) -> float:
    return triangular(value, *points) if kind == "tri" else trapezoidal(value, *points)


def _centroid(activations: Iterable[tuple[str, float]], *, steps: int = 201) -> float:
    active = [(term, max(0.0, min(1.0, strength))) for term, strength in activations if strength > 0]
    if not active:
        return 0.0
    numerator = denominator = 0.0
    for index in range(steps):
        x = index / (steps - 1)
        aggregate = 0.0
        for term, strength in active:
            kind, points = OUTPUT_TERMS[term]
            aggregate = max(aggregate, min(strength, _output_membership(x, kind, points)))
        numerator += x * aggregate
        denominator += aggregate
    return numerator / denominator if denominator else 0.0


def infer_classification(
    inputs: dict[str, float],
    *,
    confidence_threshold: float = 0.75,
    ambiguity_margin: float = 0.15,
) -> dict[str, Any]:
    """Run Mamdani max-min inference and return normalized confidence degrees."""
    if not 0.50 <= float(confidence_threshold) <= 0.99:
        raise ValueError("Fuzzy confidence threshold must be between 0.50 and 0.99.")
    if not 0.05 <= float(ambiguity_margin) <= 0.50:
        raise ValueError("Fuzzy ambiguity margin must be between 0.05 and 0.50.")
    memberships = {name: fuzzify(value) for name, value in inputs.items()}
    output_activations: dict[str, list[tuple[str, float]]] = {
        "True Positive": [], "False Positive": [], "Needs Review": []
    }
    activated: list[dict[str, Any]] = []
    for rule in RULES:
        strengths = [memberships.get(variable, {}).get(term, 0.0) for variable, term in rule.antecedents]
        firing = min(strengths) if strengths else 0.0
        if firing > 0.0:
            output_activations[rule.consequent].append((rule.output_term, firing))
            activated.append({
                "rule_id": rule.rule_id,
                "description": rule.description,
                "consequent": rule.consequent,
                "firing_strength": round(firing, 4),
            })

    # Mamdani aggregation is performed separately for each classification output.
    # The centroid describes the crisp output position; the strongest activated
    # rule preserves the output-set height so a weakly firing rule cannot masquerade
    # as 100% confidence merely because it is the only active class.
    raw_degrees = {name: _centroid(rules) for name, rules in output_activations.items()}
    activation_strengths = {
        name: max((strength for _, strength in rules), default=0.0)
        for name, rules in output_activations.items()
    }
    degrees = {
        name: round(raw_degrees[name] * activation_strengths[name], 4)
        for name in output_activations
    }
    if not activated:
        degrees["Needs Review"] = 1.0

    tp = degrees["True Positive"]
    fp = degrees["False Positive"]
    review = degrees["Needs Review"]
    winner = "True Positive" if tp >= fp else "False Positive"
    winner_degree = max(tp, fp)
    competitor = max(review, min(tp, fp))
    confident = winner_degree >= confidence_threshold and (winner_degree - competitor) >= ambiguity_margin
    classification = winner if confident else "Needs Review"
    if classification == "Needs Review":
        degrees["Needs Review"] = round(max(review, 1.0 - winner_degree), 4)

    return {
        "classification": classification,
        "confidence_degrees": degrees,
        "raw_defuzzified_degrees": {key: round(value, 4) for key, value in raw_degrees.items()},
        "activation_strengths": {key: round(value, 4) for key, value in activation_strengths.items()},
        "activated_rules": activated,
        "memberships": memberships,
        "confidence_threshold": float(confidence_threshold),
        "ambiguity_margin": float(ambiguity_margin),
    }
