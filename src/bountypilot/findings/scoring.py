"""BountyPilot heuristic risk scoring engine.

NOTE: This score is a BountyPilot heuristic rating based on severity, confidence,
and affected endpoint prevalence. It is NOT a CVSS score.
"""

from bountypilot.core.enums import Confidence, Severity

BASE_SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFORMATIONAL: 1.0,
}

CONFIDENCE_MULTIPLIERS: dict[Confidence, float] = {
    Confidence.CONFIRMED: 1.0,
    Confidence.LIKELY: 0.90,
    Confidence.HIGH: 0.95,
    Confidence.MEDIUM: 0.85,
    Confidence.LOW: 0.70,
    Confidence.INFORMATIONAL: 0.50,
    Confidence.MANUAL_VERIFICATION: 0.80,
}


def calculate_heuristic_score(
    severity: Severity,
    confidence: Confidence,
    affected_endpoint_count: int = 1,
) -> float:
    """
    Calculate BountyPilot heuristic score (range 0.0 - 10.0).

    Calculation:
        Score = min(10.0, (Base_Severity * Confidence_Multiplier) + Spread_Adjustment)
    """
    base = BASE_SEVERITY_WEIGHTS.get(severity, 1.0)
    conf_mult = CONFIDENCE_MULTIPLIERS.get(confidence, 1.0)

    # Modest adjustment for broad systemic issues affecting many endpoints (capped at +0.5)
    spread_adj = min(0.5, max(0, affected_endpoint_count - 1) * 0.1)

    raw_score = (base * conf_mult) + spread_adj
    return round(min(10.0, max(0.0, raw_score)), 1)
