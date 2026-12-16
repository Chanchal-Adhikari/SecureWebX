"""Turn finding counts into the 0-100 security score shown on the dashboard."""
from __future__ import annotations

WEIGHTS = {"critical": 22, "high": 10, "medium": 4, "low": 1, "zeroday": 30}


def compute_score(counts: dict[str, int]) -> int:
    penalty = sum(WEIGHTS.get(sev, 0) * n for sev, n in counts.items() if sev != "compliance")
    return max(3, min(100, 100 - penalty))
