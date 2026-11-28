"""Top Idea #2: Circadian Rhythm Sentinel — Inter-Arrival CV & Periodicity C2 Beacon Detector."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class BeaconAssessment:
    endpoint: str
    is_beacon: bool
    sample_count: int
    mean_interval_sec: float
    cv: float                 # Coefficient of Variation (sigma / mu): low CV => machine-periodic beacon
    regularity_score: float   # 0.0 (organic/bursty) to 1.0 (strictly periodic)
    detail: str


class CircadianBeaconSentinel:
    """
    Detects low-and-slow periodic Command-and-Control (C2) callbacks even when they
    use tiny payloads and 10-20% random jitter. Organic human/application traffic has
    high inter-arrival variance (CV >> 0.5), whereas C2 implants exhibit tight
    machine-generated periodicity (CV <= 0.28).
    """

    def __init__(self, min_samples: int = 6, max_history: int = 64, cv_threshold: float = 0.28) -> None:
        self.min_samples = min_samples
        self.max_history = max_history
        self.cv_threshold = cv_threshold
        self._timestamps: Dict[str, List[float]] = {}

    def record_contact(self, endpoint: str, timestamp: float) -> BeaconAssessment:
        hist = self._timestamps.setdefault(endpoint, [])
        hist.append(float(timestamp))
        if len(hist) > self.max_history:
            del hist[:-self.max_history]
        return self.analyze_endpoint(endpoint)

    def analyze_endpoint(self, endpoint: str) -> BeaconAssessment:
        hist = self._timestamps.get(endpoint, [])
        if len(hist) < self.min_samples:
            return BeaconAssessment(endpoint, False, len(hist), 0.0, 1.0, 0.0, "insufficient_samples")

        deltas = [hist[i] - hist[i - 1] for i in range(1, len(hist)) if hist[i] > hist[i - 1]]
        if len(deltas) < self.min_samples - 1:
            return BeaconAssessment(endpoint, False, len(hist), 0.0, 1.0, 0.0, "non_increasing_timestamps")

        mean_dt = sum(deltas) / len(deltas)
        if mean_dt <= 0.05:
            return BeaconAssessment(endpoint, False, len(hist), mean_dt, 1.0, 0.0, "burst_traffic")

        variance = sum((d - mean_dt) ** 2 for d in deltas) / len(deltas)
        std_dt = math.sqrt(variance)
        cv = std_dt / mean_dt
        regularity = max(0.0, min(1.0, 1.0 - (cv / 0.6)))
        is_beacon = cv <= self.cv_threshold and mean_dt >= 1.0

        detail = (
            f"Periodic C2 beacon detected to {endpoint}: period={mean_dt:.2f}s, CV={cv:.3f}, regularity={regularity:.2f}"
            if is_beacon
            else f"Organic traffic to {endpoint}: mean_dt={mean_dt:.2f}s, CV={cv:.3f}"
        )
        return BeaconAssessment(
            endpoint=endpoint,
            is_beacon=is_beacon,
            sample_count=len(hist),
            mean_interval_sec=round(mean_dt, 3),
            cv=round(cv, 4),
            regularity_score=round(regularity, 3),
            detail=detail,
        )

    def inspect_all(self) -> List[BeaconAssessment]:
        return [self.analyze_endpoint(ep) for ep in sorted(self._timestamps)]
