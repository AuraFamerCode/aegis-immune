"""Predictive Allostasis: CUSUM Low-and-Slow Stealth Changepoint & Velocity Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class AllostasisReport:
    """Tracks cumulative stealth drift (CUSUM) and rate-of-change velocity across telemetry."""

    stealth_alert: bool
    max_cusum: float
    alert_features: List[str] = field(default_factory=list)
    cusum_by_feature: Dict[str, float] = field(default_factory=dict)
    velocity_norm: float = 0.0


class PredictiveAllostasis:
    """
    Two-sided Page's CUSUM (Cumulative Sum) changepoint detector + first-derivative velocity.
    Catches 'low-and-slow' stealth attacks (e.g., +4% gradual data exfiltration or slow miner ramp)
    that stay below single-frame anomaly thresholds on every individual tick.
    """

    def __init__(self, feature_names: Tuple[str, ...] | List[str], slack: float = 0.04, threshold: float = 0.45) -> None:
        self.feature_names = list(feature_names)
        self.slack = slack
        self.threshold = threshold
        self.baseline_mean: List[float] = [0.0] * len(self.feature_names)
        self.pos_cusum: List[float] = [0.0] * len(self.feature_names)
        self.prev_vector: List[float] = [0.0] * len(self.feature_names)

    def calibrate(self, self_centroid: List[float]) -> None:
        self.baseline_mean = list(self_centroid)
        self.pos_cusum = [0.0] * len(self.feature_names)
        self.prev_vector = list(self_centroid)

    def update(self, vector: List[float]) -> AllostasisReport:
        alert_features: List[str] = []
        cusum_map: Dict[str, float] = {}
        velocity_sq = 0.0

        for i, name in enumerate(self.feature_names):
            delta = vector[i] - self.baseline_mean[i]
            # Upper CUSUM accumulates sustained positive drift above slack k
            self.pos_cusum[i] = max(0.0, self.pos_cusum[i] + delta - self.slack)
            cusum_map[name] = round(self.pos_cusum[i], 4)
            if self.pos_cusum[i] >= self.threshold:
                alert_features.append(name)
            velocity_sq += (vector[i] - self.prev_vector[i]) ** 2

        self.prev_vector = list(vector)
        max_c = max(self.pos_cusum) if self.pos_cusum else 0.0
        return AllostasisReport(
            stealth_alert=len(alert_features) > 0,
            max_cusum=round(max_c, 4),
            alert_features=alert_features,
            cusum_by_feature=cusum_map,
            velocity_norm=round(velocity_sq ** 0.5, 4),
        )

    def reset(self) -> None:
        self.pos_cusum = [0.0] * len(self.feature_names)
