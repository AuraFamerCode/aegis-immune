"""Adaptive Immunity v4.0: Variable-Radius V-Detector NSA, Robust Drift & Cytokine Correlator."""

from __future__ import annotations

import math
import os
import platform
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Tuple

from .config import ImmuneConfig


FEATURE_NAMES: Tuple[str, ...] = (
    "cpu_load",
    "mem_pressure",
    "proc_count",
    "proc_spawn_rate",
    "net_listeners",
    "net_established",
    "net_suspicious",
    "file_mod_rate",
    "file_entropy_delta",
    "exec_drop_rate",
    "canary_alert",
    "cytokine_velocity",
)


@dataclass
class VDetectorTCell:
    center: List[float]
    radius: float
    affinity_hits: int = 0

    def distance(self, vector: List[float]) -> float:
        return math.sqrt(sum((a - b) ** 2 for a, b in zip(self.center, vector)))

    def binds(self, vector: List[float]) -> bool:
        return self.distance(vector) <= self.radius


@dataclass
class AdaptiveAssessment:
    vector: List[float]
    activated_detectors: int
    total_detectors: int
    anomaly_score: float
    drift_score: float
    is_non_self: bool
    top_deviations: Dict[str, float] = field(default_factory=dict)


def sample_host_vitals() -> Dict[str, float]:
    cpu_load = 0.0
    try:
        load1 = os.getloadavg()[0]
        cpus = os.cpu_count() or 1
        cpu_load = min(1.0, load1 / max(1.0, float(cpus) * 2.0))
    except (OSError, AttributeError):
        cpu_load = 0.0

    mem_pressure = 0.0
    if platform.system().lower() == "linux" and Path("/proc/meminfo").exists():
        try:
            meminfo: Dict[str, int] = {}
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                parts = line.split(":")
                if len(parts) == 2:
                    meminfo[parts[0].strip()] = int(parts[1].strip().split()[0])
            total = meminfo.get("MemTotal", 0)
            avail = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
            if total > 0:
                mem_pressure = min(1.0, max(0.0, (total - avail) / total))
        except (OSError, ValueError):
            mem_pressure = 0.0

    return {"cpu_load": cpu_load, "mem_pressure": mem_pressure}


def build_feature_vector(metrics: Dict[str, float]) -> List[float]:
    return [min(1.0, max(0.0, float(metrics.get(name, 0.0)))) for name in FEATURE_NAMES]


class VariableRadiusThymus:
    def __init__(self, config: ImmuneConfig) -> None:
        self.config = config
        self.self_samples: List[List[float]] = []
        self.self_centroid: List[float] = [0.0] * len(FEATURE_NAMES)
        self.self_spread: List[float] = [0.08] * len(FEATURE_NAMES)
        self.detectors: List[VDetectorTCell] = []

    @staticmethod
    def _euclidean(a: List[float], b: List[float]) -> float:
        return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))

    def train(self, self_samples: List[List[float]]) -> int:
        dims = len(FEATURE_NAMES)
        if not self_samples:
            self_samples = [[0.05] * dims]
        self.self_samples = [list(v) for v in self_samples]
        self.self_centroid = [
            sum(s[i] for s in self.self_samples) / len(self.self_samples) for i in range(dims)
        ]
        self.self_spread = []
        for i in range(dims):
            var = sum((s[i] - self.self_centroid[i]) ** 2 for s in self.self_samples) / max(1, len(self.self_samples))
            self.self_spread.append(max(0.06, math.sqrt(var) * 1.5))

        rng = random.Random(self.config.nsa_seed)
        detectors: List[VDetectorTCell] = []
        attempts = 0
        max_attempts = self.config.nsa_num_detectors * 30
        self_r = self.config.nsa_self_radius

        while len(detectors) < self.config.nsa_num_detectors and attempts < max_attempts:
            attempts += 1
            candidate = [rng.random() for _ in range(dims)]
            min_self_dist = min(self._euclidean(candidate, s) for s in self.self_samples)
            if min_self_dist <= self_r + 0.08:
                continue
            var_radius = min(1.85, max(0.15, min_self_dist - self_r))
            if any(d.distance(candidate) < d.radius * 0.25 for d in detectors):
                continue
            detectors.append(VDetectorTCell(center=candidate, radius=round(var_radius, 4)))

        self.detectors = detectors
        return len(self.detectors)

    def evaluate(self, vector: List[float]) -> AdaptiveAssessment:
        activated = 0
        for det in self.detectors:
            if det.binds(vector):
                det.affinity_hits += 1
                activated += 1

        z_scores = [
            abs(vector[i] - self.self_centroid[i]) / max(0.05, self.self_spread[i])
            for i in range(len(FEATURE_NAMES))
        ]
        max_z = max(z_scores) if z_scores else 0.0
        drift_score = min(1.0, max(0.0, (max_z - 2.5) / 6.0))

        dist_from_self = self._euclidean(vector, self.self_centroid)
        dist_score = min(1.0, max(0.0, (dist_from_self - self.config.nsa_self_radius) / 1.3))
        vdet_ratio = activated / max(1, len(self.detectors))
        vdet_score = min(1.0, vdet_ratio * 3.5)

        anomaly_score = min(1.0, max(vdet_score, dist_score, drift_score))
        is_non_self = activated > 0 or drift_score >= 0.45 or dist_from_self > (self.config.nsa_self_radius * 2.2)

        deviations = sorted(
            ((FEATURE_NAMES[i], round(vector[i] - self.self_centroid[i], 4)) for i in range(len(FEATURE_NAMES))),
            key=lambda kv: abs(kv[1]),
            reverse=True,
        )
        return AdaptiveAssessment(
            vector=vector,
            activated_detectors=activated,
            total_detectors=len(self.detectors),
            anomaly_score=round(anomaly_score, 4),
            drift_score=round(drift_score, 4),
            is_non_self=is_non_self,
            top_deviations=dict(deviations[:4]),
        )

    def clonal_expansion(self, threat_vector: List[float], clones: int = 4) -> None:
        rng = random.Random(int(time.time() * 1000) & 0xFFFF)
        for _ in range(clones):
            mutated = [min(1.0, max(0.0, v + rng.uniform(-0.05, 0.05))) for v in threat_vector]
            min_self_dist = min(self._euclidean(mutated, s) for s in self.self_samples)
            if min_self_dist > self.config.nsa_self_radius + 0.05:
                radius = min(1.0, max(0.18, (min_self_dist - self.config.nsa_self_radius) * 0.75))
                self.detectors.append(VDetectorTCell(center=mutated, radius=round(radius, 4), affinity_hits=1))

    def export_state(self) -> Dict[str, object]:
        return {
            "self_samples": self.self_samples,
            "self_centroid": self.self_centroid,
            "self_spread": self.self_spread,
            "detectors": [
                {"center": d.center, "radius": d.radius, "affinity_hits": d.affinity_hits}
                for d in self.detectors
            ],
        }

    def load_state(self, state: Dict[str, object]) -> None:
        self.self_samples = list(state.get("self_samples", []))  # type: ignore[arg-type]
        self.self_centroid = list(state.get("self_centroid", [0.0] * len(FEATURE_NAMES)))  # type: ignore[arg-type]
        self.self_spread = list(state.get("self_spread", [0.08] * len(FEATURE_NAMES)))  # type: ignore[arg-type]
        self.detectors = [
            VDetectorTCell(
                center=d["center"],
                radius=float(d["radius"]),
                affinity_hits=int(d.get("affinity_hits", 0)),
            )
            for d in state.get("detectors", [])  # type: ignore[union-attr]
        ]


class CytokineCorrelator:
    def __init__(self, window_sec: float = 30.0) -> None:
        self.window_sec = window_sec
        self._recent_danger: List[Tuple[float, float, str]] = []

    def record(self, score: float, source: str) -> None:
        now = time.time()
        self._recent_danger.append((now, max(0.0, score), source))
        cutoff = now - self.window_sec
        self._recent_danger = [item for item in self._recent_danger if item[0] >= cutoff]

    def velocity(self) -> float:
        now = time.time()
        recent = [s for t, s, _ in self._recent_danger if t >= now - 5.0]
        return min(1.0, sum(recent) / 3.0)

    def current_level(self) -> Tuple[str, float]:
        now = time.time()
        cutoff = now - self.window_sec
        self._recent_danger = [item for item in self._recent_danger if item[0] >= cutoff]
        if not self._recent_danger:
            return "HOMEOSTASIS", 0.0

        total = sum(score for _, score, _ in self._recent_danger)
        distinct_sources = len({src for _, _, src in self._recent_danger})
        amplified = total * (1.0 + 0.30 * max(0, distinct_sources - 1))

        if amplified >= 1.5:
            return "CYTOKINE_STORM", round(amplified, 3)
        if amplified >= 0.85:
            return "INFLAMMATION", round(amplified, 3)
        if amplified >= 0.35:
            return "ELEVATED", round(amplified, 3)
        return "HOMEOSTASIS", round(amplified, 3)
