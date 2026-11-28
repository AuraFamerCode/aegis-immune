"""Autonomous Self-Evolving Germinal Center: Somatic Hypermutation & Adversarial Co-Evolution."""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List

from .adaptive import FEATURE_NAMES, VDetectorTCell, VariableRadiusThymus


@dataclass
class EvolutionSummary:
    rounds: int
    adversarial_probes_generated: int
    evasions_found_before: int
    new_affinity_clones_matured: int
    evasions_after_evolution: int


class GerminalCenter:
    """
    Mimics mammalian lymph-node Germinal Centers:
    Generates synthetic stealth/boundary adversarial vectors near the Self/Non-Self
    frontier, tests whether any evade the current V-Detector population, and evolves
    new affinity-matured T-cell clones (strictly censored against Self) to seal blind spots.
    """

    def __init__(self, seed: int = 2026) -> None:
        self.rng = random.Random(seed)

    def evolve(self, thymus: VariableRadiusThymus, rounds: int = 3, probes_per_round: int = 40) -> EvolutionSummary:
        if not thymus.self_samples:
            return EvolutionSummary(rounds, 0, 0, 0, 0)

        dims = len(FEATURE_NAMES)
        self_r = thymus.config.nsa_self_radius
        total_probes = 0
        evasions_before = 0
        clones_added = 0
        probe_pool: List[List[float]] = []

        for _ in range(max(1, rounds)):
            for _p in range(probes_per_round):
                # Craft boundary adversarial vectors: moderate-to-high perturbations on 2-4 axes
                base = list(thymus.self_centroid)
                axes = self.rng.sample(range(dims), k=self.rng.randint(2, 5))
                for ax in axes:
                    base[ax] = min(1.0, max(0.0, base[ax] + self.rng.uniform(0.32, 0.85)))
                min_self_dist = min(thymus._euclidean(base, s) for s in thymus.self_samples)
                if min_self_dist <= self_r * 1.6:
                    continue
                total_probes += 1
                probe_pool.append(base)
                # Check if current T-cells directly bind to this stealth probe
                if not any(d.binds(base) for d in thymus.detectors):
                    evasions_before += 1
                    # Somatic hypermutation & affinity maturation around the blind spot
                    radius = min(1.2, max(0.20, min_self_dist - self_r - 0.03))
                    thymus.detectors.append(VDetectorTCell(center=base, radius=round(radius, 4), affinity_hits=0))
                    clones_added += 1

        evasions_after = sum(
            1 for probe in probe_pool if not any(d.binds(probe) for d in thymus.detectors)
        )
        return EvolutionSummary(
            rounds=rounds,
            adversarial_probes_generated=total_probes,
            evasions_found_before=evasions_before,
            new_affinity_clones_matured=clones_added,
            evasions_after_evolution=evasions_after,
        )
