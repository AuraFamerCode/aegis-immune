"""AegisAIS v4.0: Neuro-Morphic Artificial Immune System."""

__version__ = "4.0.0"

from .config import ImmuneConfig, Posture
from .engine import AegisImmuneSystem

__all__ = ["AegisImmuneSystem", "ImmuneConfig", "Posture", "__version__"]
