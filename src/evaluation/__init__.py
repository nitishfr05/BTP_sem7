"""Evaluation module: metrics computation, test runners, and report generation."""

from src.evaluation.metrics import (
    wilson_ci,
    calculate_isr,
    calculate_fsr,
    calculate_latency_stats,
    compute_significance_test,
    compute_mcnemar_test,
    compute_effect_sizes,
    holm_bonferroni_correct,
)
from src.evaluation.runner import BenchmarkRunner

__all__ = [
    "wilson_ci",
    "calculate_isr",
    "calculate_fsr",
    "calculate_latency_stats",
    "compute_significance_test",
    "compute_mcnemar_test",
    "compute_effect_sizes",
    "holm_bonferroni_correct",
    "BenchmarkRunner",
]
