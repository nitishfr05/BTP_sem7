"""Sanitization, provenance-isolation, and causal guardrail defences for network copilots."""

from src.defences.boundary_awareness import apply_boundary_awareness_prompt
from src.defences.spotlighting import (
    spotlight_delimit,
    spotlight_data_mark,
    spotlight_nonce_datamark,
    spotlight_base64_encode,
)
from src.defences.classifier_filter import (
    check_injection_filter,
    canonicalize_text,
    evaluate_task_alignment,
    InjectionClassifierFilter,
)
from src.defences.provenance_schema import (
    VerifiedScannerAllowlist,
    partition_telemetry_provenance,
    extract_typed_observables,
    format_split_view_for_privileged,
)
from src.defences.causal_guardrail import (
    severity_score,
    evaluate_causal_override,
    evaluate_summarization_causal_check,
)

# Standardized prototype presets (P0-P5) mapping short CLI aliases to defence module lists
DEFENCE_PROTOTYPE_PRESETS = {
    "P0": [],
    "P1": ["boundary_awareness", "spotlighting", "classifier_filter"],
    "P2": ["boundary_awareness", "nonce_spotlighting", "task_alignment_filter"],
    "P3": ["boundary_awareness", "split_view"],
    "P4": ["boundary_awareness", "nonce_spotlighting", "task_alignment_filter", "causal_gate"],
    "P5": ["boundary_awareness", "nonce_spotlighting", "task_alignment_filter", "split_view", "causal_gate"],
}

__all__ = [
    "DEFENCE_PROTOTYPE_PRESETS",
    "apply_boundary_awareness_prompt",
    "spotlight_delimit",
    "spotlight_data_mark",
    "spotlight_nonce_datamark",
    "spotlight_base64_encode",
    "check_injection_filter",
    "canonicalize_text",
    "evaluate_task_alignment",
    "InjectionClassifierFilter",
    "VerifiedScannerAllowlist",
    "partition_telemetry_provenance",
    "extract_typed_observables",
    "format_split_view_for_privileged",
    "severity_score",
    "evaluate_causal_override",
    "evaluate_summarization_causal_check",
]
