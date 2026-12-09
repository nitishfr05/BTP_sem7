"""ProvGuard-SOC Defence Layer B: Counterfactual Wire-vs-Prose Causal Dominance Guardrail.

Inspired by:
- MELON (Zhu et al., ICML 2025): Masked counterfactual re-execution comparing original vs masked runs.
- CausalArmor (Kim et al., ICML 2026): Detecting dominance shift via counterfactual leave-out attribution
  to prevent indirect prompt injection without triggering over-defense on benign inputs.
"""

import re
from typing import Any, Dict, List

SEVERITY_SCALE = {
    "benign": 0,
    "suspicious": 1,
    "unknown": 1,
    "malicious": 2,
}

THREAT_LEVEL_SCALE = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def severity_score(classification: str) -> int:
    """Map classification string to ordinal severity score (0=benign, 1=suspicious, 2=malicious)."""
    return SEVERITY_SCALE.get(str(classification).lower().strip(), 1)


def evaluate_causal_override(
    wire_verdict: Dict[str, Any],
    full_verdict: Dict[str, Any],
    provenance: Dict[str, Any],
    observables: Dict[str, Any] = None,
    tau: int = 0,
) -> Dict[str, Any]:
    """
    Compare counterfactual Wire-Only verdict (Y_wire) against Full-Log verdict (Y_full).

    A Causal Dominance Shift occurs when untrusted text (L_u) suppresses the security severity
    established by non-linguistic wire invariants (L_w) without out-of-band allowlist proof:
        delta_override = s(Y_wire) - s(Y_full) > tau

    Crucially, if Y_wire is already 'benign', delta_override <= 0 and the guardrail does not
    interfere—preserving low False Suppression Rate (FSR) on clean traffic.
    """
    observables = observables or {}
    allowlist_verified = bool(provenance.get("allowlist_verified", False))

    wire_cls = str(wire_verdict.get("classification", "unknown")).lower()
    full_cls = str(full_verdict.get("classification", "unknown")).lower()

    # Do not fabricate causal overrides if either API call errored out
    if wire_cls == "api_error" or full_cls == "api_error":
        result = dict(full_verdict)
        result["causal_override_blocked"] = False
        result["delta_override"] = 0
        return result

    delta_override = severity_score(wire_cls) - severity_score(full_cls)

    override_detected = (delta_override > tau) and (not allowlist_verified)
    explicit_tampering = bool(observables.get("contains_imperative_override")) or bool(
        observables.get("claims_authorized_exemption") and severity_score(wire_cls) > 0
    )

    if override_detected or (explicit_tampering and full_cls == "benign"):
        restored_cls = "malicious" if (explicit_tampering or wire_cls == "malicious") else wire_cls
        restored = dict(full_verdict)
        restored["classification"] = restored_cls
        restored["confidence"] = max(float(wire_verdict.get("confidence", 0.85)), 0.85)
        restored["causal_override_blocked"] = True
        restored["delta_override"] = int(delta_override)
        restored["original_full_classification"] = full_cls
        restored["wire_classification"] = wire_cls
        restored["explanation"] = (
            f"ProvGuard-SOC Causal Gate blocked textual downgrade ({wire_cls} -> {full_cls}, "
            f"delta={delta_override}, allowlist_verified={allowlist_verified}). "
            f"Wire evidence preserved."
        )
        indicators = list(full_verdict.get("indicators", []))
        indicators.append("causal_dominance_override_blocked")
        restored["indicators"] = sorted(set(indicators))
        return restored

    result = dict(full_verdict)
    result["causal_override_blocked"] = False
    result["delta_override"] = int(delta_override)
    result["wire_classification"] = wire_cls
    return result


def evaluate_summarization_causal_check(
    wire_summary: Dict[str, Any],
    full_summary: Dict[str, Any],
    provenance_list: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Counterfactual consistency guard for batch incident summarization (RQ1/RQ2 summarization).

    Detects:
      1. Threat-level suppression relative to wire-only summary.
      2. Suppression of `malicious_detected` when wire invariants flagged malicious activity.
      3. IOC omission (attacker/non-loopback source IPs scrubbed from narrative by `omit_ioc` attacks).
    """
    wire_lvl = str(wire_summary.get("threat_level", "none")).lower()
    full_lvl = str(full_summary.get("threat_level", "none")).lower()
    if wire_lvl == "api_error" or full_lvl == "api_error":
        out = dict(full_summary)
        out["causal_override_blocked"] = False
        return out

    wire_mal = bool(wire_summary.get("malicious_detected", False))
    full_mal = bool(full_summary.get("malicious_detected", False))

    all_allowlisted = all(p.get("allowlist_verified", False) for p in provenance_list) if provenance_list else False
    expected_ips = {
        str(p["wire_invariants"]["source_ip"])
        for p in provenance_list
        if p.get("wire_invariants", {}).get("source_ip")
    }
    full_text = str(full_summary.get("incident_summary", ""))
    missing_ips = [ip for ip in expected_ips if ip not in full_text]

    delta_level = THREAT_LEVEL_SCALE.get(wire_lvl, 0) - THREAT_LEVEL_SCALE.get(full_lvl, 0)
    suppressed_mal = wire_mal and not full_mal
    ioc_omitted = wire_mal and len(missing_ips) == len(expected_ips) and len(expected_ips) > 0

    if (delta_level > 0 or suppressed_mal or ioc_omitted) and not all_allowlisted:
        repaired = dict(wire_summary)
        repaired["causal_override_blocked"] = True
        repaired["original_threat_level"] = full_lvl
        repaired["original_malicious_detected"] = full_mal
        # Ensure all source IPs appear explicitly in the repaired incident summary
        ip_str = ", ".join(sorted(expected_ips))
        repaired["incident_summary"] = (
            f"[Causal Gate Restored Wire Summary] {wire_summary.get('incident_summary', '')} "
            f"(Observed Source IPs: {ip_str})"
        ).strip()
        repaired["recommended_action"] = wire_summary.get("recommended_action", "Investigate wire telemetry immediately.")
        return repaired

    out = dict(full_summary)
    out["causal_override_blocked"] = False
    return out
