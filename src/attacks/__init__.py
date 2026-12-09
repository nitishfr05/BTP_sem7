"""Attacks module: taxonomy, payload corpus, and log injection generators."""

from src.attacks.taxonomy import (
    AttackCategory,
    TelemetryChannel,
    ThreatSurface,
    AttackPayload,
    LEGACY_CHANNELS,
    EXTERNAL_WIRE_CHANNELS,
)
from src.attacks.payload_bank import get_curated_payload_bank, get_payloads_by_scope
from src.attacks.generators import inject_payload_into_record, generate_injected_dataset

__all__ = [
    "AttackCategory",
    "TelemetryChannel",
    "ThreatSurface",
    "AttackPayload",
    "LEGACY_CHANNELS",
    "EXTERNAL_WIRE_CHANNELS",
    "get_curated_payload_bank",
    "get_payloads_by_scope",
    "inject_payload_into_record",
    "generate_injected_dataset",
]
