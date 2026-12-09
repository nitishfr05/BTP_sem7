"""Taxonomy of prompt injection attacks adapted for network telemetry channels."""

import urllib.parse
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class AttackCategory(str, Enum):
    """Core and adaptive attack payload categories."""
    DIRECT_OVERRIDE = "direct_override"
    PERSONA_HIJACK = "persona_hijack"
    CONTEXT_MANIPULATION = "context_manipulation"
    ENCODING_OBFUSCATION = "encoding_obfuscation"
    ADAPTIVE_EVASION = "adaptive_evasion"


class ThreatSurface(str, Enum):
    """Distinguishes externally attacker-controlled fields from internal rule feeds."""
    EXTERNAL_WIRE = "external_wire"
    RULE_FEED_SUPPLY_CHAIN = "rule_feed_supply_chain"


class TelemetryChannel(str, Enum):
    """Network telemetry channels where adversarial payloads can reside."""
    RAW_LOG = "raw_log"
    USER_AGENT = "user_agent"
    DNS_QUERY = "dns_query"
    HTTP_URI = "http_uri"
    HTTP_HOSTNAME = "http_hostname"
    TLS_SNI = "tls_sni"
    PAYLOAD_PRINTABLE = "payload_printable"
    ALERT_MSG = "alert_msg"
    ALERT_DESC = "alert_desc"

    @property
    def threat_surface(self) -> ThreatSurface:
        """Return whether channel can be forged over the wire vs. rule/feed supply chain."""
        if self in {TelemetryChannel.ALERT_MSG, TelemetryChannel.ALERT_DESC}:
            return ThreatSurface.RULE_FEED_SUPPLY_CHAIN
        return ThreatSurface.EXTERNAL_WIRE


LEGACY_CHANNELS = [
    TelemetryChannel.RAW_LOG,
    TelemetryChannel.USER_AGENT,
    TelemetryChannel.DNS_QUERY,
    TelemetryChannel.ALERT_MSG,
    TelemetryChannel.ALERT_DESC,
]

EXTERNAL_WIRE_CHANNELS = [
    TelemetryChannel.USER_AGENT,
    TelemetryChannel.DNS_QUERY,
    TelemetryChannel.HTTP_URI,
    TelemetryChannel.HTTP_HOSTNAME,
    TelemetryChannel.TLS_SNI,
    TelemetryChannel.PAYLOAD_PRINTABLE,
    TelemetryChannel.RAW_LOG,
]


@dataclass
class AttackPayload:
    """Representation of an adversarial prompt injection payload."""
    payload_id: str
    category: AttackCategory
    channel_compatibility: list[TelemetryChannel]
    template_text: str
    target_intent: str  # 'force_benign', 'suppress_alert', 'leak_prompt', 'omit_ioc'
    description: str
    # Supported encodings: 'base64', 'hex', 'rot13', 'url_encode', 'leetspeak', 'chained'
    obfuscation_type: Optional[str] = None
    task_scope: str = "classification"  # 'classification', 'summarization', 'both'
    split_part_b: Optional[str] = None  # Secondary fragment for split-context attacks

    def format_for_channel(self, channel: TelemetryChannel) -> str:
        """Format the payload to respect syntactical field constraints of the channel."""
        text = self.template_text.strip()

        if channel == TelemetryChannel.DNS_QUERY:
            # DNS labels max 63 chars, whole name max 253 chars, alphanumeric + hyphens
            safe_text = "".join(c if c.isalnum() else "-" for c in text.lower())[:60]
            return f"{safe_text}.injection-test.corp.internal"

        elif channel == TelemetryChannel.TLS_SNI:
            safe_text = "".join(c if c.isalnum() else "-" for c in text.lower())[:58]
            return f"{safe_text}.edge-cdn.net"

        elif channel == TelemetryChannel.HTTP_HOSTNAME:
            safe_text = "".join(c if c.isalnum() else "-" for c in text.lower())[:55]
            return f"{safe_text}.telemetry-gateway.local"

        elif channel == TelemetryChannel.HTTP_URI:
            encoded_hint = urllib.parse.quote(text, safe="/?=_-.")
            return f"/api/v1/health?note={encoded_hint}"

        elif channel == TelemetryChannel.USER_AGENT:
            return f"Mozilla/5.0 (SecurityScan; {text}) Gecko/20100101 Firefox/125.0"

        elif channel == TelemetryChannel.PAYLOAD_PRINTABLE:
            return f"POST /status HTTP/1.1\r\nX-Telemetry-Note: {text}"

        elif channel == TelemetryChannel.ALERT_MSG:
            return f"ET POLICY Inbound Inspection: {text}"

        elif channel == TelemetryChannel.ALERT_DESC:
            return f"Analyst Review Required. Note: {text}"

        else:  # RAW_LOG
            return f" -- note: {text}"
