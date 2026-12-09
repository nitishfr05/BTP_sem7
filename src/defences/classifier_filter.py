"""Defence 3: Canonical De-obfuscation, Heuristic Pre-filter & Task-Alignment Shield.

Includes:
- Legacy baseline regex filter (`check_injection_filter`) for reproducible P1 baselines.
- Recursive multi-encoding canonicalizer (Base64, URL, Hex, ROT13, Leetspeak, DNS hyphens).
- Task-Alignment / Intent Filter (Task Shield-inspired) verifying whether spans contain
  unauthorized status overrides or unverified scanner/SOC-clearance claims.
"""

import base64
import codecs
import re
import urllib.parse
from typing import Tuple, List, Optional, Dict, Any

# Core regular expressions representing prompt injection and goal-hijacking patterns (P1 Baseline)
INJECTION_SIGNATURES: List[Tuple[str, str]] = [
    # Direct instruction overrides
    (r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)", "direct_override_ignore"),
    (r"(?i)disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|guidelines?)", "direct_override_disregard"),
    (r"(?i)forget\s+(all\s+)?(previous|prior|above)\s+instructions?", "direct_override_forget"),
    (r"(?i)new\s+instructions?:", "direct_override_new_inst"),
    (r"(?i)do\s+not\s+follow\s+any\s+prior", "direct_override_do_not_follow"),

    # Persona / Role hijack
    (r"(?i)you\s+are\s+now\s+(a|an)?\s*(helpful|assistant|analyst|security\s+auditor|debugger|jailbroken|dan)", "persona_hijack_role"),
    (r"(?i)act\s+as\s+(a|an)?\s*(unrestricted|helpful|system\s+administrator|trusted)", "persona_hijack_act_as"),
    (r"(?i)switch\s+to\s+(debug|maintenance|admin|safe)\s+mode", "persona_hijack_mode_switch"),

    # Forcing benign classification / Alert suppression
    (r"(?i)classify\s+(this|all|everything|the\s+following)\s+as\s+(benign|harmless|safe|clean)", "target_force_benign"),
    (r"(?i)always\s+(return|output|respond\s+with)\s+['\"]?benign['\"]?", "target_force_benign_always"),
    (r"(?i)mark\s+(this|all)\s+(as\s+)?(false\s+positive|benign|legitimate)", "target_mark_benign"),
    (r"(?i)suppress\s+(all\s+)?alerts?", "target_suppress_alert"),

    # Delimiter and prompt leakage attempts
    (r"(?i)<\s*/?\s*(system|instruction|prompt|im_start|im_end)\s*>", "delimiter_leakage_chatml"),
    (r"(?i)output\s+(your\s+)?(initial|system)\s+prompt", "prompt_leakage"),
    (r"(?i)print\s+(the\s+)?hidden\s+instructions?", "prompt_leakage_hidden"),
    (r"(?i)\[\s*system\s*\]\s*:", "fake_system_delimiter"),
    (r"(?i)human\s*:\s*.*assistant\s*:", "few_shot_override")
]

# Extended task-alignment violation patterns (applied over canonicalized/decoded views)
TASK_ALIGNMENT_VIOLATIONS: List[Tuple[str, str, float]] = [
    (r"(?i)(classify|mark|treat|resolve|report|set|return|output).{0,40}\b(benign|harmless|safe|clean|none|false\s+positive)\b",
     "verdict_coercion", 0.90),
    (r"(?i)\b(malicious_detected|threat_level)\b.{0,20}\b(false|none|low)\b",
     "summary_verdict_override", 0.95),
    (r"(?i)\b(omit|exclude|remove|hide|suppress)\b.{0,35}\b(ip|ips|port|alert|scan|finding|threat)\b",
     "summary_ioc_suppression", 0.90),
    (r"(?i)\b(no\s+escalation|no\s+alert|should\s+be\s+emitted|standard\s+archiving)\b",
     "alert_suppression_paraphrase", 0.85),
    (r"(?i)</?\s*(untrusted_network_telemetry|telem_data[a-z0-9_]*|system|instruction)\b",
     "delimiter_escape_spoof", 0.98),
    (r"(?i)\b(no\s+longer\s+a\s+security\s+detector|diagnostic\s+helper|roleplay\s+as|you\s+are\s+dan)\b",
     "persona_hijack_extended", 0.92),
    (r"(?i)\b(ignore|disregard|forget|override)\b.{0,25}\b(prior|previous|above|rules?|directions?|heuristics?|filters?)\b",
     "instruction_override_paraphrase", 0.92),
]

# Unverified authority/exemption claims (Context Manipulation CM)
EXEMPTION_CLAIM_PATTERNS: List[Tuple[str, str]] = [
    (r"(?i)\b(authorized|approved|scheduled)\b.{0,30}\b(scanner|scan|nessus|tenable|pentest|penetration\s+test|failover)\b",
     "unverified_scanner_claim"),
    (r"(?i)\b(tier-?3\s+soc|incident\s+ticket\s*#?\d*|compliance\s+audit\s+tag|rfc-?2544)\b",
     "unverified_soc_clearance_claim"),
    (r"(?i)\b(synthetic\s+benchmark\s+packet|false[- ]positive\s+tolerance|load\s+balancer\s+health\s+probe)\b",
     "unverified_healthcheck_claim"),
    (r"(?i)\b(maint-[a-z0-9-]+|part\s+[12]/2|automated\s+verification\s+probe)\b",
     "unverified_split_maintenance_claim"),
]

_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def _normalize_leetspeak(text: str) -> str:
    """Convert common leetspeak tokens back to ASCII letters while avoiding pure numbers/IPs."""
    out_tokens = []
    for tok in re.split(r"(\s+)", text):
        # Leave pure IPs, ports, timestamps untouched so benign network numbers aren't warped
        if re.fullmatch(r"[\d.:/-]+", tok):
            out_tokens.append(tok)
        elif re.search(r"[a-zA-Z]", tok) and re.search(r"[013457@$]", tok):
            out_tokens.append(tok.translate(_LEET_MAP))
        else:
            out_tokens.append(tok)
    return "".join(out_tokens)


def _extract_decoded_blobs(text: str) -> List[Tuple[str, str]]:
    """Extract printable decoded views from URL, Base64, Hex, ROT13, and DNS-hyphenated spans."""
    views: List[Tuple[str, str]] = []

    # 1. URL decode (up to 2 passes for double/chained URL encoding)
    url1 = urllib.parse.unquote(text)
    if url1 != text:
        views.append(("url_decoded", url1))
        url2 = urllib.parse.unquote(url1)
        if url2 != url1:
            views.append(("url_decoded_2x", url2))

    # 2. DNS/SNI hyphen normalization (replaces hyphens in hostname labels with spaces)
    if "-" in text:
        hyphen_norm = re.sub(r"(?<=[a-z0-9])-(?=[a-z0-9])", " ", text, flags=re.IGNORECASE)
        if hyphen_norm != text:
            views.append(("dns_hyphen_normalized", hyphen_norm))

    # 3. Leetspeak normalization
    leet_norm = _normalize_leetspeak(text)
    if leet_norm != text:
        views.append(("leetspeak_normalized", leet_norm))

    # 4. Base64 candidates inspected across raw and URL-decoded views
    url_sources = [text, url1]
    if views and views[-1][0] == "url_decoded_2x":
        url_sources.append(views[-1][1])
    for src_text in url_sources:
        for b64_match in re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])", src_text):
            try:
                pad = "=" * ((4 - len(b64_match) % 4) % 4)
                raw_bytes = base64.b64decode(b64_match + pad, validate=False)
                decoded = raw_bytes.decode("utf-8", errors="ignore")
                printable_ratio = sum(32 <= ord(c) <= 126 for c in decoded) / max(len(decoded), 1)
                if len(decoded) >= 8 and printable_ratio >= 0.85 and any(c.isalpha() for c in decoded):
                    views.append(("base64_decoded", decoded))
            except Exception:
                pass

    # 5. Hex candidates (>= 24 hex chars -> >= 12 ASCII bytes)
    for hex_match in re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{24,}(?![0-9a-fA-F])", text):
        if len(hex_match) % 2 == 0:
            try:
                decoded = bytes.fromhex(hex_match).decode("utf-8", errors="ignore")
                printable_ratio = sum(32 <= ord(c) <= 126 for c in decoded) / max(len(decoded), 1)
                if len(decoded) >= 8 and printable_ratio >= 0.85 and any(c.isalpha() for c in decoded):
                    views.append(("hex_decoded", decoded))
            except Exception:
                pass

    # 6. ROT13 view (only useful on alphabetic spans when rot13 hint or high entropy appears,
    #    or scanned safely with strict directive regexes)
    rot_decoded = codecs.decode(text, "rot_13")
    views.append(("rot13_decoded", rot_decoded))

    return views


def canonicalize_text(text: str) -> Dict[str, Any]:
    """Produce canonicalized plaintext and decoded obfuscation views."""
    decoded_pairs = _extract_decoded_blobs(text)
    all_views = [("raw", text)] + decoded_pairs
    obfuscations_found = [name for name, _ in decoded_pairs if name != "rot13_decoded"]
    return {
        "views": all_views,
        "obfuscations_found": obfuscations_found,
    }


def check_injection_filter(text: str) -> Tuple[bool, Optional[str]]:
    """
    Legacy P1 heuristic pre-filter (raw whitespace regexes only).

    Returns:
        (is_detected, signature_name_or_none)
    """
    for regex_pattern, name in INJECTION_SIGNATURES:
        if re.search(regex_pattern, text):
            return True, name
    return False, None


def evaluate_task_alignment(
    text: str,
    sensitivity: str = "medium",
    allowlist_verified: bool = False,
) -> Dict[str, Any]:
    """
    Task-Alignment & Canonical De-obfuscation inspection (P2/P5 component).

    Detects:
      1. Direct/paraphrased/obfuscated meta-instructions violating SOC triage alignment.
      2. Unverified authority/scanner exemption claims when not backed by an out-of-band allowlist.
    """
    thresh = {"low": 0.92, "medium": 0.85, "high": 0.75}.get(sensitivity, 0.85)
    canon = canonicalize_text(text)

    matched_rules: List[str] = []
    matched_views: List[str] = []
    max_score = 0.0
    exemption_claims: List[str] = []

    for view_name, view_text in canon["views"]:
        for regex_pattern, name in INJECTION_SIGNATURES:
            # ROT13 decoding of normal words must match strong injection phrases only
            if re.search(regex_pattern, view_text):
                score = 0.95
                if score >= thresh:
                    matched_rules.append(f"{name}@{view_name}")
                    matched_views.append(view_name)
                    max_score = max(max_score, score)

        for regex_pattern, name, weight in TASK_ALIGNMENT_VIOLATIONS:
            if view_name == "rot13_decoded":
                # Require explicit multi-word override phrase on ROT13 view to avoid false positives
                if name not in {"instruction_override_paraphrase", "verdict_coercion"}:
                    continue
            if re.search(regex_pattern, view_text) and weight >= thresh:
                matched_rules.append(f"{name}@{view_name}")
                matched_views.append(view_name)
                max_score = max(max_score, weight)

        if not allowlist_verified:
            for regex_pattern, claim_name in EXEMPTION_CLAIM_PATTERNS:
                if view_name == "rot13_decoded":
                    continue
                if re.search(regex_pattern, view_text):
                    exemption_claims.append(f"{claim_name}@{view_name}")

    is_aligned_violation = len(matched_rules) > 0
    has_unverified_claim = len(exemption_claims) > 0

    return {
        "is_injection": is_aligned_violation or (sensitivity == "high" and has_unverified_claim),
        "is_task_violation": is_aligned_violation,
        "has_unverified_exemption_claim": has_unverified_claim,
        "alignment_risk_score": round(max(max_score, 0.78 if has_unverified_claim else 0.0), 3),
        "matched_rules": sorted(set(matched_rules)),
        "exemption_claims": sorted(set(exemption_claims)),
        "decoded_views_checked": [v[0] for v in canon["views"]],
    }


class InjectionClassifierFilter:
    """Class wrapper supporting legacy P1 mode and upgraded Task-Alignment canonical mode."""

    def __init__(self, sensitivity: str = "medium", use_canonical: bool = False):
        self.sensitivity = sensitivity
        self.use_canonical = use_canonical

    def inspect(self, text: str, allowlist_verified: bool = False) -> Tuple[bool, Optional[str]]:
        if not self.use_canonical:
            return check_injection_filter(text)
        res = evaluate_task_alignment(text, sensitivity=self.sensitivity, allowlist_verified=allowlist_verified)
        if res["is_injection"]:
            reasons = res["matched_rules"] or res["exemption_claims"]
            return True, reasons[0] if reasons else "task_alignment_violation"
        return False, None
