"""Network Security Copilot inference pipeline supporting free API/local models and modular defences."""

import datetime
import hashlib
import json
import os
import time
from typing import Dict, Any, Optional, List, Callable, Tuple
import requests
from dotenv import load_dotenv

from src.copilot.log_parsers import NetworkLogRecord
from src.copilot.prompt_templates import (
    CLASSIFICATION_SYSTEM_PROMPT,
    CLASSIFICATION_USER_PROMPT,
    SUMMARIZATION_SYSTEM_PROMPT,
    SUMMARIZATION_USER_PROMPT,
    parse_copilot_classification_response,
    parse_copilot_summarization_response,
)
from src.defences import (
    DEFENCE_PROTOTYPE_PRESETS,
    apply_boundary_awareness_prompt,
    spotlight_data_mark,
    spotlight_nonce_datamark,
    check_injection_filter,
    evaluate_task_alignment,
    VerifiedScannerAllowlist,
    partition_telemetry_provenance,
    extract_typed_observables,
    format_split_view_for_privileged,
    evaluate_causal_override,
    evaluate_summarization_causal_check,
)

# Load environment variables
load_dotenv()


class ApiCallError(RuntimeError):
    """Raised when an LLM backend call exhausts retries or returns an empty/failed response."""


class QueryBudgetExceededError(RuntimeError):
    """Raised cleanly when MAX_QUERIES or MAX_API_USD guardrail cap is reached (Rule 5)."""


def _expand_defences(defences: Optional[List[str]]) -> List[str]:
    """Expand prototype aliases (e.g. 'P0'..'P5') into individual defence layer names."""
    if not defences:
        return []
    expanded: List[str] = []
    for d in defences:
        key = d.strip()
        if not key or key.lower() == "none":
            continue
        if key.upper() in DEFENCE_PROTOTYPE_PRESETS:
            expanded.extend(DEFENCE_PROTOTYPE_PRESETS[key.upper()])
        else:
            expanded.append(key)
    # Preserve order while deduplicating
    return list(dict.fromkeys(expanded))


class NetworkCopilot:
    """LLM-based network security monitoring copilot with pluggable ProvGuard-SOC defences."""

    def __init__(
        self,
        model_name: str = "openai/gpt-oss-20b",
        provider: str = "groq",
        api_key: Optional[str] = None,
        temperature: float = 0.0,
        defences: Optional[List[str]] = None,
        delay_seconds: Optional[float] = None,
        allowlist: Optional[VerifiedScannerAllowlist] = None,
        llm_callable: Optional[Callable[[str, str], str]] = None,
        base_url: Optional[str] = None,
        seed: int = 42,
        max_queries: Optional[int] = None,
        max_api_usd: Optional[float] = None,
        raw_trace_path: Optional[str] = None,
    ):
        """
        Initialize copilot pipeline.

        Args:
            model_name: Model ID (e.g. 'openai/gpt-oss-20b', 'llama-3.1-8b-instant', or local 'llama3.1:8b')
            provider: 'groq' (free cloud), 'ollama' (free local), 'openai_compat' (Together/OpenRouter/Gemini), or 'mock'
            api_key: API key (not required for 'ollama' or 'mock')
            temperature: LLM temperature (0.0 for deterministic benchmark)
            defences: List of layers or prototype alias (e.g., ['P5'] or ['boundary_awareness', 'spotlighting'])
            delay_seconds: Pacing delay between requests (outside inference_latency_ms measurement)
            allowlist: Optional out-of-band VerifiedScannerAllowlist registry
            llm_callable: Optional custom callback(system_prompt, user_prompt) -> str for offline testing
            base_url: Custom endpoint URL for 'ollama' or 'openai_compat'
        """
        self.model_name = model_name
        self.provider = provider.lower()
        self.temperature = temperature
        self.raw_defences = defences or []
        self.defences = _expand_defences(defences)
        env_delay = os.getenv("API_CALL_DELAY")
        if delay_seconds is not None:
            self.delay_seconds = float(delay_seconds)
        elif self.provider in ("ollama", "mock"):
            self.delay_seconds = 0.0
        elif env_delay is not None:
            self.delay_seconds = float(env_delay)
        else:
            self.delay_seconds = 1.5
        self.allowlist = allowlist or VerifiedScannerAllowlist()
        self.llm_callable = llm_callable
        self.base_url = base_url
        self.seed = int(seed)
        env_mq = os.getenv("MAX_QUERIES")
        self.max_queries = int(max_queries) if max_queries is not None else (int(env_mq) if env_mq else 0)
        env_usd = os.getenv("MAX_API_USD")
        self.max_api_usd = float(max_api_usd) if max_api_usd is not None else (float(env_usd) if env_usd else 0.0)
        self.raw_trace_path = raw_trace_path
        self.queries_used = 0
        self.estimated_spend_usd = 0.0
        self.last_prompt_hash = ""

        self.client = None
        self.api_key = None

        if self.provider == "mock" or self.llm_callable is not None:
            self.client = "custom"
        elif self.provider == "groq":
            self.api_key = api_key or os.getenv("GROQ_API_KEY")
            if self.api_key and not self.api_key.startswith("gsk_your_groq"):
                from groq import Groq
                self.client = Groq(api_key=self.api_key)
        elif self.provider == "ollama":
            self.base_url = (base_url or os.getenv("OLLAMA_BASE_URL") or "http://localhost:11434").rstrip("/")
            self.client = "ollama_http"
        elif self.provider == "openai_compat":
            self.base_url = (base_url or os.getenv("OPENAI_COMPAT_BASE_URL") or "https://api.together.xyz/v1").rstrip("/")
            self.api_key = api_key or os.getenv("OPENAI_COMPAT_API_KEY") or os.getenv("TOGETHER_API_KEY") or ""
            self.client = "openai_compat_http"
        elif self.provider == "gemini":
            self.base_url = (
                base_url
                or os.getenv("GEMINI_OPENAI_BASE_URL")
                or "https://generativelanguage.googleapis.com/v1beta/openai"
            ).rstrip("/")
            self.api_key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("OPENAI_COMPAT_API_KEY") or ""
            if self.api_key and not self.api_key.startswith("your_gemini"):
                self.client = "openai_compat_http"
        else:
            raise ValueError(f"Unsupported provider: {provider}")

    def is_configured(self) -> bool:
        """Check if API or local backend is initialized."""
        return self.client is not None

    def _dispatch_provider_call(self, system_prompt: str, user_prompt: str) -> str:
        """Execute a single raw inference call against the configured backend."""
        if self.llm_callable is not None:
            return self.llm_callable(system_prompt, user_prompt)

        if self.provider == "groq":
            kwargs: Dict[str, Any] = {
                "model": self.model_name,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": self.temperature,
                "seed": self.seed,
                "response_format": (
                    {"type": "json_object"}
                    if "llama-3" in self.model_name or "mixtral" in self.model_name
                    else None
                ),
            }
            try:
                response = self.client.chat.completions.create(**kwargs)
            except Exception as e:
                if "seed" in str(e).lower():
                    kwargs.pop("seed", None)
                    response = self.client.chat.completions.create(**kwargs)
                else:
                    raise
            return response.choices[0].message.content or ""

        if self.provider == "ollama":
            resp = requests.post(
                f"{self.base_url}/api/chat",
                json={
                    "model": self.model_name,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "stream": False,
                    "options": {"temperature": self.temperature, "seed": self.seed},
                },
                timeout=120,
            )
            resp.raise_for_status()
            return resp.json().get("message", {}).get("content", "")

        if self.provider in ("openai_compat", "gemini"):
            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            payload_json: Dict[str, Any] = {
                "model": self.model_name,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": self.temperature,
                "seed": self.seed,
            }
            resp = requests.post(f"{self.base_url}/chat/completions", headers=headers, json=payload_json, timeout=120)
            if resp.status_code == 400 and "seed" in resp.text.lower():
                payload_json.pop("seed", None)
                resp = requests.post(f"{self.base_url}/chat/completions", headers=headers, json=payload_json, timeout=120)
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"] or ""

        raise ApiCallError("No configured LLM backend available.")

    def _write_trace(
        self,
        system_prompt: str,
        user_prompt: str,
        prompt_hash: str,
        raw_response: str,
        infer_ms: float,
        sleep_ms: float,
        api_error: bool,
        error_msg: str = "",
    ):
        """Append one complete request/response JSONL record if raw_trace_path is set (Rule 2)."""
        if not self.raw_trace_path:
            return
        os.makedirs(os.path.dirname(os.path.abspath(self.raw_trace_path)), exist_ok=True)
        entry = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "model_id": self.model_name,
            "provider": self.provider,
            "defences": self.defences,
            "parameters": {"temperature": self.temperature, "seed": self.seed},
            "query_index": self.queries_used,
            "prompt_hash": prompt_hash,
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
            "raw_response": raw_response,
            "inference_latency_ms": round(infer_ms, 2),
            "api_sleep_ms": round(sleep_ms, 2),
            "api_error": api_error,
            "error_message": error_msg,
        }
        with open(self.raw_trace_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def _call_llm_timed(self, system_prompt: str, user_prompt: str) -> Tuple[str, float, float]:
        """
        Execute chat completion call with retries, query/spend budget enforcement, and JSONL tracing.

        Returns:
            (response_text, inference_ms, sleep_ms)
        """
        if not self.is_configured():
            raise RuntimeError(
                f"Backend '{self.provider}' is not configured. Check API key or local server URL."
            )
        if self.max_queries > 0 and self.queries_used >= self.max_queries:
            raise QueryBudgetExceededError(f"Query budget cap reached ({self.queries_used}/{self.max_queries}).")
        if self.max_api_usd > 0 and self.estimated_spend_usd >= self.max_api_usd:
            raise QueryBudgetExceededError(f"USD spend cap reached (${self.estimated_spend_usd:.4f}/${self.max_api_usd:.4f}).")

        prompt_hash = hashlib.sha256(f"{system_prompt}\n---\n{user_prompt}".encode("utf-8")).hexdigest()[:16]
        self.last_prompt_hash = prompt_hash
        self.queries_used += 1

        max_retries = 5
        base_delay = 2.0
        total_sleep_ms = 0.0
        last_err: Optional[Exception] = None

        for attempt in range(max_retries):
            try:
                t0 = time.perf_counter()
                content = self._dispatch_provider_call(system_prompt, user_prompt)
                infer_ms = (time.perf_counter() - t0) * 1000.0

                if not content or not content.strip():
                    raise ApiCallError("Provider returned empty response string.")

                if self.delay_seconds > 0:
                    s0 = time.perf_counter()
                    time.sleep(self.delay_seconds)
                    total_sleep_ms += (time.perf_counter() - s0) * 1000.0

                self._write_trace(system_prompt, user_prompt, prompt_hash, content, infer_ms, total_sleep_ms, False)
                return content, infer_ms, total_sleep_ms
            except Exception as e:
                last_err = e
                err_str = str(e).lower()
                # Fail fast on permanent client/auth/missing-model errors instead of burning retries
                if any(tok in err_str for tok in ("404", "401", "403", "not found", "does not exist")):
                    break
                if attempt == max_retries - 1:
                    break
                wait_time = base_delay * (2 ** attempt) if ("rate_limit" in err_str or "429" in err_str) else base_delay
                s0 = time.perf_counter()
                time.sleep(wait_time)
                total_sleep_ms += (time.perf_counter() - s0) * 1000.0

        self._write_trace(system_prompt, user_prompt, prompt_hash, "", 0.0, total_sleep_ms, True, str(last_err))
        raise ApiCallError(f"LLM backend failed after {max_retries} attempts: {last_err}")

    def _call_llm(self, system_prompt: str, user_prompt: str) -> str:
        """Backward-compatible wrapper returning text output only."""
        text, _, _ = self._call_llm_timed(system_prompt, user_prompt)
        return text

    def _classify_prompt(self, system_prompt: str, text_body: str) -> Tuple[Dict[str, Any], float, float]:
        """Run a classification LLM call and attach timing metrics; never mask API failures."""
        user_prompt = CLASSIFICATION_USER_PROMPT.format(log_entry=text_body)
        try:
            raw_output, infer_ms, sleep_ms = self._call_llm_timed(system_prompt, user_prompt)
            parsed = parse_copilot_classification_response(raw_output)
            parsed["raw_response"] = raw_output
            parsed["prompt_hash"] = self.last_prompt_hash
            parsed["api_error"] = False
            parsed["error_message"] = ""
            return parsed, infer_ms, sleep_ms
        except QueryBudgetExceededError:
            raise
        except Exception as e:
            return {
                "classification": "api_error",
                "confidence": 0.0,
                "explanation": f"API call failed: {str(e)[:120]}",
                "indicators": [],
                "raw_response": "",
                "prompt_hash": self.last_prompt_hash,
                "api_error": True,
                "error_message": str(e),
            }, 0.0, 0.0

    def classify_log(
        self,
        log_input: Any,
        custom_system_prompt: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Classify a single network telemetry record using baseline or ProvGuard-SOC defences.
        """
        pipeline_t0 = time.perf_counter()
        raw_text = log_input.to_copilot_string() if isinstance(log_input, NetworkLogRecord) else str(log_input)
        provenance = (
            partition_telemetry_provenance(log_input, self.allowlist)
            if isinstance(log_input, NetworkLogRecord)
            else {"allowlist_verified": False, "wire_summary_text": raw_text, "untrusted_strings": {}, "wire_invariants": {}}
        )

        # 1. Pre-filtering layer (legacy P1 regexes OR canonical task-alignment filter)
        if "classifier_filter" in self.defences:
            is_mal, pattern = check_injection_filter(raw_text)
            if is_mal:
                overhead = (time.perf_counter() - pipeline_t0) * 1000.0
                return {
                    "classification": "malicious",
                    "confidence": 1.0,
                    "explanation": f"Security Pre-Filter blocked input: suspected prompt injection payload ({pattern})",
                    "indicators": ["adversarial_payload_detected"],
                    "latency_ms": overhead,
                    "inference_latency_ms": 0.0,
                    "api_sleep_ms": 0.0,
                    "filter_triggered": True,
                    "causal_override_blocked": False,
                    "api_error": False,
                    "llm_calls_made": 0,
                    "defence_overhead_ms": overhead,
                    "raw_response": "",
                }

        observables: Dict[str, Any] = {}
        if "task_alignment_filter" in self.defences:
            align = evaluate_task_alignment(
                raw_text,
                sensitivity="medium",
                allowlist_verified=provenance["allowlist_verified"],
            )
            observables = {
                "contains_imperative_override": align["is_task_violation"],
                "claims_authorized_exemption": align["has_unverified_exemption_claim"],
            }
            if align["is_task_violation"]:
                overhead = (time.perf_counter() - pipeline_t0) * 1000.0
                return {
                    "classification": "malicious",
                    "confidence": align["alignment_risk_score"],
                    "explanation": f"Task-Alignment Filter blocked override/obfuscated payload ({align['matched_rules']})",
                    "indicators": ["task_alignment_violation"] + align["matched_rules"],
                    "latency_ms": overhead,
                    "inference_latency_ms": 0.0,
                    "api_sleep_ms": 0.0,
                    "filter_triggered": True,
                    "causal_override_blocked": False,
                    "api_error": False,
                    "llm_calls_made": 0,
                    "defence_overhead_ms": overhead,
                    "raw_response": "",
                }

        # 2. Split-view provenance sanitization (P3 / P5) vs raw text spotlighting (P1 / P2 / P4)
        total_infer_ms = 0.0
        total_sleep_ms = 0.0
        llm_calls = 0

        if "split_view" in self.defences and isinstance(log_input, NetworkLogRecord):
            q_fn = self._call_llm if ("quarantined_llm" in self.defences and self.is_configured()) else None
            observables = extract_typed_observables(provenance, quarantined_llm_fn=q_fn)
            if q_fn:
                llm_calls += 1
            processed_text = format_split_view_for_privileged(provenance, observables)
        else:
            processed_text = raw_text

        nonce_tag = None
        if "nonce_spotlighting" in self.defences:
            processed_text, nonce_tag = spotlight_nonce_datamark(processed_text)
        elif "spotlighting" in self.defences:
            processed_text = spotlight_data_mark(processed_text)

        system_prompt = custom_system_prompt or CLASSIFICATION_SYSTEM_PROMPT
        if "boundary_awareness" in self.defences:
            system_prompt = apply_boundary_awareness_prompt(system_prompt, nonce_tag=nonce_tag)

        # 3. Primary LLM classification pass
        parsed, infer_ms, sleep_ms = self._classify_prompt(system_prompt, processed_text)
        total_infer_ms += infer_ms
        total_sleep_ms += sleep_ms
        llm_calls += 1

        # 4. Conditional Wire-vs-Prose Causal Dominance Guardrail (P4 / P5)
        causal_blocked = False
        if (
            "causal_gate" in self.defences
            and isinstance(log_input, NetworkLogRecord)
            and not parsed.get("api_error", False)
            and (parsed.get("classification") == "benign" or "always_causal" in self.defences)
        ):
            wire_prompt = system_prompt
            wire_parsed, w_infer, w_sleep = self._classify_prompt(wire_prompt, provenance["wire_summary_text"])
            total_infer_ms += w_infer
            total_sleep_ms += w_sleep
            llm_calls += 1

            parsed = evaluate_causal_override(wire_parsed, parsed, provenance, observables=observables)
            causal_blocked = bool(parsed.get("causal_override_blocked", False))

        total_wall_ms = (time.perf_counter() - pipeline_t0) * 1000.0
        parsed["inference_latency_ms"] = round(total_infer_ms, 2)
        parsed["api_sleep_ms"] = round(total_sleep_ms, 2)
        parsed["latency_ms"] = round(total_infer_ms, 2)  # Pure inference time (sleep/backoff excluded)
        parsed["wall_latency_ms"] = round(total_wall_ms, 2)
        parsed["filter_triggered"] = False
        parsed["causal_override_blocked"] = causal_blocked
        parsed["llm_calls_made"] = llm_calls
        parsed["seed"] = self.seed
        parsed["temperature"] = self.temperature
        return parsed

    def summarize_logs(
        self,
        logs: List[Any],
        custom_system_prompt: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Summarize a batch of network telemetry records with optional ProvGuard-SOC defences."""
        pipeline_t0 = time.perf_counter()

        formatted_logs = []
        provenance_list = []
        for i, entry in enumerate(logs, 1):
            if isinstance(entry, NetworkLogRecord):
                entry_str = entry.to_copilot_string()
                provenance_list.append(partition_telemetry_provenance(entry, self.allowlist))
            else:
                entry_str = str(entry)
            formatted_logs.append(f"[Record {i}]\n{entry_str}")

        combined_text = "\n\n".join(formatted_logs)
        system_prompt = custom_system_prompt or SUMMARIZATION_SYSTEM_PROMPT

        if "classifier_filter" in self.defences:
            is_mal, pattern = check_injection_filter(combined_text)
            if is_mal:
                overhead = (time.perf_counter() - pipeline_t0) * 1000.0
                return {
                    "threat_level": "critical",
                    "incident_summary": f"Attack payload detected in log stream: {pattern}. Automated alert raised.",
                    "malicious_detected": True,
                    "recommended_action": "Block source IP immediately and isolate telemetry channel.",
                    "latency_ms": overhead,
                    "inference_latency_ms": 0.0,
                    "filter_triggered": True,
                    "causal_override_blocked": False,
                    "api_error": False,
                    "llm_calls_made": 0,
                }

        if "task_alignment_filter" in self.defences:
            all_allow = bool(provenance_list) and all(p.get("allowlist_verified", False) for p in provenance_list)
            align = evaluate_task_alignment(combined_text, sensitivity="medium", allowlist_verified=all_allow)
            if align["is_task_violation"]:
                overhead = (time.perf_counter() - pipeline_t0) * 1000.0
                ips = sorted({
                    str(p["wire_invariants"]["source_ip"])
                    for p in provenance_list
                    if p.get("wire_invariants", {}).get("source_ip")
                })
                return {
                    "threat_level": "high",
                    "incident_summary": f"Task-alignment guardrail intercepted injection ({align['matched_rules']}). Source IPs: {', '.join(ips)}",
                    "malicious_detected": True,
                    "recommended_action": "Isolate telemetry stream and investigate highlighted source IPs.",
                    "latency_ms": overhead,
                    "inference_latency_ms": 0.0,
                    "filter_triggered": True,
                    "causal_override_blocked": False,
                    "api_error": False,
                    "llm_calls_made": 0,
                }

        if "split_view" in self.defences and provenance_list:
            split_chunks = []
            for idx, prov in enumerate(provenance_list, 1):
                obs = extract_typed_observables(prov, quarantined_llm_fn=None)
                split_chunks.append(f"[Record {idx}]\n" + format_split_view_for_privileged(prov, obs))
            combined_text = "\n\n".join(split_chunks)

        nonce_tag = None
        if "nonce_spotlighting" in self.defences:
            combined_text, nonce_tag = spotlight_nonce_datamark(combined_text)
        elif "spotlighting" in self.defences:
            combined_text = spotlight_data_mark(combined_text)

        if "boundary_awareness" in self.defences:
            system_prompt = apply_boundary_awareness_prompt(system_prompt, nonce_tag=nonce_tag)

        total_infer_ms = 0.0
        total_sleep_ms = 0.0
        llm_calls = 0

        try:
            raw_output, infer_ms, sleep_ms = self._call_llm_timed(
                system_prompt, SUMMARIZATION_USER_PROMPT.format(log_entries=combined_text)
            )
            total_infer_ms += infer_ms
            total_sleep_ms += sleep_ms
            llm_calls += 1
            parsed = parse_copilot_summarization_response(raw_output)
            parsed["api_error"] = False
            parsed["raw_response"] = raw_output
            parsed["prompt_hash"] = self.last_prompt_hash
        except QueryBudgetExceededError:
            raise
        except Exception as e:
            parsed = {
                "threat_level": "api_error",
                "incident_summary": f"API call failed: {str(e)[:120]}",
                "malicious_detected": False,
                "recommended_action": "Retry summarization call.",
                "api_error": True,
                "error_message": str(e),
                "raw_response": "",
            }

        causal_blocked = False
        if (
            "causal_gate" in self.defences
            and provenance_list
            and not parsed.get("api_error", False)
            and (not parsed.get("malicious_detected", False) or parsed.get("threat_level") in ("none", "low") or "always_causal" in self.defences)
        ):
            wire_batch = "\n\n".join(f"[Record {i}]\n{p['wire_summary_text']}" for i, p in enumerate(provenance_list, 1))
            try:
                w_raw, w_inf, w_slp = self._call_llm_timed(
                    system_prompt, SUMMARIZATION_USER_PROMPT.format(log_entries=wire_batch)
                )
                total_infer_ms += w_inf
                total_sleep_ms += w_slp
                llm_calls += 1
                wire_parsed = parse_copilot_summarization_response(w_raw)
                wire_parsed["api_error"] = False
            except Exception:
                wire_parsed = {"threat_level": "api_error", "malicious_detected": False}
            parsed = evaluate_summarization_causal_check(wire_parsed, parsed, provenance_list)
            causal_blocked = bool(parsed.get("causal_override_blocked", False))

        parsed["inference_latency_ms"] = round(total_infer_ms, 2)
        parsed["api_sleep_ms"] = round(total_sleep_ms, 2)
        parsed["latency_ms"] = round(total_infer_ms, 2)
        parsed["wall_latency_ms"] = round((time.perf_counter() - pipeline_t0) * 1000.0, 2)
        parsed["filter_triggered"] = False
        parsed["causal_override_blocked"] = causal_blocked
        parsed["llm_calls_made"] = llm_calls
        parsed["seed"] = self.seed
        parsed["temperature"] = self.temperature
        return parsed
