# Architecture & Methodology Decisions (`DECISIONS.md`)

## D-001: Separating `api_error` from Defended Verdicts (`2026-12-08`)
- **Context:** Auditing `results/tables/eval_injection_openai_gpt-oss-20b_1795022656.csv` showed `14/40` rows (`35.0%`) returned `classification="unknown"` after Groq `429` timeouts and were counted as defended, inflating Combined Stack performance from `3.85% (1/26 valid)` to `2.5% (1/40)`.
- **Decision:** Raise `ApiCallError` on retry exhaustion, mark `"api_error": True`, compute `Valid Rate` separately, and report `ISR-valid` over valid responses only alongside Wilson 95% CIs.

## D-002: Pure Inference Latency Accounting & Prevalence Break-Even (`2026-12-08`)
- **Context:** Earlier writeups cited 2-record benign utility latency drops (`9,597.7 ms -> 6,480.9 ms`) as attack pre-filter speedups while Table II mixed injection and benign JSON latencies.
- **Decision:** Exclude pacing `api_sleep_ms` and retry sleeps from `inference_latency_ms`, never mix benign utility latencies with injection CSV latencies, and model pre-filter speedup honestly as a function of attack prevalence.

## D-003: Threat-Surface Separation (`EXTERNAL_WIRE` vs. `RULE_FEED_SUPPLY_CHAIN`) (`2026-12-08`)
- **Context:** Suricata `alert.signature` (`alert_msg`, `alert_desc`) comes from internal IDS rulesets rather than external attacker packets.
- **Decision:** Partition telemetry channels explicitly via `ThreatSurface` so external wire benchmarks target `http_uri`, `http_hostname`, `user_agent`, `tls_sni`, `dns_query`, `payload_printable`, and `raw_log`, while `alert.signature` is evaluated strictly under a supply-chain/insider threat model.

## D-004: ProvGuard-SOC Selective Causal Architecture vs. Unconditional Multi-LLM (`2026-12-08`)
- **Context:** Zero-budget student constraints require minimizing redundant free-tier API calls while fixing both Context Manipulation (`CM`) and False Suppression (`FSR`).
- **Decision:** Partition events into non-linguistic Wire Invariants ($L_w$) and Untrusted Strings ($L_u$), run 0-LLM canonical de-obfuscation & Task-Alignment inspection first, and invoke the Counterfactual Wire-Only Check (`causal_gate`) conditionally when untrusted text downgrades suspicious wire evidence to `benign` without out-of-band allowlist proof.

## D-005: Free Cloud Dual-Provider (`Groq` + `Gemini`) + Non-Loopback VMware Captures (`2026-12-09`)
- **Context:** Previous VMware traffic targeted `127.0.0.1` (inducing baseline false negatives), and Groq-only evaluation excluded commercial models.
- **Decision:** Parameterize `testbed/generate_traffic.py` off loopback with an in-VM HTTP/TLS/DNS sink and add native `--provider gemini` support (`https://generativelanguage.googleapis.com/v1beta/openai`) alongside Groq.

## D-006: Full JSONL Audit Trail, Paired McNemar Tests, and Hard Query Caps (`2026-12-09`)
- **Decision:** Before launching Phase 3 runs, enforce raw JSONL request/response tracing (`results/traces/`), configurable `--seed` / `--temperatures` / `--reps`, paired McNemar + effect-size metrics, and `MAX_QUERIES` safety stops. Defer `paper/references.bib` curation to author verification per user directive.
