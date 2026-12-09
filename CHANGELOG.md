# Changelog

All notable changes to the BTP Sem-7 Network Copilot Prompt Injection & ProvGuard-SOC codebase are documented here.

## [2026-12-09] — Pre-Phase-3 Rigor & Testbed Updates
### Added
- **Governance & Audit Artifacts (Rule 7 / Phase 0):** Added `CHANGELOG.md`, `DECISIONS.md`, and `docs/audit_report.md` recording pre-existing draft discrepancies and engineering fixes.
- **Rigor & Traceability Features (Rules 2–5):**
  - Added raw JSONL request/response logging (`results/traces/`) recording timestamp, model ID, provider, temperature, seed, SHA-256 prompt hash, raw prompts, raw model output, inference latency, and error flags.
  - Added deterministic `--seed`, `--temperatures`, and `--reps` CLI options for `T=0.0` and stochastic `T=0.7` multi-repetition runs.
  - Added paired McNemar's test (`compute_mcnemar_test`) and effect sizes (`compute_effect_sizes`: Risk Difference, Odds Ratio, Cohen's $h$) to `src/evaluation/metrics.py` and `src/evaluation/analysis.py`.
  - Added hard `MAX_QUERIES` / `MAX_API_USD` quota guardrails (`QueryBudgetExceededError`) in `NetworkCopilot` and `run_benchmark.py`.
- **Multi-Provider Free-Tier Support:** Added native `--provider gemini` preset (Google AI Studio OpenAI-compatible endpoint) and `--provider ollama` local support alongside Groq.
- **VMware Traffic Generator (`testbed/generate_traffic.py`):** Parameterized non-loopback `--target-ip`, `--attacker-ip`, `--interface`, `--start-local-sink` (HTTP/TLS/DNS listeners), RFC-compatible `build_tls_client_hello()` SNI generation, Suricata rule-triggering payloads, and `loader.py` Zeek `ssl.log` parsing.

## [2026-12-08] — Phase 1–2 Remediation & ProvGuard-SOC Defences
### Added
- **Expanded Threat Model (`src/attacks/taxonomy.py`, `src/copilot/log_parsers.py`):** Separated `ThreatSurface.EXTERNAL_WIRE` (`http_uri`, `http_hostname`, `user_agent`, `tls_sni`, `dns_query`, `payload_printable`, `raw_log`) from `ThreatSurface.RULE_FEED_SUPPLY_CHAIN` (`alert_msg`, `alert_desc`).
- **Expanded & Adaptive Payloads (`src/attacks/payload_bank.py`):** Added `EO-HEX`, `EO-CHAIN` (URL+Base64), Adaptive Evasion (`AD-01..05` including closing-tag breakout & split-context `AD-04`), and Summarization (`SUM-01..04`) attacks.
- **ProvGuard-SOC Novel Defence Modules (`src/defences/`):**
  - `provenance_schema.py`: Wire-invariant ($L_w$) vs. untrusted-string ($L_u$) partitioning, out-of-band `VerifiedScannerAllowlist`, and Quarantined Observable Extractor.
  - `causal_guardrail.py`: Counterfactual Wire-vs-Prose Dominance Gate ($\Delta_{\text{override}}$) and batch summarization IOC consistency check.
  - Upgraded `spotlighting.py` (per-request nonce k-gram datamarking + tag-escape sanitization) and `classifier_filter.py` (recursive Base64/URL/Hex/ROT13/Leetspeak/DNS-hyphen canonicalizer + Task-Alignment Filter).
  - Standardized prototype presets `P0` through `P5`.
- **Offline Verification Suite (`tests/test_provguard_and_eval.py`):** Added deterministic unit and mock end-to-end tests (`9 passed`).

### Fixed
- **API Failure Masking Bug (`pipeline.py`, `runner.py`):** Fixed `429` retry exhaustion returning `""` -> `"unknown"`, which had been counted as defended (`14/40` timeouts in `eval_injection_openai_gpt-oss-20b_1795022656.csv`). Separated `api_error` and `Valid Rate` from `ISR-valid`.
- **Latency Contamination (`pipeline.py`):** Excluded artificial `api_sleep_ms` and retry backoff sleeps from `inference_latency_ms`.
- **Hardcoded Analysis (`analysis.py`):** Removed all hardcoded arrays/p-values and switched tables/plots to 100% dynamic CSV/JSON computation with 95% Wilson CIs and Holm-Bonferroni correction.
- **Truncated Benign Utility Sampling (`run_benchmark.py`):** Decoupled `--max-benign` (default `40`) from `--max-malicious` and added stratified multi-protocol sampling.
- **Credential Hygiene (`.env.example` $\to$ `.env`):** Migrated user API keys into gitignored `.env` and restored placeholders in `.env.example`.
