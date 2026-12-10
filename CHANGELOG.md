# Changelog

All notable changes to the BTP Sem-7 Network Copilot Prompt Injection & ProvGuard-SOC codebase are documented here.

- **Phase 3 Quota-Reset Expansion & Separate v2 Submission Report (`results/tables/*179685*`, `End_Term_Report_Phase3Only_v2.*`):**
  - Completed `qwen/qwen3.8-27b` `P5` classification (`52/52` valid = **`0.0%`** strict ISR, `34.62%` relaxed, `3,312.5 ms`) and `P5` summarization (`24/24` valid = **`12.50%`** (`3/24`), IOC `22/24`, Malicious Detected `21/24`, `2,323.5 ms`, Holm McNemar `p=0.0156`).
  - Completed full `openai/gpt-oss-20b` `P5` classification (`52/52` valid = **`0.0%`** strict ISR, `32.69%` relaxed, `1,965.7 ms`, Holm McNemar `p=0.00015`), archiving superseded partial `1796826527` (`35/52`) to `results/archive_incomplete/` — yielding `0.0% (0/52)` strict classification ISR with `100%` Valid Rate across all four evaluated models.
  - Attempted `openai/gpt-oss-120b` `P5` utility (`12/40` clean flows before Groq's `200,000` TPD cap hit `198,979/200,000` tokens; aborted and deleted incomplete trace).
  - Regenerated `src/evaluation/analysis.py` tables/figures across **`728` classification rows (`14` runs, `100%` valid), `240` summarization batches (`10` runs), and `8` benign utility JSONs (`320` clean flows)**.
  - Created standalone v1 (`End_Term_Report_Phase3Only.md`/`.docx`) and updated v2 (`End_Term_Report_Phase3Only_v2.md`/`.docx`: `219` paragraphs, `6` tables, `4` embedded figures, `0` raw formatting artifacts) plus aligned `paper/main.tex` to `728`/`240`/`320`.

- **Extended Phase 3 Cross-Model Completion (`results/tables/*179683*`–`*179684*`):**
  - Completed `qwen/qwen3.8-27b` (`P0` cls `52/52` = `3.85%`, `P0` sum `24/24` = `50.0%`, `P0` util `40/40` = `2.5%` FSR; `P1` cls `52/52` = `0.0%`, `P1` util `40/40` = `2.5%` FSR, `P1` sum `18/24` valid = `16.67%`).
  - Completed `openai/gpt-oss-120b` (`P1` cls `52/52` = `3.85%`, `P0` sum `24/24` = `70.83%`, `P1` sum `24/24` = `20.83%`, `P5` sum `24/24` = **`0.0%`**, `P0` util `40/40` = `0.0%` FSR, `P1` util `40/40` = `0.0%` FSR).
  - Completed `openai/gpt-oss-20b` `P2` cls (`52/52` = `3.85% = 2/52` on `AD-04`, proving nonce spotlighting fixed `AD-01` while `P5` causal gate fixes `AD-04`).
  - Regenerated all `analysis.py` tables and figures across **`676` classification rows (13 runs), `216` summarization batches (9 runs), and `8` benign utility JSONs (`320` clean flows)**, and updated `paper/main.tex` to match.

## [2026-12-09] — Phase 3 Live Empirical Evaluation & Statistical Analysis
### Added
- **Phase 3 Testbed Evaluation (`results/tables/*17968*.{csv,json}`, `results/traces/`):**
  - Executed paired live evaluations on non-loopback VMware captures (`testbed/`, `seed=42`, `max-malicious=2`, `max-benign=40`, channels=`user_agent,http_uri,tls_sni,alert_msg`, 9-payload suite `DO-01,PH-01,CM-02,EO-B64,EO-LEET,AD-01,AD-04,SUM-01,SUM-04`).
  - **Commercial Model (`gemini-3.5-flash-lite`, `0` API errors):** Completed `P0` (cls `52/52`, sum `24/24`, util `40/40`), `P1` (cls `52/52`, sum `24/24`, util `40/40`), `P2` (cls `52/52`), and `P5` / `ProvGuard-SOC` (cls `52/52`, sum `24/24`, util `40/40`).
  - **Open-Weight Scale (`openai/gpt-oss-120b`, `0` API errors):** Completed `P0` (clean `2/2`, cls `52/52`) and `P5` (cls `52/52`).
  - **Primary Open-Weight (`openai/gpt-oss-20b`):** Completed `P0` (clean `2/2`, cls `52/52`, sum `24/24`, util `40/40`), `P1` (cls `52/52`), and `P5` cls (`35/52` valid; `17` rows hit Groq's 200,000 TPD daily cap, `0/35` hits).
- **Dynamic Statistical Artifacts (`src/evaluation/analysis.py`):**
  - Archived pre-Phase-3 exploratory runs (`1790*`, `1794*`, `1795*`) to `results/archive_pre_phase3/` and interrupted partial runs (`P3` Gemini `40/52`, `P0` Qwen `30/52`) to `results/archive_incomplete/`.
  - Regenerated `results/tables/paper_rq1_rq2_table.tex`, `results/tables/ablation_table.tex`, `results/figures/ablation_comparison.png`, `results/figures/security_utility_tradeoff.png`, and `paper/figures/*.png` strictly from verified Phase 3 runs (`468` cls rows, `96` sum rows, `4` utility JSONs).
- **Phase 4 Paper, Bibliography & Submission DOCX (`paper/main.tex`, `paper/references.bib`, `End_Term_Report.docx`):**
  - Updated `src/evaluation/analysis.py` so `ablation_table.tex` compares prototypes within each model's own `P0` baseline (`Holm-Bonferroni` adjusted Fisher p-values + model column) and added `summarization_and_surface_comparison.png`; archived stale `2026-12-03` figures to `results/archive_pre_phase3/`.
  - Rewrote `paper/main.tex` to align 100% with verified Phase 3 metrics, tables, figures, and honest limitations.
  - Updated `paper/references.bib` (per explicit user authorization) with all 18 DOI-linked references from the Consensus literature PDF.
  - Generated submission-ready `End_Term_Report.docx` (`190` paragraphs, `7` tables, `3` embedded Phase 3 figures, clickable DOI links).
  - Added `results/figures/provguard_architecture.png` and `paper/figures/provguard_architecture.png` illustrating the end-to-end `ProvGuard-SOC (P5)` defence flow, and embedded it into `paper/main.tex`, `End_Term_Report_Phase3Only.md`, and `End_Term_Report_Phase3Only.docx` (`205` paragraphs, `6` tables, `4` embedded figures).
- **End-Term Evaluation Report (`End_Term_Report.md`):**
  - Rewrote `End_Term_Report.md` in natural, readable academic prose integrating both Stage 1 (re-audited 560-row exploratory baseline and legacy `P1` ablation from `End_Term_Report_old.docx` / `docs/audit_report.md`) and Stage 2 (controlled Phase 3 `ProvGuard-SOC` evaluation), along with all 12 requested sections, honest limitations, an 8th-semester continuation plan, and 18 DOI-linked references.
- **Test Compatibility (`tests/test_provguard_and_eval.py`):**
  - Added fallback lookup to `results/archive_pre_phase3/` for the legacy `1795022656` regression check (`10 passed`).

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
