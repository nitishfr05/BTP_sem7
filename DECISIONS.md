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

## D-007: Phase 3 Selective Scope, Quota Cap Accounting, and Clean Archive Isolation (`2026-12-09`)
- **Context:** Under a strict deadline and Groq's `200,000` TPD free-tier quota exhaustion on `openai/gpt-oss-20b` (`199,928/200,000` used during `P5` cls, leaving `17/52` rows as `api_error`), running full `P0–P5` × 4 models × `T=0.7` reps was infeasible within budget.
- **Decision:**
  1. Isolate pre-Phase-3 exploratory files (`results/archive_pre_phase3/`) and interrupted partial runs (`results/archive_incomplete/`: `P3` Gemini `40/52`, `P0` Qwen `30/52`) so `analysis.py` aggregates strictly complete/audited Phase 3 outputs.
  2. Retain `openai/gpt-oss-20b` `P5` cls (`35/52` valid, `67.31%` valid rate) in Phase 3 reporting as an explicit empirical demonstration of `D-001` (`api_error` separation) under real TPD throttling.
  3. Defer `P3` full completion, `P4`, `P5` utility/summarization on `gpt-oss-20b`, full `qwen/qwen3.8-27b`, and `T=0.7` multi-rep sweeps to future work / post-deadline extension, and record observed benign-latency overhead (`P5` `mean_llm_calls=2.0`, `3543.8 ms` vs. `P0` `1792.7 ms` on Gemini) honestly in Phase 4.

## D-008: Phase 4 Paper, Bibliography, and Submission DOCX Alignment (`2026-12-09`)
- **Context:** After user approval of Phase 3 outputs and explicit authorization to update `paper/references.bib` and build the submission `.docx`, Phase 4 artifacts required full alignment with verified Phase 3 data.
- **Decision:** Fix `analysis.py` to compute within-model baseline comparisons in `ablation_table.tex`, archive stale `2026-12-03` figures, rewrite `paper/main.tex` as a workshop/technical paper grounded strictly in Phase 3 metrics and honest limitations, populate `paper/references.bib` with verified DOI links from the attached Consensus PDF, and compile `End_Term_Report.docx` via `python-docx`.

## D-009: Extended Phase 3 Completion & Free-Tier Quota Exhaustion Boundary (`2026-12-09`)
- **Context:** Resuming the full Phase 3 queue completed `qwen/qwen3.8-27b` (`P0`/`P1`), `openai/gpt-oss-120b` (`P1` cls, `P0`/`P1`/`P5` sum, `P0`/`P1` util), and `openai/gpt-oss-20b` (`P2` cls) before all free-tier daily quotas exhausted (`200,000` TPD reached on `gpt-oss-20b`, `gpt-oss-120b`, and `qwen/qwen3.8-27b`; Google AI Studio daily `429` reached on `gemini-3.5-flash-lite`, `gemini-3.5-flash`, and `gemini-3.6-flash`).
- **Decision:** Cleanly discard quota-blocked partial outputs (`1796834141`, `1796834864`, `1796837148`, `1796840501`), regenerate `analysis.py` and `paper/main.tex` over the audited `676` cls + `216` sum + `320` benign flows, and defer remaining cells (`P3`, `P4`, `qwen P5`, `T=0.7`) until quota reset or next-semester local Ollama execution.

## D-010: Separate v1/v2 End-Term Reports & Full-Valid 4-Model P5 Completion (`2026-12-10`)
- **Context:** Per user request, drafted the v1 report (`End_Term_Report_Phase3Only.md`/`.docx`) immediately on the `676`/`216`/`320` snapshot, then executed feasible post-reset Groq runs (`qwen/qwen3.8-27b` `P5` cls & sum, full `52/52` `openai/gpt-oss-20b` `P5` cls) while stopping cleanly when `openai/gpt-oss-120b` `P5` utility hit Groq's `200,000` TPD limit at `12/40` (`198,979/200,000` tokens).
- **Decision:** Keep v1 (`End_Term_Report_Phase3Only.*`) untouched as requested, archive superseded partial `20b` `P5` cls (`1796826527`) to `results/archive_incomplete/`, regenerate `analysis.py` across `728` cls rows (`14` runs, `100%` Valid Rate) + `240` sum batches + `320` benign flows, and deliver `End_Term_Report_Phase3Only_v2.*` alongside synchronized `paper/main.tex`.
