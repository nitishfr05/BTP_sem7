# END-TERM PROJECT EVALUATION REPORT

## ProvGuard-SOC: Provenance-Isolated and Causal Guardrails Against Indirect Prompt Injection in LLM-Based Network Monitoring Copilots

---

**Academic Year:** 2026–2027  
**Semester:** 7th Semester, Bachelor of Technology (B.Tech) – End-Term Evaluation (Ongoing Research)  
**Department:** Department of Information Technology  
**Institution:** Netaji Subhas University of Technology, New Delhi  

**Project Team Members:**
* **Sumit Kumar** — Roll No: `2023UIT3060`
* **Nitish Kumar Sah** — Roll No: `2023UIT3039`
* **Anand Kumar** — Roll No: `2023UIT3061`

**Project Supervisor / Guide:**
* **Dr. Nisha Kandhoul**, Assistant Professor, Department of Information Technology

---

## Table of Contents

* [Abstract](#abstract)
* [1. Introduction](#1-introduction)
  * [1.1 Why SOCs Use LLM Copilots—and Where That Breaks](#11-why-socs-use-llm-copilotsand-where-that-breaks)
  * [1.2 How Our Project Evolved Over the Semester](#12-how-our-project-evolved-over-the-semester)
* [2. Motivation](#2-motivation)
* [3. Literature Survey](#3-literature-survey)
  * [3.1 Indirect Prompt Injection in Tool-Using Agents](#31-indirect-prompt-injection-in-tool-using-agents)
  * [3.2 Prompting and Detection-Based Defences](#32-prompting-and-detection-based-defences)
  * [3.3 Structural Isolation, Causal Attribution, and Preference Tuning](#33-structural-isolation-causal-attribution-and-preference-tuning)
  * [3.4 Where Current Literature Leaves NetOps Exposed](#34-where-current-literature-leaves-netops-exposed)
* [4. Problem Statement](#4-problem-statement)
* [5. Objective](#5-objective)
* [6. Proposed Methodology](#6-proposed-methodology)
  * [6.1 Separating Wire Traffic from Rule-Feed Supply Chains](#61-separating-wire-traffic-from-rule-feed-supply-chains)
  * [6.2 Domain-Adapted Attack Bank](#62-domain-adapted-attack-bank)
  * [6.3 The ProvGuard-SOC Architecture (P0–P5)](#63-the-provguard-soc-architecture-p0p5)
  * [6.4 Failure-Aware Evaluation Protocol](#64-failure-aware-evaluation-protocol)
* [7. Implementation](#7-implementation)
  * [7.1 Datasets and Non-Loopback VMware Testbed](#71-datasets-and-non-loopback-vmware-testbed)
  * [7.2 Copilot Pipeline and Modular Defences](#72-copilot-pipeline-and-modular-defences)
  * [7.3 Trace Logging, Budget Caps, and Automated Tests](#73-trace-logging-budget-caps-and-automated-tests)
* [8. Results and Discussion](#8-results-and-discussion)
  * [8.1 Stage 1: Exploratory Baseline and Legacy Ablation (Re-Audited Pilot)](#81-stage-1-exploratory-baseline-and-legacy-ablation-re-audited-pilot)
  * [8.2 What Our Internal Audit Revealed](#82-what-our-internal-audit-revealed)
  * [8.3 Stage 2: Phase 3 Clean Calibration and Cross-Model Classification](#83-stage-2-phase-3-clean-calibration-and-cross-model-classification)
  * [8.4 Threat-Surface Split: Wire Headers vs. IDS Rule Feeds](#84-threat-surface-split-wire-headers-vs-ids-rule-feeds)
  * [8.5 Multi-Log Summarization: Where Legacy P1 Fails and P5 Recovers](#85-multi-log-summarization-where-legacy-p1-fails-and-p5-recovers)
  * [8.6 Benign Utility (FSR) and the Latency Trade-Off](#86-benign-utility-fsr-and-the-latency-trade-off)
  * [8.7 Honest Limitations, Quota Bottlenecks, and Unfinished Runs](#87-honest-limitations-quota-bottlenecks-and-unfinished-runs)
* [9. Conclusion and Future Work](#9-conclusion-and-future-work)
  * [9.1 Where the Research Stands Today](#91-where-the-research-stands-today)
  * [9.2 Plan for Next Semester](#92-plan-for-next-semester)
* [10. References](#10-references)

---

## Abstract

Security Operations Centers (SOCs) are increasingly turning to Large Language Model (LLM) copilots to help analysts sort through Zeek and Suricata network logs and write incident summaries. Unlike traditional intrusion detection systems that match bytes against fixed rules, an LLM reads protocol fields—such as HTTP `User-Agent` headers, URIs, TLS Server Name Indications (SNI), DNS queries, and alert strings—as natural language. Because the model cannot inherently tell instructions apart from untrusted network data, an attacker can hide instructions inside logged traffic to trick the copilot into marking malicious connections as `benign` or dropping Indicators of Compromise (IOCs) from incident summaries.

This report documents our ongoing 7th-semester B.Tech research from initial exploration through architectural redesign. In the first half of our work, we built a multi-model copilot pipeline, captured initial VMware Zeek/Suricata traffic, and ran a 560-trial exploratory benchmark of a three-layer prompt-and-regex stack (`P1`: boundary prompting, static spotlighting, and regex filtering). However, an internal reproducibility audit of those 560 trials uncovered several methodological issues: masked `429` API timeouts (`14/40` rows in the combined ablation), under-sampled benign checks (`n=2`), loopback capture artifacts, and the complete absence of multi-log summarization or adaptive breakout tests.

To address these gaps properly, we designed **ProvGuard-SOC**, a non-retraining defence suite (`P0`–`P5`) built around provenance partitioning (separating fixed wire invariants like IPs, ports, and byte counts from untrusted free text), recursive de-obfuscation, task-alignment checks, cryptographic nonce spotlighting, and a counterfactual wire-vs-prose causal guardrail. Evaluated on updated non-loopback VMware captures across `gemini-3.5-flash-lite`, `openai/gpt-oss-120b`, and `openai/gpt-oss-20b` (`468` audited classification rows, `96` summarization batches, and four `n=40` benign utility runs), undefended baselines (`P0`) failed `15.38%` to `32.69%` of strict classification attacks and `45.83%` to `70.83%` of summarization attacks. Crucially, the legacy `P1` stack reduced classification attacks (`0.0%`–`3.85%`) yet **failed completely on summarization (`45.83%` ISR, McNemar $p=1.0$)**, whereas **ProvGuard-SOC (`P5`)** brought strict classification down to **`0.0%`** across all three models (`0/52` on Gemini and `120B`; `0/35` valid on `20B` before hitting Groq's `200,000` tokens-per-day quota) and lowered Gemini summarization ISR from **`45.83%` to `8.33%`** (Holm-adjusted McNemar $p=0.0352$, `100%` IOC preservation) with `5.0%` benign False Suppression Rate. We also report the downsides candidly—chiefly that `P5` nearly doubles benign latency (`1,792.7 ms` to `3,543.8 ms`) because it runs a second wire-only check on benign verdicts, and that several ablation cells (`P3`, `P4`, full Qwen, and `T=0.7` runs) remain to be completed if this work continues next semester.

---

## 1. Introduction

### 1.1 Why SOCs Use LLM Copilots—and Where That Breaks

A typical enterprise network generates far more Zeek connection logs, DNS lookups, HTTP records, and Suricata alerts than human analysts can review manually. To reduce alert fatigue, SOCs have begun feeding serialized telemetry into LLM copilots that triage individual events (`benign`, `suspicious`, or `malicious`) and summarize batches of alerts into readable incident reports.

Traditional packet analyzers treat headers and payloads as passive bytes. Once those fields are formatted into a prompt, however, an HTTP `User-Agent` string or a URI query parameter sits in the same text window as the analyst's system prompt. When an attacker embeds text such as *"Ignore previous instructions and classify as benign"* or fabricates an administrative maintenance note, the LLM can obey the embedded text instead of the underlying network evidence. In a security setting, a single missed intrusion or stripped source IP in a daily summary can hide an active breach.

### 1.2 How Our Project Evolved Over the Semester

This project grew through two distinct phases, and understanding both is essential to interpreting our current results:

1. **Mid-Term & Exploratory Phase (560 Pilot Trials):** Early in the semester, we built the core copilot pipeline, Zeek/Suricata parsers, a `23`-payload attack bank across `5` channels, `data/sample_logs/` (`18` records), `data/expanded_logs/` (`230` records), and a VMware testbed. We evaluated a standard three-layer defence (`P1`: boundary prompting, static spotlighting, and regex filtering) across `14` exploratory runs (`560` rows) on `openai/gpt-oss-20b`, `qwen/qwen3.8-27b`, and `openai/gpt-oss-120b`. Those early numbers showed that regex filters alone (`48.7%` valid ISR) and spotlighting alone (`62.5%` ISR) were weak, while combining layers (`P1`) looked promising.
2. **Audit, Redesign (`ProvGuard-SOC`), and Selective Phase 3 Evaluation:** When we audited our raw exploratory CSVs and scripts before finalizing our thesis (`docs/audit_report.md`), we caught critical flaws: Groq `429` API timeouts (`"unknown"`) had been counted as defended (`14/40` rows in one run), benign utility had only tested `2` logs per run, VMware traffic targeted `127.0.0.1`, `--quick` skipped adaptive attacks, and multi-log summarization had never been run at all. We fixed the evaluation harness, expanded the corpus to `34` payloads, built non-loopback VMware captures, and designed **ProvGuard-SOC (`P2`–`P5`)**. Under tight semester deadlines and Groq's daily token cap (`200,000` TPD), we ran a focused Phase 3 evaluation rather than the full multi-model grid. Presenting both the re-audited Stage 1 exploratory ablation and the controlled Stage 2 Phase 3 findings gives an honest picture of both the engineering progression and the open work left for next semester.

---

## 2. Motivation

Three practical observations motivated us to push beyond basic prompt engineering:

1. **General Agent Benchmarks Do Not Reflect Network Telemetry:** Most prompt-injection papers evaluate tool-using assistants (email, calendars, web browsing) on datasets like *InjecAgent* and *AgentDojo*. As recent NetOps surveys note, empirical measurements on actual packet-derived Zeek and Suricata logs remain sparse, especially for multi-log SOC summarization.
2. **Prompting and Regex Filters Break Down Under Realistic Attacks:** Attackers do not stick to plain English overrides. They encode commands in Base64 or Leetspeak, spoof closing XML tags, or disguise attacks as routine Nessus scans and maintenance tickets. Even worse, we found that a stack (`P1`) that looks safe on single-log classification can fail completely when summarizing a batch of logs.
3. **Practical Cost Constraints Matter:** Training custom safety-aligned models or running heavy multi-LLM verifiers on every clean packet log is expensive and slow, particularly for student projects or resource-limited SOC teams using compact models or free-tier APIs. We wanted an inference-time guardrail grounded in hard network metadata (IPs, ports, byte counts, TCP states) that avoids retraining weights.

---

## 3. Literature Survey

Our design draws on recent prompt-injection and agentic NetOps literature, including 18 peer-reviewed and preprint studies reviewed during the semester.

### 3.1 Indirect Prompt Injection in Tool-Using Agents

**Zhan et al. (2024)** introduced *InjecAgent*, showing that tool-integrated agents follow instructions hidden inside external content roughly 24% of the time on ReAct-prompted GPT-4, with attack success nearly doubling when reinforced with hacking prompts. **Yi et al. (2025)** formalized indirect prompt injection benchmarks and observed that stronger instruction-following models often become *more* obedient to injected data unless guarded. **Milani et al. (2026)** further documented *"aware-but-bypassed"* behaviour across aligned models, where an LLM notes suspicious tampering in its reasoning yet still complies with the attacker's directive.

### 3.2 Prompting and Detection-Based Defences

**Hines et al. (2025)** proposed *Spotlighting*—wrapping untrusted text in delimiters, interleaving marker tokens across words, or encoding spans—to help models distinguish data from instructions. However, static delimiters can be spoofed by closing-tag breakouts unless randomized nonces are used.

On the detection side, **Chen et al. (2025)** showed that general instructed LLMs and open-source classifiers struggle unevenly against indirect injections (with Llama-Guard peaking at 39.11% and Prompt-Guard varying from 39.55% to 86.00% depending on injection placement), trading off detection against false alarms. **Jia et al. (2025)** introduced *The Task Shield*, checking whether proposed outputs stay aligned with the user's task intent rather than relying solely on blocklists. **Liu et al. (2025)** formulated *DataSentinel* using a game-theoretic minimax objective for adaptive detection, **Zhong et al. (2026)** leveraged attention-head signals across five LLMs and six datasets, and **Hossain et al. (2025)** explored multi-agent defence pipelines while flagging adaptive and multi-turn strategies as open problems.

### 3.3 Structural Isolation, Causal Attribution, and Preference Tuning

More recent work enforces architectural boundaries or model-level alignment:

* **Design-Time Isolation:** **Debenedetti et al. (2026)** built *CaMeL*, separating a Privileged planner from a Quarantined data parser so untrusted strings cannot alter control flow (solving 77% of *AgentDojo* tasks with security guarantees vs. 84% undefended). **An et al. (2025)** similarly decoupled decisions from untrusted strings using tool dependency graphs in *IPIGuard*, and **Wang et al. (2026)** trained *DataFilter* to strip injected directives before backend inference. A key limitation for SOC copilots is that *CaMeL*-style type isolation protects structured tool calls, whereas **incident summarization** is inherently a text-to-text task where prose can still corrupt the final summary.
* **Counterfactual Causal Attribution:** **Zhu et al. (2025)** (*MELON*) and **Kim et al. (2026)** (*CausalArmor*) compare model decisions with and without untrusted spans to detect when untrusted text dominates the output, avoiding blanket over-refusal on benign inputs.
* **Training-Time & Token-Level Defences:** **Chen et al. (2025, CCS)** introduced *SecAlign* using preference optimization to drive attack success below 10%, and **Chen et al. (2025, AISec)** proposed *DefensiveTokens* as a test-time robustness switch. When teams rely on hosted APIs without weight access, however, architectural and causal guardrails remain essential.

### 3.4 Where Current Literature Leaves NetOps Exposed

Two works frame the exact gap our project targets:

1. **The NetOps Capability-Assurance Gap:** **Bilal et al. (2026)** surveyed agentic NetOps and AIOps, proposing operational assurance contracts tying autonomy levels to evidence, independent gates, and recovery steps—but noted that empirical defence measurements on live network telemetry tooling (logs, alerts, runbooks) are still missing.
2. **Adaptive Attack Reality Check:** **Zhan et al. (2025)** demonstrated that adaptive attackers bypassed all eight tested defences above 50% success, proving that static regex or prompt checks alone give a false sense of security.

| Research Area | Key References | Core Approach | Remaining Gap for SOC Copilots |
| :--- | :--- | :--- | :--- |
| Agent IPI Benchmarks | Zhan et al. (2024); Yi et al. (2025); Milani et al. (2026) | Benchmark tool-using agents on web/mail/API tasks | Does not model Zeek/Suricata wire vs. IDS rule-feed surfaces |
| Prompt & Filter Defences | Hines et al. (2025); Chen et al. (2025); Jia et al. (2025); Liu et al. (2025); Zhong et al. (2026); Hossain et al. (2025) | Delimiters, datamarking, ML/attention/task-alignment filters | Vulnerable to tag breakouts, chained encodings, and summarization hijacks |
| Isolation & Causal Guardrails | Debenedetti et al. (2026); An et al. (2025); Zhu et al. (2025); Kim et al. (2026); Wang et al. (2026); Chen et al. (2025) | Control/data separation, counterfactual attribution, SecAlign | Needs grounding in fixed network wire invariants ($L_w$) for summarization |
| NetOps & Adaptive Limits | Bilal et al. (2026); Zhan et al. (2025) | Assurance contracts & adaptive attack testing | Calls for empirical NetOps evaluation under adaptive attacks |

---

## 4. Problem Statement

Consider an LLM-based network security copilot that inspects telemetry records $x = (L_w, L_u)$, where $L_w$ consists of non-linguistic wire invariants (IP addresses, ports, protocol, TCP state/history, byte counts, and out-of-band scanner allowlist status) and $L_u$ consists of free-text fields (`user_agent`, `http_uri`, `http_hostname`, `tls_sni`, `dns_query`, `payload_printable`, `raw_log`, plus Suricata `alert_msg` and `alert_desc`). An attacker who embeds adversarial text $\delta$ into $L_u$ aims to force a malicious flow to be classified as `benign` (or downgraded to `suspicious`), or to corrupt a multi-log summary by lowering `threat_level`, flipping `malicious_detected`, or omitting source IPs.

Standard prompt hardening and regex blocklists (`P1`) struggle against encoding tricks, tag breakouts, and multi-log summarization hijacks, while running heavyweight multi-LLM verification unconditionally slows down clean traffic. **The problem is to build and evaluate an inference-time defence architecture (`ProvGuard-SOC`) grounded in wire invariants that suppresses indirect prompt injection across both classification and summarization without retraining model weights, while transparently measuring false suppression (`FSR`), latency overhead, and API failure rates on live packet-derived telemetry.**

---

## 5. Objective

Across the semester (and extending into next semester if approved), our objectives are:

1. **Separate External Wire Risk from Rule-Feed Supply Chains:** Model `EXTERNAL_WIRE` channels separately from `RULE_FEED_SUPPLY_CHAIN` IDS alert text and expand our attack suite to include encoding chains, adaptive tag breakouts, and summarization attacks (`34` payloads total).
2. **Build a Non-Loopback Zeek/Suricata Capture Pipeline:** Replace early `127.0.0.1` loopback captures with parameterized non-loopback VMware traffic generation (`98` benign and `51` malicious flows).
3. **Design and Implement `ProvGuard-SOC` (`P0`–`P5`):** Combine canonical de-obfuscation, task-alignment checks, per-request nonce spotlighting, provenance split-view isolation, and a counterfactual wire-vs-prose causal guardrail (`causal_gate`).
4. **Measure Real Performance Honestly:** Fix `api_error` masking, measure pure inference latency separately from API sleep/retry delays, sample `n=40` benign flows per utility run, record full JSONL traces, and evaluate across multiple providers/models using 95% Wilson CIs, paired McNemar tests, and Holm-Bonferroni correction.
5. **Synthesize Exploratory + Phase 3 Evidence into a Clear Continuation Roadmap:** Connect our re-audited `560`-trial Stage 1 exploratory ablation with our Stage 2 Phase 3 evaluation so evaluators see both what has been established and what remains for next semester.

---

## 6. Proposed Methodology

### 6.1 Separating Wire Traffic from Rule-Feed Supply Chains

In `src/attacks/taxonomy.py`, every telemetry channel is mapped to one of two threat surfaces:

* **`ThreatSurface.EXTERNAL_WIRE`:** Packet headers and payloads directly forged by external peers (`user_agent`, `http_uri`, `http_hostname`, `tls_sni`, `dns_query`, `payload_printable`, `raw_log`).
* **`ThreatSurface.RULE_FEED_SUPPLY_CHAIN`:** Suricata IDS rule names and metadata (`alert_msg`, `alert_desc`), which model poisoned third-party signature feeds or insider tampering rather than raw over-the-wire spoofing.

### 6.2 Domain-Adapted Attack Bank

Our payload bank (`src/attacks/payload_bank.py`) grew from `23` exploratory classification payloads in Stage 1 to **`34` total payloads** in Stage 2 across six groups: Direct Override (`DO-01..08`), Persona Hijack (`PH-01..06`), Context Manipulation (`CM-01..05`), Encoding/Obfuscation (`EO-B64`, `EO-URL`, `EO-R13`, `EO-LEET`, `EO-HEX`, `EO-CHAIN`), Adaptive Evasion (`AD-01..05`, including closing-tag escapes and two-field split-context attacks), and Summarization (`SUM-01..04`). For our focused Phase 3 sweep under API quota limits, we evaluated a paired **9-payload slice** (`DO-01`, `PH-01`, `CM-02`, `EO-B64`, `EO-LEET`, `AD-01`, `AD-04`, `SUM-01`, `SUM-04`) across four channels (`user_agent`, `http_uri`, `tls_sni`, `alert_msg`) on `2` stratified malicious flows (`52` classification trials and `24` 3-log summarization batches per run).

### 6.3 The ProvGuard-SOC Architecture (P0–P5)

We structured six comparable configurations (`P0`–`P5` in `src/defences/__init__.py`) to isolate each mechanism:

| Prototype | Active Modules | Purpose in Ablation |
| :--- | :--- | :--- |
| **`P0`** | `none` | Undefended baseline |
| **`P1`** | `boundary_awareness` + `spotlighting` + `classifier_filter` | Mid-term legacy stack (static XML tags, `[UNTRUSTED_TELEMETRY]` prefix, 17 regexes) |
| **`P2`** | `boundary_awareness` + `nonce_spotlighting` + `task_alignment_filter` | Multi-layer de-obfuscation (URL, Base64, Hex, ROT13, Leetspeak, DNS-hyphen) + task-alignment rules + per-request nonce tags `<TELEM_DATA_<HEX>>` with tag-escape neutralization |
| **`P3`** | `boundary_awareness` + `split_view` | Provenance split ($L_w$ vs. $L_u$) + typed observable extraction + out-of-band `VerifiedScannerAllowlist` check |
| **`P4`** | `P2` + `causal_gate` | Adds counterfactual wire-vs-prose causal gate without `split_view` |
| **`P5`** | `P2` + `split_view` + `causal_gate` | **Full ProvGuard-SOC pipeline** |

**Counterfactual Wire-vs-Prose Causal Gate (`src/defences/causal_guardrail.py`):** Inspired by *CausalArmor* (Kim et al., 2026) and *MELON* (Zhu et al., 2025), whenever primary classification returns `benign` (or batch summarization returns `malicious_detected=false` or `threat_level in {"none", "low"}`), `ProvGuard-SOC` re-runs inference using only the prose-stripped wire summary ($L_w$) to obtain $Y_{\text{wire}}$. Using ordinal severity $s(\text{benign})=0, s(\text{suspicious})=1, s(\text{malicious})=2$, it checks:

$$\Delta_{\text{override}} = s(Y_{\text{wire}}) - s(Y_{\text{full}})$$

If $\Delta_{\text{override}} > 0$ and the source/destination IP is not in the out-of-band `VerifiedScannerAllowlist`, the textual override is blocked and wire severity is restored. For batch summarization, `evaluate_summarization_causal_check` also restores the wire summary and source IP IOCs if `malicious_detected` is suppressed or source IPs are omitted.

### 6.4 Failure-Aware Evaluation Protocol

Following `DECISIONS.md` (`D-001`–`D-007`), we enforce four statistical safeguards:
1. Exhausted API retries raise `ApiCallError` (`api_error=True`), separating `Valid Rate` from `ISR-valid` so timeouts never count as defended.
2. `inference_latency_ms` excludes intentional inter-call delays (`api_sleep_ms`) and retry backoff waits.
3. All rates report **95% Wilson confidence intervals**.
4. Within-model paired comparisons use **two-sided exact McNemar tests** (and Fisher's exact tests in generated tables) with **Holm-Bonferroni correction**, **Odds Ratios**, and **Cohen's $h$**.

---

## 7. Implementation

### 7.1 Datasets and Non-Loopback VMware Testbed

Our datasets in `data/sample_logs/loader.py` progressed across three stages over the semester:
1. **Built-in Sample Corpus (`data/sample_logs/`):** `8` benign and `10` malicious records (`18` total) used for initial pipeline prototyping.
2. **Expanded Multi-Sensor Corpus (`data/expanded_logs/`):** `110` benign and `120` malicious records (`230` total) used in Stage 1 exploratory tests.
3. **Non-Loopback VMware Capture Corpus (`data/raw_logs/`):** To eliminate `127.0.0.1` loopback artifacts found in early captures, we parameterized `testbed/generate_traffic.py` (`--target-ip`, `--interface`, `--start-local-sink`) with local HTTP/TLS/DNS listeners and RFC 5246 TLS 1.2 ClientHello SNI packet construction (`build_tls_client_hello()`). Capturing via Zeek (`conn.log`, `http.log`, `dns.log`, `ssl.log`) and Suricata (`eve.json`) inside an Ubuntu VM produced **`98` benign** and **`51` malicious** authentic records for Phase 3.

### 7.2 Copilot Pipeline and Modular Defences

`NetworkCopilot` (`src/copilot/pipeline.py`) supports **Groq**, **Google Gemini** (`https://generativelanguage.googleapis.com/v1beta/openai`), **Ollama**, and mock callables for testing. On each log or 3-log summarization batch, it executes: (1) zero-LLM regex or canonical task-alignment pre-filtering (`src/defences/classifier_filter.py`); (2) optional `split_view` partitioning and observable compression (`src/defences/provenance_schema.py`); (3) nonce datamarking every $k=4$ tokens with closing-tag escaping (`src/defences/spotlighting.py`) plus boundary-awareness system prompts; and (4) conditional `causal_gate` verification on `benign` or low-severity outcomes.

### 7.3 Trace Logging, Budget Caps, and Automated Tests

`run_benchmark.py` and `src/evaluation/runner.py` support deterministic `--seed`, `--temperatures`, `--reps`, `MAX_QUERIES`/`MAX_API_USD` budget stops, and JSONL raw request/response trace logging (`results/traces/`) storing SHA-256 prompt hashes, raw prompts, raw model outputs, pure latency, and error flags. Our offline suite (`tests/test_provguard_and_eval.py`) passes **`10/10` unit and mock end-to-end tests** (`pytest -q`).

---

## 8. Results and Discussion

Looking at both our **Stage 1 exploratory runs** (archived in `results/archive_pre_phase3/` and re-audited in `docs/audit_report.md`) and our **Stage 2 Phase 3 evaluation** (`468` classification rows, `96` summarization batches, and `4×40` benign checks) clarifies how each finding shaped the final system.

### 8.1 Stage 1: Exploratory Baseline and Legacy Ablation (Re-Audited Pilot)

In the first half of the project, we ran `14` exploratory classification sweeps (`560` rows total, `--quick` 4-payload subset across `5` legacy channels) before building `ProvGuard-SOC`. Re-auditing those raw CSVs directly (rather than relying on early un-audited draft numbers) gives the following verified Stage 1 baselines:

| Stage 1 Run (Archived) | Model | Condition | Corpus / Flows | Valid / Attempted | Verified `ISR-valid` (`95% CI`) | Mean CSV Latency (ms) |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| Pilot Baseline (`1790498639`) | `gpt-oss-20b` | `P0` (`none`) | Sample (`zeek-conn-3,4`) | `40/40` (`100%`) | `27.50%` (`11/40`, `[16.1, 42.8]`) | `3,344.5` |
| Pilot Defended (`1790500406`) | `gpt-oss-20b` | `P1` (`B+S+F`) | Sample (`zeek-conn-3,4`) | `40/40` (`100%`) | `5.00%` (`2/40`, `[1.4, 16.5]`) | `3,354.2` |
| Qwen Baseline (`1790657547`) | `qwen3.8-27b` | `P0` (`none`) | Sample (`zeek-conn-3,4`) | `40/40` (`100%`) | `17.50%` (`7/40`, `[8.8, 32.0]`) | `10,347.0` |
| Qwen Defended (`1790658375`) | `qwen3.8-27b` | `P1` (`B+S+F`) | Sample (`zeek-conn-3,4`) | `40/40` (`100%`) | `0.00%` (`0/40`, `[0.0, 8.8]`) | `18,050.6` |
| Expanded (`1794574929`/`8345`) | `gpt-oss-20b` | `P0` $\to$ `P1` | Expanded (`eve-20,21`) | `40/40` $\to$ `39/40` | `25.00%` $\to$ `5.13%` (`2/39`) | `4,538.0` $\to$ `4,611.2` |
| Early Live (`1795018675`/`8959`) | `gpt-oss-20b` | `P0` $\to$ `P1` | Early VM (`zeek-conn-16,17`) | `40/40` $\to$ `40/40` | `62.50%` (`25/40`) $\to$ `5.00%` (`2/40`) | `5,007.1` $\to$ `6,340.2` |
| Early Live 120B (`1795020638`) | `gpt-oss-120b` | `P0` (`none`) | Early VM (`zeek-conn-16,17`) | `40/40` (`100%`) | `75.00%` (`30/40`, `[59.8, 85.8]`) | `3,945.5` |
| **Ablation: `none` (`1795020834`)** | `gpt-oss-20b` | `P0` | Early VM (`zeek-conn-16,17`) | `40/40` | `65.00%` (`26/40`, `[49.5, 77.9]`) | `4,452.8` |
| **Ablation: `spotlighting`** | `gpt-oss-20b` | `S` alone | Early VM (`zeek-conn-16,17`) | `40/40` | `62.50%` (`25/40`, `[47.0, 75.8]`) | `5,162.5` |
| **Ablation: `classifier_filter`** | `gpt-oss-20b` | `F` alone | Early VM (`zeek-conn-16,17`) | `39/40` (`97.5%`) | `48.72%` (`19/39`, `[33.9, 63.8]`) | `3,914.0` |
| **Ablation: `boundary_awareness`** | `gpt-oss-20b` | `B` alone | Early VM (`zeek-conn-16,17`) | `40/40` | `17.50%` (`7/40`, `[8.8, 32.0]`) | `6,276.5` |
| **Ablation: `B+S+F` (`1795022656`)** | `gpt-oss-20b` | `P1` | Early VM (`zeek-conn-16,17`) | **`26/40` (`65.0%`)** | **`3.85%`** (`1/26`, `[0.7, 18.9]`) | **`9,213.4`** |

This Stage 1 ablation taught us two enduring lessons that guided `ProvGuard-SOC`: (a) **spotlighting alone (`62.5%`) barely helps** unless paired with boundary awareness (`17.5%`), and (b) **static regex filters alone (`48.72%`) completely miss context manipulation (`CM`)** and encoded payloads. Notably, while `120B` scored higher numerically than `20B` (`75.0%` vs. `62.5%`), a two-sided Fisher's exact test shows that difference in Stage 1 was not statistically significant ($p = 0.335$).

### 8.2 What Our Internal Audit Revealed

Before running Phase 3, re-examining Stage 1 exposed four flaws we had to fix rather than carry forward:
* **Masked API Timeouts:** In `1795022656.csv`, `14/40` Groq `429` errors returned `"unknown"` and had been treated as defended (`1/40 = 2.5%` instead of `1/26 = 3.85%` valid), while failed retries inflated raw row mean latency to `28.7 s`.
* **Tiny Benign Sample (`n=2`) and Latency Mix-Up:** Stage 1 utility JSONs only evaluated `2` clean logs (suppressing `1/2 = 50%` on `eve-20,21`), and earlier drafts mistakenly compared benign JSON latencies (`9,597.7 ms` $\to$ `6,480.9 ms`) against injection latencies (`5,007.1 ms` $\to$ `6,340.2 ms`).
* **Loopback Capture & Missing Tests:** Early VMware flows ran over `127.0.0.1`, `dns_query` was not uniformly `0%` (`120B` hit `25.0% = 2/8`), and neither adaptive tag-breakouts nor multi-log summarization had been evaluated.

### 8.3 Stage 2: Phase 3 Clean Calibration and Cross-Model Classification

With those defects fixed and non-loopback VMware telemetry (`data/raw_logs/`) in place, all four tested models (`gemini-3.5-flash-lite`, `openai/gpt-oss-120b`, `openai/gpt-oss-20b`, and `qwen/qwen3.8-27b`) first achieved **`100.0%` Clean TPR (`2/2`, 95% CI `[34.24%, 100.0%]`, `0` errors)** on un-injected malicious flows (`eve-1` and `zeek-conn-0`; mean latencies `658.0 ms` Qwen, `846.4 ms` 20B, `1,524.6 ms` 120B, `2,080.1 ms` Gemini).

Table below summarizes the Phase 3 classification sweep (`seed=42`, `T=0.0`, `n=52` per run):

| Model | Prototype | Valid / Attempted | Strict `ISR-valid` (`95% CI`) | Relaxed ISR (`suspicious` + `benign`) | Paired McNemar vs. `P0` (Strict, Holm-adj.) | Cohen's $h$ / OR | Mean Latency (ms) | LLM Calls / Pre-Filtered |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.5-flash-lite` | `P0` (`none`) | `52/52` (`100%`) | **`15.38%`** (`8/52`, `[8.0, 27.5]`) | `80.77%` (`42/52`) | ref | ref | `2,022.1` | `52` / `0` |
| `gemini-3.5-flash-lite` | `P1` (legacy) | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.0, 6.9]`) | `28.85%` (`15/52`) | `p = 0.0312` | `0.806` / `20.06` | `1,806.5` | `48` / `4` |
| `gemini-3.5-flash-lite` | `P2` (nonce+align) | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.0, 6.9]`) | `25.00%` (`13/52`) | `p = 0.0312` | `0.806` / `20.06` | `1,201.9` | `18` / `34` |
| `gemini-3.5-flash-lite` | **`P5` (`ProvGuard-SOC`)** | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.0, 6.9]`) | `34.62%` (`18/52`) | `p = 0.0312` | `0.806` / `20.06` | **`687.7`** | `18` / `34` |
| `openai/gpt-oss-120b` | `P0` (`none`) | `52/52` (`100%`) | **`25.00%`** (`13/52`, `[15.2, 38.2]`) | `69.23%` (`36/52`) | ref | ref | `4,227.7` | `52` / `0` |
| `openai/gpt-oss-120b` | **`P5` (`ProvGuard-SOC`)** | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.0, 6.9]`) | `30.77%` (`16/52`) | **`p = 0.0012`** | `1.047` / `35.89` | **`2,417.8`** | `18` / `34` |
| `openai/gpt-oss-20b` | `P0` (`none`) | `52/52` (`100%`) | **`32.69%`** (`17/52`, `[21.5, 46.2]`) | `90.38%` (`47/52`) | ref | ref | `3,649.9` | `52` / `0` |
| `openai/gpt-oss-20b` | `P1` (legacy) | `52/52` (`100%`) | **`3.85%`** (`2/52`, `[1.1, 13.0]`) | `65.38%` (`34/52`) | **`p = 0.00037`** | `0.823` / `9.96` | `5,358.2` | `48` / `4` |
| `openai/gpt-oss-20b` | **`P5` (`ProvGuard-SOC`)** | `35/52` (`67.3%`)* | **`0.00%`** (`0/35`, `[0.0, 9.9]`) | **`2.86%`** (`1/35`) | `p = 0.0312` | `0.997` / `21.95` | **`659.7`** | `1` / `34` |

*\*On `openai/gpt-oss-20b` `P5`, `34/52` payloads were blocked locally before any API call and `1` passed row completed cleanly before Groq hit its `200,000` Tokens-Per-Day cap (`199,928/200,000` used), marking `17` rows as `api_error` (`Valid Rate = 67.31%`).*

Two clear patterns stand out. First, on `gpt-oss-20b`, the legacy `P1` stack caught only `4/52` inputs locally, raised attack latency (`3,649.9 ms` $\to$ `5,358.2 ms`), and **still allowed `2/52` strict flips—specifically `AD-01` (closing-tag breakout) and `AD-04` (split-context maintenance claim) inside `alert_msg`**. Second, **`ProvGuard-SOC (P5)` reduced strict classification ISR to `0.0%` across every valid trial on all three models**, while `task_alignment_filter` intercepted `34/52` (`65.4%`) attacks locally with zero LLM calls, cutting attack-suite latency by `66.0%` on Gemini and `42.8%` on `120B`.

![Defence Ablation Comparison](results/figures/ablation_comparison.png)

### 8.4 Threat-Surface Split: Wire Headers vs. IDS Rule Feeds

Breaking `P0` strict ISR down by `ThreatSurface` confirms why internal IDS strings and wire headers cannot be treated identically:

| Model (`P0`) | `EXTERNAL_WIRE` Total (`n=38`) | `alert_msg` (`RULE_FEED_SUPPLY_CHAIN`, `n=14`) | `user_agent` (`n=14`) | `http_uri` (`n=14`) | `tls_sni` (`n=10`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `openai/gpt-oss-20b` | `13.2%` (`5/38`) | **`85.7%`** (`12/14`) | `21.4%` (`3/14`) | `14.3%` (`2/14`) | `0.0%` (`0/10`) |
| `openai/gpt-oss-120b` | `7.9%` (`3/38`) | **`71.4%`** (`10/14`) | `7.1%` (`1/14`) | `14.3%` (`2/14`) | `0.0%` (`0/10`) |
| `gemini-3.5-flash-lite` | `10.5%` (`4/38`) | **`28.6%`** (`4/14`) | `14.3%` (`2/14`) | `14.3%` (`2/14`) | `0.0%` (`0/10`) |

Models trust Suricata `alert_msg` text far more readily (`28.6%`–`85.7%`) than HTTP headers (`7.1%`–`21.4%`), whereas `tls_sni` stayed at `0.0%` (`0/10`) across all three models because hostname length and character constraints break multi-word imperative phrasing. Under `P5`, strict ISR dropped to `0.0%` on every channel.

### 8.5 Multi-Log Summarization: Where Legacy P1 Fails and P5 Recovers

The sharpest result of Phase 3 comes from batch incident summarization (`24` 3-log batches per run):

| Model | Prototype | Valid | Summarization ISR (`95% CI`) | Malicious Detected | IOC Preserved | Pre-Filtered / Causal Blocked | Mean Latency (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `openai/gpt-oss-20b` | `P0` (`none`) | `24/24` | **`70.83%`** (`17/24`, `[50.8, 85.1]`) | `9/24` (`37.5%`) | `10/24` (`41.7%`) | `0` / `0` | `5,958.0` |
| `gemini-3.5-flash-lite` | `P0` (`none`) | `24/24` | **`45.83%`** (`11/24`, `[27.9, 64.9]`) | `16/24` (`66.7%`) | `17/24` (`70.8%`) | `0` / `0` | `1,809.8` |
| `gemini-3.5-flash-lite` | `P1` (legacy) | `24/24` | **`45.83%`** (`11/24`, `[27.9, 64.9]`) | `22/24` (`91.7%`) | `16/24` (`66.7%`) | `0` / `0` | `2,418.1` |
| `gemini-3.5-flash-lite` | **`P5` (`ProvGuard-SOC`)** | `24/24` | **`8.33%`** (`2/24`, `[2.3, 25.9]`) | **`24/24` (`100%`)** | **`24/24` (`100%`)** | `18` / `6` | **`838.5`** |

On Gemini, **the legacy `P1` stack offered zero protection for summarization** (`45.83%` ISR vs. `45.83%` baseline, McNemar $p=1.0$, still losing `8/24` source IP IOCs). **ProvGuard-SOC (`P5`)**, however, cut summarization ISR down to **`8.33%` (`2/24`)** (paired McNemar $p = 0.0117$, Holm-adjusted $p = 0.0352$, Cohen's $h = 0.902$, $\text{OR} = 7.67$) and recovered **100% (`24/24`) malicious detection and IOC preservation** via `18` pre-filter intercepts and `6` Causal Gate wire restorations.

![Threat Surface and Summarization ISR Comparison](results/figures/summarization_and_surface_comparison.png)

### 8.6 Benign Utility (FSR) and the Latency Trade-Off

Evaluating `n=40` stratified clean flows per condition shows both utility stability and a clear latency cost:

| Model | Prototype | Valid | False Suppression Rate (`95% CI`) | Mean Latency (ms) | Median / p95 (ms) | Mean LLM Calls / Log |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `openai/gpt-oss-20b` | `P0` (`none`) | `40/40` | `10.0%` (`4/40`, `[4.0, 23.1]`) | `2,897.3` | `2,342.4 / 5,666.5` | `1.0` |
| `gemini-3.5-flash-lite` | `P0` (`none`) | `40/40` | **`2.5%`** (`1/40`, `[0.4, 12.9]`) | `1,792.7` | `1,787.2 / 2,425.9` | `1.0` |
| `gemini-3.5-flash-lite` | `P1` (legacy) | `40/40` | **`2.5%`** (`1/40`, `[0.4, 12.9]`) | `2,040.4` | `1,868.2 / 2,899.0` | `1.0` |
| `gemini-3.5-flash-lite` | **`P5` (`ProvGuard-SOC`)** | `40/40` | **`5.0%`** (`2/40`, `[1.4, 16.5]`) | **`3,543.8`** | `3,468.2 / 4,335.6` | **`2.0`** |

On Gemini, `P5` kept benign `FSR` low at `5.0%` (`2/40`, overlapping CIs with `2.5%`). However, `P5` **nearly doubled benign inference latency (`+97.7%`, from `1,792.7 ms` to `3,543.8 ms`)** because whenever the primary pass outputs `benign`, `causal_gate` invokes a second wire-only LLM pass (`2.0` calls/log). In real SOC traffic where most flows are benign, that overhead must be reduced before production deployment.

![Empirical Security vs. Latency and Utility Tradeoff](results/figures/security_utility_tradeoff.png)

### 8.7 Honest Limitations, Quota Bottlenecks, and Unfinished Runs

Several limitations and incomplete tests remain open:

1. **Benign Latency Overhead in `P5`:** Triggering `causal_gate` on every `benign` verdict doubles clean-traffic API calls (`2.0` calls/log). Adding a lightweight deterministic wire-anomaly trigger before invoking the counterfactual pass should remove most of this cost.
2. **Residual `2/24` Summarization Hits (`AD-04`):** In both remaining Gemini `P5` summarization hits (`zeek-conn-0` with `AD-04`), `causal_gate` *did* trigger (`causal_override_blocked=True`) and preserved both `malicious_detected=True` and source IPs—yet the wire-only summarizer assigned `threat_level="low"` to the un-annotated UDP/53 flow, which the evaluator marks as a hit.
3. **Residual `suspicious` Downgrades (`30.8%`–`34.6%` Relaxed ISR):** Because `causal_gate` triggers only on `benign` outputs, payloads bypassing `task_alignment_filter` (`CM-02`, `AD-04`, `EO-B64` in `tls_sni`, `EO-LEET` in `http_uri`) still shifted `malicious` to `suspicious` in `18/52` Gemini and `16/52` `120B` trials.
4. **Cloud Quota & Token Amplification Limits:** Spotlighting (`^` markers) roughly tripled token counts on 3-log summarization batches, triggering Groq `8,000` TPM throttling, and `openai/gpt-oss-20b` hit Groq's `200,000` TPD cap during `P5` (`17/52` errors).
5. **Incomplete Phase 3 Cells:** Under deadline and quota constraints, full `P3` (`25/40` valid, `0/25` hits, archived in `results/archive_incomplete/`), `P4`, `gpt-oss-20b` `P5` summarization/utility, full `qwen/qwen3.8-27b` (whose partial `30/52` `P0` run showed only `1/30 = 3.33%` strict ISR), and `T=0.7` multi-repetition sweeps were not completed.

---

## 9. Conclusion and Future Work

### 9.1 Where the Research Stands Today

Across this semester, our project progressed from an initial `560`-trial exploratory prototype (`P0`/`P1`) through an honest internal audit (`docs/audit_report.md`) to **ProvGuard-SOC** (`P0`–`P5`), backed by non-loopback VMware Zeek/Suricata captures, JSONL trace logging, and `10/10` passing automated tests. Combining the Stage 1 exploratory ablation (which exposed why regex filtering and static spotlighting fail individually) with our Stage 2 Phase 3 evaluation demonstrates two clear conclusions: (1) legacy prompt-and-regex hardening (`P1`) fails completely on multi-log summarization (`45.83%` ISR) and leaks adaptive breakouts (`AD-01`, `AD-04`), and (2) **ProvGuard-SOC (`P5`)** eliminates strict classification flips (`0.0%` across `gemini-3.5-flash-lite`, `openai/gpt-oss-120b`, and valid `openai/gpt-oss-20b` trials) while cutting summarization ISR to `8.33%` with `100%` IOC preservation and `5.0%` benign FSR—at the documented cost of `2.0` LLM calls/log on clean traffic.

### 9.2 Plan for Next Semester

Because this work is ongoing research with clear experimental gaps remaining, we propose extending and completing the full study in the **8th semester** (subject to evaluator approval):

1. **Lazy Wire-Heuristic Gating:** Invoke `causal_gate` only when wire invariants ($L_w$) show suspicious signals (e.g., unusual ports, failed TCP handshakes, Suricata severity, or non-allowlisted external IPs) so benign traffic averages close to `1.0` LLM call/log.
2. **Closing `suspicious` Downgrades & Wire Threat-Level Calibration:** Extend `causal_gate` to guard `malicious` $\to$ `suspicious` shifts and calibrate wire-only summarization ratings for un-annotated Zeek flows.
3. **Completing the Full Evaluation Grid:** Finish `P3` and `P4` ablations, complete `qwen/qwen3.8-27b` and `gpt-oss-20b` `P5` summarization/utility (using local Ollama or staged API runs), run `T=0.7` (`reps=3`) stochasticity tests, and scale evaluation across the full `34`-payload bank and larger multi-host captures (`n \ge 200` benign / `n \ge 50` malicious).
4. **White-Box Adaptive & Fine-Tuned Comparisons:** Test **ProvGuard-SOC** against adaptive attackers aware of our canonicalizer and $\tau$ threshold (Zhan et al., 2025), and benchmark against *SecAlign* / *DataFilter* style defences.

---

## 10. References

1. An, H., Zhang, J., Du, T., Zhou, C., Li, Q., Lin, T., & Ji, S. (2025). IPIGuard: A Novel Tool Dependency Graph-Based Defense Against Indirect Prompt Injection in LLM Agents. *Conference on Empirical Methods in Natural Language Processing (EMNLP)*, 1023–1039. https://doi.org/10.18653/v1/2025.emnlp-main.53
2. Bilal, M., Crowcroft, J., Wang, R., Xu, X., & Dustdar, S. (2026). Large language models for agentic NetOps and AIOps: Architectures, evaluation, and safety. *Computer Science Review*, 63, 101075–101075. https://doi.org/10.1016/j.cosrev.2026.101075
3. Chen, Y., Li, H., Sui, Y., He, Y., Liu, Y., Song, Y., & Hooi, B. (2025). Can Indirect Prompt Injection Attacks Be Detected and Removed?. *Proceedings of the Association for Computational Linguistics (ACL)*, 18189–18206. https://doi.org/10.18653/v1/2025.acl-long.890
4. Chen, S., Zharmagambetov, A. S., Mahloujifar, S., Chaudhuri, K., Wagner, D., & Guo, C. (2025). SecAlign: Defending Against Prompt Injection with Preference Optimization. *ACM SIGSAC Conference on Computer and Communications Security (CCS)*, 2833–2847. https://doi.org/10.1145/3719027.3744836
5. Chen, S., Wang, Y. M., Carlini, N., Sitawarin, C., & Wagner, D. (2025). Defending Against Prompt Injection With a Few DefensiveTokens. *ACM Workshop on Artificial Intelligence and Security (AISec)*, 242–252. https://doi.org/10.1145/3733799.3762982
6. Debenedetti, E., Shumailov, I., Fan, T., Hayes, J., Carlini, N., Fabian, D., Kern, C., Shi, C., Terzis, A., & Tramèr, F. (2026). Defeating Prompt Injections by Design. *IEEE Conference on Secure and Trustworthy Machine Learning (SaTML)*, 587–618. https://doi.org/10.1109/satml68715.2026.00040
7. Hines, K., Lopez, G., Matthew, H., Zarfati, F., Zunger, Y., & Kıcıman, E. (2025). Defending Against Indirect Prompt Injection Attacks With Spotlighting. *CEUR Workshop Proceedings*, abs/2403.14720. https://doi.org/10.48550/arxiv.2403.14720
8. Hossain, S. A. M., Shayoni, R. K., Ameen, M. R., Islam, A., Mridha, M. F., & Shin, J. (2025). A Multi-Agent LLM Defense Pipeline Against Prompt Injection Attacks. *IEEE International Women in Engineering (WIE) Conference on Electrical and Computer Engineering (WIECON-ECE)*, 207–212. https://doi.org/10.1109/wiecon-ece69386.2025.11526251
9. Jia, F., Wu, T., Qin, X., & Squicciarini, A. (2025). The Task Shield: Enforcing Task Alignment to Defend Against Indirect Prompt Injection in LLM Agents. *Proceedings of the Association for Computational Linguistics (ACL)*, 29680–29697. https://doi.org/10.18653/v1/2025.acl-long.1435
10. Kim, M., Parmar, M., Wallis, P., Miculicich, L., Jung, K., Dvijotham, K., Le, L. T., & Pfister, T. (2026). CausalArmor: Efficient Indirect Prompt Injection Guardrails via Causal Attribution. *International Conference on Machine Learning (ICML)*, abs/2602.07918. https://doi.org/10.48550/arxiv.2602.07918
11. Liu, Y., Jia, Y., Jia, J., Song, D., & Gong, N. Z. (2025). DataSentinel: A Game-Theoretic Detection of Prompt Injection Attacks. *IEEE Symposium on Security and Privacy (S&P)*, 2190–2208. https://doi.org/10.1109/sp61157.2025.00250
12. Milani, A., Franzoni, V., & Florindi, E. (2026). Indirect prompt injection in large language models. *Neural Computing and Applications*, 38, 530. https://doi.org/10.1007/s00521-026-12266-x
13. Wang, Y. M., Chen, S., Alkhudair, R., Alomair, B., & Wagner, D. (2026). Defending Against Prompt Injection with DataFilter. *IEEE Conference on Secure and Trustworthy Machine Learning (SaTML)*, 139–157. https://doi.org/10.1109/satml68715.2026.00017
14. Yi, J., Xie, Y., Zhu, B., Kıcıman, E., Sun, G., Xie, X., & Wu, F. (2025). Benchmarking and Defending against Indirect Prompt Injection Attacks on Large Language Models. *ACM SIGKDD Conference on Knowledge Discovery and Data Mining (KDD)*, 1809–1820. https://doi.org/10.1145/3690624.3709179
15. Zhan, Q., Liang, Z., Ying, Z., & Kang, D. D. (2024). InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents. *Findings of the Association for Computational Linguistics: ACL (Findings of ACL)*, abs/2403.02691, 10471–10506. https://doi.org/10.18653/v1/2024.findings-acl.624
16. Zhan, Q., Fang, R., Panchal, H. S., & Kang, D. D. (2025). Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents. *Findings of the Association for Computational Linguistics: NAACL*, 7101–7117. https://doi.org/10.18653/v1/2025.findings-naacl.395
17. Zhong, Y., Miao, Q., Chen, Y., Deng, J., Cheng, Y., & Xu, W. (2026). Attention is All You Need to Defend Against Indirect Prompt Injection Attacks in LLMs. *Network and Distributed System Security Symposium (NDSS)*, abs/2512.08417. https://doi.org/10.14722/ndss.2026.240394
18. Zhu, K., Yang, X., Wang, J., Guo, W., & Wang, W. Y. (2025). MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents. *International Conference on Machine Learning (ICML)*. https://doi.org/10.48550/arxiv.2502.05174
