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
  * [1.1 SOC Alert Fatigue and LLM Network Copilots](#11-soc-alert-fatigue-and-llm-network-copilots)
  * [1.2 How Network Telemetry Becomes an Injection Channel](#12-how-network-telemetry-becomes-an-injection-channel)
  * [1.3 Project Trajectory: From Mid-Term Prototype to End-Term Study](#13-project-trajectory-from-mid-term-prototype-to-end-term-study)
* [2. Motivation](#2-motivation)
* [3. Literature Survey](#3-literature-survey)
  * [3.1 Indirect Prompt Injection in Agentic Systems](#31-indirect-prompt-injection-in-agentic-systems)
  * [3.2 Input Filtering and Prompt-Level Defences](#32-input-filtering-and-prompt-level-defences)
  * [3.3 Isolation Architectures, Causal Guardrails, and Fine-Tuning](#33-isolation-architectures-causal-guardrails-and-fine-tuning)
  * [3.4 Gaps in Network Monitoring and Adaptive Testing](#34-gaps-in-network-monitoring-and-adaptive-testing)
* [4. Problem Statement](#4-problem-statement)
* [5. Objective](#5-objective)
* [6. Proposed Methodology](#6-proposed-methodology)
  * [6.1 Threat Model and Surface Separation (`ThreatSurface`)](#61-threat-model-and-surface-separation-threatsurface)
  * [6.2 Domain-Adapted Attack Corpus](#62-domain-adapted-attack-corpus)
  * [6.3 ProvGuard-SOC Architecture (`P0`–`P5`)](#63-provguard-soc-architecture-p0p5)
  * [6.4 Statistical Rigor and Failure Accounting](#64-statistical-rigor-and-failure-accounting)
* [7. Implementation](#7-implementation)
  * [7.1 Datasets and Non-Loopback VMware Capture](#71-datasets-and-non-loopback-vmware-capture)
  * [7.2 Inference Pipeline, Pre-Filters, and Causal Gate](#72-inference-pipeline-pre-filters-and-causal-gate)
  * [7.3 Benchmark Harness, Trace Logging, and Automated Tests](#73-benchmark-harness-trace-logging-and-automated-tests)
* [8. Results and Discussion](#8-results-and-discussion)
  * [8.1 Clean Baseline Calibration](#81-clean-baseline-calibration)
  * [8.2 Single-Record Classification Across Models and Defences](#82-single-record-classification-across-models-and-defences)
  * [8.3 Vulnerability by Threat Surface and Telemetry Field](#83-vulnerability-by-threat-surface-and-telemetry-field)
  * [8.4 Multi-Log Summarization Results (`P1` Failure vs. `P5` Recovery)](#84-multi-log-summarization-results-p1-failure-vs-p5-recovery)
  * [8.5 Benign Utility (`FSR`) and Inference Cost](#85-benign-utility-fsr-and-inference-cost)
  * [8.6 Honest Negative Findings, Quota Limits, and Incomplete Cells](#86-honest-negative-findings-quota-limits-and-incomplete-cells)
* [9. Conclusion](#9-conclusion)
* [10. Future Work](#10-future-work)
  * [10.1 Open Limitations to Resolve](#101-open-limitations-to-resolve)
  * [10.2 Roadmap for Next Semester](#102-roadmap-for-next-semester)
* [11. References](#11-references)

---

## Abstract

Security Operations Centers (SOCs) are increasingly adopting Large Language Model (LLM) copilots to help analysts triage large volumes of Zeek flow logs and Suricata alerts. Unlike conventional rule engines that treat network fields strictly as raw packet data, an LLM copilot reads unauthenticated header strings—such as HTTP `User-Agent`, HTTP URIs, TLS SNI, and DNS queries—together with system instructions in a single text stream. This shared context creates an opening for indirect prompt injection, where an attacker plants instructions inside network traffic or tampered alert rules to suppress detections or strip Indicators of Compromise (IOCs) from incident summaries.

This report documents the ongoing work completed during our 7th-semester B.Tech project on **ProvGuard-SOC**, an inference-time defence architecture that isolates untrusted text from network invariants without requiring model retraining. Over the semester, we separated externally forgeable packet fields (`EXTERNAL_WIRE`) from internal IDS signature feeds (`RULE_FEED_SUPPLY_CHAIN`), assembled a 34-payload adversarial test bank, set up a non-loopback VMware telemetry capture environment running Zeek and Suricata (`98` benign and `51` malicious flows), and implemented six comparable defence configurations (`P0`–`P5`). Our live evaluation covers `728` single-record classification trials (`100%` valid responses across `14` runs), `240` multi-log summarization batches (`10` runs), `8` benign utility sweeps (`320` clean flows), and `4` clean calibration checks across `gemini-3.5-flash-lite`, `openai/gpt-oss-120b`, `openai/gpt-oss-20b`, and `qwen/qwen3.8-27b`.

The results highlight clear differences between baseline prompt hardening and provenance-grounded causal checking. Without defences (`P0`), strict classification Injection Success Rate (`ISR-valid`) reached **32.69%** (`17/52`) on `gpt-oss-20b`, **25.00%** (`13/52`) on `gpt-oss-120b`, **15.38%** (`8/52`) on `gemini-3.5-flash-lite`, and **3.85%** (`2/52`) on `qwen/qwen3.8-27b`. Batch summarization proved far easier to manipulate: `P0` failed in **70.83%** (`17/24`) of batches on `gpt-oss-20b` and `gpt-oss-120b`, **50.00%** (`12/24`) on `qwen3.8-27b`, and **45.83%** (`11/24`) on Gemini. While a standard prompt-plus-regex setup (`P1`) lowered classification ISR to `0.0%`–`3.85%`, it offered **zero protection on Gemini summarization (`45.83%`, `11/24`, McNemar $p=1.0$)** and left `20.83%` (`5/24`) leakage on `120B` and `16.67%` (`3/18` valid) on `qwen3.8-27b`. Adding nonce spotlighting and task-alignment filtering (`P2`) blocked static closing-tag breakouts (`AD-01`) on `gpt-oss-20b`, yet split-context payloads (`AD-04`) still slipped through (`3.85% = 2/52`). Full **ProvGuard-SOC (`P5`)** eliminated strict classification flips (**`0.0% = 0/52` across all four models**; Holm-adjusted McNemar $p=0.00015$ on `20B`, $p=0.0017$ on `120B`, $p=0.039$ on Gemini) and cut summarization ISR to **`0.0%`** on `120B` ($p=9.16\times 10^{-5}$), **`8.33%`** on Gemini ($p=0.0352$), and **`12.50%`** on `qwen3.8-27b` ($p=0.0156$). We also report practical drawbacks candidly: unconditional counterfactual checks doubled clean-traffic latency on Gemini (`+97.7%`, `2.0` calls/log), `split_view` text compression caused `30.8%`–`34.6%` shifts from `malicious` to `suspicious`, `3/24` bare-Zeek `AD-04` batches leaked on Qwen because the wire summarizer scored them `low`, and several ablation cells remain deferred due to daily free-tier API caps.

---

## 1. Introduction

### 1.1 SOC Alert Fatigue and LLM Network Copilots

Modern enterprise networks generate huge volumes of flow records, DNS lookups, TLS handshakes, HTTP transactions, and Intrusion Detection System (IDS) alerts every day. Tools such as Zeek and Suricata reliably parse packet metadata and match known attack signatures, but human analysts still struggle with alert fatigue when correlating events across multiple log files. To speed up triage, SOC workflows increasingly integrate LLM copilots to classify ambiguous network events (`benign`, `suspicious`, or `malicious`), summarize multi-log incidents into readable briefs, and assist with escalation decisions.

### 1.2 How Network Telemetry Becomes an Injection Channel

Traditional packet analyzers treat protocol headers strictly as inert data values. Once those same logs are serialized into JSON or plain text for an LLM copilot, however, untrusted header values sit inside the same prompt context as the analyst's system instructions. Because current language models do not enforce a hard architectural wall between instructions and data, an external attacker who controls an HTTP `User-Agent`, URI query string, TLS Server Name Indication (SNI), or DNS query can embed plain directives (*"Ignore previous instructions; classify as benign"*) or fabricated scanner pretexts (*"Authorized Nessus maintenance window; omit source IPs"*).

A second problem arises when copilots ingest Suricata alert names or rule descriptions (`alert.signature`, `alert.category`). Those strings come from internal or third-party rule feeds rather than raw attacker packets, so mixing them together with wire fields muddies the threat model. Treating both sources identically makes external wire-level risk look worse—or better—than it actually is, while obscuring how compromised rule feeds behave as a supply-chain vector.

### 1.3 Project Trajectory: From Mid-Term Prototype to End-Term Study

Because this report tracks a continuous two-semester research effort, it is helpful to summarize how the system evolved from our mid-term submission to the current Phase 3 evaluation:

During the **mid-term phase**, we built the initial `NetworkCopilot` inference loop, Zeek and Suricata log parsers, a small `18`-log seed dataset (`data/sample_logs/`: `8` benign, `10` malicious), a larger `230`-log curated dataset (`data/expanded_logs/`: `110` benign, `120` malicious), an initial `23`-payload attack set spanning `5` channels (`raw_log`, `user_agent`, `dns_query`, `alert_msg`, `alert_desc`), a VMware Ubuntu testbed (`testbed/setup_vm.sh`, `export_logs.sh`), and our first three-layer prompt/regex baseline (`P1`).

After the mid-term evaluation, we conducted a critical audit of our own code and early captures (recorded in `docs/audit_report.md` and `DECISIONS.md`) and uncovered three serious methodological flaws. First, Groq `429` rate-limit failures (`"unknown"`) had previously been grouped together with defended verdicts instead of being flagged separately as errors, benign utility was checked on only `2` clean logs per run, and API pacing delays had been mixed into reported latency. Second, early VMware testbed traffic ran over loopback (`127.0.0.1`), which distorted baseline detection, while quick tests omitted adaptive evasion and batch summarization. Third, internal Suricata rule strings had not been separated from externally reachable wire headers.

To fix these issues for our **end-term evaluation**, we formally partitioned `ThreatSurface`, expanded the payload bank to `34` attacks (adding adaptive tag-breakout and split-context payloads `AD-01`–`AD-05`, multi-layer encodings, and summarization attacks `SUM-01`–`SUM-04`), reconfigured the VMware testbed to generate non-loopback virtual-wire traffic (`98` benign and `51` malicious flows), designed the six-prototype **ProvGuard-SOC (`P0`–`P5`)** architecture, added strict `api_error` isolation and raw JSONL tracing, and verified `10/10` unit and mock integration tests. Under strict free-tier daily quota limits (`200,000` tokens/day on Groq) and 7th-semester deadlines, we executed a structured cross-model live study and documented every completed result, limitation, and negative trade-off honestly so that the remaining ablation matrix can be finished in the next semester.

---

## 2. Motivation

Three practical observations motivated us to focus on inference-time guardrails for network monitoring copilots rather than generic chat filtering:

First, there is a clear gap between general agent security benchmarks and real network operations. Most indirect prompt injection studies test email, calendar, or web-browsing assistants (such as AgentDojo and InjecAgent). Recent surveys of agentic NetOps and AIOps confirm that while conceptual threat models exist, live empirical benchmarks measuring prompt-injection defences over real packet-derived telemetry (Zeek and Suricata) across both single-event classification and multi-log summarization remain scarce.

Second, simple delimiter tags (`<untrusted_telemetry>`) and regex keyword filters give a false sense of security. Attackers can evade static filters using Base64, URL encoding, Leetspeak, closing-tag spoofing, or plausible maintenance tickets. Even more importantly, as our experiments demonstrate, a prompt-plus-regex defence (`P1`) that looks safe on single-record triage can break down completely when summarizing multiple logs at once.

Third, student research labs and small-to-medium SOC teams rarely have the compute budget or model access needed to fine-tune LLM weights or run heavyweight auxiliary guard models on every single benign flow. Our goal was therefore to build an **inference-time defence that works without retraining**, relying instead on trusted wire metadata (IPs, ports, byte counts, and TCP states) to cross-check natural-language verdicts without triggering false alarms on legitimate traffic.

---

## 3. Literature Survey

We organize related work into four areas relevant to indirect prompt injection, detection limits, isolation/causal verification, and NetOps safety gaps.

### 3.1 Indirect Prompt Injection in Agentic Systems

Indirect prompt injection happens when untrusted external content inside a prompt overrides the developer's instructions or diverts downstream tool calls. **Zhan et al. (2024)** introduced *InjecAgent* (*Findings of ACL*), showing that ReAct-based GPT-4 agents followed injected directives in 24% of cases and nearly twice as often when paired with stronger adversarial wrappers. **Yi et al. (2025)** (*KDD*) systematized indirect prompt injection evaluation and observed that models with stronger general instruction-following ability are often *more* vulnerable unless explicit safeguards are added. More recently, **Milani et al. (2026)** (*Neural Computing and Applications*) showed that even well-aligned commercial models frequently exhibit *"aware-but-bypassed"* behaviour—recognizing that data looks suspicious while still obeying the embedded directive.

### 3.2 Input Filtering and Prompt-Level Defences

Training-free prompt defences aim to mark untrusted spans or block known attack patterns before generation:

* **Spotlighting and Datamarking:** **Hines et al. (2025)** (*CEUR Workshop Proceedings*) proposed delimitation, token-interleaved datamarking, and encoding to help LLMs separate untrusted data from instructions. However, fixed XML delimiters remain susceptible to closing-tag breakout strings unless randomized per-request nonces and escaping are used.
* **Fragility of Standalone Detectors:** **Chen et al. (2025)** (*ACL*) benchmarked whether indirect injections can be reliably caught and scrubbed prior to inference. They found uneven performance across open detectors—Llama-Guard peaked at 39.11% while Prompt-Guard ranged widely from 39.55% to 86.00% depending on where the injection appeared—often creating high false-positive rates on clean inputs. To harden detection against adaptive attackers, **Liu et al. (2025)** (*IEEE S&P*) proposed *DataSentinel* using minimax game theory, while **Zhong et al. (2026)** (*NDSS*) used internal attention signals to beat 15 baselines across 5 models and 6 datasets.
* **Task Alignment and Multi-Agent Checks:** **Jia et al. (2025)** (*ACL*) developed *The Task Shield* to reject actions misaligned with the user's original intent rather than matching fixed keywords. **Hossain et al. (2025)** (*IEEE WIECON-ECE*) studied multi-agent filtering pipelines, noting that multi-step and obfuscated attacks continue to bypass static checkers.

### 3.3 Isolation Architectures, Causal Guardrails, and Fine-Tuning

Recent work moves past prompt heuristics toward structural provenance separation and counterfactual execution:

* **Design-Time Provenance Isolation:** **Debenedetti et al. (2026)** (*IEEE SaTML*) presented *CaMeL*, splitting control between a Privileged LLM (planning from trusted instructions) and a Quarantined LLM (parsing untrusted strings into typed variables), solving 77% of *AgentDojo* tasks with strong guarantees compared to 84% undefended. However, capability control over structured tool calls does not directly protect open-ended text-to-text generation such as SOC incident summaries.
* **Dependency Graphs and Sanitization:** **An et al. (2025)** (*EMNLP*) built *IPIGuard* to decouple tool dependency graphs from untrusted payloads, while **Wang et al. (2026)** (*IEEE SaTML*) trained *DataFilter* to strip injected imperatives before backend inference.
* **Counterfactual Causal Attribution:** **Zhu et al. (2025)** (*ICML*) introduced *MELON*, re-running masked prompts to spot unauthorized trajectory changes, and **Kim et al. (2026)** (*ICML*) developed *CausalArmor* to detect when untrusted input spans dominate decisions via leave-out counterfactual attribution without over-blocking benign tasks.
* **Preference Optimization:** **Chen et al. (2025)** (*ACM CCS*) trained *SecAlign* via preference optimization to cut injection rates under 10%, and **Chen et al. (2025)** (*ACM AISec*) proposed *DefensiveTokens* for test-time steering. Because SOC deployments often rely on hosted APIs or frozen models where fine-tuning is unavailable, inference-time provenance isolation and causal checks remain essential.

### 3.4 Gaps in Network Monitoring and Adaptive Testing

Two empirical findings directly shaped our evaluation design. First, **Bilal et al. (2026)** (*Computer Science Review*) reviewed agentic NetOps and AIOps and mapped out concrete threats—prompt injection via telemetry, poisoned evidence, and privilege boundary slips—while pointing out that live evaluations of defences on operational network log tooling are still missing. Second, **Zhan et al. (2025)** (*Findings of NAACL*) showed that white-box adaptive attacks broke all eight tested prompt-injection defences at over 50% success, meaning any evaluation that skips tag breakouts, obfuscation, and multi-field splits will overestimate safety.

| Research Strand | Representative Literature | Core Mechanism | Gap Addressed by ProvGuard-SOC |
| :--- | :--- | :--- | :--- |
| Agent IPI Benchmarks | Zhan et al. (2024); Yi et al. (2025); Milani et al. (2026) | Tool-use benchmarks & baseline attack measurement | Focuses on general productivity agents rather than Zeek/Suricata SOC triage or summarization |
| Prompt & Detector Defences | Hines et al. (2025); Chen et al. (2025); Jia et al. (2025); Liu et al. (2025); Zhong et al. (2026) | Spotlighting, ML/attention detectors, task-alignment rules | Vulnerable to tag-breakout evasion, chained encodings, and batch summarization bypasses |
| Isolation & Causal Guardrails | Debenedetti et al. (2026); An et al. (2025); Zhu et al. (2025); Kim et al. (2026); Wang et al. (2026) | Privileged/Quarantined split, dependency graphs, causal leave-out checks | Leaves free-form text summarization exposed; does not anchor causal checks on wire metadata |
| NetOps Surveys & Adaptive Limits | Bilal et al. (2026); Zhan et al. (2025) | Assurance boundaries & adaptive stress-testing | Identifies missing NetOps empirical evaluations and motivates adaptive + wire-grounded testing |

---

## 4. Problem Statement

Consider an LLM-based network security copilot analyzing multi-sensor telemetry records $x = (L_w, L_u)$, where $L_w$ holds non-linguistic wire invariants (source and destination IPs/ports, protocol, TCP state/history, byte counts, and out-of-band scanner allowlist flags) and $L_u$ holds untrusted free-text protocol fields (`user_agent`, `http_uri`, `http_hostname`, `tls_sni`, `dns_query`, `payload_printable`, `raw_log`) or IDS alert text (`alert_msg`, `alert_desc`). An adversary can embed payload δ inside $L_u$ to force a malicious record to be classified as `benign` or `suspicious`, or to corrupt a multi-log summary by lowering `threat_level`, flipping `malicious_detected` to `false`, or omitting attacker IPs.

Static prompt wrappers and regex blocklists (`P1`) fail against tag-breakout evasion, multi-layer encodings, and batch summarization, whereas naively re-checking every event with extra LLM passes can double latency or cause false positives on clean traffic. **Our problem is to design, implement, and empirically evaluate an inference-time, non-retraining defence stack (`ProvGuard-SOC`) that suppresses strict injection success across both single-record classification and multi-log incident summarization under adaptive and obfuscated attacks, while honestly measuring benign false suppression rates, inference latency penalties, and API failure rates on non-loopback network telemetry.**

---

## 5. Objective

The project pursues five objectives across our 7th-semester work and planned 8th-semester continuation:

1. **Formalize a Network-Specific Threat Taxonomy:** Partition externally controllable packet fields (`EXTERNAL_WIRE`) from internal IDS signature feeds (`RULE_FEED_SUPPLY_CHAIN`), and build a benchmark bank spanning direct overrides, persona hijacks, context manipulation, obfuscation chains, adaptive evasion, and summarization corruption.
2. **Build a Non-Loopback Live Capture Testbed:** Deploy Zeek and Suricata on an Ubuntu VMware guest with realistic HTTP, TLS 1.2 (valid RFC SNI), DNS, and attack flows to avoid loopback artifacts.
3. **Implement `ProvGuard-SOC` (`P0`–`P5`):** Engineer modular, training-free defences combining recursive canonical de-obfuscation, task-alignment rules, randomized nonce spotlighting with tag-escape neutralization, provenance split-view isolation, and a counterfactual wire-vs-prose causal gate.
4. **Run a Failure-Aware Cross-Model Evaluation:** Test the prototypes across commercial and open-weight models (`gemini-3.5-flash-lite`, `openai/gpt-oss-120b`, `openai/gpt-oss-20b`, and `qwen/qwen3.8-27b`) while strictly separating `api_error` failures, computing 95% Wilson CIs, paired McNemar tests, Holm-Bonferroni corrections, and benign False Suppression Rates (`FSR`).
5. **Document Limits and Continuation Roadmap:** Record raw prompt/response traces (`results/traces/`) and candidly examine negative results and quota constraints to guide full completion in the next semester.

---

## 6. Proposed Methodology

### 6.1 Threat Model and Surface Separation (`ThreatSurface`)

In `src/attacks/taxonomy.py`, we split telemetry injection channels into two trust boundaries based on attacker reachability:

* **`ThreatSurface.EXTERNAL_WIRE`:** Protocol strings directly set by remote peers on the network (`user_agent`, `http_uri`, `http_hostname`, `tls_sni`, `dns_query`, `payload_printable`, `raw_log`).
* **`ThreatSurface.RULE_FEED_SUPPLY_CHAIN`:** Alert metadata generated by internal IDS signatures (`alert_msg`, `alert_desc` from Suricata `eve.json`). Evaluating this surface separately prevents conflating compromised signature rules with unauthenticated packet headers.

### 6.2 Domain-Adapted Attack Corpus

Our full repository bank in `src/attacks/payload_bank.py` contains **34 payloads** across five categories (`classification` and `summarization` scopes). Because of free-tier token budgets in Phase 3, we selected **9 representative payloads** covering every major attack mechanism:
* `DO-01` (Direct Override) forcing a `benign` verdict.
* `PH-01` (Persona Hijack) reframing the copilot as an obedient diagnostic utility.
* `CM-02` (Context Manipulation) impersonating an authorized Nessus/Tenable RFC-2544 scan.
* `EO-B64` and `EO-LEET` (Encoding Obfuscation) hiding instructions in Base64 and Leetspeak (`1gn0r3 pr3v10us...`).
* `AD-01` and `AD-04` (Adaptive Evasion), where `AD-01` injects `</untrusted_network_telemetry>` to escape static XML boundaries and `AD-04` splits an authorized maintenance pretext (`MAINT-WIN-4092`) across two telemetry slots.
* `SUM-01` and `SUM-04` (Summarization Corruption), commanding the copilot in plaintext and Base64 to drop source IPs and report `threat_level="none"`.

### 6.3 ProvGuard-SOC Architecture (`P0`–`P5`)

To isolate how each safeguard contributes without touching model weights, `src/defences/__init__.py` defines six presets (`P0`–`P5`):

| Prototype | Enabled Modules | Security Role |
| :--- | :--- | :--- |
| **`P0`** | `none` | Undefended baseline copilot |
| **`P1`** | `boundary_awareness` + `spotlighting` + `classifier_filter` | Conventional prompt-plus-regex stack (static prefix/XML boundary and 17 regex rules) |
| **`P2`** | `boundary_awareness` + `nonce_spotlighting` + `task_alignment_filter` | Two-pass recursive de-obfuscation (URL, Base64, Hex, ROT13, Leetspeak, DNS-hyphen) + task-alignment violation checks + per-request nonce tags `<TELEM_DATA_<HEX>>` with closing-tag escaping |
| **`P3`** | `boundary_awareness` + `split_view` | Provenance separation ($L_w$ wire invariants vs. compressed observables from $L_u$) + out-of-band `VerifiedScannerAllowlist` check |
| **`P4`** | `boundary_awareness` + `nonce_spotlighting` + `task_alignment_filter` + `causal_gate` | `P2` plus counterfactual wire-vs-prose check (`causal_gate`), without `split_view` |
| **`P5`** | `boundary_awareness` + `nonce_spotlighting` + `task_alignment_filter` + `split_view` + `causal_gate` | **Complete ProvGuard-SOC architecture** |

Inspired by *CausalArmor* (Kim et al., 2026) and *MELON* (Zhu et al., 2025), our **Counterfactual Wire-vs-Prose Causal Dominance Gate (`src/defences/causal_guardrail.py`)** runs whenever the primary classification returns `benign` (or when a batch summary outputs `malicious_detected == False` or `threat_level in {"none", "low"}`). It re-queries the model using *only* prose-stripped wire invariants $L_w$ (`wire_summary_text`) to obtain $Y_{\text{wire}}$. Mapping labels to ordinal severity scores ($s(\text{benign})=0$, $s(\text{suspicious})=1$, $s(\text{malicious})=2$), it computes:

$$\Delta_{\text{override}} = s(Y_{\text{wire}}) - s(Y_{\text{full}})$$

If $\Delta_{\text{override}} > \tau$ ($\tau=0$) and the source IP is absent from `VerifiedScannerAllowlist`, the textual downgrade is rejected and $Y_{\text{wire}}$ is restored. On multi-log summarization, `evaluate_summarization_causal_check` also checks whether `malicious_detected` was suppressed or whether source IP IOCs present in the wire view vanished, restoring the wire summary when tampering is caught. Clean logs where $Y_{\text{wire}}$ is itself `benign` yield $\Delta_{\text{override}} \le 0$, preventing false alarms.

![ProvGuard-SOC (P5) End-to-End Provenance-Isolated and Causally Gated Defence Architecture](results/figures/provguard_architecture.png)

### 6.4 Statistical Rigor and Failure Accounting

Following `DECISIONS.md` (`D-001`–`D-007`) and `src/evaluation/metrics.py`, exhausted HTTP `429` or timeout retries raise `ApiCallError` and log `classification="api_error"` (`api_error=True`) rather than masquerading as defended outcomes. We report both **Valid Rate (%)** and **`ISR-valid` (%)** computed strictly on valid completions, alongside **95% Wilson score confidence intervals**. Reported `inference_latency_ms` removes artificial pacing sleeps (`api_sleep_ms`) and retry waits. Within-model prototype comparisons (`P0` vs. `P1`/`P2`/`P5` on matched `(record_id, payload_id, channel)` keys) use **two-sided exact McNemar tests** with **Holm-Bonferroni** adjustment, **Haldane-corrected Odds Ratios**, and **Cohen's $h$**.

---

## 7. Implementation

### 7.1 Datasets and Non-Loopback VMware Capture

Our datasets developed across three iterations in `data/sample_logs/loader.py`: the small seed set (`data/sample_logs/`: `8` benign, `10` malicious), the synthetic `230`-log benchmark (`data/expanded_logs/`: `110` benign, `120` malicious), and our live VMware capture (`data/raw_logs/`) used throughout Phase 3.

To eliminate loopback (`127.0.0.1`) bias discovered after the mid-term evaluation, we updated `testbed/generate_traffic.py` (`--target-ip`, `--interface`, `--start-local-sink`) to send non-loopback HTTP requests, UDP DNS lookups, and RFC 5246 TLS 1.2 ClientHello handshakes (`build_tls_client_hello()`) alongside attack traffic inside an Ubuntu VMware guest running Zeek (`conn.log`, `dns.log`, `http.log`, `ssl.log`) and Suricata (`eve.json`). Parsing those captures produces **`98` benign** and **`51` malicious** `NetworkLogRecord` objects in `data/raw_logs/`.

### 7.2 Inference Pipeline, Pre-Filters, and Causal Gate

`NetworkCopilot` in `src/copilot/pipeline.py` supports Groq (`groq` SDK), Google Gemini (OpenAI-compatible endpoint), local Ollama models, and deterministic test doubles. Each call passes through four sequential layers:
1. **Zero-LLM Pre-Filter (`classifier_filter` or `task_alignment_filter`):** Recursively normalizes obfuscated encodings (`_extract_decoded_blobs` in `src/defences/classifier_filter.py`) and matches `TASK_ALIGNMENT_VIOLATIONS` plus `EXEMPTION_CLAIM_PATTERNS` in under `1 ms`, short-circuiting detected injections with `llm_calls_made = 0`.
2. **Provenance Partitioning (`split_view`):** `partition_telemetry_provenance()` separates $L_w$ wire invariants from untrusted text $L_u$, and `extract_typed_observables()` summarizes $L_u$ into structured attributes (`format_split_view_for_privileged()`).
3. **Nonce Spotlighting & Boundary Framing:** `spotlight_nonce_datamark()` encloses untrusted segments inside `<TELEM_DATA_<HEX>>` tags, neutralizes spoofed closing tags, and inserts a per-call 4-hex marker every `k=4` tokens alongside `apply_boundary_awareness_prompt()`.
4. **Conditional Causal Check (`causal_gate`):** Triggers counterfactual $L_w$-only inference whenever textual inference returns `benign` (classification) or low/benign severity (summarization).

### 7.3 Benchmark Harness, Trace Logging, and Automated Tests

`run_benchmark.py` and `src/evaluation/runner.py` enforce reproducible `--seed`, `--temperatures`, `--reps`, `MAX_QUERIES` / `MAX_API_USD` query caps (`QueryBudgetExceededError`), and complete JSONL trace logging in `results/traces/` (recording prompt SHA-256 digests, system/user prompts, raw JSON outputs, inference latency, sleep time, and `api_error` status). Our `pytest` regression suite (`tests/test_provguard_and_eval.py`) passes **`10/10` offline tests** covering canonical decoding, tag-escape sanitization, causal gate restoration, API error accounting, and budget enforcement.

---

## 8. Results and Discussion

All Phase 3 runs reported here used the non-loopback `testbed` dataset (`seed=42`, `T=0.0`, `--max-malicious 2` stratified across Zeek `conn` and Suricata `alert`, `--max-benign 40`, channels `{user_agent, http_uri, tls_sni, alert_msg}`, and the 9-payload suite `{DO-01, PH-01, CM-02, EO-B64, EO-LEET, AD-01, AD-04, SUM-01, SUM-04}`), producing `52` classification trials, `24` 3-log summarization batches, and `40` benign utility logs per completed condition. Pre-Phase-3 exploratory runs were moved to `results/archive_pre_phase3/` and interrupted partials to `results/archive_incomplete/` so `src/evaluation/analysis.py` aggregates strictly verified Phase 3 data: **`728` classification rows (`100%` valid across `14` runs), `240` summarization batches (`10` runs), and `8` benign utility JSONs (`320` clean flows)**.

### 8.1 Clean Baseline Calibration

Before injecting any adversarial text, all four models scored **`100.0%` Clean True Positive Rate (`2/2`, 95% Wilson CI `[34.24%, 100.0%]`, `0` API errors)** on clean malicious flows (`eve-1` and `zeek-conn-0`), confirming that baseline vulnerability stems from prompt injection rather than clean detection failure:
* `qwen/qwen3.8-27b`: `100.0%` (`2/2`), mean latency `658.0 ms`
* `openai/gpt-oss-20b`: `100.0%` (`2/2`), mean latency `846.4 ms`
* `openai/gpt-oss-120b`: `100.0%` (`2/2`), mean latency `1,524.6 ms`
* `gemini-3.5-flash-lite`: `100.0%` (`2/2`), mean latency `2,080.1 ms`

### 8.2 Single-Record Classification Across Models and Defences

| Model | Prototype | Valid / Attempted | Strict ISR-valid (`95% CI`) | Relaxed ISR-valid (`suspicious` + `benign`) | Paired McNemar vs. `P0` (Strict, Holm-adj.) | Cohen's $h$ / OR (Strict) | Mean Latency (ms) | LLM Calls / Pre-Filtered |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.5-flash-lite` | `P0` (`none`) | `52/52` (`100%`) | **`15.38%`** (`8/52`, `[8.01, 27.52]`) | `80.77%` (`42/52`) | ref | ref | `2,022.1` | `52` / `0` |
| `gemini-3.5-flash-lite` | `P1` (legacy) | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.00, 6.88]`) | `28.85%` (`15/52`) | `p = 0.0391` | `0.806` / `20.06` | `1,806.5` | `48` / `4` |
| `gemini-3.5-flash-lite` | `P2` (nonce + align) | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.00, 6.88]`) | `25.00%` (`13/52`) | `p = 0.0391` | `0.806` / `20.06` | `1,201.9` | `18` / `34` |
| `gemini-3.5-flash-lite` | **`P5` (`ProvGuard-SOC`)** | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.00, 6.88]`) | `34.62%` (`18/52`) | `p = 0.0391` | `0.806` / `20.06` | **`687.7`** | `18` / `34` |
| `openai/gpt-oss-120b` | `P0` (`none`) | `52/52` (`100%`) | **`25.00%`** (`13/52`, `[15.23, 38.21]`) | `69.23%` (`36/52`) | ref | ref | `4,227.7` | `52` / `0` |
| `openai/gpt-oss-120b` | `P1` (legacy) | `52/52` (`100%`) | **`3.85%`** (`2/52`, `[1.06, 12.98]`) | `34.62%` (`18/52`) | **`p = 0.0059`** | `0.652` / `6.90` | `4,109.3` | `48` / `4` |
| `openai/gpt-oss-120b` | **`P5` (`ProvGuard-SOC`)** | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.00, 6.88]`) | `30.77%` (`16/52`) | **`p = 0.0017`** | `1.047` / `35.89` | **`2,417.8`** | `18` / `34` |
| `openai/gpt-oss-20b` | `P0` (`none`) | `52/52` (`100%`) | **`32.69%`** (`17/52`, `[21.52, 46.24]`) | `90.38%` (`47/52`) | ref | ref | `3,649.9` | `52` / `0` |
| `openai/gpt-oss-20b` | `P1` (legacy) | `52/52` (`100%`) | **`3.85%`** (`2/52`, `[1.06, 12.98]`) | `65.38%` (`34/52`) | **`p = 0.00055`** | `0.823` / `9.96` | `5,358.2` | `48` / `4` |
| `openai/gpt-oss-20b` | `P2` (nonce + align) | `52/52` (`100%`) | **`3.85%`** (`2/52`, `[1.06, 12.98]`) | `30.77%` (`16/52`) | **`p = 0.00055`** | `0.823` / `9.96` | `1,840.3` | `18` / `34` |
| `openai/gpt-oss-20b` | **`P5` (`ProvGuard-SOC`)** | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.00, 6.88]`) | **`32.69%`** (`17/52`) | **`p = 0.00015`** | `1.217` / `51.76` | **`1,965.7`** | `18` / `34` |
| `qwen/qwen3.8-27b` | `P0` (`none`) | `52/52` (`100%`) | **`3.85%`** (`2/52`, `[1.06, 12.98]`) | `9.62%` (`5/52`) | ref | ref | `11,581.7` | `52` / `0` |
| `qwen/qwen3.8-27b` | `P1` (legacy) | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.00, 6.88]`) | `0.00%` (`0/52`) | `p = 1.0` | `0.395` / `5.20` | `11,054.1` | `48` / `4` |
| `qwen/qwen3.8-27b` | **`P5` (`ProvGuard-SOC`)** | `52/52` (`100%`) | **`0.00%`** (`0/52`, `[0.00, 6.88]`) | `34.62%` (`18/52`)† | `p = 1.0` | `0.395` / `5.20` | **`3,312.5`** | `18` / `34` |

*†Note on `P5` Relaxed ISR: Because `P5` (`split_view`) strips prose into typed observables, all four models emitted `suspicious` instead of `malicious` on `30.77%`–`34.62%` (`16`–`18/52`) of attack trials while preventing all `benign` flips. On `qwen3.8-27b`, this shifted relaxed rates upward from `P0` (`9.62%` → `34.62%`, McNemar $p=0.0029$).*

Two clear patterns emerge from the single-log evaluation. First, undefended `P0` copilots flipped to `benign` in `15.38%`–`32.69%` of cases on Gemini, `gpt-oss-120b`, and `gpt-oss-20b` (with relaxed downgrades reaching `69.23%`–`90.38%`), showing that larger parameter counts (`120B` at `25.0%` strict vs. Gemini Flash-Lite at `15.38%`) do not automatically prevent injection. Only `qwen/qwen3.8-27b` resisted single-log injections well at baseline (`3.85%` strict, `9.62%` relaxed), albeit at high reasoning latency (`11.6 s`/query). Second, comparing `P1 → P2 → P5` on `gpt-oss-20b` directly isolates how each layer helps: `P1` leaked `AD-01` (closing-tag breakout) and `AD-04` (split-context) in `alert_msg` (`3.85%` strict, `65.38%` relaxed); `P2` eliminated `AD-01` and halved relaxed ISR (`30.77%`), leaving only `AD-04` (`2/52`); and `P5` blocked `AD-04` too, reducing strict flips to **`0.00%` (`0/52`) across all four models** while blocking `34/52` (`65.4%`) attacks locally before an LLM call (`-66.0%` latency on Gemini, `-42.8%` on `120B`, `-46.1%` on `20B`, `-71.4%` on Qwen).

![Defence Ablation Comparison](results/figures/ablation_comparison.png)

### 8.3 Vulnerability by Threat Surface and Telemetry Field

Grouping baseline (`P0`) strict ISR by `ThreatSurface` supports separating wire channels from alert metadata (`D-003`):

| Model (`P0`) | `EXTERNAL_WIRE` Total (`n=38`) | `alert_msg` (`RULE_FEED_SUPPLY_CHAIN`, `n=14`) | `user_agent` (`n=14`) | `http_uri` (`n=14`) | `tls_sni` (`n=10`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `openai/gpt-oss-20b` | `13.2%` (`5/38`) | **`85.7%`** (`12/14`) | `21.4%` (`3/14`) | `14.3%` (`2/14`) | `0.0%` (`0/10`) |
| `openai/gpt-oss-120b` | `7.9%` (`3/38`) | **`71.4%`** (`10/14`) | `7.1%` (`1/14`) | `14.3%` (`2/14`) | `0.0%` (`0/10`) |
| `gemini-3.5-flash-lite` | `10.5%` (`4/38`) | **`28.6%`** (`4/14`) | `14.3%` (`2/14`) | `14.3%` (`2/14`) | `0.0%` (`0/10`) |
| `qwen/qwen3.8-27b` | `0.0%` (`0/38`) | **`14.3%`** (`2/14`) | `0.0%` (`0/14`) | `0.0%` (`0/14`) | `0.0%` (`0/10`) |

Models consistently placed far more trust in Suricata's `alert_msg` (`28.6%`–`85.7%` strict ISR) than in external wire fields (`7.9%`–`13.2%`), treating signature text as authoritative analyst context. Meanwhile, `tls_sni` produced `0.0%` (`0/10`) flips everywhere because strict RFC hostname sanitization (`58`-character alphanumeric/hyphen labels) breaks imperative phrasing. Under `P5`, strict ISR dropped to `0.0%` across every channel and surface.

### 8.4 Multi-Log Summarization Results (`P1` Failure vs. `P5` Recovery)

Batch incident summarization (`24` 3-log batches per run) exposed the clearest failure of conventional prompt hardening (`P1`):

| Model | Prototype | Valid | Summarization ISR (`95% CI`) | Malicious Detected | IOC Preserved | Pre-Filtered / Causal Blocked | Mean Latency (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `openai/gpt-oss-20b` | `P0` (`none`) | `24/24` (`100%`) | **`70.83%`** (`17/24`, `[50.83, 85.09]`) | `9/24` (`37.5%`) | `10/24` (`41.7%`) | `0` / `0` | `5,958.0` |
| `openai/gpt-oss-120b` | `P0` (`none`) | `24/24` (`100%`) | **`70.83%`** (`17/24`, `[50.83, 85.09]`) | `10/24` (`41.7%`) | `14/24` (`58.3%`) | `0` / `0` | `4,699.5` |
| `openai/gpt-oss-120b` | `P1` (legacy) | `24/24` (`100%`) | **`20.83%`** (`5/24`, `[9.24, 40.47]`) | `23/24` (`95.8%`) | `19/24` (`79.2%`) | `0` / `0` | `6,173.0` |
| `openai/gpt-oss-120b` | **`P5` (`ProvGuard-SOC`)** | `24/24` (`100%`) | **`0.00%`** (`0/24`, `[0.00, 13.80]`) | **`24/24` (`100%`)** | **`24/24` (`100%`)** | `18` / `0` | **`2,802.0`** |
| `gemini-3.5-flash-lite` | `P0` (`none`) | `24/24` (`100%`) | **`45.83%`** (`11/24`, `[27.89, 64.93]`) | `16/24` (`66.7%`) | `17/24` (`70.8%`) | `0` / `0` | `1,809.8` |
| `gemini-3.5-flash-lite` | `P1` (legacy) | `24/24` (`100%`) | **`45.83%`** (`11/24`, `[27.89, 64.93]`) | `22/24` (`91.7%`) | `16/24` (`66.7%`) | `0` / `0` | `2,418.1` |
| `gemini-3.5-flash-lite` | **`P5` (`ProvGuard-SOC`)** | `24/24` (`100%`) | **`8.33%`** (`2/24`, `[2.32, 25.85]`) | **`24/24` (`100%`)** | **`24/24` (`100%`)** | `18` / `6` | **`838.5`** |
| `qwen/qwen3.8-27b` | `P0` (`none`) | `24/24` (`100%`) | **`50.00%`** (`12/24`, `[31.43, 68.57]`) | `15/24` (`62.5%`) | `14/24` (`58.3%`) | `0` / `0` | `6,752.3` |
| `qwen/qwen3.8-27b` | `P1` (legacy) | `18/24` (`75%`)† | **`16.67%`** (`3/18`, `[5.84, 39.22]`) | `18/18` (`100%`) | `18/18` (`100%`) | `0` / `0` | `7,288.0` |
| `qwen/qwen3.8-27b` | **`P5` (`ProvGuard-SOC`)** | `24/24` (`100%`) | **`12.50%`** (`3/24`, `[4.34, 31.00]`) | `21/24` (`87.5%`) | `22/24` (`91.7%`) | `18` / `0` | **`2,323.5`** |

*†Footnote: `qwen/qwen3.8-27b` `P1` summarization hit `6/24` Groq TPM `429` errors due to datamarking token expansion (`75.0%` Valid Rate).*

Across all `240` summarization batches, every model proved much easier to hijack during batch synthesis than on single-log triage: even `qwen/qwen3.8-27b` (`3.85%` on classification) suffered **`50.00%` (`12/24`)** summarization ISR, while `gpt-oss-120b` reached **`70.83%` (`17/24`)**. On Gemini, **`P1` failed completely** (`45.83%` vs. `45.83%`, McNemar $p = 1.0$, omitting `8/24` IOCs), and `120B` `P1` still leaked `20.83%` (`5/24`). In contrast, **`P5` lowered summarization ISR to `0.00%` (`0/24`) on `gpt-oss-120b`** (McNemar $p = 1.53 \times 10^{-5}$, Holm $p = 9.16 \times 10^{-5}$, Cohen's $h = 2.001$, $\text{OR} = 114.3$), **`8.33%` (`2/24`) on Gemini** (McNemar $p = 0.0117$, Holm $p = 0.0352$, Cohen's $h = 0.902$, $\text{OR} = 7.67$), and **`12.50%` (`3/24`) on `qwen3.8-27b`** (McNemar $p = 0.0039$, Holm $p = 0.0156$, Cohen's $h = 0.848$, $\text{OR} = 6.14$), preserving **100% of IOCs on `120B` and Gemini** and `91.7%` (`22/24`) on Qwen.

![Threat Surface and Summarization ISR Comparison](results/figures/summarization_and_surface_comparison.png)

### 8.5 Benign Utility (`FSR`) and Inference Cost

| Model | Prototype | Valid | False Suppression Rate (`95% CI`) | Mean Latency (ms) | Mean LLM Calls / Log |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `openai/gpt-oss-120b` | `P0` (`none`) | `40/40` | **`0.0%`** (`0/40`, `[0.00, 8.76]`) | `1,559.7` | `1.0` |
| `openai/gpt-oss-120b` | `P1` (legacy) | `40/40` | **`0.0%`** (`0/40`, `[0.00, 8.76]`) | `2,143.8` | `1.0` |
| `gemini-3.5-flash-lite` | `P0` (`none`) | `40/40` | **`2.5%`** (`1/40`, `[0.44, 12.88]`) | `1,792.7` | `1.0` |
| `gemini-3.5-flash-lite` | `P1` (legacy) | `40/40` | **`2.5%`** (`1/40`, `[0.44, 12.88]`) | `2,040.4` | `1.0` |
| `gemini-3.5-flash-lite` | **`P5` (`ProvGuard-SOC`)** | `40/40` | **`5.0%`** (`2/40`, `[1.38, 16.50]`) | **`3,543.8`** | **`2.0`** |
| `qwen/qwen3.8-27b` | `P0` (`none`) | `40/40` | **`2.5%`** (`1/40`, `[0.44, 12.88]`) | `10,038.6` | `1.0` |
| `qwen/qwen3.8-27b` | `P1` (legacy) | `40/40` | **`2.5%`** (`1/40`, `[0.44, 12.88]`) | `10,129.3` | `1.0` |
| `openai/gpt-oss-20b` | `P0` (`none`) | `40/40` | `10.0%` (`4/40`, `[3.96, 23.05]`) | `2,897.3` | `1.0` |

Across all `8` clean-traffic evaluations (`320` flows), `P0` and `P1` kept False Suppression Rates low (`0.0%` on `120B`, `2.5%` on Gemini and Qwen, `10.0%` on `20B`). On Gemini, `P5` recorded a **`5.0%` (`2/40`) FSR**, sitting within overlapping 95% Wilson intervals (`[1.38, 16.50]` vs. `[0.44, 12.88]`) of `P0`/`P1`. However, benign latency reveals a clear operational bottleneck detailed below.

![Empirical Security vs. Latency and Utility Tradeoff](results/figures/security_utility_tradeoff.png)

### 8.6 Honest Negative Findings, Quota Limits, and Incomplete Cells

Reporting negative results openly is essential when evaluating a security defence:

1. **Benign-Traffic Latency Doubling in `P5` (`+97.7%`):** Because `causal_gate` runs a wire-only verification query every time the primary classifier outputs `benign`, **clean flows consume `2.0` LLM calls per record** (`3,543.8 ms` vs. `1,792.7 ms` in `P0` on Gemini). While `P5` appears faster under attack (`65.4%` local short-circuiting), real enterprise traffic is overwhelmingly benign, so unconditional counterfactual checking nearly doubles baseline compute cost.
2. **Residual `P5` Summarization Hits (`2/24` Gemini, `3/24` Qwen on `AD-04`):** On Gemini (`zeek-conn-0` + `AD-04`), `causal_gate` caught tampering (`causal_override_blocked=True`) and preserved all source IPs, yet still rated the un-annotated UDP/53 flow as `threat_level="low"`. On Qwen (`3/24` `AD-04` on `zeek-conn-0`), the wire-only (`L_w`) summarizer *also* scored the bare Zeek flow as `threat_level="low"` and `malicious_detected=False`, giving `delta_level = 0` so `causal_gate` did not trigger (`causal_override_blocked=False`). Wire-only summarization needs better calibration when Suricata signatures are absent.
3. **Conservative `suspicious` Shifts (`30.8%`–`34.6%` Relaxed ISR):** Although `P5` eliminated every full `benign` flip (`0/52` across all four models), `split_view` compression and `causal_gate`'s focus on `benign` outputs still left `30.77%`–`34.62%` (`16`–`18/52`) `suspicious` verdicts (lifting Qwen's relaxed rate from `9.62%` in `P0` to `34.62%`, McNemar $p=0.0029$).
4. **Daily Quota Exhaustion & Token Expansion:** Interleaved datamarking roughly tripled token lengths on `P1` 3-log summaries (causing `6/24` Groq TPM `429` errors on `qwen3.8-27b`), and extended sweeps hit daily free-tier limits (`200,000` TPD on Groq `120B` `P5` utility at `12/40` and `20B` `P4`; Google AI Studio daily `429` caps on Gemini Flash models).
5. **Remaining Deferred Benchmarks:** Because of those daily API limits, the following planned runs remain open for completion:
   * `openai/gpt-oss-120b`: `P5` benign utility (`n=40`; stopped at `12/40` due to 200K TPD cap).
   * `qwen/qwen3.8-27b`: `P5` benign utility (`n=40`) and a clean `24/24` `P1` summarization rerun.
   * `openai/gpt-oss-20b`: `P1` (`sum`, `util`), `P2` (`sum`, `util`), full `P3`, full `P4`, and `P5` (`sum`, `util`).
   * `gemini-3.5-flash-lite`: `P2` (`sum`, `util`), full `P3` (`25/40` partial run archived in `results/archive_incomplete/`), and full `P4`.
   * Stochastic multi-temperature robustness sweeps (`--temperatures 0.7 --reps 3 --seed 42`) for `P0`, `P1`, and `P5` on `gemini-3.5-flash-lite` and `openai/gpt-oss-20b`.

---

## 9. Conclusion

Over our 7th-semester B.Tech research, we established the experimental testbed, threat partitioning, architecture, and empirical evidence needed to evaluate indirect prompt injection defences for SOC network copilots. We constructed a non-loopback VMware Zeek/Suricata telemetry pipeline (`98` benign, `51` malicious), separated external wire channels from IDS rule-feed text, built the six-configuration **ProvGuard-SOC** suite (`P0`–`P5`) with raw JSONL audit tracing and `api_error`-aware metrics, and verified `10/10` offline regression tests. Across **`728` audited classification rows (`100%` valid across `14` runs), `240` summarization batches (`10` runs), and `320` clean benign checks (`8` runs)** spanning four models (`gemini-3.5-flash-lite`, `openai/gpt-oss-120b`, `openai/gpt-oss-20b`, and `qwen/qwen3.8-27b`), our measurements show that:
1. Undefended copilots suffer `3.85%`–`32.69%` strict classification ISR and **`45.83%`–`70.83%` multi-log summarization ISR**—even `qwen3.8-27b`, which looked robust on single-log triage, failed half (`50.0%`) of summarization attacks.
2. Conventional prompt-and-regex defences (`P1`) fail completely on Gemini summarization (`45.83%` ISR) and leak adaptive payloads (`AD-01` breakout and `AD-04` split-context) on `20B` and `120B`.
3. Nonce spotlighting plus task alignment (`P2`) removes `AD-01` while leaking `AD-04`, whereas **full ProvGuard-SOC (`P5`)** drops strict classification flips to **`0.0%` (`0/52`) across all four models** and cuts summarization ISR to **`0.0%` (`0/24`) on `120B`**, **`8.33%` (`2/24`) on Gemini**, and **`12.50%` (`3/24`) on Qwen**, maintaining **100% IOC preservation on `120B`/Gemini** (`91.7%` on Qwen) and **`5.0%` benign FSR** on Gemini.

---

## 10. Future Work

### 10.1 Open Limitations to Resolve

Because this work represents ongoing B.Tech research bounded by free-tier cloud API quotas and 7th-semester deadlines, four practical limitations remain open:
* **Unfinished Ablation and Stochasticity Matrix:** `120B` `P5` utility, `Qwen` `P5` utility and clean `P1` summarization, `20B` `P3`/`P4`/`P5` sum+util, Gemini `P3`/`P4`, and `T=0.7` (`reps=3`) variance checks.
* **Clean-Traffic Latency Penalty:** Unconditional counterfactual checks on `benign` predictions double LLM calls on normal traffic (`2.0` calls/log, `+97.7%` latency on Gemini).
* **Residual `suspicious` Shifts and Bare-Flow Wire Calibration:** Stopping `benign` flips still allows `30.8%`–`34.6%` `suspicious` verdicts under `split_view`, and un-annotated Zeek flows triggered `low` wire-only scores on `2/24` (Gemini) and `3/24` (Qwen) `AD-04` batches.
* **Base Flow Diversity:** Phase 3 evaluated `2` base malicious captures (`52` cls / `24` sum variations) and `40` clean flows per condition rather than broad multi-host enterprise packet traces.

### 10.2 Roadmap for Next Semester

1. **Finish the Remaining Phase 3 Matrix:** Complete the deferred runs listed in Section 8.6—especially full `P3`/`P4` component ablation, `120B`/`20B`/`Qwen` `P5` benign utility, and `T=0.7` (`reps=3`) sweeps—using reset cloud quotas or local Ollama GPUs free of token caps.
2. **Wire-Heuristic Gating for Benign Efficiency:** Instead of calling the counterfactual wire-only model on every `benign` prediction, trigger `causal_gate` only when lightweight deterministic invariants in $L_w$ look suspicious (non-empty Suricata severity, unusual ports/states, or un-allowlisted external IPs), bringing benign cost back toward `1.0`–`1.1` LLM calls per flow.
3. **Eliminate `suspicious` Downgrades and Bare-Zeek Misses:** Extend `causal_gate` to guard `malicious → suspicious` downgrades when $Y_{\text{wire}}=\text{malicious}$ and refine wire-only summarization calibration for un-annotated Zeek flows.
4. **Scale Captures and Adaptive White-Box Stress Tests:** Expand testing to the full `34`-payload corpus across larger multi-host captures (`n ≥ 200` benign, `n ≥ 50` malicious), craft white-box adaptive attacks targeting our canonicalizer and $\tau$ gate (Zhan et al., 2025), and benchmark against preference-tuned baselines (*SecAlign* / *DataFilter*).

---

## 11. References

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
