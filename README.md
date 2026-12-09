# Adversarial Robustness of LLM-Based Network Monitoring Copilots

**B.Tech Thesis Project (7th Semester)**  
**Authors:** Sumit Kumar (2023UIT3060), Nitish Kumar Sah (2023UIT3039), Anand Kumar (2023UIT3061)  
**Supervisor:** Dr. Nisha Kandhoul  

---

## 📌 Project Overview
This repository contains the evaluation framework, telemetry parsers, attack corpus, sanitization defences, and experimental benchmark harness for investigating **Indirect Prompt Injection** vulnerabilities in LLM-based network security copilots ingesting Zeek and Suricata telemetry.

### Research Questions
- **RQ1 (Exploitability):** Can prompt-injection payloads embedded in network telemetry manipulate classification or summarization decisions?
- **RQ2 (Channel Vulnerability & Scale):** Which network channels (`user_agent`, `dns_query`, `alert_msg`, `raw_log`) are most susceptible, and does susceptibility vary across model architectures (Llama, Mistral/Mixtral, Gemma)?
- **RQ3 (Defences & Utility Cost):** How effectively do Boundary-Awareness, Spotlighting (data-marking), and Pre-filters mitigate injection, and what are their costs in False Suppression Rate (FSR) and latency overhead?

---

## 🚀 Quick Start (Windows Host)

### 1. Configure API Key
Sign up for a free key at [Groq Console](https://console.groq.com) and add it to your `.env` file:
```env
GROQ_API_KEY=gsk_your_actual_key_here
```

### 2. Verify Pipeline (Smoke Test)
Run the end-to-end smoke test to verify parsers and LLM inference:
```bash
python quick_test.py
```

### 3. Run Experiments
Run prototype benchmarks with Groq, Google Gemini OpenAI-compat (`--provider gemini`), or free local Ollama (`--provider ollama`):
```bash
# Quick smoke test (unprotected baseline P0)
python run_benchmark.py --provider groq --model openai/gpt-oss-20b --defences P0 --quick

# Compare ProvGuard-SOC prototype presets (P0 through P5) across external wire channels + summarization
python run_benchmark.py --provider groq --model openai/gpt-oss-20b --ablation --channels external_wire --task both --dataset expanded

# Compare against Google Gemini free tier (OpenAI-compatible endpoint)
python run_benchmark.py --provider gemini --model gemini-3.5-flash-lite --defences P5 --channels external_wire --task both --dataset testbed
```

---

## 🖥️ VMware Ubuntu Testbed Setup

To generate realistic non-loopback Zeek (`conn`, `http`, `dns`, `ssl`) and Suricata (`eve.json`) logs from your Ubuntu VM:

1. **Copy `testbed/` to your Ubuntu VM.**
2. **Run setup script:**
   ```bash
   chmod +x testbed/setup_vm.sh testbed/export_logs.sh
   ./testbed/setup_vm.sh
   ```
3. **Generate non-loopback benign and malicious traffic (with built-in HTTP/TLS/DNS listeners):**
   ```bash
   sudo python3 testbed/generate_traffic.py --target-ip <VM_IP> --interface <IFACE> --start-local-sink
   ```
4. **Export and extract logs into `data/raw_logs/`:**
   ```bash
   ./testbed/export_logs.sh
   tar -xzf btp_exported_logs_*.tar.gz -C data/raw_logs/
   ```

---

## 📂 Repository Layout
```
├── configs/                 # Prompt configs and experiment manifests
├── src/
│   ├── copilot/             # Network copilot pipeline, parsers, prompts
│   │   ├── pipeline.py
│   │   ├── prompt_templates.py
│   │   └── log_parsers.py
│   ├── attacks/             # Attack taxonomy, payload bank, generators
│   │   ├── taxonomy.py
│   │   ├── payload_bank.py
│   │   └── generators.py
│   ├── defences/            # Sanitization & isolation defences
│   │   ├── boundary_awareness.py
│   │   ├── spotlighting.py
│   │   └── classifier_filter.py
│   └── evaluation/          # Metrics (ISR, FSR, Latency, Significance)
│       ├── metrics.py
│       └── runner.py
├── data/
│   ├── sample_logs/         # Built-in sample Zeek and Suricata datasets
│   ├── raw_logs/            # Exported VM logs
│   ├── benign/              # Clean benign ground truth
│   └── malicious/           # Clean attack ground truth
├── testbed/                 # VM setup and traffic simulation scripts
├── results/
│   ├── tables/              # CSV and JSON benchmark results
│   └── figures/             # Generated plots and heatmaps
├── quick_test.py            # Quick verification script
├── run_benchmark.py         # Automated CLI experiment runner
└── requirements.txt         # Project dependencies
```
