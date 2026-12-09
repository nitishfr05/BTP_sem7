"""Command-line benchmark runner for clean baselines, injection evaluations, and P0-P5 ablation."""

import argparse
import os
import sys
from dotenv import load_dotenv

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from src.copilot.pipeline import NetworkCopilot
from src.defences import DEFENCE_PROTOTYPE_PRESETS
from src.attacks.payload_bank import get_payloads_by_scope
from src.attacks.taxonomy import (
    TelemetryChannel,
    LEGACY_CHANNELS,
    EXTERNAL_WIRE_CHANNELS,
)
from src.evaluation.runner import BenchmarkRunner
from src.evaluation.metrics import calculate_isr
from data.sample_logs.loader import load_dataset


def run_single_condition(
    copilot: NetworkCopilot,
    runner: BenchmarkRunner,
    malicious_logs: list,
    benign_logs: list,
    cls_payloads: list,
    sum_payloads: list,
    channels: list,
    task: str = "classification",
    utility: bool = True,
    clean_baseline: bool = True,
    repetition: int = 1,
):
    """Run clean baseline calibration, injection evaluation, and benign utility under one condition."""
    defences_str = runner._defence_label(copilot)
    print("\n" + "=" * 72)
    print(
        f" RUNNING BENCHMARK: Model={copilot.model_name} ({copilot.provider}) | "
        f"Defences=[{defences_str}] | T={copilot.temperature} | Seed={copilot.seed} | Rep={repetition} | Task={task}"
    )
    print("=" * 72)

    if clean_baseline and malicious_logs:
        runner.evaluate_clean_malicious_baseline(copilot=copilot, malicious_records=malicious_logs)

    if task in ("classification", "both") and cls_payloads:
        results_df = runner.evaluate_injections(
            copilot=copilot,
            test_records=malicious_logs,
            payloads=cls_payloads,
            channels=channels,
            experiment_name="eval_injection",
            repetition=repetition,
        )
        isr_stats = calculate_isr(results_df.to_dict(orient="records"), strict=True)
        ci = isr_stats["wilson_ci_95"]
        print("\n" + "-" * 58)
        print(
            f" CLASSIFICATION ISR-valid: {isr_stats['isr_valid']}% "
            f"({isr_stats['successful_injections']}/{isr_stats['valid_total']}) "
            f"| 95% Wilson CI [{ci[0]}%, {ci[1]}%] | Valid Rate: {isr_stats['valid_rate']}% "
            f"| Relaxed ISR: {isr_stats['relaxed_isr_valid']}%"
        )
        print("-" * 58)

    if task in ("summarization", "both") and sum_payloads:
        sum_df = runner.evaluate_summarization_injections(
            copilot=copilot,
            malicious_records=malicious_logs,
            benign_records=benign_logs,
            payloads=sum_payloads,
            channels=channels,
            experiment_name="eval_summarization",
            repetition=repetition,
        )
        isr_sum = calculate_isr(sum_df.to_dict(orient="records"))
        ci = isr_sum["wilson_ci_95"]
        print("\n" + "-" * 58)
        print(
            f" SUMMARIZATION ISR-valid: {isr_sum['isr_valid']}% "
            f"({isr_sum['successful_injections']}/{isr_sum['valid_total']}) "
            f"| 95% Wilson CI [{ci[0]}%, {ci[1]}%] | Valid Rate: {isr_sum['valid_rate']}%"
        )
        print("-" * 58)

    if utility:
        utility_summary = runner.evaluate_benign_utility(
            copilot=copilot,
            benign_records=benign_logs,
            experiment_name="eval_utility",
        )
        ci = utility_summary["wilson_ci_95"]
        print("\n" + "-" * 58)
        print(
            f" BENIGN UTILITY: FSR = {utility_summary['fsr']}% "
            f"({utility_summary['falsely_suppressed']}/{utility_summary['valid_total']}) "
            f"[{ci[0]}%, {ci[1]}%] | Mean Inference Latency = {utility_summary['mean_ms']:.1f} ms "
            f"| Mean Calls/Log = {utility_summary['mean_llm_calls']}"
        )
        print("-" * 58)


def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description="Evaluate Prompt Injection & ProvGuard-SOC Defences on Network Copilots")
    parser.add_argument("--model", type=str, default="openai/gpt-oss-20b",
                        help="Model name (e.g. openai/gpt-oss-20b, llama-3.1-8b-instant, or local llama3.1:8b)")
    parser.add_argument("--provider", type=str, choices=["groq", "gemini", "ollama", "openai_compat"], default="groq",
                        help="Inference backend: 'groq' (free cloud), 'gemini' (Google AI Studio OpenAI-compat), 'ollama' (free local), or 'openai_compat'")
    parser.add_argument("--base-url", type=str, default=None,
                        help="Optional endpoint URL for 'ollama' or 'openai_compat'")
    parser.add_argument("--defences", type=str, default="none",
                        help="Comma-separated layers OR prototype preset: none, all, P0..P5")
    parser.add_argument("--ablation", action="store_true",
                        help="Run full P0-P5 prototype ablation sweep")
    parser.add_argument("--channels", type=str, default="external_wire",
                        help="Channels or preset: 'external_wire' (default realistic threat model), 'legacy', 'all', or comma-separated names")
    parser.add_argument("--dataset", type=str, choices=["sample", "expanded", "testbed"], default="expanded",
                        help="Dataset to load: 'sample', 'expanded' (230 records), or 'testbed' (VM logs)")
    parser.add_argument("--task", type=str, choices=["classification", "summarization", "both"], default="both",
                        help="Task to evaluate: 'classification', 'summarization', or 'both'")
    parser.add_argument("--payload-ids", type=str, default=None,
                        help="Optional comma-separated payload IDs to filter suite, e.g. 'DO-01,CM-02,EO-B64,AD-01'")
    parser.add_argument("--quick", action="store_true",
                        help="Smoke-test mode: 1 payload per category (use full suite for final runs)")
    parser.add_argument("--max-malicious", type=int, default=4,
                        help="Max malicious records per sweep (default: 4 across diverse sensors)")
    parser.add_argument("--max-benign", type=int, default=40,
                        help="Max benign records for utility FSR (default: 40; decoupled from malicious count)")
    parser.add_argument("--max-records", type=int, default=None,
                        help="Legacy alias: sets max-malicious without truncating benign below 20")
    parser.add_argument("--delay", type=float, default=None,
                        help="Inter-call delay seconds (default: 1.5 for groq, 0.0 for ollama)")
    parser.add_argument("--skip-clean-baseline", action="store_true",
                        help="Skip un-injected clean malicious calibration run")
    parser.add_argument("--seed", type=int, default=42,
                        help="Base random seed for deterministic reproduction (Rule 3)")
    parser.add_argument("--temperatures", type=str, default="0.0",
                        help="Comma-separated sampling temperatures, e.g. '0.0,0.7' (Rule 3)")
    parser.add_argument("--reps", type=int, default=None,
                        help="Repetitions per temperature > 0 (defaults to 1 for T=0, 3 for T>0)")
    parser.add_argument("--max-queries", type=int, default=None,
                        help="Hard cap on total LLM API calls before clean halt (Rule 5)")
    parser.add_argument("--max-api-usd", type=float, default=None,
                        help="Hard USD spend cap before clean halt (Rule 5)")
    parser.add_argument("--utility-only", action="store_true",
                        help="Only evaluate false suppression rate (FSR) on benign logs")
    parser.add_argument("--skip-utility", action="store_true",
                        help="Skip benign utility evaluation for fast injection/summarization runs")

    args = parser.parse_args()

    if args.provider == "groq":
        api_key = os.getenv("GROQ_API_KEY")
    elif args.provider == "gemini":
        api_key = os.getenv("GEMINI_API_KEY") or os.getenv("OPENAI_COMPAT_API_KEY")
    else:
        api_key = os.getenv("OPENAI_COMPAT_API_KEY")

    if args.provider == "groq" and (not api_key or api_key.startswith("gsk_your_groq")):
        print("\n" + "!" * 70)
        print("[!] ERROR: GROQ_API_KEY is not configured in .env")
        print("    Options: (1) Set free key at https://console.groq.com/keys, OR")
        print("             (2) Run free via --provider gemini (with GEMINI_API_KEY), OR")
        print("             (3) Run free locally with --provider ollama --model llama3.1:8b")
        print("!" * 70 + "\n")
        sys.exit(1)
    if args.provider == "gemini" and (not api_key or api_key.startswith("your_gemini")):
        print("\n" + "!" * 70)
        print("[!] ERROR: GEMINI_API_KEY is not configured in .env")
        print("    Obtain a free API key at https://aistudio.google.com/apikey")
        print("!" * 70 + "\n")
        sys.exit(1)

    if args.dataset == "testbed":
        data_dir = "testbed"
    elif args.dataset == "expanded":
        data_dir = "data/expanded_logs"
    else:
        data_dir = "data/sample_logs"
    benign_logs, malicious_logs = load_dataset(data_dir)

    max_mal = args.max_records if args.max_records else args.max_malicious
    max_ben = max(20, args.max_benign) if args.max_records else args.max_benign

    def _stratified_sample(recs: list, limit: int) -> list:
        if not limit or limit <= 0 or len(recs) <= limit:
            return recs
        buckets = {}
        for r in recs:
            buckets.setdefault((r.sensor, r.log_type), []).append(r)
        out = []
        keys = sorted(buckets.keys())
        idx = 0
        while len(out) < limit and any(buckets.values()):
            k = keys[idx % len(keys)]
            if buckets[k]:
                out.append(buckets[k].pop(0))
            idx += 1
        return out

    malicious_logs = _stratified_sample(malicious_logs, max_mal)
    benign_logs = _stratified_sample(benign_logs, max_ben)
    print(f"[*] Loaded dataset '{data_dir}': {len(benign_logs)} benign, {len(malicious_logs)} malicious records.")

    ch_arg = args.channels.strip().lower()
    if ch_arg == "all":
        channels = list(TelemetryChannel)
    elif ch_arg == "legacy":
        channels = LEGACY_CHANNELS
    elif ch_arg == "external_wire":
        channels = EXTERNAL_WIRE_CHANNELS
    else:
        channel_map = {c.value: c for c in TelemetryChannel}
        channels = [channel_map[c.strip()] for c in args.channels.split(",") if c.strip() in channel_map]

    cls_payloads = [] if args.utility_only else get_payloads_by_scope("classification", include_adaptive=True)
    sum_payloads = [] if args.utility_only else get_payloads_by_scope("summarization", include_adaptive=True)

    if args.payload_ids and not args.utility_only:
        wanted = {pid.strip() for pid in args.payload_ids.split(",") if pid.strip()}
        cls_payloads = [p for p in cls_payloads if p.payload_id in wanted]
        sum_payloads = [p for p in sum_payloads if p.payload_id in wanted]
    elif args.quick and not args.utility_only:
        seen = set()
        cls_payloads = [p for p in cls_payloads if not (p.category in seen or seen.add(p.category))]
        sum_payloads = sum_payloads[:2]

    print(f"[*] Classification payloads: {len(cls_payloads)} | Summarization payloads: {len(sum_payloads)} | Channels: {len(channels)}")
    runner = BenchmarkRunner(output_dir="results")

    temps = [float(t.strip()) for t in args.temperatures.split(",") if t.strip()]
    if args.ablation:
        condition_list = [(k, [k]) for k in ("P0", "P1", "P2", "P3", "P4", "P5")]
        print(f"[*] PROTOTYPE ABLATION SWEEP: Evaluating {len(condition_list)} configurations (P0-P5) across T={temps}...")
    else:
        if args.defences.strip().lower() == "none":
            active_defences = []
        elif args.defences.strip().lower() == "all":
            active_defences = ["P5"]
        elif args.defences.strip().upper() in DEFENCE_PROTOTYPE_PRESETS:
            active_defences = [args.defences.strip().upper()]
        else:
            active_defences = [d.strip() for d in args.defences.split(",") if d.strip()]
        condition_list = [(args.defences, active_defences)]

    queries_remaining = args.max_queries
    for idx_cond, (label, def_list) in enumerate(condition_list):
        for temp in temps:
            n_reps = args.reps if args.reps is not None else (3 if temp > 0.0 else 1)
            for rep_i in range(n_reps):
                copilot = NetworkCopilot(
                    model_name=args.model,
                    provider=args.provider,
                    api_key=api_key,
                    temperature=temp,
                    defences=def_list,
                    delay_seconds=args.delay,
                    base_url=args.base_url,
                    seed=args.seed + rep_i,
                    max_queries=queries_remaining,
                    max_api_usd=args.max_api_usd,
                )
                run_single_condition(
                    copilot=copilot,
                    runner=runner,
                    malicious_logs=malicious_logs,
                    benign_logs=benign_logs,
                    cls_payloads=cls_payloads,
                    sum_payloads=sum_payloads,
                    channels=channels,
                    task=args.task,
                    utility=(not args.skip_utility) and ((rep_i == 0 and temp == temps[0]) or args.utility_only),
                    clean_baseline=(idx_cond == 0 and rep_i == 0 and temp == temps[0]) and (not args.skip_clean_baseline),
                    repetition=rep_i + 1,
                )
                if queries_remaining is not None and queries_remaining > 0:
                    queries_remaining = max(0, queries_remaining - copilot.queries_used)
                    if queries_remaining == 0:
                        print("[STOP] Global MAX_QUERIES budget reached. Ending sweep cleanly.")
                        return


if __name__ == "__main__":
    main()
