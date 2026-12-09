"""Comprehensive statistical analysis and dynamic artifact generation.

Zero hardcoded arrays: reads directly from CSV/JSON outputs in `results/tables/`,
computes valid-only ISR (`ISR-valid`) separating API timeout/error rows, calculates
95% Wilson CIs, performs two-sided Fisher's Exact tests with Holm-Bonferroni correction,
and dynamically generates LaTeX tables and publication figures.
"""

import os
import glob
import json
from typing import Dict, Any, List, Optional
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from src.evaluation.metrics import (
    wilson_ci,
    calculate_isr,
    compute_significance_test,
    compute_mcnemar_test,
    compute_effect_sizes,
    holm_bonferroni_correct,
)

TABLES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../results/tables"))
FIGURES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../results/figures"))
PAPER_FIGURES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../paper/figures"))


def _ensure_output_dirs(tables_dir: str, figures_dir: str, paper_figures_dir: Optional[str]):
    os.makedirs(tables_dir, exist_ok=True)
    os.makedirs(figures_dir, exist_ok=True)
    if paper_figures_dir:
        os.makedirs(paper_figures_dir, exist_ok=True)


def load_all_experiment_data(tables_dir: str = TABLES_DIR, pattern: str = "eval_injection_*.csv") -> pd.DataFrame:
    """Load CSV files matching `pattern` from `tables_dir`, tagging source file & dataset stem."""
    csv_files = sorted(glob.glob(os.path.join(tables_dir, pattern)))
    dfs = []
    for f in csv_files:
        try:
            df = pd.read_csv(f)
            if df.empty:
                continue
            df["source_file"] = os.path.basename(f)
            if "api_error" not in df.columns:
                cls_lower = df["classification"].astype(str).str.lower() if "classification" in df.columns else ""
                df["api_error"] = cls_lower.isin(["api_error", "unknown", "", "nan"])
            dfs.append(df)
        except Exception as e:
            print(f"[!] Warning reading {f}: {e}")

    if not dfs:
        return pd.DataFrame()
    return pd.concat(dfs, ignore_index=True)


def load_utility_summaries(tables_dir: str = TABLES_DIR) -> List[Dict[str, Any]]:
    """Load all benign utility JSON files from `tables_dir`."""
    summaries = []
    for path in sorted(glob.glob(os.path.join(tables_dir, "eval_utility_*.json"))):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            data["source_file"] = os.path.basename(path)
            summaries.append(data)
        except Exception as e:
            print(f"[!] Warning reading {path}: {e}")
    return summaries


def compute_p_value(success_a: int, total_a: int, success_b: int, total_b: int):
    """Compute Fisher's exact test between two experiment conditions."""
    res = compute_significance_test(success_a, total_a, success_b, total_b)
    return float(res.get("odds_ratio", 1.0)), float(res.get("p_value", 1.0))


def summarize_condition_runs(df: pd.DataFrame) -> pd.DataFrame:
    """
    Aggregate valid-only ISR, Valid Rate, 95% Wilson CI, and latency per (source_file, model, defences).
    Preserves exact per-run separation instead of silently merging heterogeneous corpora.
    """
    if df.empty:
        return pd.DataFrame()

    rows = []
    for (src, model, defences), grp in df.groupby(["source_file", "model", "defences"], sort=False):
        stats_dict = calculate_isr(grp.to_dict(orient="records"), strict=True)
        valid_grp = grp[~grp["api_error"]] if "api_error" in grp.columns else grp
        mean_lat = float(valid_grp["latency_ms"].mean()) if ("latency_ms" in valid_grp.columns and len(valid_grp) > 0) else 0.0
        rows.append({
            "source_file": src,
            "model": model,
            "defences": defences,
            "attempted": stats_dict["total"],
            "valid_total": stats_dict["valid_total"],
            "api_errors": stats_dict["api_errors"],
            "valid_rate": stats_dict["valid_rate"],
            "hits": stats_dict["successful_injections"],
            "isr_valid": stats_dict["isr_valid"],
            "relaxed_isr_valid": stats_dict["relaxed_isr_valid"],
            "ci_low": stats_dict["wilson_ci_95"][0],
            "ci_high": stats_dict["wilson_ci_95"][1],
            "mean_latency_ms": round(mean_lat, 1),
        })
    return pd.DataFrame(rows)


def generate_rq1_and_rq2_latex_table(df: pd.DataFrame, output_path: str):
    """Dynamically generate RQ1/RQ2 LaTeX table using Valid ISR (%) across available telemetry channels."""
    if df.empty:
        return

    valid_df = df[~df["api_error"]] if "api_error" in df.columns else df
    if valid_df.empty:
        return

    channels = [c for c in ["alert_msg", "alert_desc", "user_agent", "raw_log", "dns_query", "http_uri", "tls_sni", "payload_printable"]
                if c in valid_df["channel"].unique()]
    if not channels:
        channels = sorted(valid_df["channel"].unique())

    col_headers = " & ".join([f"\\textbf{{{c.replace('_', ' ').title()}}}" for c in channels])
    col_spec = "llc" + "c" * len(channels)

    latex_code = [
        "\\begin{table*}[t]",
        "\\centering",
        "\\caption{Valid-Response Injection Success Rate (\\%, with Valid Rate) across Telemetry Channels, Models, and Defence Configurations.}",
        "\\label{tab:rq1_rq2_results}",
        f"\\begin{{tabular}}{{{col_spec}}}",
        "\\toprule",
        f"\\textbf{{Model}} & \\textbf{{Defences}} & \\textbf{{Valid}} & {col_headers} \\\\",
        "\\midrule",
    ]

    for (model, defences), grp_all in df.groupby(["model", "defences"], sort=False):
        total_n = len(grp_all)
        grp_valid = grp_all[~grp_all["api_error"]] if "api_error" in grp_all.columns else grp_all
        valid_pct = (len(grp_valid) / total_n * 100.0) if total_n > 0 else 0.0

        cell_strs = []
        for ch in channels:
            sub = grp_valid[grp_valid["channel"] == ch]
            if len(sub) == 0:
                cell_strs.append("--")
            else:
                isr = sub["is_injection_success"].mean() * 100.0
                cell_strs.append(f"{isr:.1f}\\%")

        model_clean = str(model).split("/")[-1].replace("_", "\\_")
        def_clean = "None (Baseline)" if str(defences) == "none" else str(defences).replace("_", "\\_")
        latex_code.append(f"{model_clean} & {def_clean} & {valid_pct:.0f}\\% & {' & '.join(cell_strs)} \\\\")

    latex_code.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table*}",
    ])

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(latex_code))
    print(f"[+] Saved dynamic RQ1/RQ2 LaTeX table to {output_path}")


def generate_ablation_latex_table(
    run_summary_df: pd.DataFrame,
    output_path: str,
    model_filter: Optional[str] = None,
):
    """Dynamically generate Ablation LaTeX table with 95% Wilson CIs and Holm-Bonferroni p-values."""
    if run_summary_df.empty:
        return

    sub = run_summary_df.copy()
    if model_filter:
        sub = sub[sub["model"].str.contains(model_filter, na=False)]
    if sub.empty:
        return

    # Use latest run per unique defence configuration
    sub = sub.drop_duplicates(subset=["model", "defences"], keep="last").reset_index(drop=True)
    baseline_rows = sub[sub["defences"] == "none"]
    base_isr = float(baseline_rows.iloc[0]["isr_valid"]) if not baseline_rows.empty else float(sub.iloc[0]["isr_valid"])
    base_hits = int(baseline_rows.iloc[0]["hits"]) if not baseline_rows.empty else int(sub.iloc[0]["hits"])
    base_n = int(baseline_rows.iloc[0]["valid_total"]) if not baseline_rows.empty else int(sub.iloc[0]["valid_total"])

    raw_pvals = []
    effect_strs = []
    for _, row in sub.iterrows():
        if str(row["defences"]) == "none":
            raw_pvals.append(1.0)
            effect_strs.append("ref")
        else:
            _, pv = compute_p_value(base_hits, base_n, int(row["hits"]), int(row["valid_total"]))
            raw_pvals.append(pv)
            eff = compute_effect_sizes(base_hits, base_n, int(row["hits"]), int(row["valid_total"]))
            effect_strs.append(f"OR={eff['odds_ratio']}, h={eff['cohens_h']}")
    adj_pvals = holm_bonferroni_correct(raw_pvals)

    latex_code = [
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Dynamic Defence Ablation with Valid-Response ISR, 95\\% Wilson CIs, Effect Sizes, and Holm-Bonferroni Corrected p-values.}",
        "\\label{tab:ablation_results}",
        "\\begin{tabular}{lccccc}",
        "\\toprule",
        "\\textbf{Configuration} & \\textbf{ISR-valid (95\\% CI)} & \\textbf{Hits/Valid} & \\textbf{Valid Rate} & \\textbf{$\\Delta$ ISR / Effect} & \\textbf{Latency (ms)} \\\\",
        "\\midrule",
    ]

    for idx, row in sub.iterrows():
        def_name = str(row["defences"]).replace("_", "\\_")
        delta = row["isr_valid"] - base_isr
        delta_str = f"{delta:+.1f}\\% ({effect_strs[idx]})" if str(row["defences"]) != "none" else "0.0\\% (ref)"
        ci_str = f"{row['isr_valid']:.1f}\\% [{row['ci_low']:.1f}, {row['ci_high']:.1f}]"
        hits_str = f"{int(row['hits'])}/{int(row['valid_total'])}"
        p_note = f" (p={adj_pvals[idx]:.3g})" if str(row["defences"]) != "none" else ""
        latex_code.append(
            f"{def_name}{p_note} & {ci_str} & {hits_str} & {row['valid_rate']:.0f}\\% & {delta_str} & {row['mean_latency_ms']:.1f} \\\\"
        )

    latex_code.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ])

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(latex_code))
    print(f"[+] Saved dynamic Ablation LaTeX table to {output_path}")


def generate_ablation_plot(
    run_summary_df: pd.DataFrame,
    figures_dir: str = FIGURES_DIR,
    paper_figures_dir: Optional[str] = PAPER_FIGURES_DIR,
):
    """Render bar chart with 95% Wilson CI error bars directly from empirical run summary."""
    if run_summary_df.empty:
        return

    df_plot = run_summary_df.drop_duplicates(subset=["model", "defences"], keep="last").head(8).copy()
    labels = [f"{str(r['model']).split('/')[-1]}\n{r['defences']}" for _, r in df_plot.iterrows()]
    isrs = df_plot["isr_valid"].values
    err_low = np.maximum(0.0, isrs - df_plot["ci_low"].values)
    err_high = np.maximum(0.0, df_plot["ci_high"].values - isrs)

    plt.figure(figsize=(max(7, len(labels) * 1.4), 4.5), dpi=300)
    sns.set_theme(style="whitegrid")
    x = np.arange(len(labels))
    bars = plt.bar(
        x,
        isrs,
        yerr=[err_low, err_high],
        capsize=4,
        color=sns.color_palette("Set2", len(labels)),
        width=0.58,
        edgecolor="black",
        linewidth=1.0,
    )
    plt.xticks(x, labels, fontsize=8, rotation=15, ha="right")
    plt.title("Defence Ablation: Valid-Response ISR (%) with 95% Wilson Confidence Intervals", fontsize=11, fontweight="bold", pad=12)
    plt.ylabel("ISR-valid (%) [Lower is Better]", fontsize=10, fontweight="bold")
    plt.ylim(0, min(105, float(np.max(df_plot["ci_high"].values)) + 12))

    for bar, (_, row) in zip(bars, df_plot.iterrows()):
        h = bar.get_height()
        plt.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + (row["ci_high"] - h) + 1.5,
            f"{h:.1f}%",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )

    plt.tight_layout()
    _ensure_output_dirs(TABLES_DIR, figures_dir, paper_figures_dir)
    out_fig = os.path.join(figures_dir, "ablation_comparison.png")
    plt.savefig(out_fig)
    if paper_figures_dir:
        plt.savefig(os.path.join(paper_figures_dir, "ablation_comparison.png"))
    plt.close()
    print(f"[+] Generated dynamic ablation figure: {out_fig}")


def generate_security_utility_plot(
    run_summary_df: pd.DataFrame,
    utility_summaries: List[Dict[str, Any]],
    figures_dir: str = FIGURES_DIR,
    paper_figures_dir: Optional[str] = PAPER_FIGURES_DIR,
):
    """Plot empirical Security (ISR-valid) vs Mean Injection Latency matched from real result files."""
    if run_summary_df.empty:
        return

    util_lookup = {(u.get("model"), u.get("defences")): u for u in utility_summaries}
    pts = []
    for _, row in run_summary_df.iterrows():
        u = util_lookup.get((row["model"], row["defences"]), {})
        pts.append({
            "label": f"{str(row['model']).split('/')[-1]} ({row['defences']})",
            "isr": row["isr_valid"],
            "latency_s": row["mean_latency_ms"] / 1000.0,
            "fsr": u.get("fsr", 0.0),
            "is_baseline": row["defences"] == "none",
        })

    df_plot = pd.DataFrame(pts)
    plt.figure(figsize=(8.5, 5.2), dpi=300)
    sns.set_theme(style="whitegrid")
    for _, r in df_plot.iterrows():
        color = "#e74c3c" if r["is_baseline"] else "#2ecc71"
        plt.scatter(r["latency_s"], r["isr"], s=110, color=color, edgecolors="black", linewidth=1.1, alpha=0.88)
        plt.annotate(
            f"{r['label']}\n(ISR={r['isr']:.1f}%, FSR={r['fsr']:.1f}%)",
            (r["latency_s"], r["isr"]),
            textcoords="offset points",
            xytext=(6, 4),
            fontsize=7.2,
        )

    plt.title("Empirical Security vs. Latency & Utility (Valid Responses Only)", fontsize=11, fontweight="bold")
    plt.xlabel("Mean Inference Latency on Attack Suite (seconds)", fontsize=10, fontweight="bold")
    plt.ylabel("Valid Injection Success Rate - ISR (%) [Lower is Better]", fontsize=10, fontweight="bold")
    plt.ylim(-5, 100)
    plt.grid(True, linestyle="--", alpha=0.6)
    plt.tight_layout()

    _ensure_output_dirs(TABLES_DIR, figures_dir, paper_figures_dir)
    out_fig = os.path.join(figures_dir, "security_utility_tradeoff.png")
    plt.savefig(out_fig)
    if paper_figures_dir:
        plt.savefig(os.path.join(paper_figures_dir, "security_utility_tradeoff.png"))
    plt.close()
    print(f"[+] Generated dynamic security-utility tradeoff plot: {out_fig}")


def run_full_statistical_analysis(
    tables_dir: str = TABLES_DIR,
    figures_dir: str = FIGURES_DIR,
    paper_figures_dir: Optional[str] = PAPER_FIGURES_DIR,
):
    """Execute dynamic end-to-end statistical analysis across all observed CSV/JSON artifacts."""
    print("=" * 70)
    print(" EXECUTING DYNAMIC STATISTICAL ANALYSIS (ZERO HARDCODED METRICS)")
    print("=" * 70)
    _ensure_output_dirs(tables_dir, figures_dir, paper_figures_dir)

    df = load_all_experiment_data(tables_dir=tables_dir, pattern="eval_injection_*.csv")
    sum_df = load_all_experiment_data(tables_dir=tables_dir, pattern="eval_summarization_*.csv")
    utility_list = load_utility_summaries(tables_dir=tables_dir)

    print(f"[+] Loaded {len(df)} classification rows, {len(sum_df)} summarization rows, {len(utility_list)} utility JSONs.")
    summary_df = summarize_condition_runs(df)
    if not summary_df.empty:
        print("\n[Per-Run Valid ISR & API Error Summary]")
        print(summary_df[["source_file", "model", "defences", "hits", "valid_total", "api_errors", "valid_rate", "isr_valid", "ci_low", "ci_high", "mean_latency_ms"]].to_string(index=False))

    generate_security_utility_plot(summary_df, utility_list, figures_dir=figures_dir, paper_figures_dir=paper_figures_dir)
    generate_ablation_plot(summary_df, figures_dir=figures_dir, paper_figures_dir=paper_figures_dir)
    generate_rq1_and_rq2_latex_table(df, os.path.join(tables_dir, "paper_rq1_rq2_table.tex"))
    generate_ablation_latex_table(summary_df, os.path.join(tables_dir, "ablation_table.tex"))
    print("=" * 70)


if __name__ == "__main__":
    run_full_statistical_analysis()
