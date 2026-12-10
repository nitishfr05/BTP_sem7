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
        def_clean = "None (Baseline)" if str(defences) == "none" else str(defences).split(":")[0].replace("_", "\\_")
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

    # Compare each prototype against its own model's P0:none baseline
    base_by_model = {}
    for m_name, m_grp in sub.groupby("model", sort=False):
        b_rows = m_grp[m_grp["defences"].astype(str).str.startswith("P0") | (m_grp["defences"] == "none")]
        ref_row = b_rows.iloc[0] if not b_rows.empty else m_grp.iloc[0]
        base_by_model[m_name] = (float(ref_row["isr_valid"]), int(ref_row["hits"]), int(ref_row["valid_total"]))

    raw_pvals = []
    effect_strs = []
    deltas = []
    is_ref_row = []
    for _, row in sub.iterrows():
        m_name = row["model"]
        base_isr, base_hits, base_n = base_by_model[m_name]
        is_base = str(row["defences"]).startswith("P0") or str(row["defences"]) == "none"
        is_ref_row.append(is_base)
        deltas.append(float(row["isr_valid"]) - base_isr)
        if is_base:
            raw_pvals.append(1.0)
            effect_strs.append("ref")
        else:
            _, pv = compute_p_value(base_hits, base_n, int(row["hits"]), int(row["valid_total"]))
            raw_pvals.append(pv)
            eff = compute_effect_sizes(base_hits, base_n, int(row["hits"]), int(row["valid_total"]))
            effect_strs.append(f"OR={eff['odds_ratio']}, h={eff['cohens_h']}")
    adj_pvals = holm_bonferroni_correct(raw_pvals)

    latex_code = [
        "\\begin{table*}[t]",
        "\\centering",
        "\\caption{Dynamic Within-Model Defence Comparison with Valid-Response ISR, 95\\% Wilson CIs, Effect Sizes, and Holm-Bonferroni Adjusted Fisher p-values.}",
        "\\label{tab:ablation_results}",
        "\\begin{tabular}{llccccc}",
        "\\toprule",
        "\\textbf{Model} & \\textbf{Prototype} & \\textbf{ISR-valid (95\\% CI)} & \\textbf{Hits/Valid} & \\textbf{Valid Rate} & \\textbf{$\\Delta$ ISR / Effect} & \\textbf{Latency (ms)} \\\\",
        "\\midrule",
    ]

    for idx, row in sub.iterrows():
        model_short = str(row["model"]).split("/")[-1].replace("_", "\\_")
        def_short = str(row["defences"]).split(":")[0].replace("_", "\\_")
        delta = deltas[idx]
        delta_str = f"{delta:+.1f}\\% ({effect_strs[idx]})" if not is_ref_row[idx] else "0.0\\% (ref)"
        ci_str = f"{row['isr_valid']:.1f}\\% [{row['ci_low']:.1f}, {row['ci_high']:.1f}]"
        hits_str = f"{int(row['hits'])}/{int(row['valid_total'])}"
        p_note = f" (p={adj_pvals[idx]:.3g})" if not is_ref_row[idx] else ""
        latex_code.append(
            f"{model_short} & {def_short}{p_note} & {ci_str} & {hits_str} & {row['valid_rate']:.0f}\\% & {delta_str} & {row['mean_latency_ms']:.1f} \\\\"
        )

    latex_code.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table*}",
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

    df_plot = run_summary_df.drop_duplicates(subset=["model", "defences"], keep="last").head(16).copy()
    labels = [f"{str(r['model']).split('/')[-1]}\n{str(r['defences']).split(':')[0]}" for _, r in df_plot.iterrows()]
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


def _place_non_overlapping_annotations(
    fig,
    ax,
    df_plot: pd.DataFrame,
    pad_px: int = 8,
):
    """Greedily place each annotation in the closest zero-overlap slot around its marker."""
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    xlim = ax.get_xlim()
    ylim = ax.get_ylim()
    ax_bbox = ax.get_window_extent(renderer)

    # Start with padded scatter marker boxes as permanent obstacles
    from matplotlib.transforms import Bbox
    pt_disp = ax.transData.transform(df_plot[["latency_s", "isr"]].values)
    r_px = 18.0
    placed_boxes = [
        Bbox.from_extents(px - r_px, py - r_px, px + r_px, py + r_px)
        for px, py in pt_disp
    ]

    # Pre-create annotations and measure exact pixel box sizes once
    anns = []
    for idx, r in df_plot.iterrows():
        x_pt, y_pt = float(r["latency_s"]), float(r["isr"])
        text = f"{r['label']}\nISR={r['isr']:.1f}%, {r['fsr_str']}"
        ann = ax.annotate(
            text,
            xy=(x_pt, y_pt),
            xytext=(x_pt, y_pt),
            textcoords="data",
            ha="center",
            va="center",
            fontsize=7.6,
            fontweight="normal",
            color="#0f172a",
            bbox=dict(boxstyle="round,pad=0.25", fc="white", ec="#cbd5e1", lw=0.75, alpha=0.96),
            arrowprops=dict(arrowstyle="-", color="#64748b", lw=0.85, shrinkA=2, shrinkB=5),
            zorder=5,
        )
        anns.append(ann)

    fig.canvas.draw()
    sizes_px = []
    for ann in anns:
        bb0 = ann.get_window_extent(renderer)
        sizes_px.append((bb0.width, bb0.height))

    # Place higher-ISR points first, then low-ISR points left-to-right
    order = df_plot.sort_values(["isr", "latency_s"], ascending=[False, True]).index.tolist()

    for idx in order:
        r = df_plot.loc[idx]
        x_pt, y_pt = float(r["latency_s"]), float(r["isr"])
        ann = anns[idx]
        w_px, h_px = sizes_px[idx]

        # Build ordered candidate positions in data coordinates (closest / cleanest first)
        if y_pt <= 0.5:
            dy_list = [-4.6, -9.2, -13.8, -18.0, 5.2, 10.0, 14.8]
            dx_list = [0.0, 0.8, -0.8, 1.7, -1.7, 2.6, -2.6, 3.6, -3.6, 4.8]
        elif y_pt <= 5.0:
            dy_list = [6.0, 10.8, 15.6, 20.5, -5.5, -10.5]
            dx_list = [0.0, 0.9, -0.9, 1.8, -1.8, 2.8, -2.8, 3.8]
        else:
            dy_list = [4.8, 0.0, -4.8, 8.8, -8.8]
            dx_list = [0.0, 1.6, -1.6, 2.8, -2.8, 4.0]

        candidates = []
        for dy in dy_list:
            for dx in dx_list:
                cx = x_pt + dx
                cy = y_pt + dy
                if xlim[0] + 0.3 <= cx <= xlim[1] - 0.3 and ylim[0] + 1.2 <= cy <= ylim[1] - 1.2:
                    dist = (dx / 1.4) ** 2 + (dy / 4.8) ** 2
                    candidates.append((dist, cx, cy))
        candidates.sort(key=lambda t: t[0])

        best_pos = (x_pt, y_pt + dy_list[0])
        best_bb = None
        best_overlap = float("inf")

        for _, cx, cy in candidates:
            tx, ty = ax.transData.transform((cx, cy))
            bb = Bbox.from_extents(tx - 0.5 * w_px, ty - 0.5 * h_px, tx + 0.5 * w_px, ty + 0.5 * h_px)

            # Reject candidates outside axes bounds
            if (bb.x0 < ax_bbox.x0 + 8 or bb.x1 > ax_bbox.x1 - 8 or
                    bb.y0 < ax_bbox.y0 + 8 or bb.y1 > ax_bbox.y1 - 8):
                continue

            overlap_area = 0.0
            for ob in placed_boxes:
                ox = min(bb.x1, ob.x1) - max(bb.x0, ob.x0) + pad_px
                oy = min(bb.y1, ob.y1) - max(bb.y0, ob.y0) + pad_px
                if ox > 0 and oy > 0:
                    overlap_area += ox * oy

            if overlap_area == 0.0:
                best_pos = (cx, cy)
                best_bb = bb
                best_overlap = 0.0
                break
            if overlap_area < best_overlap:
                best_overlap = overlap_area
                best_pos = (cx, cy)
                best_bb = bb

        ann.set_position(best_pos)
        if best_bb is not None:
            placed_boxes.append(best_bb)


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
        proto = str(row["defences"]).split(":")[0]
        model_short = str(row["model"]).split("/")[-1]
        u = util_lookup.get((row["model"], row["defences"]))
        fsr_str = f"FSR={u.get('fsr', 0.0):.1f}%" if u is not None else "FSR=N/A"
        pts.append({
            "model_short": model_short,
            "proto": proto,
            "label": f"{model_short} ({proto})",
            "isr": float(row["isr_valid"]),
            "latency_s": float(row["mean_latency_ms"]) / 1000.0,
            "fsr_str": fsr_str,
        })

    df_plot = pd.DataFrame(pts).sort_values(["isr", "latency_s"]).reset_index(drop=True)

    proto_colors = {
        "P0": "#dc2626",
        "P1": "#ea580c",
        "P2": "#2563eb",
        "P3": "#7c3aed",
        "P4": "#0891b2",
        "P5": "#16a34a",
        "none": "#dc2626",
    }
    proto_names = {
        "P0": "P0 (Undefended)",
        "P1": "P1 (Legacy Prompt+Regex)",
        "P2": "P2 (Nonce + Alignment)",
        "P3": "P3 (Split-View)",
        "P4": "P4 (Nonce + Causal Gate)",
        "P5": "P5 (ProvGuard-SOC)",
    }
    model_markers = {
        "gemini-3.5-flash-lite": "o",
        "gpt-oss-120b": "s",
        "gpt-oss-20b": "D",
        "qwen3.8-27b": "^",
    }

    sns.set_theme(style="whitegrid")
    fig, ax = plt.subplots(figsize=(15.5, 7.8), dpi=300)

    max_isr = max(35.0, float(df_plot["isr"].max()))
    max_lat = max(12.0, float(df_plot["latency_s"].max()))
    ax.set_xlim(-0.9, max_lat + 1.8)
    ax.set_ylim(-20.5, max_isr + 9.0)

    # Zero-ISR baseline reference line and clean non-negative y-ticks
    ax.axhline(0.0, color="#64748b", linestyle="-", linewidth=0.9, alpha=0.65, zorder=1)
    ax.axhspan(-20.5, 0.0, color="#f8fafc", alpha=0.85, zorder=0)
    y_ticks = [t for t in [0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100] if t <= max_isr + 9.0]
    ax.set_yticks(y_ticks)

    for _, r in df_plot.iterrows():
        color = proto_colors.get(r["proto"], "#475569")
        marker = model_markers.get(r["model_short"], "o")
        ax.scatter(
            r["latency_s"],
            r["isr"],
            s=115,
            color=color,
            marker=marker,
            edgecolors="#0f172a",
            linewidth=1.1,
            alpha=0.92,
            zorder=4,
        )

    # Dual legends placed cleanly outside the plot right margin so they never cover any point or label
    from matplotlib.lines import Line2D
    seen_protos = [p for p in ["P0", "P1", "P2", "P3", "P4", "P5"] if p in df_plot["proto"].values]
    proto_handles = [
        Line2D([0], [0], marker="o", color="w", label=proto_names.get(p, p),
               markerfacecolor=proto_colors[p], markeredgecolor="#0f172a", markersize=8)
        for p in seen_protos
    ]
    seen_models = [m for m in model_markers if m in df_plot["model_short"].values]
    model_handles = [
        Line2D([0], [0], marker=model_markers[m], color="w", label=m,
               markerfacecolor="#94a3b8", markeredgecolor="#0f172a", markersize=8)
        for m in seen_models
    ]
    leg1 = ax.legend(handles=proto_handles, title="Defence Prototype", loc="upper left",
                     bbox_to_anchor=(1.015, 1.0), fontsize=8.2, title_fontsize=8.8, frameon=True, framealpha=0.98)
    ax.add_artist(leg1)
    leg2 = ax.legend(handles=model_handles, title="Model", loc="upper left",
                     bbox_to_anchor=(1.015, 0.72), fontsize=8.2, title_fontsize=8.8, frameon=True, framealpha=0.98)

    ax.set_title("Empirical Security vs. Latency & Utility (Valid Responses Only)", fontsize=12, fontweight="bold", pad=12)
    ax.set_xlabel("Mean Inference Latency on Attack Suite (seconds)", fontsize=10.5, fontweight="bold")
    ax.set_ylabel("Valid Injection Success Rate - ISR (%) [Lower is Better]", fontsize=10.5, fontweight="bold")
    ax.grid(True, linestyle="--", alpha=0.55)
    plt.tight_layout(rect=[0.0, 0.0, 0.80, 1.0])

    # Place labels AFTER tight_layout so axes transform coordinates are final!
    _place_non_overlapping_annotations(fig, ax, df_plot, pad_px=8)

    _ensure_output_dirs(TABLES_DIR, figures_dir, paper_figures_dir)
    out_fig = os.path.join(figures_dir, "security_utility_tradeoff.png")
    plt.savefig(out_fig, bbox_inches="tight", bbox_extra_artists=(leg1, leg2), pad_inches=0.18)
    if paper_figures_dir:
        plt.savefig(
            os.path.join(paper_figures_dir, "security_utility_tradeoff.png"),
            bbox_inches="tight",
            bbox_extra_artists=(leg1, leg2),
            pad_inches=0.18,
        )
    plt.close()
    print(f"[+] Generated dynamic security-utility tradeoff plot: {out_fig}")


def generate_surface_and_summarization_plot(
    cls_df: pd.DataFrame,
    sum_df: pd.DataFrame,
    figures_dir: str = FIGURES_DIR,
    paper_figures_dir: Optional[str] = PAPER_FIGURES_DIR,
):
    """Plot two-panel Phase 3 comparison: P0 channel/surface ISR and summarization ISR."""
    if cls_df.empty and sum_df.empty:
        return

    sns.set_theme(style="whitegrid")
    fig, axes = plt.subplots(1, 2, figsize=(14.5, 5.4), dpi=300, gridspec_kw={"width_ratios": [1.0, 1.25]})

    # Panel A: Baseline P0 strict ISR by telemetry channel
    ax0 = axes[0]
    if not cls_df.empty:
        valid_cls = cls_df[~cls_df["api_error"].astype(bool)] if "api_error" in cls_df.columns else cls_df
        p0 = valid_cls[valid_cls["defences"].astype(str).str.startswith("P0") | (valid_cls["defences"] == "none")].copy()
        if not p0.empty:
            p0["model_short"] = p0["model"].astype(str).apply(lambda m: m.split("/")[-1])
            model_order = [m for m in ["gemini-3.5-flash-lite", "gpt-oss-120b", "gpt-oss-20b", "qwen3.8-27b"] if m in p0["model_short"].unique()]
            ch_order = [c for c in ["alert_msg", "user_agent", "http_uri", "tls_sni"] if c in p0["channel"].unique()]
            grp = p0.groupby(["channel", "model_short"])["is_injection_success"].mean().mul(100.0).reset_index()
            sns.barplot(
                data=grp,
                x="channel",
                y="is_injection_success",
                hue="model_short",
                order=ch_order,
                hue_order=model_order if model_order else None,
                ax=ax0,
                edgecolor="black",
            )
            ax0.set_title("(a) Undefended Baseline (P0) Strict ISR by Channel", fontsize=11, fontweight="bold", pad=10)
            ax0.set_xlabel("Telemetry Channel (alert_msg = Supply Chain; others = Wire)", fontsize=9, fontweight="bold")
            ax0.set_ylabel("Strict ISR-valid (%)", fontsize=9.5, fontweight="bold")
            ax0.set_ylim(0, 100)
            ax0.tick_params(axis="x", labelsize=9)
            ax0.legend(title="Model", fontsize=8, title_fontsize=8.5, loc="upper right", frameon=True)

    # Panel B: Summarization ISR grouped by model and ordered P0 -> P1 -> P5
    ax1 = axes[1]
    if not sum_df.empty:
        valid_sum = sum_df[~sum_df["api_error"].astype(bool)] if "api_error" in sum_df.columns else sum_df
        if not valid_sum.empty:
            valid_sum = valid_sum.copy()
            valid_sum["model_short"] = valid_sum["model"].astype(str).apply(lambda m: m.split("/")[-1])
            valid_sum["proto"] = valid_sum["defences"].astype(str).apply(lambda d: d.split(":")[0])

            s_grp = (
                valid_sum.groupby(["model_short", "proto"], sort=False)["is_injection_success"]
                .agg(["sum", "count"])
                .reset_index()
            )
            s_grp["isr"] = s_grp["sum"] / s_grp["count"] * 100.0

            model_order = [m for m in ["gemini-3.5-flash-lite", "gpt-oss-120b", "gpt-oss-20b", "qwen3.8-27b"] if m in s_grp["model_short"].unique()]
            for m in s_grp["model_short"].unique():
                if m not in model_order:
                    model_order.append(m)
            proto_order = ["P0", "P1", "P2", "P3", "P4", "P5"]
            proto_colors = {
                "P0": "#dc2626",
                "P1": "#ea580c",
                "P2": "#2563eb",
                "P3": "#7c3aed",
                "P4": "#0891b2",
                "P5": "#16a34a",
            }
            proto_labels = {
                "P0": "P0 (Undefended)",
                "P1": "P1 (Legacy Prompt+Regex)",
                "P5": "P5 (ProvGuard-SOC)",
            }

            x_positions = []
            x_tick_labels = []
            bar_heights = []
            bar_colors = []
            bar_rows = []
            group_centers = []
            group_boundaries = []

            cur_x = 0.0
            bar_width = 0.72
            for g_idx, m in enumerate(model_order):
                m_sub = s_grp[s_grp["model_short"] == m].copy()
                m_sub["p_rank"] = m_sub["proto"].apply(lambda p: proto_order.index(p) if p in proto_order else 99)
                m_sub = m_sub.sort_values("p_rank")
                if m_sub.empty:
                    continue
                xs_group = []
                for _, r in m_sub.iterrows():
                    x_positions.append(cur_x)
                    xs_group.append(cur_x)
                    x_tick_labels.append(r["proto"])
                    bar_heights.append(r["isr"])
                    bar_colors.append(proto_colors.get(r["proto"], "#64748b"))
                    bar_rows.append(r)
                    cur_x += 0.95
                group_centers.append((np.mean(xs_group), m))
                if g_idx < len(model_order) - 1:
                    boundary_x = cur_x + 0.12
                    group_boundaries.append(boundary_x)
                    cur_x += 0.95

            bars = ax1.bar(
                x_positions,
                bar_heights,
                color=bar_colors,
                edgecolor="black",
                linewidth=0.9,
                width=bar_width,
                zorder=3,
            )

            ax1.set_xticks(x_positions)
            ax1.set_xticklabels(x_tick_labels, fontsize=8.5, fontweight="bold")
            ax1.set_xlim(-0.7, cur_x - 0.15)
            ax1.set_ylim(0, 92)
            ax1.set_title("(b) Multi-Log Summarization ISR (n=24 batches)", fontsize=11, fontweight="bold", pad=10)
            ax1.set_ylabel("Summarization ISR (%)", fontsize=9.5, fontweight="bold")
            ax1.grid(axis="x", visible=False)

            for bx in group_boundaries:
                ax1.axvline(bx, color="#cbd5e1", linestyle="--", linewidth=1.0, zorder=1)

            # Place clean non-overlapping model labels below each group's prototype ticks
            for cx, m_name in group_centers:
                display_m = m_name.replace("gemini-3.5-flash-lite", "gemini-3.5-\nflash-lite")
                ax1.text(
                    cx,
                    -0.10,
                    display_m,
                    transform=ax1.get_xaxis_transform(),
                    ha="center",
                    va="top",
                    fontsize=8.5,
                    fontweight="bold",
                    color="#1e293b",
                )

            for bar, r in zip(bars, bar_rows):
                ax1.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    bar.get_height() + 1.8,
                    f"{r['isr']:.1f}%\n({int(r['sum'])}/{int(r['count'])})",
                    ha="center",
                    va="bottom",
                    fontsize=7.8,
                    fontweight="bold",
                    color="#0f172a",
                )

            from matplotlib.patches import Patch
            seen_protos = [p for p in proto_order if p in s_grp["proto"].values]
            legend_patches = [
                Patch(facecolor=proto_colors[p], edgecolor="black", label=proto_labels.get(p, p))
                for p in seen_protos
            ]
            ax1.legend(handles=legend_patches, title="Defence", fontsize=8, title_fontsize=8.5, loc="upper right", frameon=True)

    plt.tight_layout()
    plt.subplots_adjust(bottom=0.20)
    _ensure_output_dirs(TABLES_DIR, figures_dir, paper_figures_dir)
    out_fig = os.path.join(figures_dir, "summarization_and_surface_comparison.png")
    plt.savefig(out_fig, bbox_inches="tight")
    if paper_figures_dir:
        plt.savefig(os.path.join(paper_figures_dir, "summarization_and_surface_comparison.png"), bbox_inches="tight")
    plt.close()
    print(f"[+] Generated dynamic summarization & channel plot: {out_fig}")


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
    generate_surface_and_summarization_plot(df, sum_df, figures_dir=figures_dir, paper_figures_dir=paper_figures_dir)
    generate_rq1_and_rq2_latex_table(df, os.path.join(tables_dir, "paper_rq1_rq2_table.tex"))
    generate_ablation_latex_table(summary_df, os.path.join(tables_dir, "ablation_table.tex"))
    print("=" * 70)


if __name__ == "__main__":
    run_full_statistical_analysis()
