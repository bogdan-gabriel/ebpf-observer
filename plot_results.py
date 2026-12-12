#!/usr/bin/env python3
"""BONUS (analysis and tooling): plots results/*.json for REPORT.md.

Usage:
    nix-shell -p python3Packages.matplotlib --run "python3 plot_results.py"

Reads every results/<workload>-<ipc>-<role>.json produced by run.sh and
produces a handful of PNGs under plots/ answering the REPORT questions
directly: which IPC causes the most syscalls, how shm differs from
sockets, and how cpu-intensive differs from io-intensive.
"""
import glob
import json
import os

import matplotlib.pyplot as plt
import matplotlib.ticker as mticker

RESULTS_DIR = "results"
PLOTS_DIR = "plots"
BUCKET_LABELS = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]

# --- shared look & feel -----------------------------------------------
INK = "#2b2b33"
GRID = "#e3e3e8"
PALETTE = ["#4C6EF5", "#F76707", "#2F9E44", "#E64980", "#AE3EC9"]

plt.rcParams.update({
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "axes.edgecolor": GRID,
    "axes.labelcolor": INK,
    "axes.titlecolor": INK,
    "axes.titlesize": 14,
    "axes.titleweight": "bold",
    "axes.labelsize": 11,
    "axes.linewidth": 0.8,
    "text.color": INK,
    "xtick.color": INK,
    "ytick.color": INK,
    "font.size": 10.5,
    "font.family": "DejaVu Sans",
    "legend.frameon": False,
    "grid.color": GRID,
    "grid.linewidth": 0.8,
    "savefig.facecolor": "white",
})


def _clean_axes(ax, grid_axis="both"):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.grid(axis=grid_axis, zorder=0)
    ax.set_axisbelow(True)
    return ax


def load_samples(path):
    """Returns the periodic per-interval samples (lines with syscall_count),
    skipping event lines (thread_start/exit, alerts, breakdown, block_io).
    """
    samples = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if "syscall_count" in obj:
                samples.append(obj)
    return samples


def label_for(path):
    name = os.path.basename(path).replace(".json", "")
    return name


def plot_syscall_count_bar(all_data):
    """BONUS/Q1: average syscalls/s per workload-ipc combo, side by side."""
    labels, values = [], []
    for path, samples in all_data.items():
        if not samples:
            continue
        avg = sum(s["syscall_count"] for s in samples) / len(samples)
        labels.append(label_for(path))
        values.append(avg)

    order = sorted(range(len(labels)), key=lambda i: -values[i])
    labels = [labels[i] for i in order]
    values = [values[i] for i in order]
    colors = [PALETTE[0] if "io-intensive" in l
              else PALETTE[1] if "cpu-intensive" in l
              else PALETTE[4] for l in labels]

    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.barh(labels, values, color=colors, zorder=3, height=0.62)
    _clean_axes(ax, grid_axis="x")
    ax.invert_yaxis()
    ax.set_xlabel("avg syscalls / second")
    ax.set_title("Average syscall rate per workload / IPC mechanism")
    vmax = max(values) if values else 1
    for bar, v in zip(bars, values):
        ax.text(bar.get_width() + vmax * 0.012, bar.get_y() + bar.get_height() / 2,
                f"{v:,.0f}", va="center", ha="left", fontsize=9.5, color=INK)
    ax.set_xlim(0, vmax * 1.15)
    fig.tight_layout()
    fig.savefig(os.path.join(PLOTS_DIR, "syscall_count_by_workload.png"), dpi=150)
    plt.close(fig)


BUCKET_COLORS = ["#4C6EF5", "#74C0FC", "#FFA94D", "#FF6B6B", "#C92A2A"]


def plot_duration_histogram(all_data, keys, title, filename):
    """Stacked bar of duration-bucket totals for a chosen set of result files."""
    fig, ax = plt.subplots(figsize=(9.5, 6))
    bottom = [0] * len(keys)
    width = 0.55
    x = list(range(len(keys)))

    bucket_totals = [[0] * len(BUCKET_LABELS) for _ in keys]
    for i, key in enumerate(keys):
        samples = all_data.get(key, [])
        for s in samples:
            hist = s.get("syscall_duration_histogram", [0] * len(BUCKET_LABELS))
            for b in range(len(BUCKET_LABELS)):
                bucket_totals[i][b] += hist[b]

    for b, bucket_label in enumerate(BUCKET_LABELS):
        values = [bucket_totals[i][b] for i in range(len(keys))]
        ax.bar(x, values, width, bottom=bottom, label=bucket_label,
               color=BUCKET_COLORS[b], zorder=3,
               edgecolor="white", linewidth=0.6)
        bottom = [bottom[i] + values[i] for i in range(len(keys))]

    _clean_axes(ax, grid_axis="y")
    short_labels = [label_for(k).replace("-consumer", "") for k in keys]
    ax.set_xticks(x)
    ax.set_xticklabels(short_labels, rotation=15, ha="right")
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_ylabel("syscalls (summed over the run)")
    ax.set_title(title)
    ax.legend(title="duration bucket", loc="upper left",
              bbox_to_anchor=(1.01, 1.0), borderaxespad=0)
    fig.tight_layout()
    fig.savefig(os.path.join(PLOTS_DIR, filename), dpi=150, bbox_inches="tight")
    plt.close(fig)


def plot_cpu_vs_offcpu(all_data, keys, title, filename):
    """Line chart of cpu_percent over time, for contrast."""
    fig, ax = plt.subplots(figsize=(9.5, 5.5))
    for i, key in enumerate(keys):
        samples = all_data.get(key, [])
        if not samples:
            continue
        t = list(range(len(samples)))
        cpu_pct = [s.get("cpu_percent", 0) for s in samples]
        short = label_for(key).replace("-consumer", "")
        ax.plot(t, cpu_pct, marker="o", markersize=5.5, linewidth=2.2,
                color=PALETTE[i % len(PALETTE)], label=short, zorder=3)
        ax.fill_between(t, cpu_pct, color=PALETTE[i % len(PALETTE)], alpha=0.08,
                         zorder=2)

    _clean_axes(ax, grid_axis="y")
    ax.set_xlabel("sample #")
    ax.set_ylabel("CPU utilization (%)")
    ax.set_ylim(bottom=0)
    ax.set_title(title)
    ax.legend(loc="center left", bbox_to_anchor=(1.01, 0.5), borderaxespad=0)
    fig.tight_layout()
    fig.savefig(os.path.join(PLOTS_DIR, filename), dpi=150, bbox_inches="tight")
    plt.close(fig)


def plot_stress_scenario():
    """BONUS (new scenario): runnable_delay_ms, io-intensive shm, idle machine
    vs under `stress-ng --cpu 24` saturating all cores. Hardcoded from the
    manual experiment (not a results/*.json file, since stress-ng itself
    isn't part of any workload/run.sh invocation).
    """
    idle = [3, 1, 2, 2, 2, 2]
    stressed = [115, 92, 45, 2, 1]

    fig, ax = plt.subplots(figsize=(9, 5.5))
    ax.plot(range(len(idle)), idle, marker="o", markersize=6, linewidth=2.4,
            color=PALETTE[2], label="idle machine", zorder=3)
    ax.plot(range(len(stressed)), stressed, marker="o", markersize=6,
            linewidth=2.4, color=PALETTE[3], label="under stress-ng --cpu 24\n(load avg 14.46)",
            zorder=3)
    ax.fill_between(range(len(stressed)), stressed, color=PALETTE[3], alpha=0.1, zorder=2)

    _clean_axes(ax, grid_axis="y")
    ax.set_xlabel("sample #")
    ax.set_ylabel("runnable_delay_ms (out of 1000ms)")
    ax.set_title("CPU queueing delay: io-intensive shm, idle vs saturated")
    ax.annotate("~50x spike\nwhen all cores\nare busy", xy=(0, 115),
                xytext=(1.3, 95), fontsize=10, color=INK,
                arrowprops=dict(arrowstyle="->", color=INK, lw=1.2))
    ax.legend(loc="upper right")
    fig.tight_layout()
    fig.savefig(os.path.join(PLOTS_DIR, "stress_ng_runnable_delay.png"),
                dpi=150, bbox_inches="tight")
    plt.close(fig)


def plot_block_io(all_data):
    """BONUS (block I/O latency): duration histogram of block_io events,
    summed across whichever results files happen to contain any (block I/O
    is system-wide, so it shows up under any run.sh invocation that
    coincides with real disk activity).
    """
    totals = [0] * len(BUCKET_LABELS)
    found = False
    for path in all_data:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                hist = obj.get("block_io_latency_histogram_us")
                if hist:
                    found = True
                    for b in range(len(BUCKET_LABELS)):
                        totals[b] += hist[b]
    if not found or sum(totals) == 0:
        return

    fig, ax = plt.subplots(figsize=(8, 5.5))
    ax.bar(BUCKET_LABELS, totals, color=BUCKET_COLORS, zorder=3,
           edgecolor="white", linewidth=0.6, width=0.6)
    _clean_axes(ax, grid_axis="y")
    ax.set_ylabel("block I/O requests (summed)")
    ax.set_title("Block I/O completion latency (device-level)")
    for i, v in enumerate(totals):
        if v:
            ax.text(i, v + max(totals) * 0.02, f"{v:,}", ha="center", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(PLOTS_DIR, "block_io_latency.png"), dpi=150,
                bbox_inches="tight")
    plt.close(fig)


def plot_syscall_breakdown_example():
    """BONUS (per-syscall breakdown): example breakdown from a syscall-heavy
    results file, if one happens to have breakdown events recorded.
    """
    for path in sorted(glob.glob(os.path.join(RESULTS_DIR, "*.json"))):
        totals = {}
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if obj.get("event") == "syscall_breakdown":
                    for name, stat in obj["breakdown"].items():
                        totals[name] = totals.get(name, 0) + stat["count"]
        if totals:
            items = sorted(totals.items(), key=lambda kv: -kv[1])[:8]
            names = [n for n, _ in items][::-1]
            counts = [c for _, c in items][::-1]

            fig, ax = plt.subplots(figsize=(8.5, 5.5))
            ax.barh(names, counts, color=PALETTE[0], zorder=3, height=0.6)
            _clean_axes(ax, grid_axis="x")
            ax.set_xlabel("calls (summed over the run)")
            ax.set_title(f"Per-syscall breakdown: {label_for(path)}")
            for i, v in enumerate(counts):
                ax.text(v + max(counts) * 0.015, i, f"{v:,}", va="center", fontsize=9.5)
            fig.tight_layout()
            fig.savefig(os.path.join(PLOTS_DIR, "syscall_breakdown_example.png"),
                        dpi=150, bbox_inches="tight")
            plt.close(fig)
            return


def main():
    os.makedirs(PLOTS_DIR, exist_ok=True)
    paths = sorted(glob.glob(os.path.join(RESULTS_DIR, "*.json")))
    if not paths:
        print(f"No files found in {RESULTS_DIR}/*.json")
        return

    all_data = {path: load_samples(path) for path in paths}

    plot_syscall_count_bar(all_data)
    plot_stress_scenario()
    plot_block_io(paths)
    plot_syscall_breakdown_example()

    # Q1/Q2: shm vs unix vs net, for whichever workload has data in all three.
    for workload in ("io-intensive", "cpu-intensive", "market-data"):
        keys = [
            os.path.join(RESULTS_DIR, f"{workload}-{ipc}-consumer.json")
            for ipc in ("shm", "unix", "net")
        ]
        keys = [k for k in keys if k in all_data and all_data[k]]
        if len(keys) >= 2:
            plot_duration_histogram(
                all_data, keys,
                f"Syscall duration histogram: {workload} (by IPC)",
                f"duration_hist_{workload}.png",
            )

    # Q3: cpu-intensive vs io-intensive, same IPC, side by side.
    for ipc in ("shm", "unix", "net"):
        keys = [
            os.path.join(RESULTS_DIR, f"cpu-intensive-{ipc}-consumer.json"),
            os.path.join(RESULTS_DIR, f"io-intensive-{ipc}-consumer.json"),
        ]
        keys = [k for k in keys if k in all_data and all_data[k]]
        if len(keys) == 2:
            plot_cpu_vs_offcpu(
                all_data, keys,
                f"CPU utilization over time: cpu-intensive vs io-intensive ({ipc})",
                f"cpu_percent_{ipc}.png",
            )
            plot_duration_histogram(
                all_data, keys,
                f"Syscall duration histogram: cpu-intensive vs io-intensive ({ipc})",
                f"duration_hist_cpu_vs_io_{ipc}.png",
            )

    print(f"Wrote plots to {PLOTS_DIR}/")


if __name__ == "__main__":
    main()
