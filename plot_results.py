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

RESULTS_DIR = "results"
PLOTS_DIR = "plots"
BUCKET_LABELS = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]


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

    plt.figure(figsize=(10, 6))
    plt.barh(labels, values, color="#4C72B0")
    plt.xlabel("avg syscalls / second")
    plt.title("Average syscall rate per workload / IPC mechanism")
    plt.tight_layout()
    plt.savefig(os.path.join(PLOTS_DIR, "syscall_count_by_workload.png"), dpi=130)
    plt.close()


def plot_duration_histogram(all_data, keys, title, filename):
    """Stacked bar of duration-bucket totals for a chosen set of result files."""
    plt.figure(figsize=(10, 6))
    bottom = [0] * len(keys)
    width = 0.6
    x = range(len(keys))

    bucket_totals = [[0] * len(BUCKET_LABELS) for _ in keys]
    for i, key in enumerate(keys):
        samples = all_data.get(key, [])
        for s in samples:
            hist = s.get("syscall_duration_histogram", [0] * len(BUCKET_LABELS))
            for b in range(len(BUCKET_LABELS)):
                bucket_totals[i][b] += hist[b]

    colors = ["#4C72B0", "#55A868", "#C44E52", "#8172B2", "#CCB974"]
    for b, bucket_label in enumerate(BUCKET_LABELS):
        values = [bucket_totals[i][b] for i in range(len(keys))]
        plt.bar(x, values, width, bottom=bottom, label=bucket_label,
                color=colors[b])
        bottom = [bottom[i] + values[i] for i in range(len(keys))]

    plt.xticks(list(x), [label_for(k) for k in keys], rotation=20, ha="right")
    plt.ylabel("syscalls (summed over the run)")
    plt.title(title)
    plt.legend(title="duration bucket")
    plt.tight_layout()
    plt.savefig(os.path.join(PLOTS_DIR, filename), dpi=130)
    plt.close()


def plot_cpu_vs_offcpu(all_data, keys, title, filename):
    """Line chart of cpu_percent and off_cpu_time_ms over time, for contrast."""
    plt.figure(figsize=(10, 6))
    for key in keys:
        samples = all_data.get(key, [])
        if not samples:
            continue
        t = list(range(len(samples)))
        cpu_pct = [s.get("cpu_percent", 0) for s in samples]
        plt.plot(t, cpu_pct, marker="o", label=f"{label_for(key)} cpu_percent")

    plt.xlabel("sample #")
    plt.ylabel("cpu_percent")
    plt.title(title)
    plt.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(PLOTS_DIR, filename), dpi=130)
    plt.close()


def main():
    os.makedirs(PLOTS_DIR, exist_ok=True)
    paths = sorted(glob.glob(os.path.join(RESULTS_DIR, "*.json")))
    if not paths:
        print(f"No files found in {RESULTS_DIR}/*.json")
        return

    all_data = {path: load_samples(path) for path in paths}

    plot_syscall_count_bar(all_data)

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
