#!/usr/bin/env python3
"""Reads results/*.json and writes visualizer/data.js, a static data blob
the web visualizer loads with a plain <script> tag (no server, no fetch()
needed, so index.html works straight off the filesystem)."""
import glob
import json
import os

RESULTS_DIR = os.path.join(os.path.dirname(__file__), "..", "results")
OUT_PATH = os.path.join(os.path.dirname(__file__), "data.js")

BUCKET_LABELS = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]


def label_for(path):
    name = os.path.basename(path).replace(".json", "")
    parts = name.replace("-consumer", "").replace("-producer", "").split("-")
    return " / ".join(parts)


def load(path):
    samples, hist_total, block_io, breakdown = [], [0] * 5, {"requests": 0, "hist": [0] * 5}, {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if "syscall_count" in obj:
                samples.append(obj)
                for i, v in enumerate(obj.get("syscall_duration_histogram", [0] * 5)):
                    hist_total[i] += v
            elif obj.get("event") == "block_io":
                block_io["requests"] += obj.get("block_io_requests", 0)
                for i, v in enumerate(obj.get("block_io_latency_histogram_us", [0] * 5)):
                    block_io["hist"][i] += v
            elif obj.get("event") == "syscall_breakdown":
                for name, stat in obj.get("breakdown", {}).items():
                    b = breakdown.setdefault(name, {"count": 0, "total_ns": 0, "max_ns": 0, "errors": 0})
                    b["count"] += stat.get("count", 0)
                    b["total_ns"] += stat.get("total_ns", 0)
                    b["max_ns"] = max(b["max_ns"], stat.get("max_ns", 0))
                    b["errors"] += stat.get("errors", 0)
    return {
        "label": label_for(path),
        "samples": samples,
        "duration_hist_total": hist_total,
        "block_io": block_io,
        "breakdown": breakdown,
    }


def main():
    files = sorted(glob.glob(os.path.join(RESULTS_DIR, "*.json")))
    data = {os.path.basename(p).replace(".json", ""): load(p) for p in files}
    with open(OUT_PATH, "w") as f:
        f.write("window.BUCKET_LABELS = ")
        json.dump(BUCKET_LABELS, f)
        f.write(";\nwindow.DATA = ")
        json.dump(data, f)
        f.write(";\n")
    print(f"wrote {OUT_PATH} ({len(data)} results files)")


if __name__ == "__main__":
    main()
