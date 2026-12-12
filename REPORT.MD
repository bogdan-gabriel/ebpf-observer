## PART I: Observer implementation <TODO 1-6>
=============================================

-How it works:

    -per-process syscall tracer on three raw tracepoints: sys_enter, sys_exit, sched_process_exit.
    -BPF_PERCPU_ARRAY holds aggregated stats; BPF_HASH keyed by pid_tgid pairs up entry/exit.
    -sys_enter saves bpf_ktime_get_ns() into syscall_start for target threads; sys_exit looks it up and buckets the duration into one of 5 ranges (<10us, <100us, <1ms, <10ms, >=10ms).
    -sched_process_exit clears leftover entries for threads that died mid-syscall (e.g exit()).
    -PERCPU_ARRAY: plain ++ per CPU, no sync needed; userspace sums all CPUs and reports the delta between samples (counters are cumulative).

-Validation: ~96000 getppid()/s + 48 failing open() + 48 sleep(20ms) gave syscall_count=96096, errors=48, histogram=[96036,12,0,0,48]; every number accounted for.


## PART II: Bonus features
==========================

    -21 of 22 feasible bonus items implemented. Only item 22 skipped, since it needs instrumenting the workloads, which the assignment forbids.

            -1. CPU time/utilization: on-CPU start/stop timestamps from sched_switch give cumulative CPU time for free. cpu_percent=102% on a busy loop.

            -2. Context switches: counted on sched_switch's outgoing side. ~29/s even on an idle CPU-bound thread (scheduler tick).

            -3. CPU migrations: sched_migrate_task filtered on ctx->pid (fires on the balancer's CPU, not the target's). 4 forced taskset moves gave cpu_migrations=1 on exactly those intervals.

            -4. Runnable delay (runnable_delay_ms): sched_wakeup timestamps separate "ready but no CPU" from "blocked". stress-ng --cpu 24 pushed it from ~1-3ms to 45-115ms/1000ms (also item 20's scenario).

            -5. Off-CPU split, blocked vs runnable: prev_state on sched_switch tells them apart. off_cpu_blocked_time_ms + runnable_delay_ms = off_cpu_time_ms exactly.

            -6. Page faults: exceptions/page_fault_user + _kernel, no minor/major split. ~2353/s on a process growing a bytearray.

            -7. RSS memory: kmem/rss_stat, non-percpu ARRAY (absolute value, not a delta). Bug found: field "curr" is a bool not a count, real value is "size", caught because the number never moved.

            -8. I/O bytes/ops: read/write syscalls classified by number at exit; bytes come from the return value already in hand.

            -9. Block I/O latency (device-level): block_rq_issue/complete keyed by (dev,sector), not per-target (completion runs in softirq context, no usable pid). Dominated by <100us.

![Block I/O completion latency, summed](plots/block_io_latency.png)

            -10. Thread lifecycle: sched_process_fork/exit streamed as ring-buffer events instead of polled.

            -11. Per-syscall breakdown: PERCPU_HASH keyed by syscall number, read-then-cleared each interval.

![Per-syscall breakdown, cpu-intensive net consumer](plots/syscall_breakdown_example.png)

            -12. Top-N slowest syscalls: same breakdown data, sorted by max_ns, no extra tracking.

            -13. User-space stack traces: bpf_get_stackid() + BPF_F_USER_STACK on slow-syscall events. No symbolization (needs the binary's symbol table), documented as a limitation.

            -14. Multi-process observation: target_tgid became target_tgids[MAX_TARGETS], per-target stats/rss slots. Bug found: syscall_breakdown (global) was mislabeled under one target's pid, fixed to print "pids":[...].

            -15. Logging levels (-v/-q): JSON output stays clean regardless of verbosity; diagnostics go to a separate stream.

            -16. CLI options (-i/-o/-d): -d removes the need for a manually-timed Ctrl-C in scripted runs.

            -17. Ring buffer for events: BPF_MAP_TYPE_RINGBUF over PERF_EVENT_ARRAY, one shared buffer, no per-CPU copies (backs items 10, 18).

            -18. Latency alerts: syscalls over 10ms stream immediately with name + duration. <0.01% error vs real sleep/wait durations.

            -19. Observer overhead: timed 200000 getppid() calls with/without the observer. ~71ns added per syscall, under 1% for real I/O syscalls, dominant only for a near-free call like getppid.

            -20. New scenario, stress-ng CPU load: see item 4.

            -21. Comparison with strace -c: 5000 getppid() calls: strace -c and our breakdown both report exactly 5000. perf/bpftrace were unavailable in this sandboxed environment.


## PART III: Results and analysis
==================================

-Setup: run.sh <workload> <ipc> consumer, all 3 workloads x all 3 IPCs, observing the consumer. Raw output in results/*.json.

-Results table:

| Workload / IPC | syscalls/s | context_switches/s | off_cpu_time_ms/1000 | cpu_percent |
|---|---|---|---|---|
| market-data (shm/unix/net) | ~0 | ~0 | ~0 | ~0% |
| cpu-intensive shm | ~0 | 5-11 | ~0 | 92-102% |
| cpu-intensive unix | ~0 (burst at exit) | 0-18 | ~0 | 0-100% |
| cpu-intensive net | ~1800 | 10-18 | ~0 | 90-108% |
| io-intensive shm | 3300-4900 | 2200-3300 | ~965-980 | 2-4% |
| io-intensive unix | 3800-5600 | 2500-3800 | ~970-980 | 2-3% |
| io-intensive net | 5600-6300 | 3900-4200 | ~920-980 | 2-3% |

-Graphs (generated by plot_results.py from results/*.json):

Q1:
![Average syscall rate per workload/IPC](plots/syscall_count_by_workload.png)

Q2:
![Duration histogram: market-data by IPC](plots/duration_hist_market-data.png)
![Duration histogram: cpu-intensive by IPC](plots/duration_hist_cpu-intensive.png)
![Duration histogram: io-intensive by IPC](plots/duration_hist_io-intensive.png)

Q3, cpu-intensive vs io-intensive, same IPC:
![CPU% over time: cpu vs io (shm)](plots/cpu_percent_shm.png)
![CPU% over time: cpu vs io (unix)](plots/cpu_percent_unix.png)
![CPU% over time: cpu vs io (net)](plots/cpu_percent_net.png)
![Duration histogram: cpu vs io (shm)](plots/duration_hist_cpu_vs_io_shm.png)
![Duration histogram: cpu vs io (unix)](plots/duration_hist_cpu_vs_io_unix.png)
![Duration histogram: cpu vs io (net)](plots/duration_hist_cpu_vs_io_net.png)

Bonus, runnable delay under load (items 4, 20):
![Runnable delay, idle vs stress-ng](plots/stress_ng_runnable_delay.png)

-Why market-data shows ~0 syscalls: the 100-message run finishes in ~1ms (measured via `time`), faster than the observer can attach (sudo + fork + BPF load, tens of ms): a measurement-window limitation, not a tracing bug.

-Q1, which IPC causes the most syscalls: on io-intensive, net-sock > unix-sock > shm. All three need a syscall per message, but net adds TCP/IP stack overhead, unix has no IP stack, and shm's futex() fires only under contention, cheapest on average.

-Q2, why shm differs from sockets: an uncontended PTHREAD_PROCESS_SHARED mutex is pure userspace; futex() appears only under contention. cpu-intensive shm shows syscall_count~0, io-intensive shm shows thousands/s. Sockets have no such shortcut, every message needs a send/recv pair regardless.

-Q3, why duration histograms differ: cpu-intensive barely registers syscalls (cpu_percent 90-108%, off_cpu~0): real computation, not waiting. io-intensive spends ~97% of each second blocked, with its histogram dominated by the <1ms and <100us buckets, since these I/O syscalls actually wait on the kernel.


## PART IV: Tooling
====================

    -plot_results.py reads every results/*.json, produces the PNGs above under plots/.
    -run with: nix-shell -p python3Packages.matplotlib --run "python3 plot_results.py" (report tooling, not a build dependency, so not in shell.nix).
    -visualizer/index.html: a web dashboard over the same results/*.json (per-workload syscall rate, cpu%, duration histogram, per-syscall breakdown, block I/O). visualizer/gen_data.py regenerates visualizer/data.js after a new run.sh run. Live at https://bogdan-gabriel.github.io/ebpf-observer/


## PART V: Packaging notes
===========================

    -results/ as committed reflects the final run.sh runs from PART III.
    -re-running run.sh overwrites results/<workload>-<ipc>-<role>.json in place; copy results/ aside first, for grading.


## AI Usage Statement
=====================

We used AI for advice and guidance throughout this project. Specifically, we used it to streamline our implementation, our graphs, and the coding style and comments, to help us structure our report, and to study certain ideas and concepts more thoroughly.