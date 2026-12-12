/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

struct syscall_stats {
	/* Completed syscalls, bucketed by duration. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Negative return values. */
	__u64 errors;
	/* Exits without a recorded entry. */
	__u64 unmatched_exits;
	/* Entry timestamps that could not be stored. */
	__u64 start_failures;
	/* BONUS (README #3): times a target thread was switched off a CPU. */
	__u64 context_switches;
	/* BONUS (README #6): cumulative off-CPU time, ns. */
	__u64 off_cpu_time_ns;
	/* BONUS (README #6): off-CPU spells, bucketed like duration_hist. */
	__u64 off_cpu_hist[SYSCALL_HIST_BUCKETS];
	/* BONUS (README #1): cumulative on-CPU time, ns. */
	__u64 cpu_time_ns;
	/* BONUS (README #7): thread migrations between CPUs. */
	__u64 cpu_migrations;
	/* BONUS: off-CPU time spent actually blocked (sleep/lock/I/O), ns. */
	__u64 off_cpu_blocked_time_ns;
	__u64 off_cpu_blocked_hist[SYSCALL_HIST_BUCKETS];
	/* BONUS: off-CPU time spent runnable but waiting for a CPU, ns. */
	__u64 runnable_delay_ns;
	__u64 runnable_delay_hist[SYSCALL_HIST_BUCKETS];
	/* BONUS: bytes/ops moved by read/write-family syscalls. */
	__u64 read_bytes;
	__u64 write_bytes;
	__u64 read_ops;
	__u64 write_ops;
	__u64 io_errors;
};

/* BONUS: per-interval stats for one syscall number (read, write, futex, ...).
 * Reset to zero every sampling interval (see main.c), so every field here
 * is already a per-interval value, not a cumulative counter.
 */
struct syscall_breakdown_stat {
	__u64 count;
	__u64 total_ns;
	__u64 max_ns;
	__u64 errors;
};

/* BONUS: events streamed via a ring buffer instead of polled counters --
 * thread lifecycle (README #4) and slow-syscall latency alerts.
 */
enum event_kind {
	EVENT_THREAD_START = 0,
	EVENT_THREAD_EXIT = 1,
	EVENT_SLOW_SYSCALL = 2,
};

struct observer_event {
	__u32 kind; /* enum event_kind */
	__u32 tid;
	__u32 syscall_nr;  /* EVENT_SLOW_SYSCALL only */
	__u64 duration_ns; /* EVENT_SLOW_SYSCALL only */
};

#endif /* OBSERVER_H */
