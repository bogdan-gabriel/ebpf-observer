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
	/* BONUS (README #8): user+kernel page faults for the interval. No
	 * minor/major split: that classification happens deep inside the
	 * fault handler, not in the exception info available at this
	 * tracepoint (README explicitly allows skipping it "where
	 * classification is available" -- here, it isn't).
	 */
	__u64 page_faults;
};

/*
 * BONUS (README #11 block I/O latency). System-wide/device-level, not
 * per-target: completion of a block request often runs in a different task
 * (interrupt/softirq context) than the one that issued it, so per-process
 * attribution isn't reliably available -- README explicitly allows
 * reporting at device level in that case. Kept separate from
 * syscall_stats, which is now per-target (see MAX_TARGETS in
 * observer.bpf.c): this has no target to be keyed by.
 */
struct block_io_stats {
	__u64 block_io_requests;
	__u64 block_io_hist[SYSCALL_HIST_BUCKETS];
};

/* BONUS (README #11): correlates a block_rq_issue with its block_rq_complete.
 * dev_t/sector_t are kept as __u64 (zero-extended) instead of their native
 * (smaller, kernel-specific) widths so the key has no padding bytes --
 * BPF_MAP_TYPE_HASH compares keys byte-for-byte, and uninitialized padding
 * would make otherwise-identical keys fail to match.
 */
struct block_io_key {
	__u64 dev;
	__u64 sector;
};

/*
 * BONUS (README #2 RSS memory): byte counts per mm_struct counter type,
 * read from the kernel's own batched rss_stat tracepoint instead of
 * walking task_struct/mm_struct fields directly (those layouts vary more
 * across kernel versions than this tracepoint's four counters have in
 * years). This is a SNAPSHOT (latest known value per counter), not a
 * cumulative total -- see the non-PERCPU map in observer.bpf.c and the
 * comment there on why PERCPU_ARRAY would be wrong for this.
 */
enum rss_member {
	RSS_FILEPAGES = 0,
	RSS_ANONPAGES = 1,
	RSS_SWAPENTS = 2,
	RSS_SHMEMPAGES = 3,
	RSS_MEMBER_COUNT = 4,
};

struct rss_pages {
	__u64 bytes[RSS_MEMBER_COUNT]; /* already bytes, not page counts */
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
	/*
	 * BONUS (README #12 user-space stack traces): key into the
	 * stack_traces map, or a negative bpf_get_stackid() error (e.g. no
	 * frame-pointer-based unwind info for that address) if capture
	 * failed. EVENT_SLOW_SYSCALL only.
	 */
	long stack_id;
};

#endif /* OBSERVER_H */
