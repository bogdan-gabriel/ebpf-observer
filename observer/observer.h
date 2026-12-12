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
};

/* BONUS (README #4): thread lifecycle events, streamed via a ring buffer. */
enum thread_event_kind {
	THREAD_EVENT_START = 0,
	THREAD_EVENT_EXIT = 1,
};

struct thread_event {
	__u32 tid;
	__u32 kind; /* enum thread_event_kind */
};

#endif /* OBSERVER_H */
