#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

/* BONUS: syscalls slower than this trigger a latency alert event. */
#define SLOW_SYSCALL_THRESHOLD_NS (10 * NSEC_PER_MSEC)

/* BONUS (README #12): max frames captured per stack trace. */
#define MAX_STACK_DEPTH 127

/* BONUS (README observer features: observe several processes at once). */
#define MAX_TARGETS 4

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Unused slots are 0; tgid 0 never belongs to a real userspace process, so
 * no masking/count is needed to tell "configured" apart from "empty".
 */
const volatile __u32 target_tgids[MAX_TARGETS];

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

/* One slot per observed target (by index into target_tgids), not per-syscall:
 * all the per-interval counters for one target still live in a single
 * struct syscall_stats, same as the single-target version.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

/*
 * BONUS (README #11 block I/O). Kept OUT of the per-target `stats` map on
 * purpose: block request completion is system-wide (see on_block_rq_complete
 * below), not attributable to any one observed target, so it doesn't have a
 * target index to be keyed by. One shared slot for the whole system.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct block_io_stats);
} block_io_stats_map SEC(".maps");

/* BONUS: off-CPU start time per thread, keyed by pid_tgid. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u64);
} offcpu_start SEC(".maps");

/* BONUS: on-CPU start time per thread, keyed by pid_tgid. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u64);
} oncpu_start SEC(".maps");

/* BONUS: thread_start/thread_exit events, streamed to userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} events SEC(".maps");

/* BONUS: start time of a spell actually blocked (sleep/lock/I/O wait). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u64);
} blocked_start SEC(".maps");

/* BONUS: start time of a spell runnable but waiting for a CPU. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u64);
} runnable_start SEC(".maps");

/*
 * BONUS (README #9 per-syscall breakdown + top-N slowest). PERCPU_HASH keyed
 * by syscall number; userspace reads and then deletes every key each
 * interval (see main.c), so these counters are naturally per-interval, not
 * cumulative like the main `stats` map.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 512);
	__type(key, __u32);
	__type(value, struct syscall_breakdown_stat);
} syscall_breakdown SEC(".maps");

/*
 * BONUS (README #2 RSS). Deliberately a plain ARRAY, not PERCPU_ARRAY: the
 * rss_stat tracepoint reports an *absolute* page count for one counter
 * type, not a delta, each time it fires on whichever CPU the target
 * happens to be running on. Summing per-CPU copies of an absolute value
 * (what PERCPU_ARRAY + our usual read_totals() does for every other map)
 * would double-count: the count written on CPU 3 an hour ago doesn't
 * become stale and drop out just because the thread later migrated to
 * CPU 5. A single shared cell always holds the one true latest value,
 * matching the "snapshot" semantics README asks for.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32);
	__type(value, struct rss_pages);
} rss SEC(".maps");

/* BONUS (README #12 user-space stack traces for slow syscalls). */
struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, 1024);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, MAX_STACK_DEPTH * sizeof(__u64));
} stack_traces SEC(".maps");

/* BONUS (README #11): issue timestamp per in-flight block request. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct block_io_key);
	__type(value, __u64);
} block_io_start SEC(".maps");

/*
 * BONUS (README observer features: observe several processes at once).
 * Returns the matching slot in target_tgids[], or -1 if tgid isn't one of
 * our targets. The loop bound is the compile-time constant MAX_TARGETS,
 * not a runtime value, so the verifier can see it's bounded.
 */
static __always_inline int target_index(__u32 tgid)
{
	int i;

	for (i = 0; i < MAX_TARGETS; i++) {
		if (target_tgids[i] != 0 && target_tgids[i] == tgid)
			return i;
	}
	return -1;
}

static __always_inline bool is_target(__u64 pid_tgid)
{
	return target_index((__u32)(pid_tgid >> 32)) >= 0;
}

/*
 * Rebuilds the pid_tgid of one target's main thread from its tgid, assuming
 * it is single-threaded (true for our three workloads, so TID == TGID).
 * Needed in on_sched_switch(): the incoming ("next") task isn't running
 * yet, so we only get its raw TID from the tracepoint, not a pid_tgid we
 * can look up with directly.
 */
static __always_inline __u64 pid_tgid_from_tgid(__u32 tgid)
{
	return (__u64)tgid << 32 | tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(__u32 idx)
{
	return bpf_map_lookup_elem(&stats, &idx);
}

/* x86_64 syscall numbers for the read/write-family syscalls we classify
 * as I/O below. Hardcoded because workloads only run on this ABI, and
 * linux/unistd.h's __NR_* macros aren't available in the minimal eBPF
 * build environment.
 */
#define NR_READ 0
#define NR_WRITE 1
#define NR_PREAD64 17
#define NR_PWRITE64 18
#define NR_READV 19
#define NR_WRITEV 20
#define NR_SENDTO 44
#define NR_RECVFROM 45
#define NR_SENDMSG 46
#define NR_RECVMSG 47

/* BONUS (README #10 I/O activity): classify a just-completed syscall by
 * number and account its transferred bytes (ctx->ret on success).
 */
static __always_inline void account_io(struct syscall_stats *s, long id,
				       long ret)
{
	bool is_read = id == NR_READ || id == NR_PREAD64 || id == NR_READV ||
		       id == NR_RECVFROM || id == NR_RECVMSG;
	bool is_write = id == NR_WRITE || id == NR_PWRITE64 ||
			id == NR_WRITEV || id == NR_SENDTO || id == NR_SENDMSG;

	if (!is_read && !is_write)
		return;

	if (ret < 0) {
		s->io_errors++;
		return;
	}

	if (is_read) {
		s->read_bytes += ret;
		s->read_ops++;
	} else {
		s->write_bytes += ret;
		s->write_ops++;
	}
}

static __always_inline __u32 duration_bucket(__u64 ns)
{
	/* TODO 1: Map ns to a bucket: <10us, <100us, <1ms, <10ms, >=10ms. */
	if (ns < 10 * NSEC_PER_USEC)
		return 0;
	if (ns < 100 * NSEC_PER_USEC)
		return 1;
	if (ns < NSEC_PER_MSEC)
		return 2;
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;
	return 4;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(void *ctx)
{
	/*
	 * TODO 2: If the current thread belongs to target_tgid, store the
	 * entry timestamp (bpf_ktime_get_ns()) in syscall_start, keyed by
	 * pid_tgid. Increment start_failures if the update fails.
	 */
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 ts;
	struct syscall_stats *s;
	int idx = target_index((__u32)(pid_tgid >> 32));

	(void)ctx;
	if (idx < 0)
		return 0;

	ts = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY)) {
		s = this_cpu_stats(idx);
		if (s)
			s->start_failures++;
	}
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	/*
	 * TODO 3: For target threads:
	 *  - look up the entry timestamp; if missing, increment unmatched_exits
	 *  - compute the duration, delete the entry from syscall_start
	 *  - increment the matching duration_hist bucket
	 *  - increment errors if ctx->ret < 0
	 */
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *s;
	__u64 *start;
	__u64 ns;
	int idx = target_index((__u32)(pid_tgid >> 32));

	if (idx < 0)
		return 0;

	s = this_cpu_stats(idx);
	if (!s)
		return 0;

	start = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	if (!start) {
		s->unmatched_exits++;
		return 0;
	}

	/* Read the duration before deleting: the slot may be reused once gone. */
	ns = bpf_ktime_get_ns() - *start;
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	s->duration_hist[duration_bucket(ns)]++;
	if (ctx->ret < 0)
		s->errors++;
	account_io(s, ctx->id, ctx->ret);

	/* BONUS (README #9): per-syscall-number breakdown for this interval. */
	{
		__u32 nr = (__u32)ctx->id;
		struct syscall_breakdown_stat *bd =
			bpf_map_lookup_elem(&syscall_breakdown, &nr);

		if (bd) {
			bd->count++;
			bd->total_ns += ns;
			if (ns > bd->max_ns)
				bd->max_ns = ns;
			if (ctx->ret < 0)
				bd->errors++;
		} else {
			struct syscall_breakdown_stat init = {
				.count = 1,
				.total_ns = ns,
				.max_ns = ns,
				.errors = ctx->ret < 0 ? 1 : 0,
			};
			bpf_map_update_elem(&syscall_breakdown, &nr, &init,
					    BPF_NOEXIST);
		}
	}

	/* BONUS (README latency alerts): flag individually slow syscalls. */
	if (ns >= SLOW_SYSCALL_THRESHOLD_NS) {
		struct observer_event *ev =
			bpf_ringbuf_reserve(&events, sizeof(*ev), 0);

		if (ev) {
			ev->kind = EVENT_SLOW_SYSCALL;
			ev->tid = (__u32)pid_tgid;
			ev->syscall_nr = (__u32)ctx->id;
			ev->duration_ns = ns;
			/* BONUS (README #12): capture the caller's user stack. */
			ev->stack_id = bpf_get_stackid(ctx, &stack_traces,
						       BPF_F_USER_STACK);
			bpf_ringbuf_submit(ev, 0);
		}
	}
	return 0;
}

SEC("tracepoint/kmem/rss_stat")
int on_rss_stat(struct trace_event_raw_rss_stat *ctx)
{
	struct rss_pages *r;
	__u32 idx;
	/*
	 * Cache ctx->member in a local once: the verifier tracks bounds on
	 * values loaded into registers, not on the memory address they came
	 * from. Checking ctx->member and then indexing with a *fresh* read
	 * of ctx->member (two separate loads of the same field) throws that
	 * bound away and the verifier rejects the array access.
	 */
	int member = ctx->member;
	int target_idx =
		target_index((__u32)(bpf_get_current_pid_tgid() >> 32));

	if (target_idx < 0)
		return 0;
	if (member < 0 || member >= RSS_MEMBER_COUNT)
		return 0;

	idx = (__u32)target_idx;
	r = bpf_map_lookup_elem(&rss, &idx);
	if (r)
		/*
		 * Despite the tracepoint field being named "curr", it is a
		 * boolean ("is mm the current task's mm"), not a count. The
		 * kernel's own TP_fast_assign computes "size" as the page
		 * count already shifted into bytes -- that's the value we
		 * actually want here.
		 */
		r->bytes[member] = ctx->size;
	return 0;
}

/* BONUS (README #8 page faults). Shared by both tracepoints below: no
 * minor/major split is available this early in fault handling (see the
 * comment on syscall_stats.page_faults in observer.h).
 */
static __always_inline void count_page_fault(void)
{
	struct syscall_stats *s;
	int idx = target_index((__u32)(bpf_get_current_pid_tgid() >> 32));

	if (idx < 0)
		return;
	s = this_cpu_stats(idx);
	if (s)
		s->page_faults++;
}

SEC("tracepoint/exceptions/page_fault_user")
int on_page_fault_user(void *ctx)
{
	(void)ctx;
	count_page_fault();
	return 0;
}

SEC("tracepoint/exceptions/page_fault_kernel")
int on_page_fault_kernel(void *ctx)
{
	(void)ctx;
	count_page_fault();
	return 0;
}

SEC("tracepoint/sched/sched_switch")
int on_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	/*
	 * BONUS (README #3 context switches, #6 off-CPU time). This runs in
	 * the outgoing ("prev") task's own context, so
	 * bpf_get_current_pid_tgid() is exactly prev's pid_tgid. The
	 * incoming ("next") task isn't running yet, so we only have its raw
	 * TID (ctx->next_pid). Our three workloads are single-threaded, so
	 * TID == TGID and comparing it straight to a target tgid is
	 * correct; a multi-threaded target would need a TID->TGID map to do
	 * this properly.
	 */
	__u64 prev_pid_tgid = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	struct syscall_stats *s;
	int prev_idx = target_index((__u32)(prev_pid_tgid >> 32));
	int next_idx = target_index((__u32)ctx->next_pid);

	if (prev_idx >= 0) {
		__u64 *on_start;

		s = this_cpu_stats(prev_idx);
		if (s) {
			s->context_switches++;
			bpf_map_update_elem(&offcpu_start, &prev_pid_tgid, &now,
					    BPF_ANY);

			/* BONUS (README #1): close out the on-CPU slice that just ended. */
			on_start = bpf_map_lookup_elem(&oncpu_start,
						       &prev_pid_tgid);
			if (on_start) {
				s->cpu_time_ns += now - *on_start;
				bpf_map_delete_elem(&oncpu_start,
						    &prev_pid_tgid);
			}
		}

		/*
		 * BONUS (README #5 runnable delay, #6 off-CPU split). Classify
		 * the off-CPU spell we're entering: prev_state is TASK_RUNNING
		 * (0) only when this thread was preempted while still
		 * runnable (never blocked, so it's waiting for a CPU right
		 * away); any other value means it actually went to sleep on
		 * something (lock, I/O, timer). Masked to the low byte: some
		 * kernels OR extra debug bits into the upper bits of this
		 * field, and TASK_RUNNING is always 0 regardless.
		 */
		if ((ctx->prev_state & 0xff) == 0)
			bpf_map_update_elem(&runnable_start, &prev_pid_tgid,
					    &now, BPF_ANY);
		else
			bpf_map_update_elem(&blocked_start, &prev_pid_tgid,
					    &now, BPF_ANY);
	}

	if (next_idx >= 0) {
		__u64 next_pid_tgid = pid_tgid_from_tgid((__u32)ctx->next_pid);
		__u64 *start =
			bpf_map_lookup_elem(&offcpu_start, &next_pid_tgid);
		__u64 *run_start;

		if (start) {
			__u64 dur = now - *start;

			s = this_cpu_stats(next_idx);
			if (s) {
				s->off_cpu_time_ns += dur;
				s->off_cpu_hist[duration_bucket(dur)]++;
			}
			bpf_map_delete_elem(&offcpu_start, &next_pid_tgid);
		}

		/* BONUS (README #1): mark the start of this on-CPU slice. */
		bpf_map_update_elem(&oncpu_start, &next_pid_tgid, &now,
				    BPF_ANY);

		/* BONUS (README #5): close out the runnable-delay spell, if any. */
		run_start =
			bpf_map_lookup_elem(&runnable_start, &next_pid_tgid);
		if (run_start) {
			__u64 rdur = now - *run_start;

			s = this_cpu_stats(next_idx);
			if (s) {
				s->runnable_delay_ns += rdur;
				s->runnable_delay_hist[duration_bucket(rdur)]++;
			}
			bpf_map_delete_elem(&runnable_start, &next_pid_tgid);
		}
		/*
		 * Defensive cleanup: if a blocked spell never saw a matching
		 * wakeup event (e.g. we attached mid-sleep), drop it instead
		 * of leaking the map entry. That blocked spell is simply not
		 * counted -- a known approximation, not a crash risk.
		 */
		bpf_map_delete_elem(&blocked_start, &next_pid_tgid);
	}
	return 0;
}

/* BONUS (README #5 runnable delay): a previously-blocked thread just became
 * runnable again; it is now waiting for a CPU, not for whatever it was
 * blocked on.
 */
static __always_inline void handle_wakeup(__u32 pid)
{
	__u64 pid_tgid;
	__u64 *blocked;
	__u64 now;
	struct syscall_stats *s;
	int idx = target_index(pid);

	if (idx < 0)
		return;

	pid_tgid = pid_tgid_from_tgid(pid);
	blocked = bpf_map_lookup_elem(&blocked_start, &pid_tgid);
	if (!blocked)
		return; /* wasn't blocked (e.g. spurious/self wakeup) */

	now = bpf_ktime_get_ns();
	s = this_cpu_stats(idx);
	if (s) {
		__u64 dur = now - *blocked;

		s->off_cpu_blocked_time_ns += dur;
		s->off_cpu_blocked_hist[duration_bucket(dur)]++;
	}
	bpf_map_delete_elem(&blocked_start, &pid_tgid);
	bpf_map_update_elem(&runnable_start, &pid_tgid, &now, BPF_ANY);
}

SEC("tracepoint/sched/sched_wakeup")
int on_sched_wakeup(struct trace_event_raw_sched_wakeup_template *ctx)
{
	handle_wakeup(ctx->pid);
	return 0;
}

SEC("tracepoint/sched/sched_wakeup_new")
int on_sched_wakeup_new(struct trace_event_raw_sched_wakeup_template *ctx)
{
	handle_wakeup(ctx->pid);
	return 0;
}

SEC("tracepoint/sched/sched_migrate_task")
int on_cpu_migrate(struct trace_event_raw_sched_migrate_task *ctx)
{
	/*
	 * BONUS (README #7 CPU migrations). Runs wherever the load balancer
	 * happens to execute, not necessarily on the migrated thread itself,
	 * so we must filter on ctx->pid (the migrated thread's TID) rather
	 * than bpf_get_current_pid_tgid(). Single-threaded assumption as in
	 * on_sched_switch().
	 */
	struct syscall_stats *s;
	int idx = target_index((__u32)ctx->pid);

	if (idx < 0)
		return 0;

	s = this_cpu_stats(idx);
	if (s)
		s->cpu_migrations++;
	return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int on_thread_start(struct trace_event_raw_sched_process_fork *ctx)
{
	/*
	 * BONUS (README #4 thread lifecycle). Fires in the forking ("parent")
	 * thread's context, so bpf_get_current_pid_tgid() tells us whether
	 * the new child belongs to our target process.
	 */
	struct observer_event *ev;

	if (!is_target(bpf_get_current_pid_tgid()))
		return 0;

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return 0;
	ev->tid = ctx->child_pid;
	ev->kind = EVENT_THREAD_START;
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct observer_event *ev;

	(void)ctx;
	if (is_target(pid_tgid)) {
		bpf_map_delete_elem(&syscall_start, &pid_tgid);

		/* BONUS: drop any pending on/off-CPU bookkeeping for this thread. */
		bpf_map_delete_elem(&oncpu_start, &pid_tgid);
		bpf_map_delete_elem(&offcpu_start, &pid_tgid);
		bpf_map_delete_elem(&blocked_start, &pid_tgid);
		bpf_map_delete_elem(&runnable_start, &pid_tgid);

		/* BONUS (README #4 thread lifecycle). */
		ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
		if (ev) {
			ev->tid = (__u32)pid_tgid;
			ev->kind = EVENT_THREAD_EXIT;
			bpf_ringbuf_submit(ev, 0);
		}
	}
	return 0;
}

SEC("tracepoint/block/block_rq_issue")
int on_block_rq_issue(struct trace_event_raw_block_rq *ctx)
{
	struct block_io_key key = {
		.dev = ctx->dev,
		.sector = ctx->sector,
	};
	__u64 now = bpf_ktime_get_ns();

	bpf_map_update_elem(&block_io_start, &key, &now, BPF_ANY);
	return 0;
}

SEC("tracepoint/block/block_rq_complete")
int on_block_rq_complete(struct trace_event_raw_block_rq_completion *ctx)
{
	struct block_io_key key = {
		.dev = ctx->dev,
		.sector = ctx->sector,
	};
	__u64 *start = bpf_map_lookup_elem(&block_io_start, &key);
	struct block_io_stats *s;
	__u32 zero = 0;
	__u64 ns;

	if (!start)
		return 0;

	ns = bpf_ktime_get_ns() - *start;
	bpf_map_delete_elem(&block_io_start, &key);

	/*
	 * Deliberately NOT filtered by target: this tracepoint usually fires
	 * in interrupt/softirq context, not the issuing process's own
	 * context, so there is no meaningful pid_tgid to check here (see
	 * the comment on struct block_io_stats in observer.h). Uses its own
	 * single-slot map, not the per-target `stats`: there's no target
	 * index to key by.
	 */
	s = bpf_map_lookup_elem(&block_io_stats_map, &zero);
	if (s) {
		s->block_io_requests++;
		s->block_io_hist[duration_bucket(ns)]++;
	}
	return 0;
}
