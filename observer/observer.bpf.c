#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 target_tgid;

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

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

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

/*
 * Rebuilds the pid_tgid of the target's main thread, assuming it is
 * single-threaded (true for our three workloads, so TID == TGID). Needed in
 * on_sched_switch(): the incoming ("next") task isn't running yet, so we
 * only get its raw TID from the tracepoint, not a pid_tgid we can look up
 * with directly.
 */
static __always_inline __u64 target_pid_tgid(void)
{
	return (__u64)target_tgid << 32 | target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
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

	(void)ctx;
	if (!is_target(pid_tgid))
		return 0;

	ts = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY)) {
		s = this_cpu_stats();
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

	if (!is_target(pid_tgid))
		return 0;

	s = this_cpu_stats();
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
	 * TID == TGID and comparing it straight to target_tgid is correct;
	 * a multi-threaded target would need a TID->TGID map to do this
	 * properly.
	 */
	__u64 prev_pid_tgid = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	struct syscall_stats *s;

	if (is_target(prev_pid_tgid)) {
		__u64 *on_start;

		s = this_cpu_stats();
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
	}

	if ((__u32)ctx->next_pid == target_tgid) {
		__u64 next_pid_tgid = target_pid_tgid();
		__u64 *start =
			bpf_map_lookup_elem(&offcpu_start, &next_pid_tgid);

		if (start) {
			__u64 dur = now - *start;

			s = this_cpu_stats();
			if (s) {
				s->off_cpu_time_ns += dur;
				s->off_cpu_hist[duration_bucket(dur)]++;
			}
			bpf_map_delete_elem(&offcpu_start, &next_pid_tgid);
		}

		/* BONUS (README #1): mark the start of this on-CPU slice. */
		bpf_map_update_elem(&oncpu_start, &next_pid_tgid, &now,
				    BPF_ANY);
	}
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

	if ((__u32)ctx->pid != target_tgid)
		return 0;

	s = this_cpu_stats();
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
	struct thread_event *ev;

	if (!is_target(bpf_get_current_pid_tgid()))
		return 0;

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return 0;
	ev->tid = ctx->child_pid;
	ev->kind = THREAD_EVENT_START;
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct thread_event *ev;

	(void)ctx;
	if (is_target(pid_tgid)) {
		bpf_map_delete_elem(&syscall_start, &pid_tgid);

		/* BONUS: drop any pending on/off-CPU bookkeeping for this thread. */
		bpf_map_delete_elem(&oncpu_start, &pid_tgid);
		bpf_map_delete_elem(&offcpu_start, &pid_tgid);

		/* BONUS (README #4 thread lifecycle). */
		ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
		if (ev) {
			ev->tid = (__u32)pid_tgid;
			ev->kind = THREAD_EVENT_EXIT;
			bpf_ringbuf_submit(ev, 0);
		}
	}
	return 0;
}
