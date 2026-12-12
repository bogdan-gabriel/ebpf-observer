#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"

#define SAMPLE_INTERVAL_SEC 1

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static int parse_pid(const char *str, pid_t *pid)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	return 0;
}

static void stats_add(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->off_cpu_hist[b] += src->off_cpu_hist[b];
	dst->context_switches += src->context_switches;
	dst->off_cpu_time_ns += src->off_cpu_time_ns;

	dst->cpu_time_ns += src->cpu_time_ns;
	dst->cpu_migrations += src->cpu_migrations;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->off_cpu_blocked_hist[b] += src->off_cpu_blocked_hist[b];
	dst->off_cpu_blocked_time_ns += src->off_cpu_blocked_time_ns;
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->runnable_delay_hist[b] += src->runnable_delay_hist[b];
	dst->runnable_delay_ns += src->runnable_delay_ns;

	dst->read_bytes += src->read_bytes;
	dst->write_bytes += src->write_bytes;
	dst->read_ops += src->read_ops;
	dst->write_ops += src->write_ops;
	dst->io_errors += src->io_errors;
}

static void stats_sub(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	/* TODO 5: dst -= src, field by field (see stats_add()). */
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] -= src->duration_hist[b];

	dst->errors -= src->errors;
	dst->unmatched_exits -= src->unmatched_exits;
	dst->start_failures -= src->start_failures;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->off_cpu_hist[b] -= src->off_cpu_hist[b];
	dst->context_switches -= src->context_switches;
	dst->off_cpu_time_ns -= src->off_cpu_time_ns;

	dst->cpu_time_ns -= src->cpu_time_ns;
	dst->cpu_migrations -= src->cpu_migrations;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->off_cpu_blocked_hist[b] -= src->off_cpu_blocked_hist[b];
	dst->off_cpu_blocked_time_ns -= src->off_cpu_blocked_time_ns;
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->runnable_delay_hist[b] -= src->runnable_delay_hist[b];
	dst->runnable_delay_ns -= src->runnable_delay_ns;

	dst->read_bytes -= src->read_bytes;
	dst->write_bytes -= src->write_bytes;
	dst->read_ops -= src->read_ops;
	dst->write_ops -= src->write_ops;
	dst->io_errors -= src->io_errors;
}

static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
		       int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	/*
	 * TODO 6: stats is a PERCPU_ARRAY. Read key 0 into percpu (one entry
	 * per CPU) with bpf_map__lookup_elem() and sum all entries into total.
	 */
	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	memset(total, 0, sizeof(*total));
	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);
	return 0;
}

static void print_sample(pid_t pid, const struct syscall_stats *s,
			 double wall_ms)
{
	unsigned long long calls = 0;
	unsigned long long cpu_ms;
	double cpu_percent;
	int b;

	cpu_ms = s->cpu_time_ns / 1000000ULL;
	/* README #1: delta_cpu_time / delta_wall_time * 100. */
	cpu_percent = wall_ms > 0 ? (double)cpu_ms * 100.0 / wall_ms : 0.0;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	printf("{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL), pid);
	printf(",\"syscall_count\":%llu", calls);
	printf(",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	printf(",\"unmatched_exits\":%llu",
	       (unsigned long long)s->unmatched_exits);
	printf(",\"start_failures\":%llu",
	       (unsigned long long)s->start_failures);
	printf(",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->duration_hist[b]);
	printf("]");
	printf(",\"context_switches\":%llu",
	       (unsigned long long)s->context_switches);
	printf(",\"off_cpu_time_ms\":%llu",
	       (unsigned long long)(s->off_cpu_time_ns / 1000000ULL));
	printf(",\"off_cpu_histogram_us\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->off_cpu_hist[b]);
	printf("]");
	printf(",\"cpu_time_ms\":%llu", cpu_ms);
	printf(",\"cpu_percent\":%.2f", cpu_percent);
	printf(",\"cpu_migrations\":%llu",
	       (unsigned long long)s->cpu_migrations);
	printf(",\"off_cpu_blocked_time_ms\":%llu",
	       (unsigned long long)(s->off_cpu_blocked_time_ns / 1000000ULL));
	printf(",\"off_cpu_blocked_histogram_us\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->off_cpu_blocked_hist[b]);
	printf("]");
	printf(",\"runnable_delay_ms\":%llu",
	       (unsigned long long)(s->runnable_delay_ns / 1000000ULL));
	printf(",\"runnable_delay_histogram_us\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->runnable_delay_hist[b]);
	printf("]");
	printf(",\"read_bytes\":%llu", (unsigned long long)s->read_bytes);
	printf(",\"write_bytes\":%llu", (unsigned long long)s->write_bytes);
	printf(",\"read_operations\":%llu", (unsigned long long)s->read_ops);
	printf(",\"write_operations\":%llu", (unsigned long long)s->write_ops);
	printf(",\"io_errors\":%llu", (unsigned long long)s->io_errors);
	printf("}\n");
	fflush(stdout);
}

/* BONUS: syscall numbers -> names, for the ones our workloads can plausibly
 * make (socket/shm/pipe IPC, file I/O, process/thread/signal management).
 * x86_64-specific, same reasoning as the NR_* macros in observer.bpf.c.
 */
static const char *syscall_name(__u32 nr)
{
	switch (nr) {
	case 0:
		return "read";
	case 1:
		return "write";
	case 2:
		return "open";
	case 3:
		return "close";
	case 4:
		return "stat";
	case 5:
		return "fstat";
	case 7:
		return "poll";
	case 8:
		return "lseek";
	case 9:
		return "mmap";
	case 10:
		return "mprotect";
	case 11:
		return "munmap";
	case 12:
		return "brk";
	case 13:
		return "rt_sigaction";
	case 14:
		return "rt_sigprocmask";
	case 16:
		return "ioctl";
	case 17:
		return "pread64";
	case 18:
		return "pwrite64";
	case 19:
		return "readv";
	case 20:
		return "writev";
	case 21:
		return "access";
	case 22:
		return "pipe";
	case 23:
		return "select";
	case 24:
		return "sched_yield";
	case 32:
		return "dup";
	case 33:
		return "dup2";
	case 35:
		return "nanosleep";
	case 39:
		return "getpid";
	case 41:
		return "socket";
	case 42:
		return "connect";
	case 43:
		return "accept";
	case 44:
		return "sendto";
	case 45:
		return "recvfrom";
	case 46:
		return "sendmsg";
	case 47:
		return "recvmsg";
	case 48:
		return "shutdown";
	case 49:
		return "bind";
	case 50:
		return "listen";
	case 56:
		return "clone";
	case 57:
		return "fork";
	case 59:
		return "execve";
	case 60:
		return "exit";
	case 61:
		return "wait4";
	case 62:
		return "kill";
	case 72:
		return "fcntl";
	case 74:
		return "fsync";
	case 79:
		return "getcwd";
	case 96:
		return "gettimeofday";
	case 97:
		return "getrlimit";
	case 102:
		return "getuid";
	case 110:
		return "getppid";
	case 131:
		return "sigaltstack";
	case 157:
		return "prctl";
	case 158:
		return "arch_prctl";
	case 186:
		return "gettid";
	case 202:
		return "futex";
	case 204:
		return "sched_getaffinity";
	case 217:
		return "getdents64";
	case 218:
		return "set_tid_address";
	case 228:
		return "clock_gettime";
	case 230:
		return "clock_nanosleep";
	case 231:
		return "exit_group";
	case 232:
		return "epoll_wait";
	case 233:
		return "epoll_ctl";
	case 257:
		return "openat";
	case 262:
		return "newfstatat";
	case 270:
		return "pselect6";
	case 271:
		return "ppoll";
	case 273:
		return "set_robust_list";
	case 288:
		return "accept4";
	case 290:
		return "eventfd2";
	case 293:
		return "pipe2";
	case 302:
		return "prlimit64";
	case 309:
		return "getcpu";
	case 318:
		return "getrandom";
	case 334:
		return "rseq";
	default:
		return NULL;
	}
}

static void print_syscall_name(__u32 nr)
{
	const char *name = syscall_name(nr);

	if (name)
		printf("%s", name);
	else
		printf("syscall_%u", nr);
}

/* BONUS (README #4 thread lifecycle, latency alerts): events streamed via
 * the ring buffer as they arrive, interleaved with the periodic samples.
 */
static int handle_event(void *ctx, void *data, size_t len)
{
	const struct observer_event *ev = data;

	(void)ctx;
	if (len < sizeof(*ev))
		return 0;

	if (ev->kind == EVENT_SLOW_SYSCALL) {
		printf("{\"timestamp\":%lld,\"event\":\"slow_syscall_alert\","
		       "\"pid\":%u,\"syscall\":\"",
		       (long long)time(NULL), ev->tid);
		print_syscall_name(ev->syscall_nr);
		printf("\",\"duration_ms\":%.2f}\n",
		       (double)ev->duration_ns / 1000000.0);
	} else {
		printf("{\"timestamp\":%lld,\"event\":\"%s\",\"pid\":%u}\n",
		       (long long)time(NULL),
		       ev->kind == EVENT_THREAD_START ? "thread_start"
						      : "thread_exit",
		       ev->tid);
	}
	fflush(stdout);
	return 0;
}

/* BONUS (README #9 per-syscall breakdown + top-N slowest). */
#define MAX_BREAKDOWN_KEYS 64

struct breakdown_entry {
	__u32 nr;
	struct syscall_breakdown_stat stat;
};

/* Reads every (syscall_nr -> stat) pair currently in the map, sums each
 * key's per-CPU copies, and deletes the key so the next interval starts
 * from zero. A syscall landing in the gap between read and delete is lost
 * for this interval -- a negligible, documented approximation at 1s
 * granularity.
 */
static int collect_and_reset_breakdown(struct bpf_map *map, int ncpus,
				       struct syscall_breakdown_stat *percpu,
				       struct breakdown_entry *entries)
{
	int fd = bpf_map__fd(map);
	__u32 key = 0, next_key;
	bool first = true;
	int n = 0;
	int i;

	while (bpf_map_get_next_key(fd, first ? NULL : &key, &next_key) == 0) {
		first = false;
		key = next_key;

		if (n < MAX_BREAKDOWN_KEYS &&
		    bpf_map__lookup_elem(map, &key, sizeof(key), percpu,
					 ncpus * sizeof(*percpu), 0) == 0) {
			struct syscall_breakdown_stat agg = {0};
			int cpu;

			for (cpu = 0; cpu < ncpus; cpu++) {
				agg.count += percpu[cpu].count;
				agg.total_ns += percpu[cpu].total_ns;
				agg.errors += percpu[cpu].errors;
				if (percpu[cpu].max_ns > agg.max_ns)
					agg.max_ns = percpu[cpu].max_ns;
			}
			entries[n].nr = key;
			entries[n].stat = agg;
			n++;
		}
	}

	for (i = 0; i < n; i++)
		bpf_map_delete_elem(fd, &entries[i].nr);
	return n;
}

static void print_breakdown(pid_t pid, struct breakdown_entry *entries, int n)
{
	struct breakdown_entry sorted[MAX_BREAKDOWN_KEYS];
	int top_n;
	int i, j;

	if (n == 0)
		return; /* nothing happened this interval */

	memcpy(sorted, entries, n * sizeof(*entries));
	/* Insertion sort by max_ns descending; n is small (<= MAX_BREAKDOWN_KEYS). */
	for (i = 1; i < n; i++) {
		struct breakdown_entry key = sorted[i];

		j = i - 1;
		while (j >= 0 && sorted[j].stat.max_ns < key.stat.max_ns) {
			sorted[j + 1] = sorted[j];
			j--;
		}
		sorted[j + 1] = key;
	}

	printf("{\"timestamp\":%lld,\"event\":\"syscall_breakdown\",\"pid\":%d",
	       (long long)time(NULL), pid);
	printf(",\"breakdown\":{");
	for (i = 0; i < n; i++) {
		printf("%s\"", i ? "," : "");
		print_syscall_name(entries[i].nr);
		printf("\":{\"count\":%llu,\"total_ns\":%llu,\"max_ns\":%llu,"
		       "\"errors\":%llu}",
		       (unsigned long long)entries[i].stat.count,
		       (unsigned long long)entries[i].stat.total_ns,
		       (unsigned long long)entries[i].stat.max_ns,
		       (unsigned long long)entries[i].stat.errors);
	}
	printf("}");

	top_n = n < 5 ? n : 5;
	printf(",\"top_slowest\":[");
	for (i = 0; i < top_n; i++) {
		printf("%s{\"syscall\":\"", i ? "," : "");
		print_syscall_name(sorted[i].nr);
		printf("\",\"max_ns\":%llu}",
		       (unsigned long long)sorted[i].stat.max_ns);
	}
	printf("]}\n");
	fflush(stdout);
}

static double timespec_diff_ms(const struct timespec *a,
			       const struct timespec *b)
{
	return (a->tv_sec - b->tv_sec) * 1000.0 +
	       (a->tv_nsec - b->tv_nsec) / 1000000.0;
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_stats *percpu = NULL;
	struct syscall_breakdown_stat *breakdown_percpu = NULL;
	struct breakdown_entry *breakdown_entries = NULL;
	struct observer_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct timespec prev_ts, cur_ts;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err;

	if (argc != 2 || parse_pid(argv[1], &pid)) {
		fprintf(stderr, "Usage: %s PID\n", argv[0]);
		return 1;
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	breakdown_percpu = calloc(ncpus, sizeof(*breakdown_percpu));
	breakdown_entries =
		calloc(MAX_BREAKDOWN_KEYS, sizeof(*breakdown_entries));
	if (!percpu || !breakdown_percpu || !breakdown_entries) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->target_tgid = pid;

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to load/attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event,
			      NULL, NULL);
	if (!rb) {
		fprintf(stderr, "Failed to create ring buffer\n");
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);

	clock_gettime(CLOCK_MONOTONIC, &prev_ts);

	while (!stopping) {
		int waited_ms = 0;

		/* Poll for thread lifecycle events while waiting out the interval. */
		while (waited_ms < SAMPLE_INTERVAL_SEC * 1000 && !stopping) {
			ring_buffer__poll(rb, 100 /* ms */);
			waited_ms += 100;
		}
		if (stopping)
			break; /* don't emit a partial interval */

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		clock_gettime(CLOCK_MONOTONIC, &cur_ts);
		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;
		print_sample(pid, &delta, timespec_diff_ms(&cur_ts, &prev_ts));
		prev_ts = cur_ts;

		err = collect_and_reset_breakdown(skel->maps.syscall_breakdown,
						  ncpus, breakdown_percpu,
						  breakdown_entries);
		print_breakdown(pid, breakdown_entries, err);
	}
	ret = 0;

out:
	ring_buffer__free(rb);
	observer_bpf__destroy(skel);
	free(percpu);
	free(breakdown_percpu);
	free(breakdown_entries);
	return ret;
}
