#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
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

/* BONUS (README #4 thread lifecycle): print thread_start/thread_exit as
 * they arrive, interleaved with the periodic samples below.
 */
static int handle_event(void *ctx, void *data, size_t len)
{
	const struct thread_event *ev = data;

	(void)ctx;
	if (len < sizeof(*ev))
		return 0;

	printf("{\"timestamp\":%lld,\"event\":\"%s\",\"pid\":%u}\n",
	       (long long)time(NULL),
	       ev->kind == THREAD_EVENT_START ? "thread_start" : "thread_exit",
	       ev->tid);
	fflush(stdout);
	return 0;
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
	if (!percpu) {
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
	}
	ret = 0;

out:
	ring_buffer__free(rb);
	observer_bpf__destroy(skel);
	free(percpu);
	return ret;
}
