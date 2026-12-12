#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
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

#define DEFAULT_INTERVAL_SEC 1

/* BONUS (README observer features: observe several processes at once).
 * Must match MAX_TARGETS in observer.bpf.c -- both sides size
 * target_tgids[]/stats[]/rss[] from this same number.
 */
#define MAX_TARGETS 4

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

/* BONUS (README logging with levels): -q drops the startup/diagnostic
 * banners, -v adds extra detail; JSON data output (via `out`, below) is
 * unaffected by either flag -- it's the actual deliverable, not a log.
 */
enum log_level { LOG_QUIET = 0, LOG_NORMAL = 1, LOG_VERBOSE = 2 };
static enum log_level verbosity = LOG_NORMAL;
static FILE *logfp;

static void logmsg(enum log_level level, const char *fmt, ...)
{
	va_list ap;

	if (level > verbosity)
		return;
	va_start(ap, fmt);
	vfprintf(logfp, fmt, ap);
	va_end(ap);
	fflush(logfp);
}

/* BONUS (README CLI options): where the JSON samples/events go. Defaults to
 * stdout, same as before these options existed.
 */
static FILE *out;

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-i interval_sec] [-o output_file] [-d "
		"duration_sec]\n"
		"          [-l log_file] [-v | -q] PID [PID...]\n"
		"  -i  sampling interval in seconds (default %d)\n"
		"  -o  write JSON samples/events here instead of stdout\n"
		"  -d  stop automatically after this many seconds (default: "
		"run until Ctrl-C)\n"
		"  -l  write diagnostic messages here instead of stderr\n"
		"  -v  verbose diagnostics; -q  suppress non-fatal "
		"diagnostics\n"
		"  PID [PID...]  one to %d processes to observe at once\n"
		"                (BONUS: e.g. a producer and its consumer)\n",
		prog, DEFAULT_INTERVAL_SEC, MAX_TARGETS);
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

	dst->page_faults += src->page_faults;
}

static void block_io_stats_add(struct block_io_stats *dst,
			       const struct block_io_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->block_io_hist[b] += src->block_io_hist[b];
	dst->block_io_requests += src->block_io_requests;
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

	dst->page_faults -= src->page_faults;
}

static void block_io_stats_sub(struct block_io_stats *dst,
			       const struct block_io_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->block_io_hist[b] -= src->block_io_hist[b];
	dst->block_io_requests -= src->block_io_requests;
}

static int read_totals(const struct bpf_map *map, __u32 idx,
		       struct syscall_stats *percpu, int ncpus,
		       struct syscall_stats *total)
{
	int cpu;
	int err;

	/*
	 * TODO 6: stats is a PERCPU_ARRAY. Read key idx into percpu (one
	 * entry per CPU) with bpf_map__lookup_elem() and sum all entries
	 * into total. idx used to always be 0 (single-target observer);
	 * it's now which target slot we're reading (BONUS: multi-process).
	 */
	err = bpf_map__lookup_elem(map, &idx, sizeof(idx), percpu,
				   ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	memset(total, 0, sizeof(*total));
	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);
	return 0;
}

/* BONUS (README #11 block I/O): system-wide, not per-target -- see
 * block_io_stats_map in observer.bpf.c. Single slot, no per-CPU summing
 * needed beyond the usual PERCPU_ARRAY pattern (one shared counter set,
 * same as `stats` used to be before multi-target support).
 */
static int read_block_io_totals(const struct bpf_map *map,
				struct block_io_stats *percpu, int ncpus,
				struct block_io_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	memset(total, 0, sizeof(*total));
	for (cpu = 0; cpu < ncpus; cpu++)
		block_io_stats_add(total, &percpu[cpu]);
	return 0;
}

/* BONUS (README #2 RSS): read one target's snapshot cell -- a plain ARRAY,
 * so one lookup (no per-CPU summing) gives the latest value as-is.
 */
static unsigned long long read_rss_bytes(const struct bpf_map *map, __u32 idx)
{
	struct rss_pages r = {0};

	if (bpf_map__lookup_elem(map, &idx, sizeof(idx), &r, sizeof(r), 0))
		return 0;
	/* Resident = file-backed + anonymous + shared memory; swapped-out
	 * entries (RSS_SWAPENTS) aren't physically in RAM, so they're excluded.
	 */
	return r.bytes[RSS_FILEPAGES] + r.bytes[RSS_ANONPAGES] +
	       r.bytes[RSS_SHMEMPAGES];
}

static void print_sample(pid_t pid, const struct syscall_stats *s,
			 double wall_ms, unsigned long long rss_bytes)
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

	fprintf(out, "{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL),
		pid);
	fprintf(out, ",\"syscall_count\":%llu", calls);
	fprintf(out, ",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	fprintf(out, ",\"unmatched_exits\":%llu",
		(unsigned long long)s->unmatched_exits);
	fprintf(out, ",\"start_failures\":%llu",
		(unsigned long long)s->start_failures);
	fprintf(out, ",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		fprintf(out, "%s%llu", b ? "," : "",
			(unsigned long long)s->duration_hist[b]);
	fprintf(out, "]");
	fprintf(out, ",\"context_switches\":%llu",
		(unsigned long long)s->context_switches);
	fprintf(out, ",\"off_cpu_time_ms\":%llu",
		(unsigned long long)(s->off_cpu_time_ns / 1000000ULL));
	fprintf(out, ",\"off_cpu_histogram_us\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		fprintf(out, "%s%llu", b ? "," : "",
			(unsigned long long)s->off_cpu_hist[b]);
	fprintf(out, "]");
	fprintf(out, ",\"cpu_time_ms\":%llu", cpu_ms);
	fprintf(out, ",\"cpu_percent\":%.2f", cpu_percent);
	fprintf(out, ",\"cpu_migrations\":%llu",
		(unsigned long long)s->cpu_migrations);
	fprintf(out, ",\"off_cpu_blocked_time_ms\":%llu",
		(unsigned long long)(s->off_cpu_blocked_time_ns / 1000000ULL));
	fprintf(out, ",\"off_cpu_blocked_histogram_us\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		fprintf(out, "%s%llu", b ? "," : "",
			(unsigned long long)s->off_cpu_blocked_hist[b]);
	fprintf(out, "]");
	fprintf(out, ",\"runnable_delay_ms\":%llu",
		(unsigned long long)(s->runnable_delay_ns / 1000000ULL));
	fprintf(out, ",\"runnable_delay_histogram_us\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		fprintf(out, "%s%llu", b ? "," : "",
			(unsigned long long)s->runnable_delay_hist[b]);
	fprintf(out, "]");
	fprintf(out, ",\"read_bytes\":%llu", (unsigned long long)s->read_bytes);
	fprintf(out, ",\"write_bytes\":%llu",
		(unsigned long long)s->write_bytes);
	fprintf(out, ",\"read_operations\":%llu",
		(unsigned long long)s->read_ops);
	fprintf(out, ",\"write_operations\":%llu",
		(unsigned long long)s->write_ops);
	fprintf(out, ",\"io_errors\":%llu", (unsigned long long)s->io_errors);
	fprintf(out, ",\"page_faults\":%llu",
		(unsigned long long)s->page_faults);
	fprintf(out, ",\"rss_bytes\":%llu", rss_bytes);
	fprintf(out, "}\n");
	fflush(out);
}

/* BONUS (README #11 block I/O): printed once per interval, not per target
 * (see struct block_io_stats in observer.h for why it has no target of
 * its own to attach to).
 */
static void print_block_io(const struct block_io_stats *s)
{
	int b;

	fprintf(out, "{\"timestamp\":%lld,\"event\":\"block_io\"",
		(long long)time(NULL));
	fprintf(out, ",\"block_io_requests\":%llu",
		(unsigned long long)s->block_io_requests);
	fprintf(out, ",\"block_io_latency_histogram_us\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		fprintf(out, "%s%llu", b ? "," : "",
			(unsigned long long)s->block_io_hist[b]);
	fprintf(out, "]}\n");
	fflush(out);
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
		fprintf(out, "%s", name);
	else
		fprintf(out, "syscall_%u", nr);
}

/* BONUS (README #12): looks up a captured stack and prints its raw return
 * addresses as a JSON array of hex strings. No symbolization (no function
 * names) -- that needs the binary's own symbol table, which is a
 * reasonable next step but out of scope here; documented as a known
 * limitation. User-stack unwinding also only works for frames that were
 * compiled with frame pointers, so a trace may come back short or empty
 * for optimized code -- also documented, not a bug.
 */
#define MAX_STACK_DEPTH 127

static void print_stack(int stack_traces_fd, long stack_id)
{
	__u64 ips[MAX_STACK_DEPTH];
	int i;

	fprintf(out, ",\"user_stack\":[");
	if (stack_id < 0) {
		fprintf(out, "]");
		return;
	}
	if (bpf_map_lookup_elem(stack_traces_fd, &stack_id, ips)) {
		fprintf(out, "]");
		return;
	}
	for (i = 0; i < MAX_STACK_DEPTH && ips[i]; i++)
		fprintf(out, "%s\"0x%llx\"", i ? "," : "",
			(unsigned long long)ips[i]);
	fprintf(out, "]");
}

/* BONUS (README #4 thread lifecycle, latency alerts): events streamed via
 * the ring buffer as they arrive, interleaved with the periodic samples.
 * `ctx` is the stack_traces map fd, boxed as a pointer (see main()).
 */
static int handle_event(void *ctx, void *data, size_t len)
{
	const struct observer_event *ev = data;
	int stack_traces_fd = (int)(intptr_t)ctx;

	if (len < sizeof(*ev))
		return 0;

	if (ev->kind == EVENT_SLOW_SYSCALL) {
		fprintf(out,
			"{\"timestamp\":%lld,\"event\":\"slow_syscall_alert\","
			"\"pid\":%u,\"syscall\":\"",
			(long long)time(NULL), ev->tid);
		print_syscall_name(ev->syscall_nr);
		fprintf(out, "\",\"duration_ms\":%.2f",
			(double)ev->duration_ns / 1000000.0);
		print_stack(stack_traces_fd, ev->stack_id);
		fprintf(out, "}\n");
	} else {
		fprintf(out,
			"{\"timestamp\":%lld,\"event\":\"%s\",\"pid\":%u}\n",
			(long long)time(NULL),
			ev->kind == EVENT_THREAD_START ? "thread_start"
						       : "thread_exit",
			ev->tid);
	}
	fflush(out);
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

/* BONUS (observe several processes at once): the breakdown map (like
 * block_io_stats_map) is global, not per-target -- see
 * collect_and_reset_breakdown's call site. So its output is explicitly
 * labeled with EVERY observed pid ("pids", plural), not attributed to a
 * single one; printing it under one target's "pid" would misleadingly
 * imply it's only that target's syscalls when it's really all of them
 * combined.
 */
static void print_breakdown(const pid_t *pids, int ntargets,
			    struct breakdown_entry *entries, int n)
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

	fprintf(out, "{\"timestamp\":%lld,\"event\":\"syscall_breakdown\"",
		(long long)time(NULL));
	fprintf(out, ",\"pids\":[");
	for (i = 0; i < ntargets; i++)
		fprintf(out, "%s%d", i ? "," : "", pids[i]);
	fprintf(out, "]");
	fprintf(out, ",\"breakdown\":{");
	for (i = 0; i < n; i++) {
		fprintf(out, "%s\"", i ? "," : "");
		print_syscall_name(entries[i].nr);
		fprintf(out,
			"\":{\"count\":%llu,\"total_ns\":%llu,\"max_ns\":%llu,"
			"\"errors\":%llu}",
			(unsigned long long)entries[i].stat.count,
			(unsigned long long)entries[i].stat.total_ns,
			(unsigned long long)entries[i].stat.max_ns,
			(unsigned long long)entries[i].stat.errors);
	}
	fprintf(out, "}");

	top_n = n < 5 ? n : 5;
	fprintf(out, ",\"top_slowest\":[");
	for (i = 0; i < top_n; i++) {
		fprintf(out, "%s{\"syscall\":\"", i ? "," : "");
		print_syscall_name(sorted[i].nr);
		fprintf(out, "\",\"max_ns\":%llu}",
			(unsigned long long)sorted[i].stat.max_ns);
	}
	fprintf(out, "]}\n");
	fflush(out);
}

static double timespec_diff_ms(const struct timespec *a,
			       const struct timespec *b)
{
	return (a->tv_sec - b->tv_sec) * 1000.0 +
	       (a->tv_nsec - b->tv_nsec) / 1000000.0;
}

int main(int argc, char **argv)
{
	struct syscall_stats prev[MAX_TARGETS], cur, delta;
	struct block_io_stats block_io_prev = {0}, block_io_cur, block_io_delta;
	struct syscall_stats *percpu = NULL;
	struct block_io_stats *block_io_percpu = NULL;
	struct syscall_breakdown_stat *breakdown_percpu = NULL;
	struct breakdown_entry *breakdown_entries = NULL;
	struct observer_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct timespec prev_ts, cur_ts, start_ts;
	const char *output_path = NULL;
	const char *log_path = NULL;
	int interval_sec = DEFAULT_INTERVAL_SEC;
	int duration_sec = 0; /* 0: run until Ctrl-C */
	pid_t pids[MAX_TARGETS];
	int ntargets = 0;
	int ret = 1;
	int ncpus;
	int err;
	int opt;
	int i;

	memset(prev, 0, sizeof(prev));
	out = stdout;
	logfp = stderr;

	while ((opt = getopt(argc, argv, "i:o:d:l:vq")) != -1) {
		switch (opt) {
		case 'i':
			interval_sec = atoi(optarg);
			break;
		case 'o':
			output_path = optarg;
			break;
		case 'd':
			duration_sec = atoi(optarg);
			break;
		case 'l':
			log_path = optarg;
			break;
		case 'v':
			verbosity = LOG_VERBOSE;
			break;
		case 'q':
			verbosity = LOG_QUIET;
			break;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	/* BONUS (README observer features): one to MAX_TARGETS PIDs. */
	ntargets = argc - optind;
	if (ntargets < 1 || ntargets > MAX_TARGETS || interval_sec <= 0) {
		usage(argv[0]);
		return 1;
	}
	for (i = 0; i < ntargets; i++) {
		if (parse_pid(argv[optind + i], &pids[i])) {
			usage(argv[0]);
			return 1;
		}
	}

	if (log_path) {
		logfp = fopen(log_path, "w");
		if (!logfp) {
			perror("fopen (log file)");
			return 1;
		}
	}

	if (output_path) {
		out = fopen(output_path, "w");
		if (!out) {
			perror("fopen (output file)");
			return 1;
		}
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		logmsg(LOG_NORMAL, "Cannot determine CPU count: %s\n",
		       strerror(-ncpus));
		return 1;
	}
	logmsg(LOG_VERBOSE, "Detected %d possible CPU(s)\n", ncpus);

	percpu = calloc(ncpus, sizeof(*percpu));
	block_io_percpu = calloc(ncpus, sizeof(*block_io_percpu));
	breakdown_percpu = calloc(ncpus, sizeof(*breakdown_percpu));
	breakdown_entries =
		calloc(MAX_BREAKDOWN_KEYS, sizeof(*breakdown_entries));
	if (!percpu || !block_io_percpu || !breakdown_percpu ||
	    !breakdown_entries) {
		perror("calloc");
		goto out_cleanup;
	}

	skel = observer_bpf__open();
	if (!skel) {
		logmsg(LOG_NORMAL, "Failed to open BPF object\n");
		goto out_cleanup;
	}
	for (i = 0; i < ntargets; i++)
		skel->rodata->target_tgids[i] = pids[i];

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		logmsg(LOG_NORMAL, "Failed to load/attach BPF programs: %s\n",
		       strerror(-err));
		goto out_cleanup;
	}
	logmsg(LOG_VERBOSE, "BPF programs loaded and attached\n");

	rb = ring_buffer__new(
		bpf_map__fd(skel->maps.events), handle_event,
		(void *)(intptr_t)bpf_map__fd(skel->maps.stack_traces), NULL);
	if (!rb) {
		logmsg(LOG_NORMAL, "Failed to create ring buffer\n");
		goto out_cleanup;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	if (verbosity >= LOG_NORMAL) {
		char pidlist[MAX_TARGETS * 12] = "";
		char buf[12];

		for (i = 0; i < ntargets; i++) {
			snprintf(buf, sizeof(buf), "%s%d", i ? ", " : "",
				 pids[i]);
			strncat(pidlist, buf,
				sizeof(pidlist) - strlen(pidlist) - 1);
		}
		logmsg(LOG_NORMAL,
		       "Watching PID(s) %s (interval %ds%s); Ctrl-C to stop.\n",
		       pidlist, interval_sec,
		       duration_sec > 0 ? ", auto-stop after duration" : "");
	}

	clock_gettime(CLOCK_MONOTONIC, &prev_ts);
	start_ts = prev_ts;

	while (!stopping) {
		int waited_ms = 0;

		if (duration_sec > 0) {
			clock_gettime(CLOCK_MONOTONIC, &cur_ts);
			if (cur_ts.tv_sec - start_ts.tv_sec >= duration_sec) {
				logmsg(LOG_VERBOSE,
				       "Duration elapsed, stopping\n");
				break;
			}
		}

		/* Poll for thread lifecycle events while waiting out the interval. */
		while (waited_ms < interval_sec * 1000 && !stopping) {
			ring_buffer__poll(rb, 100 /* ms */);
			waited_ms += 100;
		}
		if (stopping)
			break; /* don't emit a partial interval */

		clock_gettime(CLOCK_MONOTONIC, &cur_ts);

		/* BONUS (README observer features): one sample per target. */
		for (i = 0; i < ntargets; i++) {
			err = read_totals(skel->maps.stats, (__u32)i, percpu,
					  ncpus, &cur);
			if (err) {
				logmsg(LOG_NORMAL, "Failed to read stats: %s\n",
				       strerror(-err));
				goto out_cleanup;
			}
			delta = cur;
			stats_sub(&delta, &prev[i]);
			prev[i] = cur;
			print_sample(pids[i], &delta,
				     timespec_diff_ms(&cur_ts, &prev_ts),
				     read_rss_bytes(skel->maps.rss, (__u32)i));
		}
		prev_ts = cur_ts;

		err = read_block_io_totals(skel->maps.block_io_stats_map,
					   block_io_percpu, ncpus,
					   &block_io_cur);
		if (!err) {
			block_io_delta = block_io_cur;
			block_io_stats_sub(&block_io_delta, &block_io_prev);
			block_io_prev = block_io_cur;
			print_block_io(&block_io_delta);
		}

		err = collect_and_reset_breakdown(skel->maps.syscall_breakdown,
						  ncpus, breakdown_percpu,
						  breakdown_entries);
		print_breakdown(pids, ntargets, breakdown_entries, err);
	}
	ret = 0;

out_cleanup:
	ring_buffer__free(rb);
	observer_bpf__destroy(skel);
	free(percpu);
	free(block_io_percpu);
	free(breakdown_percpu);
	free(breakdown_entries);
	if (out != stdout)
		fclose(out);
	if (logfp != stderr)
		fclose(logfp);
	return ret;
}
