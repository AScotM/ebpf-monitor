/* SPDX-License-Identifier: GPL-3.0-only
 *
 * BCC tracepoint program. Configuration macros are prepended by main.py.
 * Each event is assembled at syscall entry and sent only at completion.
 */

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define PATH_LENGTH 256
#define COMM_LENGTH 16
#define CALL_EXECVE 1
#define CALL_EXECVEAT 2
#define CALL_OPENAT 3
#define CALL_OPENAT2 4

#define PATH_OK 0
#define PATH_TRUNCATED 1
#define PATH_UNREADABLE 2

#define FLAGS_ABSENT 0
#define FLAGS_VALID 1
#define FLAGS_UNREADABLE 2

#define HEALTH_MAP_FAILURE 0
#define HEALTH_SUBMIT_FAILURE 1
#define HEALTH_REPLACED 2
#define HEALTH_EXIT_DISCARDED 3
#define HEALTH_COUNT 4

/* Keep this layout in sync with RawEvent in main.py. */
struct event_t {
    u64 start_ns;
    u64 duration_ns;
    s64 result;
    u64 flags;

    u32 pid;
    u32 tid;
    u32 uid;
    u32 ppid;
    u32 syscall;
    u32 path_state;
    u32 flags_state;
    s32 dirfd;

    char comm[COMM_LENGTH];
    char filename[PATH_LENGTH];
};

_Static_assert(sizeof(struct event_t) == 336, "event ABI size");

BPF_HASH(pending, u32, struct event_t, PENDING_LIMIT);
BPF_PERCPU_ARRAY(health, u64, HEALTH_COUNT);
BPF_PERF_OUTPUT(events);

static __always_inline void count_health(u32 index)
{
    u64 *value = health.lookup(&index);
    if (value)
        (*value)++;
}

static __always_inline int interested(u32 pid, u32 uid)
{
    if (FILTER_PID && pid != TARGET_PID)
        return 0;
    if (FILTER_UID && uid != TARGET_UID)
        return 0;
    return 1;
}

static __always_inline int remember(
    u32 syscall,
    const char *filename,
    s32 dirfd,
    u64 flags,
    u32 flags_state)
{
    u64 identity = bpf_get_current_pid_tgid();
    u32 pid = identity >> 32;
    u32 tid = (u32)identity;
    u32 uid = (u32)bpf_get_current_uid_gid();

    if (!interested(pid, uid))
        return 0;

    struct event_t event = {};
    event.start_ns = bpf_ktime_get_ns();
    event.pid = pid;
    event.tid = tid;
    event.uid = uid;
    event.syscall = syscall;
    event.dirfd = dirfd;
    event.flags = flags;
    event.flags_state = flags_state;

    struct task_struct *task =
        (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;

    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent)
        bpf_probe_read_kernel(&event.ppid, sizeof(event.ppid), &parent->tgid);

    bpf_get_current_comm(event.comm, sizeof(event.comm));

    int length = bpf_probe_read_user_str(
        event.filename, sizeof(event.filename), filename
    );
    if (length < 0)
        event.path_state = PATH_UNREADABLE;
    else if (length >= sizeof(event.filename))
        event.path_state = PATH_TRUNCATED;

    if (pending.lookup(&tid))
        count_health(HEALTH_REPLACED);

    if (pending.update(&tid, &event) < 0)
        count_health(HEALTH_MAP_FAILURE);

    return 0;
}

static __always_inline int complete(
    void *ctx, u32 tid, u32 expected_syscall, s64 result)
{
    struct event_t *event = pending.lookup(&tid);
    if (!event)
        return 0;

    if (expected_syscall && event->syscall != expected_syscall)
        return 0;

    /* expected_syscall == 0 is the sched_process_exec success path. */
    if (!expected_syscall &&
        event->syscall != CALL_EXECVE &&
        event->syscall != CALL_EXECVEAT)
        return 0;

    event->result = result;
    event->duration_ns = bpf_ktime_get_ns() - event->start_ns;

    if (events.perf_submit(ctx, event, sizeof(*event)) < 0)
        count_health(HEALTH_SUBMIT_FAILURE);

    pending.delete(&tid);
    return 0;
}

#if ENABLE_EXECVE
TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    return remember(CALL_EXECVE, (const char *)args->filename,
                    -100, 0, FLAGS_ABSENT);
}

TRACEPOINT_PROBE(syscalls, sys_exit_execve)
{
    return complete(args, (u32)bpf_get_current_pid_tgid(),
                    CALL_EXECVE, args->ret);
}
#endif

#if ENABLE_EXECVEAT
TRACEPOINT_PROBE(syscalls, sys_enter_execveat)
{
    return remember(CALL_EXECVEAT, (const char *)args->filename,
                    args->fd, (u64)(u32)args->flags, FLAGS_VALID);
}

TRACEPOINT_PROBE(syscalls, sys_exit_execveat)
{
    return complete(args, (u32)bpf_get_current_pid_tgid(),
                    CALL_EXECVEAT, args->ret);
}
#endif

#if ENABLE_OPENAT
TRACEPOINT_PROBE(syscalls, sys_enter_openat)
{
    return remember(CALL_OPENAT, (const char *)args->filename,
                    args->dfd, (u64)(u32)args->flags, FLAGS_VALID);
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat)
{
    return complete(args, (u32)bpf_get_current_pid_tgid(),
                    CALL_OPENAT, args->ret);
}
#endif

#if ENABLE_OPENAT2
TRACEPOINT_PROBE(syscalls, sys_enter_openat2)
{
    /* The first member of struct open_how is a 64-bit flags value.
     * Do not assume the userspace pointer or supplied size is valid.
     */
    u64 flags = 0;
    u32 state = FLAGS_UNREADABLE;

    if (args->usize >= sizeof(flags) &&
        bpf_probe_read_user(&flags, sizeof(flags),
                            (const void *)args->how) == 0)
        state = FLAGS_VALID;

    return remember(CALL_OPENAT2, (const char *)args->filename,
                    args->dfd, flags, state);
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat2)
{
    return complete(args, (u32)bpf_get_current_pid_tgid(),
                    CALL_OPENAT2, args->ret);
}
#endif

#if ENABLE_SCHED_EXEC
/* An exec in a non-leader thread can change its TID. old_pid identifies
 * the original thread, so successful execs can still be paired correctly.
 * Deleting the map entry prevents double reporting at syscall exit.
 */
TRACEPOINT_PROBE(sched, sched_process_exec)
{
    return complete(args, (u32)args->old_pid, 0, 0);
}
#endif

#if ENABLE_SCHED_EXIT
TRACEPOINT_PROBE(sched, sched_process_exit)
{
    u32 tid = (u32)bpf_get_current_pid_tgid();
    if (pending.lookup(&tid)) {
        count_health(HEALTH_EXIT_DISCARDED);
        pending.delete(&tid);
    }
    return 0;
}
#endif
