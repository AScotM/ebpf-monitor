# eBPF Monitor

**Version:** 3.0.0  
**License:** GPLv3  
**Platform:** Linux (designed for Fedora Server and Fedora Rawhide)

eBPF Monitor is a terminal-oriented Linux observability utility written in
Python with an embedded-at-runtime BCC/eBPF C program. It observes execution
and file-open syscall completions, correlates entry and completion records,
and provides structured event output and bounded runtime telemetry.

The tool is read-only with respect to the observed processes: it does not
block, modify, or terminate syscalls. Loading probes requires administrative
privileges and does introduce monitoring overhead.

## Features

- Paired execution and file-open syscall entry/completion tracking.
- Runtime detection of tracepoint availability and expected fields.
- Success, error, restart indication, raw result and observed duration.
- PID (TGID) and UID filtering inside the kernel.
- Exact process-name and raw pathname-prefix filters in userspace.
- Optional executable-name observation labels.
- Streaming terminal output, JSON Lines and a live terminal dashboard.
- Periodic and final statistics, reported perf-buffer loss and kernel counters.
- Bounded in-flight kernel map, event history and per-name counters.
- Private JSONL log files, terminal control-character escaping and orderly
  signal handling.
- Separate, editable Python and C implementations.

## Architecture

```text
Linux syscall entry tracepoints
          |
          v
   eBPF pending map (TID)
          |
          v
 syscall exit / successful exec tracepoint
          |
          v
     eBPF perf buffer
          |
          v
      Python / BCC
          |
          +-- filters and observation labels
          +-- statistics and recent history
          +-- text / JSONL / dashboard
```

| Tracepoint pairs | Data |
| --- | --- |
| `execve`, `execveat` | Execution result and original caller metadata |
| `openat`, `openat2` | Open result, file descriptor, pathname and captured flags |
| `sched_process_exec` | Successful exec pairing using the original TID when available |
| `sched_process_exit` | In-flight entry cleanup for exiting threads when available |

Only usable syscall pairs are attached. Unavailable pairs and missing optional
scheduler tracepoints are reported explicitly. The `all` mode requires at
least one usable execution and one usable file-open syscall pair.

## Requirements

- Linux with BPF support and syscall tracing.
- Python 3.10+ and the BCC Python bindings from the distribution.
- A readable tracefs event directory.
- Root privileges for tracing.
- Kernel development files matching the running kernel when needed by BCC.

### Fedora installation

Install the native packages using DNF:

```bash
sudo dnf install bcc python3-bcc
sudo dnf install "kernel-devel-$(uname -r)"
```

If the matching kernel development package is no longer available, update
the kernel and boot into the installed version for which development files
exist. Do not mix development files from unrelated kernel releases.

Use the distribution's Python interpreter. A similarly named package from
a Python package index is not a substitute for Fedora's BCC bindings.

Check the environment first:

```bash
python3 main.py --version
sudo python3 main.py check
sudo python3 main.py check --format json
```

The check command reports prerequisites and tracepoint availability; it is
not an actual BPF verifier or attachment test. Kernel lockdown, security
policy, container isolation or insufficient capabilities may still prevent
tracing even when the reported prerequisites look good. Keep SELinux
enabled, investigate any denial, and avoid bypassing host security policy.

## Usage

```bash
sudo python3 main.py exec
sudo python3 main.py open
sudo python3 main.py all --duration 15 --interval 5
sudo python3 main.py security --show-all
```

Use Ctrl+C to stop the session and print final statistics. SIGTERM is also
handled. JSON mode emits a session record first and a final statistics record
when the session ends normally.

### Kernel filters

```bash
sudo python3 main.py all --pid 1234 --duration 10
sudo python3 main.py exec --uid 0
```

The PID is the caller's thread-group ID at entry, and the UID is the
kernel-reported caller UID at entry. These values are not translated into
container-local identifiers.

### Userspace filters

```bash
sudo python3 main.py open --status error --duration 20
sudo python3 main.py open --path-prefix /etc/ --duration 10
sudo python3 main.py all --comm systemd --comm bash
sudo python3 main.py exec --status success --format json
```

Repeated names and prefixes use OR within the same filter. Different filter
types combine with AND. The pathname filter compares the captured syscall
argument, not the resolved filesystem path. A relative path may not match an
absolute prefix. The process name is the caller's kernel comm field, not
necessarily the executable it is about to run.

### Dashboard

```bash
sudo python3 main.py all --dashboard --interval 2
```

The terminal dashboard displays counters, current interval rate and recent
visible events. It uses ANSI terminal sequences and defaults to one refresh
per second if no interval is given. Dashboard mode requires a text terminal;
it is incompatible with JSON output.

### Executable-name observations

```bash
sudo python3 main.py security --duration 30
sudo python3 main.py security --pattern strace --show-all
sudo python3 main.py exec --pattern-file patterns.txt
```

A pattern is an exact, case-insensitive basename, not a regular expression.
Blank and comment lines in a pattern file are ignored. Default patterns in
security mode consist of commonly used network and security diagnostic
utilities. These matches identify names for observation, not malicious
intent, compromise, or a confirmed security incident. Matches can be
legitimate and can be missed if a program is renamed, executed with an
empty pathname, or the pathname cannot be read in full.

### JSON Lines

Use a trusted private directory for privileged log output:

```bash
sudo install -d -m 700 /var/log/ebpf-monitor
sudo python3 main.py all --format json --duration 15 --interval 5 \
  --output /var/log/ebpf-monitor/events.jsonl
```

The file receives session, visible event, perf loss and statistics records
in JSONL even when terminal output is text or dashboard mode. Existing
output files must be owned by the effective user and have no group/other
permissions; new files are created with mode 0600. The final path component
cannot be a symbolic link. Choose a directory whose ancestors you trust.

Logs contain process identifiers and pathnames, which may be sensitive.
Keep access restricted and apply a suitable retention policy. The tool does
not rotate logs automatically.

## CLI options

| Option | Meaning | Default |
| --- | --- | --- |
| `--pid PID` | Kernel-side caller TGID filter | All |
| `--uid UID` | Kernel-side caller UID filter (including UID 0) | All |
| `--comm NAME` | Exact case-insensitive caller comm (repeatable) | All |
| `--path-prefix PREFIX` | Literal raw pathname prefix (repeatable) | All |
| `--status` | all, success, error or restart | all |
| `--duration SEC` | Runtime after initialization; 0 means unlimited | 0 |
| `--interval SEC` | Statistics interval; 0 means final only | 0 |
| `--history N` | Maximum retained visible events | 10000 |
| `--counter-limit N` | Maximum admitted unique keys per name counter | 4096 |
| `--pending-limit N` | Maximum in-flight TID map entries | 16384 |
| `--pages N` | Perf data pages per online CPU; power of two | 64 |
| `--format` | text or json | text |
| `--output FILE` | Append private JSONL | None |
| `--pattern NAME` | Additional observed executable basename | None |
| `--pattern-file FILE` | Additional basenames, one per line | None |
| `--show-all` | Show nonmatching exec events in security mode | Off |
| `--dashboard` | Refresh a terminal overview | Off |

## Event semantics and limitations

The JSONL schema is versioned as `schema_version: 3`. Event records contain
`kind` (exec/open), `syscall`, `timestamp`, `pid`, `tid`, `uid`,
`ppid`, `comm`, `filename`, `path_state`, `duration_ns`, `result`,
`status`, `errno_name`, `dirfd`, `flags`, `flags_state` and `alert`.

- The event's timestamp is an approximate UTC conversion of the entry
  monotonic timestamp; duration is measured in the kernel. A successful
  scheduler exec notification marks the execution image transition rather
  than the final return to userspace.
- An open result of zero or greater is the returned file descriptor. A
  negative result is an error or internal Linux syscall-restart indication.
  A restart record is not necessarily a failure presented to the caller.
- The captured path is the original argument bytes (UTF-8 decoded with
  replacement). Paths are not canonicalized. The 256-byte path buffer may
  truncate long paths; a capacity-sized read is conservatively marked
  possibly truncated. Failed pointer reads are marked unreadable.
- For `openat2`, the flags word is read from the userspace `open_how`
  argument at entry, if the caller supplied enough bytes and the read works.
  It is an entry-time observation, not a guarantee of effective flags.
- Caller metadata comes from syscall entry. A successful non-leader-thread
  exec may change the thread identity; `sched_process_exec` is used where
  available to correlate the original TID. If the scheduler tracepoint is
  absent, the syscall-exit fallback can miss such events.
- The monitor covers the named syscall pairs only; it is not a complete
  filesystem, process, or security audit. Other syscalls, kernel-internal
  access, and asynchronous operations such as io_uring may not be observed.
- Syscalls already in progress before attachment, calls that never return,
  missing tracepoints, startup/shutdown races, map failures, transport loss
  and monitor overhead can all create gaps. Records are observed completions,
  not a lossless inventory of all syscall attempts.
- The kernel does not collect executable arguments, environment variables,
  file contents, or network payloads.

### Statistics

Received counts apply after kernel PID/UID filtering and before userspace
filters. Emitted counts reflect userspace filter matches. Recent history
retains only emitted events.

Distinct process/observation counters admit at most the configured number
of names. Additional observations go into an overflow total instead of
growing memory without bound. Top lists cover admitted names only.

Reported perf loss comes from BCC lost callbacks. Kernel-side counters
independently report pending-map update failures, perf submission failures,
replaced pending entries and pending entries discarded as threads exit.
Some submission failures overlap perf lost notifications; the two are not
summed into one loss figure. Unavailable kernel counters are represented by
null. Neither the loss percentage nor the other counters can prove complete
coverage.

Average event rate and latency cover received events; peak rate is the
highest sample average measured at reports, not a subinterval maximum.

High-volume file workloads can be expensive. Start in one VM with a short
duration and a PID filter. Increase buffer pages only if the independent
loss statistics justify the added per-CPU memory cost.

## Development

```text
main.py         CLI, tracepoint discovery, BCC runtime, output and telemetry
monitor.bpf.c   Kernel-side tracepoints and event pairing
test_main.py    Rootless unit tests and simulated BCC lifecycle
Makefile        Convenience commands
LICENSE         Original GNU GPLv3 license
```

Keep `main.py` and `monitor.bpf.c` in the same directory. The explicit
fixed-size event layout is checked by Python and by the C compiler. New
syscall pairs should update both sources, the probe availability checks,
the protocol mapping and relevant tests.

```bash
make test
make check
```

The test suite does not require BCC or privilege. It exercises data layout,
decode, tracepoint selection, CLI validation, output and callback handling,
bounded statistics and a simulated BCC run.

### Live smoke test on Fedora

After installing the requirements, open two terminals in a test VM.

Terminal 1:

```bash
sudo python3 main.py all --duration 20 --interval 5 --format json
```

Terminal 2 (while the monitor is running):

```bash
/usr/bin/true
/usr/bin/cat /etc/os-release
/usr/bin/cat /nonexistent-ebpf-monitor-test
```

Expect a successful exec event for the command, a successful open for the
existing file and an open error such as ENOENT for the nonexistent file.
Check the session record for active syscall coverage and inspect final
loss/health counters. Then optionally try the dashboard.
The Python tests have passed in the development workspace; live BCC
compilation, verification and attachment must be confirmed on the target VM.

## Compatibility notes

Version 3 changes the event semantics from attempts to observed
completions and adds new JSON fields. Existing `check`, `exec`, `open`,
`all` and `security` subcommands remain. The Python standard library is
sufficient for tests and help; tracing uses the separately installed BCC
package.

## References

- BCC reference guide: https://github.com/iovisor/bcc/blob/master/docs/reference_guide.md
- Fedora BCC packages: https://packages.fedoraproject.org/pkgs/bcc/
- Linux source: https://github.com/torvalds/linux

## License

GNU General Public License, version 3. See LICENSE.
